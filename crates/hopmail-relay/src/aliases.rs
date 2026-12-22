//! Creating, changing and resolving aliases. The JMAP API, the addy.io shim, the web UI and the
//! control socket all go through [`Aliases`], so they share one set of rules.

use std::sync::Arc;

use base64::Engine as _;
use hopmail_core::seal::{Meta, Recipients};
use serde::{Deserialize, Serialize};

use crate::model::{Alias, AliasState, Delegation, Millis, User, now_ms};
use crate::store::{Inserted, Store, StoreError};

const WORDS: &str = include_str!("words.txt");

/// A fresh address in `domain`: three words and two digits, never derived from anything about
/// the site it's for. About 30 bits of randomness; collisions are retried.
pub fn generate_address(domain: &str) -> String {
    use rand::seq::IndexedRandom as _;
    let words: Vec<&str> = WORDS.lines().filter(|w| !w.is_empty()).collect();
    let mut rng = rand::rng();
    let pick =
        |rng: &mut rand::rngs::ThreadRng| *words.choose(rng).expect("the word list isn't empty");
    let (a, b, c) = (pick(&mut rng), pick(&mut rng), pick(&mut rng));
    let n: u8 = rand::RngExt::random_range(&mut rng, 10..100);
    format!("{a}-{b}-{c}-{n}@{domain}")
}

/// How many inboxes one alias may deliver to.
pub const MAX_TARGETS: usize = 8;

/// The longest `forDomain` (a DNS name's limit) and the longest other note field, in bytes. The
/// sealed note travels with every message to the alias, so it has to stay small.
const MAX_SITE: usize = 255;
const MAX_NOTE_FIELD: usize = 2048;
/// The longest mailbox: 64 for the local part, `@`, and a DNS name.
const MAX_ADDRESS: usize = 320;

/// What an alias is for. Sealed to the drain's keys when stored; the queue never reads it back.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Note {
    /// The site, e.g. `shop.example`.
    pub for_domain: Option<String>,
    /// Free text.
    pub description: Option<String>,
    /// The sign-up page.
    pub url: Option<String>,
    /// A label the drain adds as `X-Hopmail-Tag`, for filing rules (Sieve) downstream.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

impl Note {
    fn is_empty(&self) -> bool {
        self.for_domain.is_none()
            && self.description.is_none()
            && self.url.is_none()
            && self.tag.is_none()
    }

    /// A tag is 1 to 64 of `A-Z a-z 0-9 . _ -`: safe in a header and in a Sieve rule.
    fn check(&self) -> Result<(), AliasError> {
        if let Some(t) = &self.tag
            && (t.is_empty()
                || t.len() > 64
                || !t
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        {
            return Err(AliasError::Invalid(format!(
                "tag `{t}`: use 1 to 64 letters, digits, `.`, `_` or `-`"
            )));
        }
        for (name, v, max) in [
            ("forDomain", &self.for_domain, MAX_SITE),
            ("description", &self.description, MAX_NOTE_FIELD),
            ("url", &self.url, MAX_NOTE_FIELD),
        ] {
            if v.as_ref().is_some_and(|v| v.len() > max) {
                return Err(AliasError::Note(format!("`{name}` is over {max} bytes")));
            }
        }
        Ok(())
    }
}

/// A request to create an alias.
#[derive(Clone, Debug, Default)]
pub struct NewAlias {
    /// A specific address, or `None` to generate one.
    pub email: Option<String>,
    /// The domain to generate in; defaults to the first alias domain.
    pub domain: Option<String>,
    /// Initial state; defaults to `pending`.
    pub state: Option<AliasState>,
    /// `direct` (default) or a handoff class name.
    pub class: Option<String>,
    /// What it's for.
    pub note: Note,
    /// `bitwarden`, `jmap`, `web` or `cli`.
    pub created_by: String,
    /// The credential used, for the owner's history: `token "<name>"`, `web session` or
    /// `control socket`.
    pub by: String,
    /// Optional limits.
    pub expires_at: Option<Millis>,
    /// Optional limits.
    pub max_messages: Option<u64>,
    /// Optional limits.
    pub rate: Option<String>,
    /// Its own inboxes, in place of the owner's target: none, or up to [`MAX_TARGETS`], each of
    /// which gets every message.
    pub targets: Vec<String>,
    /// Refuse unless the owner has an account key, so the address is sealed to it and can be
    /// shown again. Set for the web UI, which has nowhere else to keep the address; token
    /// clients and the control socket leave it unset, since they keep the address they get.
    pub require_account_key: bool,
    /// Lets a chosen `email` past the owner's [`User::chosen_alias_limit`] (it still counts
    /// toward it), and onto any served domain rather than the alias domains only. Only the
    /// control socket sets it: the admin's own tool.
    pub unrestricted: bool,
    /// Who is making it, when that's the owner's delegate rather than the owner: refused with
    /// [`AliasError::NotFound`] if they aren't one any more.
    pub delegate: Option<String>,
}

/// A change to an alias. `None` leaves a field as it is.
#[derive(Clone, Debug, Default)]
pub struct AliasPatch {
    /// New state.
    pub state: Option<AliasState>,
    /// Replaces the sealed note.
    pub note: Option<Note>,
    /// `Some(None)` clears.
    pub expires_at: Option<Option<Millis>>,
    /// `Some(None)` clears.
    pub max_messages: Option<Option<u64>>,
    /// `Some(None)` clears.
    pub rate: Option<Option<String>>,
    /// Replaces the alias's own inboxes; `Some` of none clears them.
    pub targets: Option<Vec<String>>,
    /// The alias's own address, typed by its owner, for an alias made before the owner had an
    /// account key. It must be the address the directory holds for this alias; it's then sealed
    /// to the owner's account key, like an address given at creation. Refused once the alias has
    /// a sealed address, and while the owner has no account key.
    pub address: Option<String>,
    /// The credential used, for the owner's history.
    pub by: String,
    /// Who is making it, when that's the owner's delegate; as in [`NewAlias::delegate`].
    pub delegate: Option<String>,
}

impl AliasPatch {
    /// What the patch changes, for the history: values for state and limits, just the field for
    /// the note and the target.
    fn changes(&self) -> Vec<String> {
        let opt = |v: Option<String>| v.unwrap_or_else(|| "none".into());
        let mut out = Vec::new();
        if let Some(s) = self.state {
            out.push(format!("state: {}", s.as_str()));
        }
        if self.note.is_some() {
            out.push("note replaced".into());
        }
        if let Some(v) = self.expires_at {
            out.push(format!("expires: {}", opt(v.map(crate::model::rfc3339))));
        }
        if let Some(v) = self.max_messages {
            out.push(format!("max messages: {}", opt(v.map(|n| n.to_string()))));
        }
        if let Some(v) = &self.rate {
            out.push(format!("rate: {}", opt(v.clone())));
        }
        if let Some(t) = &self.targets {
            out.push(match t.len() {
                0 => "target cleared".into(),
                1 => "target changed".into(),
                n => format!("target changed to {n} inboxes"),
            });
        }
        if self.address.is_some() {
            out.push("address kept".into());
        }
        out
    }
}

/// Why an alias operation was refused.
#[derive(Debug, thiserror::Error)]
pub enum AliasError {
    /// The address's domain isn't one hopmail serves.
    #[error("domain `{0}` isn't served here")]
    Domain(String),
    /// The domain is served, but users can't make aliases in it (`relay.alias_domains`).
    #[error("aliases can't be made in `{0}`")]
    NotForAliases(String),
    /// The address exists (in any state, including deleted).
    #[error("`{0}` is taken: an address is never given out twice, even once it's deleted")]
    Exists(String),
    /// The owner holds as many chosen addresses as their limit allows.
    #[error(
        "you've chosen {0} addresses, your limit; deleted ones count, since their addresses stay reserved"
    )]
    Limit(u32),
    /// Not a valid address.
    #[error("`{0}` isn't a valid address")]
    Invalid(String),
    /// No such alias for this owner.
    #[error("no such alias")]
    NotFound,
    /// A note field is too long. The message is shown to the user as written.
    #[error("{0}")]
    Note(String),
    /// More inboxes than one alias may have.
    #[error("an alias can deliver to at most {MAX_TARGETS} inboxes")]
    TooManyTargets,
    /// Unknown class.
    #[error("unknown class `{0}`")]
    Class(String),
    /// A rate didn't parse.
    #[error("{0}")]
    Rate(String),
    /// A deleted alias can't come back: the address may have been given out and abandoned.
    #[error("a deleted alias can't be restored")]
    Deleted,
    /// A request the alias can't take as it stands, e.g. keeping an address that's already kept.
    /// The message is shown to the user as written.
    #[error("{0}")]
    Refused(String),
    /// Sealing the note failed.
    #[error("sealing the note: {0}")]
    Seal(String),
    /// State trouble.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Seals an address to an account key, base64.
fn seal_address_to(account: &str, email: &str) -> Result<String, AliasError> {
    let sealed = hopmail_core::seal::seal_to(account, email.as_bytes())
        .map_err(|e| AliasError::Seal(e.to_string()))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(sealed))
}

/// Alias rules, over the store.
#[derive(Clone, Debug)]
pub struct Aliases {
    store: Store,
    history: crate::history::History,
    domains: Arc<Vec<String>>,
    /// Where users may make aliases: `relay.alias_domains`, else every served domain.
    alias_domains: Arc<Vec<String>>,
    classes: Arc<Vec<String>>,
    seal: Recipients,
    chosen_alias_limit: u32,
}

impl Aliases {
    /// `domains` are the served domains (first is the default); `classes` the configured
    /// handoff class names; `seal` the keys notes are sealed to.
    pub fn new(store: Store, domains: Vec<String>, classes: Vec<String>, seal: Recipients) -> Self {
        let domains: Arc<Vec<String>> = Arc::new(
            domains
                .into_iter()
                .map(|d| d.to_ascii_lowercase())
                .collect(),
        );
        Self {
            history: crate::history::History::new(store.clone()),
            store,
            alias_domains: Arc::clone(&domains),
            domains,
            classes: Arc::new(classes),
            seal,
            chosen_alias_limit: hopmail_core::config::DEFAULT_CHOSEN_ALIAS_LIMIT,
        }
    }

    /// Keeps only `days` of each user's history (`relay.history_days`).
    #[must_use]
    pub fn keeping_history(mut self, days: u32) -> Self {
        self.history = self.history.keeping(days);
        self
    }

    /// Gives new users this chosen-address limit (`relay.chosen_alias_limit`).
    #[must_use]
    pub fn with_chosen_alias_limit(mut self, limit: u32) -> Self {
        self.chosen_alias_limit = limit;
        self
    }

    /// Lets users make aliases only in these served domains (`relay.alias_domains`); empty
    /// leaves every served domain open.
    #[must_use]
    pub fn with_alias_domains(mut self, domains: &[String]) -> Self {
        if !domains.is_empty() {
            self.alias_domains = Arc::new(domains.iter().map(|d| d.to_ascii_lowercase()).collect());
        }
        self
    }

    /// The domains users may make aliases in; the first is the default.
    pub fn alias_domains(&self) -> &[String] {
        &self.alias_domains
    }

    /// The chosen-address limit a new user gets.
    pub fn chosen_alias_limit(&self) -> u32 {
        self.chosen_alias_limit
    }

    /// The served domains.
    pub fn domains(&self) -> &[String] {
        &self.domains
    }

    /// The store.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// The owners' history.
    pub fn history(&self) -> &crate::history::History {
        &self.history
    }

    /// The domain in lowercase, if an alias may be made there: any served domain when
    /// `unrestricted`, else an alias domain.
    fn check_domain(&self, domain: &str, unrestricted: bool) -> Result<String, AliasError> {
        let d = domain.to_ascii_lowercase();
        if !self.domains.contains(&d) {
            Err(AliasError::Domain(domain.to_owned()))
        } else if !unrestricted && !self.alias_domains.contains(&d) {
            Err(AliasError::NotForAliases(d))
        } else {
            Ok(d)
        }
    }

    fn seal_note(&self, note: &Note) -> Result<Option<String>, AliasError> {
        note.check()?;
        if note.is_empty() {
            return Ok(None);
        }
        let json = serde_json::to_vec(note).map_err(|e| AliasError::Seal(e.to_string()))?;
        self.seal_for_drain(&json).map(Some)
    }

    /// Seals a delivery target to the drain's keys, after checking it looks like an address.
    pub fn seal_target(&self, target: &str) -> Result<String, AliasError> {
        let t = target.trim();
        match t.rsplit_once('@') {
            Some((l, d))
                if !l.is_empty()
                    && !d.is_empty()
                    && t.len() <= MAX_ADDRESS
                    && !t.contains(char::is_whitespace) =>
            {
                self.seal_for_drain(t.as_bytes())
            }
            _ => Err(AliasError::Invalid(target.to_owned())),
        }
    }

    /// Seals each of an alias's inboxes on its own, dropping repeats.
    fn seal_targets(&self, targets: &[String]) -> Result<Vec<String>, AliasError> {
        let mut seen: Vec<String> = Vec::new();
        for t in targets {
            let t = t.trim().to_owned();
            if !seen.iter().any(|s| s.eq_ignore_ascii_case(&t)) {
                seen.push(t);
            }
        }
        if seen.len() > MAX_TARGETS {
            return Err(AliasError::TooManyTargets);
        }
        seen.iter().map(|t| self.seal_target(t)).collect()
    }

    /// Seals `data` in a hopmail frame like a message (with empty metadata), so the drain opens
    /// it with the same code and keys.
    fn seal_for_drain(&self, data: &[u8]) -> Result<String, AliasError> {
        let meta = Meta {
            id: hopmail_core::id::MessageId::new(),
            received_at: String::new(),
            received_by: String::new(),
            client_ip: String::new(),
            helo: String::new(),
            tls: None,
            mail_from: String::new(),
            recipients: vec![],
            authentication_results: String::new(),
            handoff: None,
        };
        let sealed = hopmail_core::seal::seal_all(&self.seal, data, &meta)
            .map_err(|e| AliasError::Seal(e.to_string()))?;
        Ok(base64::engine::general_purpose::STANDARD.encode(sealed))
    }

    /// Lets `delegate` manage `owner`'s aliases, on `by`'s word: an admin's user id, or the
    /// control socket. Callers check that it is an admin's. False if there's no such pair of
    /// users.
    pub async fn add_delegate(
        &self,
        owner: &str,
        delegate: &str,
        by: &str,
    ) -> Result<bool, AliasError> {
        let d = Delegation {
            owner: owner.to_owned(),
            delegate: delegate.to_owned(),
            granted_by: by.to_owned(),
            granted_at: now_ms(),
        };
        let added = self.store.run(move |s| s.put_delegation(&d)).await?;
        if added {
            tracing::info!(owner, delegate, by, "delegate added");
            let event = crate::history::Event::DelegateAdded {
                delegate: delegate.to_owned(),
                by: by.to_owned(),
            };
            self.history.record(owner, event).await;
        }
        Ok(added)
    }

    /// Ends `delegate`'s access to `owner`'s aliases, at once. False if there was none.
    pub async fn remove_delegate(
        &self,
        owner: &str,
        delegate: &str,
        by: &str,
    ) -> Result<bool, AliasError> {
        let (o, d) = (owner.to_owned(), delegate.to_owned());
        let removed = self.store.run(move |s| s.delete_delegation(&o, &d)).await?;
        if removed {
            tracing::info!(owner, delegate, by, "delegate removed");
            let event = crate::history::Event::DelegateRemoved {
                delegate: delegate.to_owned(),
                by: by.to_owned(),
            };
            self.history.record(owner, event).await;
        }
        Ok(removed)
    }

    /// Creates an alias owned by `owner`.
    pub async fn create(&self, owner: &str, req: NewAlias) -> Result<Alias, AliasError> {
        let class = req.class.unwrap_or_else(|| "direct".into());
        if class != "direct" && !self.classes.contains(&class) {
            return Err(AliasError::Class(class));
        }
        if let Some(r) = &req.rate {
            r.parse::<hopmail_core::units::Rate>()
                .map_err(AliasError::Rate)?;
        }
        let sealed_note = self.seal_note(&req.note)?;
        let mut sealed_targets = self.seal_targets(&req.targets)?.into_iter();
        let sealed_target = sealed_targets.next();
        let extra_sealed_targets: Vec<String> = sealed_targets.collect();
        let explicit = req.email.is_some();
        let o = owner.to_owned();
        let (account, delegates) = self
            .store
            .run(move |s| {
                let account = s.user(&o)?.and_then(|u| u.account_public);
                let mut delegates = Vec::new();
                for d in s.delegations()? {
                    if d.owner == o
                        && let Some(k) = s.user(&d.delegate)?.and_then(|u| u.account_public)
                    {
                        delegates.push((d.delegate, k));
                    }
                }
                Ok((account, delegates))
            })
            .await?;
        if req.require_account_key && account.is_none() {
            return Err(AliasError::Refused(
                "set up an account key before creating an alias".into(),
            ));
        }
        for _ in 0..8 {
            let email = if let Some(e) = &req.email {
                let (local, domain) = e
                    .rsplit_once('@')
                    .ok_or_else(|| AliasError::Invalid(e.clone()))?;
                if local.is_empty()
                    || local.len() > 64
                    || local.contains(|c: char| c.is_whitespace() || c == '<' || c == '>')
                {
                    return Err(AliasError::Invalid(e.clone()));
                }
                format!(
                    "{}@{}",
                    local.to_ascii_lowercase(),
                    self.check_domain(domain, req.unrestricted)?
                )
            } else {
                let domain = match &req.domain {
                    Some(d) => self.check_domain(d, req.unrestricted)?,
                    None => self
                        .alias_domains
                        .first()
                        .cloned()
                        .ok_or_else(|| AliasError::Domain(String::new()))?,
                };
                generate_address(&domain)
            };
            let sealed_email = account
                .as_ref()
                .map(|k| seal_address_to(k, &email))
                .transpose()?;
            let delegate_emails = delegates
                .iter()
                .map(|(id, k)| Ok((id.clone(), seal_address_to(k, &email)?)))
                .collect::<Result<_, AliasError>>()?;
            let mut alias = Alias {
                id: ulid::Ulid::generate().to_string(),
                sealed_email,
                delegate_emails,
                email,
                owner: owner.to_owned(),
                class: class.clone(),
                state: req.state.unwrap_or(AliasState::Pending),
                created_at: now_ms(),
                created_by: req.created_by.clone(),
                chosen: explicit,
                last_message_at: None,
                expires_at: req.expires_at,
                max_messages: req.max_messages,
                message_count: 0,
                rate: req.rate.clone(),
                sealed_target: sealed_target.clone(),
                extra_sealed_targets: extra_sealed_targets.clone(),
                sealed_note: sealed_note.clone(),
                modseq: 0,
                created_seq: 0,
            };
            let (limited, delegate) = (!req.unrestricted, req.delegate.clone());
            let (inserted, alias) = self
                .store
                .run(move |s| {
                    let r = s.insert_alias_within(&mut alias, limited, delegate.as_deref())?;
                    Ok((r, alias))
                })
                .await?;
            if inserted == Inserted::NotDelegate {
                return Err(AliasError::NotFound);
            }
            if let Inserted::OverLimit(n) = inserted {
                return Err(AliasError::Limit(n));
            }
            if inserted == Inserted::Yes {
                let a = alias;
                tracing::info!(alias = %a.id, created_by = %a.created_by, delegate = req.delegate, "alias created");
                let n = req.note;
                self.history
                    .record(
                        owner,
                        crate::history::Event::Created {
                            alias: a.id.clone(),
                            email: a.email.clone(),
                            via: a.created_by.clone(),
                            by: req.by,
                            class: a.class.clone(),
                            for_domain: n.for_domain,
                            url: n.url,
                            description: n.description,
                            tag: n.tag,
                        },
                    )
                    .await;
                return Ok(a);
            }
            if explicit {
                return Err(AliasError::Exists(req.email.unwrap_or_default()));
            }
        }
        Err(AliasError::Exists("generated address".into()))
    }

    /// Applies a patch to an alias `owner` owns (any owner when `owner` is `None`).
    pub async fn update(
        &self,
        owner: Option<&str>,
        id: &str,
        patch: AliasPatch,
    ) -> Result<Alias, AliasError> {
        let id = id.to_owned();
        let existing = self
            .store
            .run(move |s| s.alias_by_id(&id))
            .await?
            .ok_or(AliasError::NotFound)?;
        if owner.is_some_and(|o| o != existing.owner) {
            return Err(AliasError::NotFound);
        }
        if existing.state == AliasState::Deleted
            && patch.state.is_some_and(|s| s != AliasState::Deleted)
        {
            return Err(AliasError::Deleted);
        }
        if let Some(Some(r)) = &patch.rate {
            r.parse::<hopmail_core::units::Rate>()
                .map_err(AliasError::Rate)?;
        }
        let sealed = match &patch.note {
            Some(n) => Some(self.seal_note(n)?),
            None => None,
        };
        let sealed_targets = patch
            .targets
            .as_deref()
            .map(|t| self.seal_targets(t))
            .transpose()?;
        let sealed_email = match &patch.address {
            Some(address) => Some(self.seal_address(&existing, address).await?),
            None => None,
        };
        let id = existing.id.clone();
        let changes = patch.changes();
        let (by, delegate) = (patch.by.clone(), patch.delegate.clone());
        let as_delegate = delegate.clone();
        let (updated, restoring) = self
            .store
            .run(move |s| {
                let mut restoring = false;
                let updated = s.update_alias_by_id(&id, as_delegate.as_deref(), |a| {
                    // Checked again here: it may have been deleted since it was read above.
                    if a.state == AliasState::Deleted
                        && patch.state.is_some_and(|st| st != AliasState::Deleted)
                    {
                        restoring = true;
                        return false;
                    }
                    if let Some(st) = patch.state {
                        a.state = st;
                    }
                    if let Some(n) = sealed {
                        a.sealed_note = n;
                    }
                    if let Some(v) = patch.expires_at {
                        a.expires_at = v;
                    }
                    if let Some(v) = patch.max_messages {
                        a.max_messages = v;
                    }
                    if let Some(v) = patch.rate {
                        a.rate = v;
                    }
                    if let Some(v) = sealed_targets {
                        let mut v = v.into_iter();
                        a.sealed_target = v.next();
                        a.extra_sealed_targets = v.collect();
                    }
                    if a.sealed_email.is_none() {
                        a.sealed_email = sealed_email;
                    }
                    true
                })?;
                Ok((updated, restoring))
            })
            .await?;
        let updated = updated.ok_or(AliasError::NotFound)?;
        if restoring {
            return Err(AliasError::Deleted);
        }
        tracing::info!(alias = %updated.id, state = updated.state.as_str(), delegate, "alias updated");
        if !changes.is_empty() {
            self.history
                .record(
                    &existing.owner,
                    crate::history::Event::Changed {
                        alias: updated.id.clone(),
                        by,
                        changes,
                    },
                )
                .await;
        }
        Ok(updated)
    }

    /// Checks that `address` is `alias`'s own and seals it to the owner's account key, for an
    /// alias made before that key existed. The address never reaches the disk unsealed: the
    /// directory is looked up by its keyed hash, as when mail arrives for it. Every refusal says
    /// the same about an address that belongs to another alias as about one that doesn't exist.
    async fn seal_address(&self, alias: &Alias, address: &str) -> Result<String, AliasError> {
        if alias.sealed_email.is_some() {
            return Err(AliasError::Refused(
                "this alias's address is already kept".into(),
            ));
        }
        let email = address.trim().to_ascii_lowercase();
        let owner = alias.owner.clone();
        let lookup = email.clone();
        let (account, found) = self
            .store
            .run(move |s| {
                let account = s.user(&owner)?.and_then(|u| u.account_public);
                Ok((account, s.alias(&lookup)?.map(|a| a.id)))
            })
            .await?;
        let Some(account) = account else {
            return Err(AliasError::Refused(
                "set up an account key before keeping an address".into(),
            ));
        };
        if found.as_deref() != Some(alias.id.as_str()) {
            return Err(AliasError::Refused(
                "that isn't this alias's address".into(),
            ));
        }
        seal_address_to(&account, &email)
    }

    /// Records an accepted message: `pending` becomes `enabled`, the count and time move.
    pub async fn record_delivery(&self, email: &str) -> Result<(), AliasError> {
        let email = email.to_owned();
        self.store
            .run(move |s| {
                s.update_alias(&email, |a| {
                    if a.state == AliasState::Pending {
                        a.state = AliasState::Enabled;
                    }
                    a.message_count += 1;
                    a.last_message_at = Some(now_ms());
                    true
                })
            })
            .await?;
        Ok(())
    }

    /// Finds or creates the user for a CLI name or OIDC subject.
    pub async fn ensure_user(&self, user: User) -> Result<User, AliasError> {
        Ok(self
            .store
            .run(move |s| {
                if let Some(mut existing) = s.user(&user.id)? {
                    if existing.admin != user.admin || existing.name != user.name {
                        existing.admin = user.admin;
                        existing.name = user.name;
                        s.put_user(&existing)?;
                    }
                    return Ok(existing);
                }
                s.put_user(&user)?;
                Ok(user)
            })
            .await?)
    }
}

/// Where an accepted recipient's mail goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// `default_target`, from the config.
    Plain(String),
    /// The alias's or owner's own, sealed to the drain.
    Sealed(String),
}

/// What RCPT TO resolves to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Accept.
    Accept {
        /// The alias (a synthetic one for `system` addresses).
        alias: Box<Alias>,
        /// Where the drain delivers it: at least one, each getting its own copy.
        targets: Vec<Target>,
    },
    /// 450: paused or over its rate.
    TryLater(&'static str),
    /// 550, with the reason (internal only; the reply text is the same for all, so addresses
    /// can't be probed for state).
    Refuse(&'static str),
}

/// Resolves a recipient. `system_target` is where `postmaster@` goes.
pub fn resolve(
    store: &Store,
    rcpt: &str,
    domains: &[String],
    hostname: &str,
    default_target: Option<&str>,
    now: Millis,
) -> Result<Resolution, StoreError> {
    let rcpt = rcpt.to_ascii_lowercase();
    let Some((local, domain)) = rcpt.rsplit_once('@') else {
        return Ok(Resolution::Refuse("syntax"));
    };
    if local == "postmaster"
        && (domains.iter().any(|d| d == domain) || domain == hostname.to_ascii_lowercase())
    {
        return Ok(match default_target {
            Some(t) => Resolution::Accept {
                alias: Box::new(Alias {
                    id: "system".into(),
                    email: rcpt.clone(),
                    sealed_email: None,
                    delegate_emails: std::collections::BTreeMap::new(),
                    owner: String::new(),
                    class: "system".into(),
                    state: AliasState::Enabled,
                    created_at: 0,
                    created_by: "system".into(),
                    chosen: false,
                    last_message_at: None,
                    expires_at: None,
                    max_messages: None,
                    message_count: 0,
                    rate: None,
                    sealed_target: None,
                    extra_sealed_targets: Vec::new(),
                    sealed_note: None,
                    modseq: 0,
                    created_seq: 0,
                }),
                targets: vec![Target::Plain(t.to_owned())],
            },
            None => Resolution::TryLater("no default_target for postmaster"),
        });
    }
    let Some(alias) = store.alias(&rcpt)? else {
        return Ok(Resolution::Refuse("unknown"));
    };
    match alias.state {
        AliasState::Deleted => return Ok(Resolution::Refuse("deleted")),
        AliasState::Paused => return Ok(Resolution::TryLater("paused")),
        AliasState::Pending | AliasState::Enabled | AliasState::Disabled => {}
    }
    if alias.expires_at.is_some_and(|e| e <= now) {
        return Ok(Resolution::Refuse("expired"));
    }
    if alias.max_messages.is_some_and(|m| alias.message_count >= m) {
        return Ok(Resolution::Refuse("max_messages"));
    }
    let mut targets: Vec<Target> = alias
        .sealed_targets()
        .cloned()
        .map(Target::Sealed)
        .collect();
    if targets.is_empty() {
        let owner = store.user(&alias.owner)?.and_then(|u| u.sealed_target);
        targets.extend(
            owner
                .map(Target::Sealed)
                .or_else(|| default_target.map(|t| Target::Plain(t.to_owned()))),
        );
    }
    if targets.is_empty() {
        return Ok(Resolution::Refuse("no_target"));
    }
    Ok(Resolution::Accept {
        alias: Box::new(alias),
        targets,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (tempfile::TempDir, Aliases) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("s.redb"),
            hopmail_core::hash::HashKey::generate(),
        )
        .unwrap();
        let kp = hopmail_core::seal::generate();
        let seal = Recipients::load(&[kp.recipient]).unwrap();
        (
            dir,
            Aliases::new(store, vec!["Example.org".into()], vec!["duck".into()], seal),
        )
    }

    fn user(id: &str, chosen_alias_limit: u32) -> User {
        User {
            id: id.into(),
            name: id.into(),
            sealed_target: None,
            account_public: None,
            admin: false,
            chosen_alias_limit,
            created_at: 0,
        }
    }

    fn chosen(email: &str) -> NewAlias {
        NewAlias {
            email: Some(email.into()),
            created_by: "web".into(),
            ..NewAlias::default()
        }
    }

    #[tokio::test]
    async fn chosen_addresses_count_toward_the_limit_even_once_deleted() {
        let (_d, al) = setup();
        al.ensure_user(user("me", 2)).await.unwrap();
        al.ensure_user(user("you", 2)).await.unwrap();
        let first = al.create("me", chosen("one@example.org")).await.unwrap();
        assert!(first.chosen);
        // Generated addresses don't count.
        let generated = al.create("me", NewAlias::default()).await.unwrap();
        assert!(!generated.chosen);
        al.update(
            Some("me"),
            &first.id,
            AliasPatch {
                state: Some(AliasState::Deleted),
                ..AliasPatch::default()
            },
        )
        .await
        .unwrap();
        // The deleted address stays taken, for its old owner and everyone else.
        for who in ["me", "you"] {
            assert!(matches!(
                al.create(who, chosen("ONE@example.org")).await,
                Err(AliasError::Exists(_))
            ));
        }
        al.create("me", chosen("two@example.org")).await.unwrap();
        // Two chosen, one of them deleted: the limit is reached.
        let over = al.create("me", chosen("three@example.org")).await;
        assert!(matches!(over, Err(AliasError::Limit(2))), "{over:?}");
        assert!(al.store().alias("three@example.org").unwrap().is_none());
        // Generated ones still work, and another user has their own count.
        al.create("me", NewAlias::default()).await.unwrap();
        al.create("you", chosen("three@example.org")).await.unwrap();
        // Refusals say which rule.
        assert!(matches!(
            al.create("you", chosen("x@elsewhere.test")).await,
            Err(AliasError::Domain(_))
        ));
        // The admin's control socket may go past it; the alias still counts.
        let past = al
            .create(
                "me",
                NewAlias {
                    unrestricted: true,
                    ..chosen("four@example.org")
                },
            )
            .await
            .unwrap();
        assert!(past.chosen);
        // one (deleted), two and four; the generated one and the refused three don't count.
        assert_eq!(al.store().chosen_count("me").unwrap(), 3);
        assert_eq!(al.store().chosen_counts().unwrap().get("you"), Some(&1));
        assert_eq!(al.store().chosen_count("nobody").unwrap(), 0);
        // A raised limit lets the user choose again.
        al.store().set_chosen_alias_limit("me", 4).unwrap();
        al.create("me", chosen("five@example.org")).await.unwrap();
        assert!(matches!(
            al.create("me", chosen("six@example.org")).await,
            Err(AliasError::Limit(4))
        ));
    }

    #[tokio::test]
    async fn an_alias_has_several_inboxes_each_sealed_alone() {
        let (_d, al) = setup();
        al.ensure_user(user("me", 10)).await.unwrap();
        let of = |r: Resolution| match r {
            Resolution::Accept { targets, .. } => targets,
            r => panic!("{r:?}"),
        };
        let look = || {
            let r = resolve(
                al.store(),
                "x@example.org",
                al.domains(),
                "mx",
                Some("d@m"),
                0,
            );
            of(r.unwrap())
        };
        let req = NewAlias {
            // A repeat, in another case, is dropped.
            targets: vec!["a@mail".into(), "b@mail".into(), "A@MAIL".into()],
            ..chosen("x@example.org")
        };
        let a = al.create("me", req).await.unwrap();
        let targets = look();
        assert_eq!(targets.len(), 2);
        assert_ne!(targets[0], targets[1]);
        assert!(targets.iter().all(|t| matches!(t, Target::Sealed(_))));
        // Both are sealed fields, so a key rotation reseals both.
        let fields = al.store().sealed_fields().unwrap();
        assert_eq!(fields.len(), 2);
        let swap = fields
            .iter()
            .map(|f| (f.clone(), format!("new-{f}")))
            .collect();
        assert_eq!(al.store().replace_sealed(&swap).unwrap(), 2);
        assert!(
            look()
                .iter()
                .all(|t| matches!(t, Target::Sealed(s) if s.starts_with("new-")))
        );
        let set = |targets: Vec<String>| AliasPatch {
            targets: Some(targets),
            ..AliasPatch::default()
        };
        let many = (0..=MAX_TARGETS).map(|i| format!("{i}@mail")).collect();
        assert!(matches!(
            al.update(None, &a.id, set(many)).await,
            Err(AliasError::TooManyTargets)
        ));
        assert_eq!(look().len(), 2, "a refused change changes nothing");
        al.update(None, &a.id, set(vec![])).await.unwrap();
        assert_eq!(look(), vec![Target::Plain("d@m".into())]);
    }

    #[tokio::test]
    async fn a_note_and_a_target_have_a_longest_length() {
        let (_d, al) = setup();
        al.ensure_user(user("me", 10)).await.unwrap();
        let with = |note: Note| NewAlias {
            note,
            ..NewAlias::default()
        };
        let long = |n: usize| Some("x".repeat(n));
        for note in [
            Note {
                for_domain: long(MAX_SITE + 1),
                ..Note::default()
            },
            Note {
                description: long(MAX_NOTE_FIELD + 1),
                ..Note::default()
            },
            Note {
                url: long(MAX_NOTE_FIELD + 1),
                ..Note::default()
            },
        ] {
            assert!(matches!(
                al.create("me", with(note)).await,
                Err(AliasError::Note(_))
            ));
        }
        let longest = Note {
            for_domain: long(MAX_SITE),
            description: long(MAX_NOTE_FIELD),
            url: long(MAX_NOTE_FIELD),
            tag: long(64),
        };
        let a = al.create("me", with(longest)).await.unwrap();
        assert!(
            a.sealed_note.unwrap().len() < 24 << 10,
            "it travels with the mail"
        );
        assert!(
            al.seal_target(&format!("{}@m", "x".repeat(MAX_ADDRESS)))
                .is_err()
        );
    }

    /// An acknowledged delete stands, whatever else was under way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_delete_is_never_undone_by_a_change_under_way() {
        let (_d, al) = setup();
        al.ensure_user(user("me", 10)).await.unwrap();
        let to = |state| AliasPatch {
            state: Some(state),
            ..AliasPatch::default()
        };
        for _ in 0..100 {
            let id = al.create("me", NewAlias::default()).await.unwrap().id;
            let (a, b) = (al.clone(), al.clone());
            let (i, j) = (id.clone(), id.clone());
            let enable =
                tokio::spawn(
                    async move { a.update(Some("me"), &i, to(AliasState::Enabled)).await },
                );
            let delete =
                tokio::spawn(
                    async move { b.update(Some("me"), &j, to(AliasState::Deleted)).await },
                );
            let _ = enable.await.unwrap();
            delete.await.unwrap().unwrap();
            let now = al.store().alias_by_id(&id).unwrap().unwrap();
            assert_eq!(now.state, AliasState::Deleted);
        }
    }

    /// The store checks the delegation with each change, so ending it stops a call under way.
    #[tokio::test]
    async fn an_ended_delegation_stops_the_next_change() {
        let (_d, al) = setup();
        for u in ["me", "bob"] {
            al.ensure_user(user(u, 10)).await.unwrap();
        }
        let make = || NewAlias {
            delegate: Some("bob".into()),
            ..NewAlias::default()
        };
        let pause = || AliasPatch {
            state: Some(AliasState::Paused),
            delegate: Some("bob".into()),
            ..AliasPatch::default()
        };
        assert!(al.add_delegate("me", "bob", "admin").await.unwrap());
        let a = al.create("me", make()).await.unwrap();
        al.update(Some("me"), &a.id, pause()).await.unwrap();
        let b = al.create("me", NewAlias::default()).await.unwrap();
        assert!(al.remove_delegate("me", "bob", "admin").await.unwrap());
        assert!(matches!(
            al.create("me", make()).await,
            Err(AliasError::NotFound)
        ));
        assert!(matches!(
            al.update(Some("me"), &b.id, pause()).await,
            Err(AliasError::NotFound)
        ));
        let b = al.store().alias_by_id(&b.id).unwrap().unwrap();
        assert_eq!(b.state, AliasState::Pending);
        assert_eq!(al.store().aliases(Some("me")).unwrap().len(), 2);
    }

    #[tokio::test]
    async fn users_make_aliases_only_in_the_alias_domains() {
        let (_d, al) = setup();
        let served = vec!["example.org".into(), "a.example.org".into()];
        let al = Aliases::new(al.store().clone(), served, vec![], al.seal.clone())
            .with_alias_domains(&["A.example.org".into()]);
        al.ensure_user(user("me", 10)).await.unwrap();
        let generated = al.create("me", NewAlias::default()).await.unwrap();
        assert!(generated.email.ends_with("@a.example.org"));
        al.create("me", chosen("x@a.example.org")).await.unwrap();
        let by_domain = NewAlias {
            domain: Some("example.org".into()),
            ..NewAlias::default()
        };
        for req in [chosen("x@example.org"), by_domain] {
            assert!(matches!(
                al.create("me", req).await,
                Err(AliasError::NotForAliases(_))
            ));
        }
        // The admin's control socket may, and such an alias delivers like any other.
        let fixed = NewAlias {
            unrestricted: true,
            targets: vec!["me@mail".into()],
            ..chosen("reports@example.org")
        };
        al.create("me", fixed).await.unwrap();
        let r = resolve(
            al.store(),
            "reports@example.org",
            al.domains(),
            "mx",
            None,
            0,
        );
        assert!(matches!(r.unwrap(), Resolution::Accept { .. }));
    }

    #[tokio::test]
    async fn concurrent_choices_cannot_pass_the_limit_together() {
        let (_d, al) = setup();
        al.ensure_user(user("me", 3)).await.unwrap();
        let tries = (0..12).map(|i| {
            let al = al.clone();
            tokio::spawn(async move { al.create("me", chosen(&format!("c{i}@example.org"))).await })
        });
        let mut made = 0;
        for t in tries {
            if t.await.unwrap().is_ok() {
                made += 1;
            }
        }
        assert_eq!(made, 3);
    }

    #[test]
    fn generated_addresses_look_right() {
        let a = generate_address("example.org");
        let (local, domain) = a.split_once('@').unwrap();
        assert_eq!(domain, "example.org");
        let parts: Vec<_> = local.split('-').collect();
        assert_eq!(parts.len(), 4);
        assert!(parts[3].parse::<u8>().unwrap() >= 10);
    }

    #[tokio::test]
    async fn the_address_is_sealed_to_the_owner_when_they_have_a_key() {
        let (_d, al) = setup();
        let kp = hopmail_core::seal::generate();
        let user = |account_public| User {
            id: "local:me".into(),
            name: "me".into(),
            sealed_target: None,
            account_public,
            admin: false,
            chosen_alias_limit: 10,
            created_at: 0,
        };
        al.ensure_user(user(None)).await.unwrap();
        let a = al.create("local:me", NewAlias::default()).await.unwrap();
        assert_eq!(a.sealed_email, None, "no key, so shown once only");
        let web = || NewAlias {
            require_account_key: true,
            ..NewAlias::default()
        };
        assert!(
            matches!(
                al.create("local:me", web()).await,
                Err(e @ AliasError::Refused(_))
                    if e.to_string() == "set up an account key before creating an alias"
            ),
            "the web UI can't make an alias it has nowhere to keep"
        );
        al.store()
            .put_user(&user(Some(kp.recipient.clone())))
            .unwrap();
        let b = al.create("local:me", web()).await.unwrap();
        let sealed = b.sealed_email.unwrap();
        assert!(!sealed.contains(&b.email));
        let listed = al.store().aliases(Some("local:me")).unwrap();
        assert!(listed.iter().all(|x| x.email.is_empty()));
        assert_eq!(
            listed.iter().filter(|x| x.sealed_email.is_some()).count(),
            1
        );
    }

    #[tokio::test]
    async fn an_address_shown_once_can_be_kept_once_the_owner_has_a_key() {
        use hopmail_core::secret::ExposeSecret as _;
        use std::io::Read as _;
        let (_d, al) = setup();
        let kp = hopmail_core::seal::generate();
        let user = |account_public| User {
            id: "local:me".into(),
            name: "me".into(),
            sealed_target: None,
            account_public,
            admin: false,
            created_at: 0,
            chosen_alias_limit: hopmail_core::config::DEFAULT_CHOSEN_ALIAS_LIMIT,
        };
        al.ensure_user(user(None)).await.unwrap();
        let a = al.create("local:me", NewAlias::default()).await.unwrap();
        let other = al.create("local:other", NewAlias::default()).await.unwrap();
        let keep = |owner: Option<&'static str>, address: String| {
            let al = al.clone();
            let id = a.id.clone();
            async move {
                al.update(
                    owner,
                    &id,
                    AliasPatch {
                        address: Some(address),
                        ..AliasPatch::default()
                    },
                )
                .await
            }
        };
        // Each refusal renders as written, since the web UI shows it as the error's detail.
        let refused = |r: Result<Alias, AliasError>, msg: &str| matches!(&r, Err(e @ AliasError::Refused(_)) if e.to_string() == msg);
        assert!(
            refused(
                keep(Some("local:me"), a.email.clone()).await,
                "set up an account key before keeping an address"
            ),
            "no key yet"
        );
        al.store()
            .put_user(&user(Some(kp.recipient.clone())))
            .unwrap();
        assert!(matches!(
            keep(Some("local:other"), a.email.clone()).await,
            Err(AliasError::NotFound)
        ));
        let not_its = "that isn't this alias's address";
        assert!(refused(
            keep(Some("local:me"), other.email.clone()).await,
            not_its
        ));
        assert!(refused(
            keep(Some("local:me"), "nobody@example.org".into()).await,
            not_its
        ));
        let kept = keep(Some("local:me"), format!(" {} ", a.email.to_uppercase()))
            .await
            .unwrap();
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(kept.sealed_email.unwrap())
            .unwrap();
        let id: age::pq::Identity = kp.identity.expose_secret().parse().unwrap();
        let mut opened = String::new();
        age::Decryptor::new(&sealed[..])
            .unwrap()
            .decrypt(std::iter::once(&id as &dyn age::Identity))
            .unwrap()
            .read_to_string(&mut opened)
            .unwrap();
        assert_eq!(opened, a.email);
        assert!(
            refused(
                keep(Some("local:me"), a.email.clone()).await,
                "this alias's address is already kept"
            ),
            "kept once, never replaced"
        );
    }

    #[tokio::test]
    async fn tags_are_header_safe() {
        let (_d, al) = setup();
        let with = |t: &str| NewAlias {
            note: Note {
                tag: Some(t.into()),
                ..Note::default()
            },
            ..NewAlias::default()
        };
        al.create("local:me", with("shop.ping_2-x")).await.unwrap();
        for bad in ["", "two words", "a\r\nBcc: x", &"x".repeat(65)] {
            assert!(
                matches!(
                    al.create("local:me", with(bad)).await,
                    Err(AliasError::Invalid(_))
                ),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn create_seals_the_note_and_resolves() {
        let (_d, al) = setup();
        let note = Note {
            for_domain: Some("shop.example".into()),
            ..Note::default()
        };
        let a = al
            .create(
                "local:me",
                NewAlias {
                    note,
                    created_by: "cli".into(),
                    targets: vec!["me@mail".into()],
                    ..NewAlias::default()
                },
            )
            .await
            .unwrap();
        assert!(a.email.ends_with("@example.org"));
        assert_eq!(a.state, AliasState::Pending);
        let sealed = a.sealed_note.clone().unwrap();
        assert!(!sealed.contains("shop.example"));

        let r = resolve(
            al.store(),
            &a.email.to_uppercase(),
            al.domains(),
            "mx.example.org",
            None,
            now_ms(),
        )
        .unwrap();
        // The target is stored and passed on sealed: the relay can't read it back.
        assert!(
            matches!(r, Resolution::Accept { ref targets, .. } if matches!(&targets[..], [Target::Sealed(t)] if !t.contains("me@mail")))
        );
        al.record_delivery(&a.email).await.unwrap();
        assert_eq!(
            al.store().alias(&a.email).unwrap().unwrap().state,
            AliasState::Enabled
        );
    }

    #[tokio::test]
    async fn explicit_addresses_domains_and_classes_are_checked() {
        let (_d, al) = setup();
        al.ensure_user(user("u", 10)).await.unwrap();
        let mk = |email: &str, class: Option<&str>| NewAlias {
            email: Some(email.into()),
            class: class.map(Into::into),
            created_by: "cli".into(),
            ..NewAlias::default()
        };
        al.create("u", mk("Shop@example.org", None)).await.unwrap();
        assert!(matches!(
            al.create("u", mk("shop@example.org", None)).await,
            Err(AliasError::Exists(_))
        ));
        assert!(matches!(
            al.create("u", mk("a@other.org", None)).await,
            Err(AliasError::Domain(_))
        ));
        assert!(matches!(
            al.create("u", mk("b@example.org", Some("nope"))).await,
            Err(AliasError::Class(_))
        ));
        assert!(
            al.create("u", mk("duck@example.org", Some("duck")))
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn states_limits_and_ownership() {
        let (_d, al) = setup();
        let a = al
            .create(
                "u",
                NewAlias {
                    created_by: "cli".into(),
                    targets: vec!["t@x".into()],
                    max_messages: Some(1),
                    ..NewAlias::default()
                },
            )
            .await
            .unwrap();
        let res = |al: &Aliases| {
            resolve(al.store(), &a.email, al.domains(), "mx", None, now_ms()).unwrap()
        };
        assert!(matches!(
            al.update(Some("other"), &a.id, AliasPatch::default()).await,
            Err(AliasError::NotFound)
        ));
        al.update(
            Some("u"),
            &a.id,
            AliasPatch {
                state: Some(AliasState::Paused),
                ..AliasPatch::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res(&al), Resolution::TryLater("paused"));
        al.update(
            None,
            &a.id,
            AliasPatch {
                state: Some(AliasState::Enabled),
                ..AliasPatch::default()
            },
        )
        .await
        .unwrap();
        al.record_delivery(&a.email).await.unwrap();
        assert_eq!(res(&al), Resolution::Refuse("max_messages"));
        al.update(
            None,
            &a.id,
            AliasPatch {
                state: Some(AliasState::Deleted),
                ..AliasPatch::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(res(&al), Resolution::Refuse("deleted"));
        assert!(matches!(
            al.update(
                None,
                &a.id,
                AliasPatch {
                    state: Some(AliasState::Enabled),
                    ..AliasPatch::default()
                }
            )
            .await,
            Err(AliasError::Deleted)
        ));
    }

    #[test]
    fn postmaster_is_built_in() {
        let (_d, al) = setup();
        let r = resolve(
            al.store(),
            "PostMaster@example.org",
            al.domains(),
            "mx.example.org",
            Some("admin@mail"),
            0,
        )
        .unwrap();
        assert!(matches!(r, Resolution::Accept { ref alias, .. } if alias.class == "system"));
        let r = resolve(
            al.store(),
            "postmaster@mx.example.org",
            al.domains(),
            "mx.example.org",
            None,
            0,
        )
        .unwrap();
        assert_eq!(r, Resolution::TryLater("no default_target for postmaster"));
        assert_eq!(
            resolve(
                al.store(),
                "nobody@example.org",
                al.domains(),
                "mx",
                None,
                0
            )
            .unwrap(),
            Resolution::Refuse("unknown")
        );
    }
}
