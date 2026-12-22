//! What the queue stores about users, aliases, tokens and sessions.
//!
//! Records are JSON inside redb so fields can be added without a migration; a field added later
//! must be `#[serde(default)]`, unless a migration in `store` fills it in for every existing record.

use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch.
pub type Millis = i64;

/// Now, in [`Millis`].
pub fn now_ms() -> Millis {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis()),
    )
    .unwrap_or(i64::MAX)
}

/// RFC 3339 for a [`Millis`] timestamp, UTC, second precision.
pub fn rfc3339(ms: Millis) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp(ms.div_euclid(1000))
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

/// Parses RFC 3339 into [`Millis`].
pub fn parse_rfc3339(s: &str) -> Option<Millis> {
    let t = time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()?;
    i64::try_from(t.unix_timestamp_nanos() / 1_000_000).ok()
}

/// Someone who owns aliases.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    /// `oidc:<sub>` for users who sign in, `local:<name>` for users made with the CLI.
    pub id: String,
    /// Shown in the UI: the OIDC `name` or `email`, or the CLI name.
    pub name: String,
    /// Default downstream mailbox for this user's aliases, sealed to the drain's keys (base64):
    /// the relay can't read it back.
    #[serde(default)]
    pub sealed_target: Option<String>,
    /// The public half of the user's account key (`age1pq1…`), which alias addresses and
    /// history are sealed to. Set once the user creates the key in the web UI.
    #[serde(default)]
    pub account_public: Option<String>,
    /// From the OIDC admin group at the last sign-in, or set with the CLI.
    #[serde(default)]
    pub admin: bool,
    /// How many addresses the user may choose rather than have generated, deleted ones included:
    /// `relay.chosen_alias_limit` when they were created, then whatever an admin sets. Users from
    /// before the limit existed got the configured default once, in a migration.
    pub chosen_alias_limit: u32,
    /// When the user first appeared.
    pub created_at: Millis,
}

/// An admin's word that one user may manage another's aliases, from the web UI only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delegation {
    /// Whose aliases.
    pub owner: String,
    /// Who may manage them.
    pub delegate: String,
    /// The admin's user id, or `control socket`.
    pub granted_by: String,
    /// When.
    pub granted_at: Millis,
}

/// A user's account key: an age hybrid (post-quantum) keypair made in their browser. The relay
/// keeps the public half, which addresses and history are sealed to, and the private half twice
/// wrapped by the browser: under the passphrase (Argon2id) and under the recovery key. Both
/// wrappings are opaque here; the relay can't open them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountKey {
    /// `age1pq1…`.
    pub public: String,
    /// The private key wrapped under the passphrase.
    pub passphrase: String,
    /// The private key wrapped under the recovery key.
    pub recovery: String,
    /// When the key was made.
    pub created_at: Millis,
    /// When a wrapping last changed.
    pub updated_at: Millis,
}

/// The JMAP MaskedEmail lifecycle, plus `paused`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AliasState {
    /// Created, no mail yet. Becomes `enabled` on its first message; deleted after `pending_ttl`.
    Pending,
    /// Delivered normally.
    Enabled,
    /// Accepted and delivered marked as junk.
    Disabled,
    /// Refused with 550. Kept so the address is never reissued.
    Deleted,
    /// Refused with 450, so senders keep the mail and retry. hopmail's extension.
    Paused,
}

impl AliasState {
    /// The lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Enabled => "enabled",
            Self::Disabled => "disabled",
            Self::Deleted => "deleted",
            Self::Paused => "paused",
        }
    }
}

impl std::str::FromStr for AliasState {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Ok(match s {
            "pending" => Self::Pending,
            "enabled" => Self::Enabled,
            "disabled" => Self::Disabled,
            "deleted" => Self::Deleted,
            "paused" => Self::Paused,
            _ => {
                return Err(format!(
                    "unknown state `{s}`; use pending, enabled, disabled, deleted or paused"
                ));
            }
        })
    }
}

/// An address that exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    /// Stable id (a ULID).
    pub id: String,
    /// The full address, lowercase. Never stored: known only where the caller had it (on
    /// creation, or from RCPT TO), and empty otherwise.
    #[serde(skip)]
    pub email: String,
    /// The address sealed to the owner's account key (base64 of an age file), so the owner's
    /// unlocked browser can show it. `None` when the owner had no account key at creation: then
    /// the address was shown once and is gone.
    #[serde(default)]
    pub sealed_email: Option<String>,
    /// The address sealed to each delegate's account key, by delegate id: a copy each, for the
    /// delegates the owner had when the alias was made, removed with the delegation.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub delegate_emails: std::collections::BTreeMap<String, String>,
    /// The owning [`User::id`].
    pub owner: String,
    /// `direct`, `system`, or the name of a configured handoff class.
    pub class: String,
    /// Lifecycle state.
    pub state: AliasState,
    /// Creation time.
    pub created_at: Millis,
    /// What created it: `bitwarden`, `jmap`, `web` or `cli`.
    pub created_by: String,
    /// The address was chosen rather than generated, so it counts toward the owner's
    /// [`User::chosen_alias_limit`] in every state, deleted included. False for aliases from
    /// before the limit existed: which of those were chosen wasn't recorded.
    #[serde(default)]
    pub chosen: bool,
    /// Last accepted message.
    pub last_message_at: Option<Millis>,
    /// Refused with 550 after this time.
    pub expires_at: Option<Millis>,
    /// Refused with 550 once this many messages have been accepted.
    pub max_messages: Option<u64>,
    /// Messages accepted so far.
    #[serde(default)]
    pub message_count: u64,
    /// Per-alias rate, e.g. `10/h`; over it, 450.
    pub rate: Option<String>,
    /// Overrides the owner's target; sealed to the drain's keys, like the note.
    #[serde(default)]
    pub sealed_target: Option<String>,
    /// More inboxes besides `sealed_target`, each sealed on its own, so the drain delivers to and
    /// records each one separately. Empty unless `sealed_target` is set.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_sealed_targets: Vec<String>,
    /// `forDomain`, `description` and `url`, sealed to the drain's keys (base64 of the sealed
    /// JSON). The queue can't read it back.
    pub sealed_note: Option<String>,
    /// Sequence number of the last change, for JMAP `/changes`.
    #[serde(default)]
    pub modseq: u64,
    /// Sequence number at creation.
    #[serde(default)]
    pub created_seq: u64,
}

impl Alias {
    /// Every sealed target the alias has of its own.
    pub fn sealed_targets(&self) -> impl Iterator<Item = &String> {
        self.sealed_target.iter().chain(&self.extra_sealed_targets)
    }
}

/// What an API token may do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Create aliases only (password-manager generators).
    Create,
    /// Everything in MaskedEmail for the owner's aliases.
    Manage,
}

impl Scope {
    /// The lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Manage => "manage",
        }
    }
}

impl std::str::FromStr for Scope {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "create" => Ok(Self::Create),
            "manage" => Ok(Self::Manage),
            _ => Err(format!("unknown scope `{s}`; use create or manage")),
        }
    }
}

/// An API token. Only its SHA-256 is stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    /// Short public id, shown in lists and used to revoke.
    pub id: String,
    /// Owner.
    pub owner: String,
    /// What it may do.
    pub scope: Scope,
    /// A label, e.g. "Bitwarden".
    pub name: String,
    /// Creation time.
    pub created_at: Millis,
    /// Last use, updated at most once a minute.
    pub last_used_at: Option<Millis>,
}

/// A signed-in browser session: the browser holds only an opaque cookie, and only its SHA-256 is
/// stored. Cross-site use is refused by the API (see `api::principal`), so there's no CSRF token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// The user.
    pub user: String,
    /// Expiry.
    pub expires_at: Millis,
}

/// A sign-in in progress: what the callback must match. Its `Debug` hides the nonce and verifier.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLogin {
    /// OIDC nonce.
    pub nonce: String,
    /// PKCE verifier.
    pub pkce_verifier: String,
    /// Expiry (10 minutes).
    pub expires_at: Millis,
}

impl std::fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogin")
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// A spooled message, as indexed. Nothing here is readable mail: recipients and sender domain
/// are keyed hashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queued {
    /// Bytes on disk (sealed).
    pub size: u64,
    /// Arrival, rounded down to the minute.
    pub arrived_at: Millis,
    /// The current lease, if handed out.
    pub lease: Option<Lease>,
    /// How many times it's been leased.
    #[serde(default)]
    pub attempts: u32,
    /// Its place in the ledger.
    #[serde(default)]
    pub seq: Option<hopmail_core::link::Seq>,
}

/// A lease on a queued message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    /// Random id the drain acks with.
    pub id: String,
    /// When it expires and the message is offered again.
    pub expires_at: Millis,
}
