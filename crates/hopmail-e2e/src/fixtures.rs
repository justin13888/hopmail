//! Fixtures: a relay's and a drain's data from one version, kept so later versions are tested
//! against it ([`hopmail_core::schema`]).
//!
//! `mise run fixtures` writes a set to `crates/hopmail-e2e/fixtures/<version>/`:
//!
//! ```text
//! keys/      drain.key (age identity), account.key (alice's account key), directory.key
//! relay/     state.redb, spool/*.hop
//! drain/     custody.redb, custody/*.hop
//! expect.json  what a reader must find
//! ```
//!
//! [`verify`] opens a copy of a set with the current code: every alias by address, every spooled
//! and custodied message with the drain's key, and every history record with the account key.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hopmail_core::config::Limits;
use hopmail_core::hash::HashKey;
use hopmail_core::id::MessageId;
use hopmail_core::seal::{Meta, Opener, Recipients, SealedRecipient};
use hopmail_core::secret::ExposeSecret as _;
use hopmail_drain::custody::Custody;
use hopmail_relay::aliases::{AliasPatch, Aliases, NewAlias, Note};
use hopmail_relay::model::{AccountKey, AliasState, User};
use hopmail_relay::spool::Spool;
use hopmail_relay::store::Store;
use serde::{Deserialize, Serialize};

/// What [`verify`] must find in a set.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Expect {
    /// The hopmail version that wrote it.
    pub version: String,
    /// Address → state.
    pub aliases: Vec<(String, String)>,
    /// Messages in the relay's spool.
    pub spooled: usize,
    /// Messages in the drain's custody.
    pub custody: usize,
    /// Alice's history records.
    pub history: usize,
}

const ALICE: &str = "local:alice";
const BOB: &str = "local:bob";
const WORDS: &[&str] = &[
    "amber", "birch", "cedar", "delta", "ember", "fjord", "grove", "heath", "inlet", "juniper",
];

/// A small deterministic generator, so a seed always gives the same names.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap_or(0)
    }

    fn word(&mut self) -> &'static str {
        WORDS[self.next() % WORDS.len()]
    }
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn sealed_message(recipients: &Recipients, n: usize) -> Result<(MessageId, Vec<u8>), String> {
    let meta = Meta {
        id: MessageId::new(),
        received_at: "2026-12-01T00:00:00Z".into(),
        received_by: "mx.example.org".into(),
        client_ip: "192.0.2.1".into(),
        helo: "sender.example".into(),
        tls: Some("TLSv1.3".into()),
        mail_from: "news@sender.example".into(),
        recipients: vec![SealedRecipient {
            original: "shop@example.org".into(),
            target: "me@mail.internal".into(),
            sealed_target: None,
            state: "enabled".into(),
            note: None,
        }],
        authentication_results: "mx.example.org; spf=pass".into(),
        handoff: None,
    };
    let body = format!("Subject: fixture {n}\r\n\r\nbody {n}\r\n");
    let sealed = hopmail_core::seal::seal_all(recipients, body.as_bytes(), &meta).map_err(err)?;
    Ok((meta.id, sealed))
}

/// Writes a fixture set to `out` (which must not exist), with names from `seed`.
///
/// # Errors
/// Any failure, as text.
pub async fn generate(out: &Path, seed: u64) -> Result<Expect, String> {
    if out.exists() {
        return Err(format!(
            "{} exists; fixtures are never overwritten",
            out.display()
        ));
    }
    let (keys, relay, drain) = (out.join("keys"), out.join("relay"), out.join("drain"));
    for d in [&keys, &relay, &drain] {
        std::fs::create_dir_all(d).map_err(err)?;
    }
    let drain_key = hopmail_core::seal::generate();
    let account = hopmail_core::seal::generate();
    let directory = HashKey::generate();
    std::fs::write(keys.join("drain.key"), drain_key.identity.expose_secret()).map_err(err)?;
    std::fs::write(keys.join("account.key"), account.identity.expose_secret()).map_err(err)?;
    std::fs::write(keys.join("directory.key"), directory.to_hex().as_str()).map_err(err)?;

    let store = Store::open(&relay.join("state.redb"), directory).map_err(err)?;
    let recipients = Recipients::load(std::slice::from_ref(&drain_key.recipient)).map_err(err)?;
    let aliases = Aliases::new(
        store.clone(),
        vec!["example.org".into()],
        vec![],
        recipients.clone(),
    );
    for (id, public) in [(ALICE, Some(account.recipient.clone())), (BOB, None)] {
        store
            .put_user(&User {
                id: id.into(),
                name: id.trim_start_matches("local:").into(),
                sealed_target: aliases.seal_target("me@mail.internal").ok(),
                account_public: public.clone(),
                admin: false,
                chosen_alias_limit: 10,
                created_at: 0,
            })
            .map_err(err)?;
        if let Some(public) = public {
            store
                .put_account_key(
                    id,
                    &AccountKey {
                        public,
                        passphrase: "fixture: not a real wrapping".into(),
                        recovery: "fixture: not a real wrapping".into(),
                        created_at: 0,
                        updated_at: 0,
                    },
                )
                .map_err(err)?;
        }
    }

    let mut rng = Lcg(seed);
    let mut expect = Expect {
        version: env!("CARGO_PKG_VERSION").into(),
        ..Expect::default()
    };
    let states = [
        AliasState::Enabled,
        AliasState::Paused,
        AliasState::Disabled,
        AliasState::Deleted,
    ];
    for (i, owner) in [ALICE, ALICE, ALICE, BOB, BOB].into_iter().enumerate() {
        let email = format!("{}-{}-{i}@example.org", rng.word(), rng.word());
        let a = aliases
            .create(
                owner,
                NewAlias {
                    email: Some(email.clone()),
                    state: Some(AliasState::Enabled),
                    note: Note {
                        for_domain: Some(format!("{}.example", rng.word())),
                        tag: Some(rng.word().into()),
                        ..Note::default()
                    },
                    created_by: "cli".into(),
                    by: "control socket".into(),
                    targets: (i % 2 == 0)
                        .then(|| "box@mail.internal".into())
                        .into_iter()
                        .collect(),
                    ..NewAlias::default()
                },
            )
            .await
            .map_err(err)?;
        let state = states[rng.next() % states.len()];
        if state != AliasState::Enabled {
            aliases
                .update(
                    None,
                    &a.id,
                    AliasPatch {
                        state: Some(state),
                        by: "control socket".into(),
                        ..AliasPatch::default()
                    },
                )
                .await
                .map_err(err)?;
        }
        if owner == ALICE {
            aliases.history().arrival(ALICE, &a.id, 1000, "pass");
        }
        expect.aliases.push((email, state.as_str().into()));
    }
    aliases.history().flush().await;
    expect.history = store.history(ALICE, None, 1000).map_err(err)?.len();

    let spool = Spool::open(&relay, store.clone(), Arc::new(Limits::default())).map_err(err)?;
    for n in 0..2 {
        let (_, sealed) = sealed_message(&recipients, n)?;
        let mut draft = spool.begin();
        draft.write(&sealed).await.map_err(err)?;
        let seq = spool.ledger().assign();
        spool
            .commit(draft, seq, vec![], String::new(), vec![])
            .await
            .map_err(err)?;
        expect.spooled += 1;
    }

    let custody = Custody::open(&drain).map_err(err)?;
    for n in 0..2 {
        let (id, sealed) = sealed_message(&recipients, 10 + n)?;
        custody
            .receive(&id.to_string(), None, &sealed)
            .await
            .map_err(err)?;
        expect.custody += 1;
    }
    drop((spool, custody, aliases, store));
    std::fs::write(
        out.join("expect.json"),
        serde_json::to_vec_pretty(&expect).map_err(err)?,
    )
    .map_err(err)?;
    Ok(expect)
}

fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(to)?;
    for e in std::fs::read_dir(from)? {
        let e = e?;
        let dest = to.join(e.file_name());
        if e.file_type()?.is_dir() {
            copy_dir(&e.path(), &dest)?;
        } else {
            std::fs::copy(e.path(), dest)?;
        }
    }
    Ok(())
}

fn hop_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(err)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "hop"))
        .collect();
    v.sort();
    Ok(v)
}

/// Opens a copy of the set at `set` with the current code and checks it against its
/// `expect.json`. The set itself is left untouched (opening may migrate).
///
/// # Errors
/// What didn't match, as text.
pub fn verify(set: &Path) -> Result<(), String> {
    let at = |what: &str, e: String| format!("{} {what}: {e}", set.display());
    let expect: Expect = serde_json::from_slice(
        &std::fs::read(set.join("expect.json")).map_err(|e| at("expect.json", err(e)))?,
    )
    .map_err(|e| at("expect.json", err(e)))?;
    let tmp = tempfile::tempdir().map_err(err)?;
    copy_dir(set, tmp.path()).map_err(err)?;
    let dir = tmp.path();

    let directory = HashKey::from_hex(
        std::fs::read_to_string(dir.join("keys/directory.key"))
            .map_err(err)?
            .trim(),
    )?;
    let store = Store::open(&dir.join("relay/state.redb"), directory)
        .map_err(|e| at("state.redb", err(e)))?;
    for (email, state) in &expect.aliases {
        let a = store
            .alias(email)
            .map_err(err)?
            .ok_or_else(|| at("aliases", format!("{email} isn't found")))?;
        if a.state.as_str() != state {
            return Err(at(
                "aliases",
                format!("{email} is {}, not {state}", a.state.as_str()),
            ));
        }
    }

    let opener = Opener::load(&[dir.join("keys/drain.key")], &[1]).map_err(err)?;
    let spool = Spool::open(
        &dir.join("relay"),
        store.clone(),
        Arc::new(Limits::default()),
    )
    .map_err(|e| at("spool", err(e)))?;
    if spool.usage().messages != expect.spooled as u64 {
        return Err(at(
            "spool",
            format!(
                "{} messages, not {}",
                spool.usage().messages,
                expect.spooled
            ),
        ));
    }
    let custody = Custody::open(&dir.join("drain")).map_err(|e| at("custody", err(e)))?;
    let held = custody.usage().map_err(err)?.messages;
    if held != expect.custody as u64 {
        return Err(at(
            "custody",
            format!("{held} messages, not {}", expect.custody),
        ));
    }
    for f in hop_files(&dir.join("relay/spool"))?
        .into_iter()
        .chain(hop_files(&dir.join("drain/custody"))?)
    {
        let bytes = std::fs::read(&f).map_err(err)?;
        let opened = opener
            .open(&bytes)
            .map_err(|e| at("messages", format!("{}: {e}", f.display())))?;
        if !opened.message.starts_with(b"Subject: fixture") {
            return Err(at(
                "messages",
                format!("{} opened to something else", f.display()),
            ));
        }
    }

    let account: age::pq::Identity = std::fs::read_to_string(dir.join("keys/account.key"))
        .map_err(err)?
        .trim()
        .parse()
        .map_err(|e| at("account.key", format!("{e:?}")))?;
    let rows = store.history(ALICE, None, 1000).map_err(err)?;
    if rows.len() != expect.history {
        return Err(at(
            "history",
            format!("{} records, not {}", rows.len(), expect.history),
        ));
    }
    for row in rows {
        let sealed = store
            .history_key(ALICE, row.key)
            .map_err(err)?
            .ok_or_else(|| at("history", format!("key {} is missing", row.key)))?;
        let mut key = Vec::new();
        age::Decryptor::new(&sealed[..])
            .map_err(|e| at("history", format!("key {}: {e}", row.key)))?
            .decrypt(std::iter::once(&account as &dyn age::Identity))
            .map_err(|e| at("history", format!("key {}: {e}", row.key)))?
            .read_to_end(&mut key)
            .map_err(err)?;
        let (nonce, ct) = row.data.split_at(24.min(row.data.len()));
        let plain = XChaCha20Poly1305::new_from_slice(&key)
            .map_err(err)?
            .decrypt(
                &XNonce::try_from(nonce).map_err(|_| at("history", "short record".into()))?,
                Payload {
                    msg: ct,
                    aad: &hopmail_relay::history::aad(ALICE, row.key),
                },
            )
            .map_err(|_| at("history", format!("record {} doesn't open", row.seq)))?;
        let v: serde_json::Value = serde_json::from_slice(&plain).map_err(err)?;
        if v.get("type").and_then(|t| t.as_str()).is_none() {
            return Err(at("history", format!("record {} has no type", row.seq)));
        }
    }
    Ok(())
}
