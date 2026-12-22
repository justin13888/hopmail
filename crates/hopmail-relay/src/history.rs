//! Per-user history, sealed to the user's account key: what happened to their aliases, which
//! only their unlocked browser can read.
//!
//! Each user gets a fresh 256-bit key per day (and per relay start), sealed once to their
//! account key with age and stored beside the records. Each record is JSON under
//! XChaCha20-Poly1305 with that key, a random nonce, and `hopmail history v1\0{user}\0{key id}`
//! as associated data, so a record can't be moved to another user or key. The plain key lives
//! only in this process's memory, for the day: a copy of the disk holds only sealed keys.
//!
//! Records:
//! - `created`: an alias was made, with how (`via`), by which credential (`by`, e.g. the API
//!   token's name), and its note: the site, page, description and tag the relay seals to the
//!   drain at the same moment.
//! - `changed`: state, limits or note changed, and by which credential.
//! - `delegateAdded`, `delegateRemoved`: an admin let another user manage these aliases, or
//!   ended it. What a delegate does is recorded as `created` and `changed`, with `by` naming them.
//! - `arrivals`: per alias, messages and bytes accepted and their DMARC results, counted in
//!   memory and written once an hour, so the disk shows at most one row per user per hour. A
//!   crash loses the uncounted hour, never mail.
//!
//! Each new key deletes the user's keys beyond the newest `relay.history_days`, with their
//! records ([`Store::put_history_key`]). Retention counts keys, not dates, so the disk holds no
//! dates.
//!
//! Users without an account key have no history: there's nothing to seal it to.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hopmail_core::secret::Zeroizing;
use serde::Serialize;

use crate::model::{Millis, now_ms, rfc3339};
use crate::store::{Store, StoreError};

/// One thing that happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Event {
    /// An alias was made.
    #[serde(rename_all = "camelCase")]
    Created {
        /// Alias id.
        alias: String,
        /// Its address.
        email: String,
        /// `bitwarden`, `jmap`, `web` or `cli`.
        via: String,
        /// The credential: `token "<name>"`, `web session` or `control socket`.
        by: String,
        /// `direct` or a handoff class.
        class: String,
        /// The note's site.
        #[serde(skip_serializing_if = "Option::is_none")]
        for_domain: Option<String>,
        /// The note's sign-up page.
        #[serde(skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        /// The note's text.
        #[serde(skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        /// The note's tag.
        #[serde(skip_serializing_if = "Option::is_none")]
        tag: Option<String>,
    },
    /// An alias changed.
    #[serde(rename_all = "camelCase")]
    Changed {
        /// Alias id.
        alias: String,
        /// The credential.
        by: String,
        /// What changed, e.g. `state: paused`.
        changes: Vec<String>,
    },
    /// An admin let another user manage these aliases.
    #[serde(rename_all = "camelCase")]
    DelegateAdded {
        /// The delegate's user id.
        delegate: String,
        /// The admin's user id, or `control socket`.
        by: String,
    },
    /// A delegate's access ended.
    #[serde(rename_all = "camelCase")]
    DelegateRemoved {
        /// The delegate's user id.
        delegate: String,
        /// The admin's user id, or `control socket`.
        by: String,
    },
    /// Messages accepted since `from`.
    #[serde(rename_all = "camelCase")]
    Arrivals {
        /// Start of the period, RFC 3339.
        from: String,
        /// Per alias.
        aliases: Vec<Arrival>,
    },
}

/// One alias's arrivals in a period.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Arrival {
    /// Alias id.
    pub alias: String,
    /// Messages accepted.
    pub messages: u64,
    /// Their size.
    pub bytes: u64,
    /// DMARC result → count.
    pub dmarc: BTreeMap<String, u64>,
}

#[derive(Serialize)]
struct Record<'a> {
    at: String,
    #[serde(flatten)]
    event: &'a Event,
}

struct DayKey {
    id: u64,
    day: i64,
    key: Zeroizing<[u8; 32]>,
}

#[derive(Default)]
struct Counts {
    since: Millis,
    per_user: HashMap<String, BTreeMap<String, Arrival>>,
}

/// The history writer.
#[derive(Clone)]
pub struct History {
    store: Store,
    keys: Arc<Mutex<HashMap<String, DayKey>>>,
    counts: Arc<Mutex<Counts>>,
    keep: u32,
}

impl std::fmt::Debug for History {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("History")
    }
}

/// The associated data binding a record to its user and key.
pub fn aad(user: &str, key_id: u64) -> Vec<u8> {
    format!("hopmail history v1\0{user}\0{key_id}").into_bytes()
}

impl History {
    /// A writer over `store` that keeps everything.
    pub fn new(store: Store) -> Self {
        Self {
            store,
            keys: Arc::default(),
            counts: Arc::new(Mutex::new(Counts {
                since: now_ms(),
                per_user: HashMap::new(),
            })),
            keep: u32::MAX,
        }
    }

    /// Keeps only each user's newest `keep` keys and their records (`relay.history_days`).
    #[must_use]
    pub fn keeping(mut self, keep: u32) -> Self {
        self.keep = keep;
        self
    }

    /// Records `event` for `user`, if they have an account key. Failures are logged: history
    /// never stops mail or an API call.
    pub async fn record(&self, user: &str, event: Event) {
        let (this, user) = (self.clone(), user.to_owned());
        let r = self
            .store
            .clone()
            .run(move |s| this.write(s, &user, &event))
            .await;
        if let Err(e) = r {
            tracing::warn!(kind = hopmail_core::telemetry::kind::STATE_DB, error = %e, "writing history");
        }
    }

    fn write(&self, s: &Store, user: &str, event: &Event) -> Result<(), StoreError> {
        let Some(public) = s.user(user)?.and_then(|u| u.account_public) else {
            return Ok(());
        };
        let now = now_ms();
        let day = now.div_euclid(86_400_000);
        let mut keys = self.keys.lock().expect("history keys lock");
        if keys.get(user).is_none_or(|k| k.day != day) {
            let key = Zeroizing::new(rand::random::<[u8; 32]>());
            let sealed = hopmail_core::seal::seal_to(&public, key.as_slice())
                .map_err(|e| StoreError::Db(format!("sealing a history key: {e}")))?;
            let id = s.put_history_key(user, &sealed, self.keep)?;
            keys.insert(user.to_owned(), DayKey { id, day, key });
        }
        let k = keys.get(user).expect("inserted above");
        let plain = Zeroizing::new(serde_json::to_vec(&Record {
            at: rfc3339(now),
            event,
        })?);
        let nonce: [u8; 24] = rand::random();
        let ct = XChaCha20Poly1305::new((&*k.key).into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &aad(user, k.id),
                },
            )
            .map_err(|_| StoreError::Db("sealing a history record".into()))?;
        let mut blob = Vec::with_capacity(24 + ct.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        s.append_history(user, k.id, &blob)?;
        Ok(())
    }

    /// Counts an accepted message for an alias; written by [`History::flush`].
    pub fn arrival(&self, user: &str, alias: &str, bytes: u64, dmarc: &str) {
        let mut c = self.counts.lock().expect("history counts lock");
        let a = c
            .per_user
            .entry(user.to_owned())
            .or_default()
            .entry(alias.to_owned())
            .or_insert_with(|| Arrival {
                alias: alias.to_owned(),
                ..Arrival::default()
            });
        a.messages += 1;
        a.bytes += bytes;
        *a.dmarc.entry(dmarc.to_owned()).or_default() += 1;
    }

    /// Writes the counted arrivals, one record per user, and starts a new period.
    pub async fn flush(&self) {
        let (since, per_user) = {
            let mut c = self.counts.lock().expect("history counts lock");
            let since = std::mem::replace(&mut c.since, now_ms());
            (since, std::mem::take(&mut c.per_user))
        };
        for (user, aliases) in per_user {
            let event = Event::Arrivals {
                from: rfc3339(since),
                aliases: aliases.into_values().collect(),
            };
            self.record(&user, event).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::User;

    fn open(store: &Store, user: &str, identity: &str) -> Vec<serde_json::Value> {
        use std::io::Read as _;
        let id: age::pq::Identity = identity.parse().unwrap();
        store
            .history(user, None, 100)
            .unwrap()
            .into_iter()
            .map(|row| {
                let sealed = store.history_key(user, row.key).unwrap().unwrap();
                let mut key = Vec::new();
                age::Decryptor::new(&sealed[..])
                    .unwrap()
                    .decrypt(std::iter::once(&id as &dyn age::Identity))
                    .unwrap()
                    .read_to_end(&mut key)
                    .unwrap();
                let (nonce, ct) = row.data.split_at(24);
                let plain = XChaCha20Poly1305::new_from_slice(&key)
                    .unwrap()
                    .decrypt(
                        &XNonce::try_from(nonce).unwrap(),
                        Payload {
                            msg: ct,
                            aad: &aad(user, row.key),
                        },
                    )
                    .unwrap();
                serde_json::from_slice(&plain).unwrap()
            })
            .collect()
    }

    #[tokio::test]
    async fn records_open_with_the_account_key_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(
            &dir.path().join("s.redb"),
            hopmail_core::hash::HashKey::generate(),
        )
        .unwrap();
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
        let h = History::new(store.clone());
        let changed = Event::Changed {
            alias: "a1".into(),
            by: "web session".into(),
            changes: vec!["state: paused".into()],
        };
        store.put_user(&user(None)).unwrap();
        h.record("local:me", changed.clone()).await;
        assert!(
            store.history("local:me", None, 10).unwrap().is_empty(),
            "no key, no history"
        );

        store.put_user(&user(Some(kp.recipient.clone()))).unwrap();
        h.record("local:me", changed).await;
        h.arrival("local:me", "a1", 100, "pass");
        h.arrival("local:me", "a1", 50, "none");
        h.flush().await;
        h.flush().await; // nothing counted: no record
        let got = open(&store, "local:me", kp.identity.expose_secret());
        assert_eq!(got.len(), 2);
        assert_eq!(got[0]["type"], "changed");
        assert_eq!(got[0]["changes"][0], "state: paused");
        assert_eq!(got[1]["type"], "arrivals");
        assert_eq!(got[1]["aliases"][0]["messages"], 2);
        assert_eq!(got[1]["aliases"][0]["bytes"], 150);
        assert_eq!(got[1]["aliases"][0]["dmarc"]["pass"], 1);
        // One key for the day, sealed: the record text isn't on disk.
        let rows = store.history("local:me", None, 10).unwrap();
        assert_eq!(rows[0].key, rows[1].key);
        let raw = std::fs::read(dir.path().join("s.redb")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"paused"));
    }

    use hopmail_core::secret::ExposeSecret as _;
}
