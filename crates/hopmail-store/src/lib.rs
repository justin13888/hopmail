//! The store: the only part of hopmail-server that holds keys and writes the volume.
//!
//! [`VolumeStore`] stands behind the contract of `hopmail-model`. What's on the volume is in
//! `docs/storage/`: sealed objects that never change, and for each account and for the server a
//! journal of what does. Everything else is a state in memory, rebuilt from the journals at start
//! (IDX.1, IDX.4).
//!
//! # How a change is made
//!
//! Every change, by any protocol, is one commit (FLO.6, FLO.7), and only
//! `ledger::Ledger::commit` makes one:
//!
//! 1. The change is worked out against the state, and becomes a list of records.
//! 2. The journal makes them durable in both copies.
//! 3. The same records change the state.
//!
//! Opening a journal does only the third step with each commit it finds. So the state after a
//! restart is the one before it: there's no other way to change it.
//!
//! All of this blocks, and runs on threads for that. A call whose caller goes away still ends.
//!
//! # Modules
//!
//! Each uses only those before it in this list: `time`, `error`, `fields`, `object`, `ledger`,
//! `password`, `mail`, `account`, `directory`, `volume`, `world`, `restore`, `session` and `store`. In
//! `mail`: `record`, `state`, `changes`, `draft` and `search`.

mod account;
mod directory;
mod error;
mod fields;
mod ledger;
mod mail;
mod object;
mod password;
mod restore;
mod session;
mod store;
mod time;
mod volume;
mod world;

#[cfg(test)]
mod tests;

pub use account::CRASH_POINTS;
pub use error::OpenError;
pub use restore::{Backup, BackupAccount, BackupCheck, Extent, Flaw, Grade, RESTORE_POINTS};
pub use store::{Settings, VolumeStore};
pub use volume::{Found, look, make_root_key};
