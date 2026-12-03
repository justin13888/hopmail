//! The drain: takes sealed messages from the relay over the link into custody (on disk, still
//! sealed), then opens them and delivers them to the mail server over LMTP or SMTP, deleting each
//! only after downstream accepted it for every recipient.
//!
//! This crate is an implementation detail of the `hopmail-drain` binary and has no stable API.

pub mod custody;
pub mod deliver;
pub mod ledger;
pub mod link;
pub mod metrics;
pub mod process;
pub mod run;
pub mod worker;
