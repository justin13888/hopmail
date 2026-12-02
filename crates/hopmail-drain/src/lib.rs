//! The drain: takes sealed messages from the relay over the link, opens them, and delivers them
//! to the mail server over LMTP or SMTP, answering `delivered` only after downstream accepted.
//!
//! This crate is an implementation detail of the `hopmail-drain` binary and has no stable API.

pub mod deliver;
pub mod link;
pub mod metrics;
pub mod process;
pub mod run;
