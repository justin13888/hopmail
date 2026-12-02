//! The private role of hopmail: takes sealed messages from the queue, opens them, and delivers
//! them to the mail server over LMTP or SMTP, acknowledging only after downstream accepted.
//!
//! This crate is an implementation detail of the `hopmail` binary and has no stable API.

pub mod deliver;
pub mod metrics;
pub mod process;
pub mod pull;
pub mod push;
pub mod run;
