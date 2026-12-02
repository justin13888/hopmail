//! The relay: SMTP in, policy, sealing, the spool, the link to the drain, and the APIs.
//!
//! This crate is an implementation detail of the `hopmail-relay` binary and has no stable API.

pub mod aliases;
pub mod api;
pub mod auth;
pub mod control;
pub mod dane;
pub mod history;
pub mod ledger;
pub mod limits;
pub mod link;
pub mod metrics;
pub mod model;
pub mod proxy_protocol;
pub mod run;
pub mod smtp;
pub mod spool;
pub mod store;
