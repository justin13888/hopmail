//! The public role of hopmail: SMTP in, policy, sealing, the spool, and the APIs.
//!
//! This crate is an implementation detail of the `hopmail` binary and has no stable API.

pub mod aliases;
pub mod api;
pub mod auth;
pub mod control;
pub mod drain_api;
pub mod limits;
pub mod metrics;
pub mod model;
pub mod proxy_protocol;
pub mod push;
pub mod run;
pub mod smtp;
pub mod spool;
pub mod store;
