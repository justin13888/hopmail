//! Shared pieces of hopmail: configuration, sealing, ids, keyed hashes, TLS loading and telemetry.
//!
//! This crate is an implementation detail of the `hopmail` binary and has no stable API.

pub mod config;
pub mod hash;
pub mod id;
pub mod seal;
pub mod telemetry;
pub mod tls;
pub mod units;
