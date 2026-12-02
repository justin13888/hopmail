//! Shared pieces of hopmail: configuration, sealing, ids, keyed hashes, TLS loading and telemetry.
//!
//! This crate is an implementation detail of the `hopmail` binary and has no stable API.

pub mod cli;
pub mod config;
pub mod hash;
pub mod http;
pub mod id;
pub mod ops;
pub mod seal;
pub mod telemetry;
pub mod tls;
pub mod units;

/// The HTTP APIs' version, in their OpenAPI documents and paths. Changes only on a breaking change
/// to an API, not with every release.
pub const API_VERSION: &str = "v1";
