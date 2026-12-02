//! Shared pieces of hopmail: configuration, sealing, secrets in memory, process hardening, ids,
//! keyed hashes, TLS loading, the relay–drain link and telemetry.
//!
//! This crate is an implementation detail of `hopmail-relay` and `hopmail-drain` and has no stable
//! API.

pub mod cli;
pub mod config;
pub mod crash;
pub mod disk;
pub mod harden;
pub mod hash;
pub mod http;
pub mod id;
pub mod link;
pub mod memory;
pub mod ops;
pub mod schema;
pub mod seal;
pub mod secret;
pub mod telemetry;
pub mod tls;
pub mod units;

/// The HTTP APIs' version, in their OpenAPI documents and paths. Changes only on a breaking change
/// to an API, not with every release.
pub const API_VERSION: &str = "v1";
