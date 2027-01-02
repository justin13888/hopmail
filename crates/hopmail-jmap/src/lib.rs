//! The JMAP front end, written against the store contract.
//!
//! [`Jmap`] serves HTTP on streams that are already inside TLS. It has Core (RFC 8620), Mail
//! (RFC 8621) and Blob (RFC 9404), for people who sign in with an app password for mail (PWD.5,
//! PWD.11). What's inside a message comes from the contract's parser, and nothing is kept longer
//! than the connection it came by (ARC.17): a state says which commit it is, and a blob's id says
//! which part of which message.
//!
//! | Module | Has |
//! | --- | --- |
//! | `http` | The endpoints, signing in, and the limits on what runs at once |
//! | `call`, `table` | Working through a request, and the table of capabilities |
//! | `core`, `mail`, `blob` | One capability each |
//!
//! # Adding a capability
//!
//! Make a [`Capability`] of its methods and [`DataTypes`], and add it with [`Jmap::with`]. No other
//! capability changes: references between calls, limits, push and `Blob/lookup` read the table.

mod args;
mod blob;
mod call;
mod core;
mod failure;
mod http;
mod json;
mod limits;
mod mail;
mod record;
mod table;

#[cfg(test)]
mod tests;

use std::sync::Arc;

use hopmail_model::{Parsers, SignIn};

pub use args::Args;
pub use call::Call;
pub use failure::Failure;
pub use limits::Limits;
pub use table::{Answer, Capability, Changed, DataTypes, Method};

/// The front end. Cheap to clone: clones are one server, with one set of limits.
#[derive(Clone)]
pub struct Jmap(Arc<http::Front>);

impl Jmap {
    /// One that clients reach at `origin`, such as `https://mail.example.org`.
    pub fn new(
        origin: impl Into<String>,
        limits: Limits,
        sign_in: Arc<dyn SignIn>,
        parsers: Arc<dyn Parsers>,
    ) -> Self {
        let mut table = table::Table::default();
        table.add(core::capability(&limits));
        table.add(mail::capability(&limits));
        table.add(blob::capability(&limits, &table));
        Self(Arc::new(http::Front {
            origin: origin.into(),
            limits,
            sign_in,
            parsers,
            table,
            load: http::Load::default(),
        }))
    }

    /// The same with a capability more. Call it before serving.
    #[must_use]
    pub fn with(self, capability: Capability) -> Self {
        let mut front = Arc::unwrap_or_clone(self.0);
        front.table.add(capability);
        // It lists every type there is.
        front
            .table
            .add(blob::capability(&front.limits, &front.table));
        Self(Arc::new(front))
    }
}
