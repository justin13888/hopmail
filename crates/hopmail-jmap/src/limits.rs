//! How much one account may ask for.

use std::time::Duration;

use serde_json::{Value, json};

use crate::json::MAX_INT;

/// The limits kept for each account, published in the session as far as JMAP has names for them.
///
/// The ones on what runs at once make a client wait for [`patience`](Self::patience) before it's
/// refused.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Limits {
    /// The largest upload, in bytes.
    pub upload_size: u64,
    /// Uploads at once.
    pub uploads: usize,
    /// The largest request, in bytes.
    pub request_size: u64,
    /// Requests at once by one connection, however often it signs in to the account. The account
    /// may have two more, over all of its own.
    pub requests: usize,
    /// Method calls in a request.
    pub calls: usize,
    /// Records one `get` gives.
    pub objects_in_get: usize,
    /// Records one `set` changes.
    pub objects_in_set: usize,
    /// Results a page of a query has.
    pub results: usize,
    /// Ids a page of changes has.
    pub changes: usize,
    /// Bytes the answers to one request take in memory, about. A call that would go past them
    /// fails.
    pub answer_size: usize,
    /// Event sources at once.
    pub event_sources: usize,
    /// Connections at once. One counts for as long as anything of the account is left on it, such as
    /// an answer that nobody took.
    pub connections: usize,
    /// Bytes of uploads and downloads held at once, in kibibytes.
    pub held_kib: u32,
    /// Bytes of answers to requests that the client hasn't taken yet, in kibibytes. An answer there
    /// is no room for counts as a request that's still running.
    pub unread_kib: u32,
    /// How long a client may take nothing of what it was answered before its connection is closed.
    pub stalled: Duration,
    /// How long a client waits for its turn.
    pub patience: Duration,
}

impl Limits {
    /// For a server that takes messages of up to `max_message` bytes.
    pub fn new(max_message: u64) -> Self {
        let upload_size = max_message.clamp(1, MAX_INT);
        // Two of the largest at once, and some room for the small.
        let held = (upload_size / 1024).saturating_mul(2).saturating_add(65536);
        Self {
            upload_size,
            uploads: 4,
            request_size: 10_000_000,
            requests: 8,
            calls: 32,
            objects_in_get: 500,
            objects_in_set: 500,
            results: 5000,
            changes: 5000,
            answer_size: 64 << 20,
            event_sources: 16,
            connections: 64,
            held_kib: u32::try_from(held).unwrap_or(u32::MAX >> 4),
            // All the answers a connection may wait for at once, unless they're over 4 MiB each.
            unread_kib: 32 << 10,
            // What IMAP allows, and TCP.
            stalled: Duration::from_mins(5),
            patience: Duration::from_secs(5),
        }
    }

    /// Bytes the files in one email have together, before they're encoded to be sent (RFC 8621
    /// section 1.3.1). Encoded, they fit a message of [`upload_size`](Self::upload_size) with some
    /// room for the rest of it.
    pub(crate) fn attachments_size(&self) -> u64 {
        // Base64 makes a line of 76 characters and its end of every 57 bytes.
        const BYTES: u64 = 57;
        const LINE: u64 = 78;
        let rest = (self.upload_size / 16).min(1 << 20);
        (self.upload_size - rest) / LINE * BYTES
    }

    /// Bytes a request may take in memory once it's read. Text takes as much as before, but one
    /// that's all tiny objects would take eighty times that.
    pub(crate) fn request_weight(&self) -> usize {
        let size = usize::try_from(self.request_size).unwrap_or(usize::MAX);
        size.saturating_mul(8).saturating_add(64 << 10)
    }

    /// What the session says of `urn:ietf:params:jmap:core`.
    pub(crate) fn published(&self) -> Value {
        json!({
            "maxSizeUpload": self.upload_size,
            "maxConcurrentUpload": self.uploads,
            "maxSizeRequest": self.request_size,
            "maxConcurrentRequests": self.requests,
            "maxCallsInRequest": self.calls,
            "maxObjectsInGet": self.objects_in_get,
            "maxObjectsInSet": self.objects_in_set,
            "collationAlgorithms": [],
        })
    }
}
