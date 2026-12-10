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

/// Captures events for tests that assert what is logged.
#[cfg(test)]
pub(crate) mod test_log {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use std::sync::{Arc, Mutex};

    /// One event's message and fields, as text.
    pub type Line = Vec<(String, String)>;

    /// Events at info and above. Install with `tracing::subscriber::set_default`.
    #[derive(Clone, Default)]
    pub struct Events(Arc<Mutex<Vec<Line>>>);

    struct Fields<'a>(&'a mut Vec<(String, String)>);

    impl tracing::field::Visit for Fields<'_> {
        fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
            self.0.push((f.name().to_owned(), format!("{v:?}")));
        }
        fn record_str(&mut self, f: &tracing::field::Field, v: &str) {
            self.0.push((f.name().to_owned(), v.to_owned()));
        }
    }

    impl tracing::Subscriber for Events {
        fn enabled(&self, m: &tracing::Metadata<'_>) -> bool {
            *m.level() <= tracing::Level::INFO
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, e: &tracing::Event<'_>) {
            let mut fields = Vec::new();
            e.record(&mut Fields(&mut fields));
            self.0.lock().unwrap().push(fields);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    impl Events {
        /// The first event whose message is `message`.
        pub fn find(&self, message: &str) -> Option<Line> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .find(|f| f.iter().any(|(k, v)| k == "message" && v == message))
                .cloned()
        }
    }

    /// The value of field `name` in `line`.
    pub fn field<'a>(line: &'a Line, name: &str) -> Option<&'a str> {
        line.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}
