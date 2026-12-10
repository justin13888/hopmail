//! What the drain does with one sealed message from custody: open it, check the key pinning,
//! and deliver a copy per recipient with hopmail's trace headers in front, skipping recipients
//! custody says already have it.

use hopmail_core::secret::{SecretVec, Zeroizing};
use std::sync::Arc;

use std::fmt::Write as _;

use base64::Engine as _;
use hopmail_core::hash::HashKey;
use hopmail_core::seal::{Meta, Opener, SealError};
use hopmail_core::telemetry::kind;
use tracing::{error, info, warn};

use crate::custody::Custody;
use crate::deliver::{Downstream, Outcome, Reply};
use crate::metrics::{DrainMetrics, inc};

/// The result for a whole message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handled {
    /// Every recipient has it: delete it from custody.
    Delivered(Reply),
    /// At least one recipient failed temporarily: try again later.
    Retry(Reply),
    /// At least one recipient was refused permanently: keep it and alert.
    Refused(Reply),
    /// The seal can't be opened, or the pinning check failed: keep it and alert.
    Unopenable(String),
}

/// Opens and delivers.
pub struct Processor {
    opener: Arc<Opener>,
    downstream: Downstream,
    junk_header: String,
    add_headers: Vec<(String, String)>,
    metrics: DrainMetrics,
    hash: HashKey,
}

impl std::fmt::Debug for Processor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Processor")
            .field("downstream", &self.downstream)
            .finish_non_exhaustive()
    }
}

/// Removes CR and LF, so a value can't start a new header line.
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

fn rfc5322_date(rfc3339: &str) -> String {
    let fmt = time::macros::format_description!(
        "[weekday repr:short], [day padding:none] [month repr:short] [year] [hour]:[minute]:[second] +0000"
    );
    time::OffsetDateTime::parse(rfc3339, &time::format_description::well_known::Rfc3339)
        .ok()
        .and_then(|t| t.to_offset(time::UtcOffset::UTC).format(&fmt).ok())
        .unwrap_or_else(|| one_line(rfc3339))
}

impl Processor {
    /// Builds a processor. `hash` keys the recipient hashes in its logs: the drain's own
    /// `data_dir/hash.key`, not the relay's, so the two sides' logs can't be joined on it.
    pub fn new(
        opener: Arc<Opener>,
        downstream: Downstream,
        junk_header: String,
        add_headers: Vec<(String, String)>,
        metrics: DrainMetrics,
        hash: HashKey,
    ) -> Self {
        Self {
            opener,
            downstream,
            junk_header,
            add_headers,
            metrics,
            hash,
        }
    }

    /// Where a recipient's mail goes: its sealed target, opened, or the plain one.
    fn target_of(&self, r: &hopmail_core::seal::SealedRecipient) -> Result<String, String> {
        let Some(sealed) = &r.sealed_target else {
            return Ok(r.target.clone());
        };
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(sealed)
            .map_err(|e| format!("sealed target: {e}"))?;
        let opened = self
            .opener
            .open(&bytes)
            .map_err(|e| format!("sealed target: {e}"))?;
        let t = std::str::from_utf8(&opened.message)
            .map_err(|_| "sealed target isn't text".to_owned())?;
        Ok(one_line(t))
    }

    /// The note's `forDomain` and `tag`, if it opens.
    fn note(&self, sealed_note: &str) -> (Option<String>, Option<String>) {
        let Some(v) = base64::engine::general_purpose::STANDARD
            .decode(sealed_note)
            .ok()
            .and_then(|b| self.opener.open(&b).ok())
            .and_then(|o| serde_json::from_slice::<serde_json::Value>(&o.message).ok())
        else {
            return (None, None);
        };
        let get = |k: &str| v.get(k).and_then(|d| d.as_str()).map(one_line);
        (get("forDomain"), get("tag"))
    }

    fn headers(&self, meta: &Meta, original: &str, note: Option<&str>, junk: bool) -> SecretVec {
        // Room for every header up front: a `String` that grows leaves copies behind.
        let mut h = Zeroizing::new(String::with_capacity(4096));
        let with = if meta.tls.is_some() {
            "ESMTPS"
        } else {
            "ESMTP"
        };
        let tls = meta
            .tls
            .as_deref()
            .map_or_default(|t| format!(" ({})", one_line(t)));
        let _ = write!(
            h,
            "Received: from {} ([{}])\r\n\tby {} (hopmail) with {with}{tls}\r\n\tid {} for <{}>;\r\n\t{}\r\n",
            one_line(&meta.helo),
            one_line(&meta.client_ip),
            one_line(&meta.received_by),
            meta.id,
            one_line(original),
            rfc5322_date(&meta.received_at),
        );
        if !meta.authentication_results.is_empty() {
            let _ = write!(
                h,
                "Authentication-Results: {}\r\n",
                one_line(&meta.authentication_results)
            );
        }
        let _ = write!(h, "X-Hopmail-Id: {}\r\n", meta.id);
        let _ = write!(h, "X-Hopmail-Original-To: {}\r\n", one_line(original));
        let (for_domain, tag) = note.map_or_default(|n| self.note(n));
        if let Some(d) = for_domain {
            let _ = write!(h, "X-Hopmail-Alias-For: {d}\r\n");
        }
        if let Some(t) = tag {
            let _ = write!(h, "X-Hopmail-Tag: {t}\r\n");
        }
        if let Some(hand) = &meta.handoff {
            let _ = write!(h, "X-Hopmail-Handoff: {}\r\n", one_line(hand));
        }
        if junk && !self.junk_header.is_empty() {
            h.push_str(&one_line(&self.junk_header));
            h.push_str("\r\n");
        }
        for (k, v) in &self.add_headers {
            let _ = write!(h, "{}: {}\r\n", one_line(k), one_line(v));
        }
        let mut out = SecretVec::with_capacity(h.len());
        out.extend_from_slice(h.as_bytes());
        out
    }

    /// Opens and delivers the sealed message `id` from custody, recording each recipient that
    /// gets it.
    pub async fn handle(&self, custody: &Custody, id: &str, sealed: &[u8]) -> Handled {
        let opened = match self.opener.open(sealed) {
            Ok(o) => o,
            Err(e) => {
                let k = match &e {
                    SealError::Pinning(_) => kind::PINNING,
                    _ => kind::OPEN,
                };
                self.metrics.error(k);
                error!(kind = k, error = %e, "can't open a sealed message; it stays in custody");
                return Handled::Unopenable(e.to_string());
            }
        };
        let meta = &opened.meta;
        if meta.id.to_string() != id {
            self.metrics.error(kind::OPEN);
            error!(kind = kind::OPEN, sealed_id = %meta.id, "the sealed message's id isn't the one it was offered under; it stays in custody");
            return Handled::Unopenable("id mismatch".into());
        }
        let already = {
            let (c, id) = (custody.clone(), id.to_owned());
            match tokio::task::spawn_blocking(move || c.delivered(&id)).await {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => return self.custody_failed(&e.to_string()),
                Err(e) => return self.custody_failed(&e.to_string()),
            }
        };
        let mut worst: Option<Handled> = None;
        let mut last_ok = None;
        for r in &meta.recipients {
            let target = match self.target_of(r) {
                Ok(t) => t,
                Err(e) => {
                    self.metrics.error(kind::OPEN);
                    error!(kind = kind::OPEN, error = %e, "a recipient's target can't be opened; the message stays in custody");
                    return Handled::Unopenable(e);
                }
            };
            let who = format!("{}\0{}", r.original, target);
            if already.contains(&Custody::recipient_key(id, &who)) {
                continue;
            }
            let headers = self.headers(meta, &r.original, r.note.as_deref(), r.state == "disabled");
            let outcome = self
                .downstream
                .deliver(&meta.mail_from, &target, &headers, &opened.message)
                .await;
            let rcpt = self.hash.address(&r.original);
            match &outcome {
                Outcome::Delivered(reply) => {
                    // Code only: a server's 250 text may repeat the address (Dovecot's does).
                    info!(
                        rcpt,
                        code = reply.code,
                        enhanced = %reply.enhanced,
                        "downstream accepted"
                    );
                    hopmail_core::crash::point("drain.delivered");
                    inc(&self.metrics.deliveries, &[("result", "delivered")]);
                    let (c, id2) = (custody.clone(), id.to_owned());
                    let marked =
                        tokio::task::spawn_blocking(move || c.mark_delivered(&id2, &who)).await;
                    if !matches!(marked, Ok(Ok(()))) {
                        // Delivered, but not recorded: the next attempt delivers it again.
                        self.metrics.error(kind::SPOOL_IO);
                        error!(
                            kind = kind::SPOOL_IO,
                            "couldn't record a delivery; that recipient may get the message twice"
                        );
                    }
                    last_ok = Some(reply.clone());
                }
                Outcome::TempFail(reply) => {
                    inc(&self.metrics.deliveries, &[("result", "tempfail")]);
                    warn!(kind = kind::DELIVERY, rcpt, reply = %reply, "downstream deferred; will retry");
                    if !matches!(worst, Some(Handled::Refused(_))) {
                        worst = Some(Handled::Retry(reply.clone()));
                    }
                }
                Outcome::PermFail(reply) => {
                    inc(&self.metrics.deliveries, &[("result", "permfail")]);
                    self.metrics.error(kind::DELIVERY);
                    error!(kind = kind::DELIVERY, rcpt, reply = %reply, "downstream refused; the message stays in custody (hopmail never bounces)");
                    worst = Some(Handled::Refused(reply.clone()));
                }
            }
        }
        if let Some(w) = worst {
            w
        } else {
            info!(rcpts = meta.recipients.len(), "delivered");
            Handled::Delivered(last_ok.unwrap_or(Reply {
                code: 250,
                enhanced: "2.0.0".into(),
                text: "already delivered".into(),
            }))
        }
    }

    fn custody_failed(&self, e: &str) -> Handled {
        self.metrics.error(kind::SPOOL_IO);
        error!(kind = kind::SPOOL_IO, error = %e, "reading custody failed");
        Handled::Retry(Reply {
            code: 451,
            enhanced: "4.3.0".into(),
            text: "custody unavailable".into(),
        })
    }

    /// Shared handle.
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]
    use super::*;
    use hopmail_core::seal::{Recipients, SealedRecipient, generate, seal_all};
    use hopmail_core::secret::ExposeSecret as _;
    use std::sync::Mutex;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    /// One event's message and fields, as text.
    type Line = Vec<(String, String)>;

    /// Events at info and above.
    #[derive(Clone, Default)]
    struct Events(Arc<Mutex<Vec<Line>>>);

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
        fn find(&self, message: &str) -> Option<Line> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .find(|f| f.iter().any(|(k, v)| k == "message" && v == message))
                .cloned()
        }
    }

    /// A one-connection SMTP server that takes the message and answers its end with `last`.
    async fn downstream(last: &'static str) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"220 mail.internal\r\n").await.unwrap();
            let (mut line, mut in_data) = (String::new(), false);
            while r.read_line(&mut line).await.unwrap() > 0 {
                let answer = match (in_data, line.trim_end()) {
                    (true, ".") => {
                        in_data = false;
                        last
                    }
                    (true, _) => "",
                    (false, "DATA") => {
                        in_data = true;
                        "354 go ahead\r\n"
                    }
                    (false, "QUIT") => "221 bye\r\n",
                    (false, _) => "250 ok\r\n",
                };
                w.write_all(answer.as_bytes()).await.unwrap();
                line.clear();
            }
        });
        addr
    }

    #[tokio::test]
    async fn each_recipients_reply_is_logged_with_its_address_hashed() {
        let dir = tempfile::tempdir().unwrap();
        let (drain, recovery) = (generate(), generate());
        let key = dir.path().join("drain.key");
        std::fs::write(&key, drain.identity.expose_secret()).unwrap();
        let opener = Arc::new(Opener::load(&[&key], &[2]).unwrap());
        let to = Recipients::load(&[drain.recipient, recovery.recipient]).unwrap();
        let meta = Meta {
            id: hopmail_core::id::MessageId::new(),
            received_at: String::new(),
            received_by: String::new(),
            client_ip: String::new(),
            helo: String::new(),
            tls: None,
            mail_from: "a@shop.test".into(),
            recipients: vec![SealedRecipient {
                original: "shop@example.org".into(),
                target: "me@mail.internal".into(),
                sealed_target: None,
                state: "enabled".into(),
                note: None,
            }],
            authentication_results: String::new(),
            handoff: None,
        };
        let sealed = seal_all(&to, b"Subject: t\r\n\r\nhello\r\n", &meta).unwrap();
        let addr = downstream("250 2.0.0 <me@mail.internal> Saved\r\n").await;
        let deliver = hopmail_core::config::Deliver {
            lmtp: None,
            smtp: Some(addr),
            starttls: hopmail_core::config::StartTls::Off,
            ca: None,
            timeout: hopmail_core::units::Span(std::time::Duration::from_secs(5)),
            helo: "drain.test".into(),
            add_headers: std::collections::BTreeMap::new(),
        };
        let metrics = DrainMetrics::new(&mut prometheus_client::registry::Registry::default());
        let hash = HashKey::generate();
        let proc = Processor::new(
            opener,
            Downstream::new(&deliver).unwrap(),
            String::new(),
            Vec::new(),
            metrics,
            hash.clone(),
        );
        let custody = Custody::open(dir.path()).unwrap();

        let events = Events::default();
        let _guard = tracing::subscriber::set_default(events.clone());
        let handled = proc.handle(&custody, &meta.id.to_string(), &sealed).await;
        assert!(matches!(handled, Handled::Delivered(_)), "{handled:?}");

        let line = events.find("downstream accepted").unwrap();
        let get = |k: &str| line.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("rcpt"), Some(hash.address("shop@example.org").as_str()));
        assert_eq!(get("code"), Some("250"));
        assert_eq!(get("enhanced"), Some("2.0.0"));
        let text = format!("{line:?}");
        assert!(
            !text.contains("example.org") && !text.contains("mail.internal"),
            "no plaintext address: {text}"
        );
    }
}
