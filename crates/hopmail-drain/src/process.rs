//! What the drain does with one sealed message from custody: open it, check the key pinning,
//! and deliver a copy per recipient with hopmail's trace headers in front, skipping recipients
//! custody says already have it.

use hopmail_core::secret::{SecretVec, Zeroizing};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use std::fmt::Write as _;

use base64::Engine as _;
use hopmail_core::hash::HashKey;
use hopmail_core::seal::{Meta, Opener, SealError};
use hopmail_core::telemetry::kind;
use tracing::{error, info, warn};

use crate::custody::{Custody, Millis, now_ms};
use crate::deliver::{Downstream, Mail, Outcome, Reply, utf8_headers};
use crate::metrics::{DrainMetrics, inc};

/// The result for a whole message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Handled {
    /// Every recipient has it: delete it from custody.
    Delivered(Reply),
    /// At least one recipient failed temporarily: try again later.
    Retry {
        /// Downstream's own reply if it gave one, else why there's none (code 0).
        reply: Reply,
        /// The recipient keys whose mailbox deferred it but took other mail since the last attempt.
        alone: Vec<String>,
    },
    /// At least one recipient was refused permanently: keep it and alert.
    Refused(Reply),
    /// The seal can't be opened, or the pinning check failed: keep it and alert.
    Unopenable(String),
}

/// How long a message has been deferred, and so what one more `4xx` means (`drain.deferred_max`,
/// `drain.deferred_room`).
#[derive(Clone, Copy, Debug)]
pub struct Patience<'a> {
    /// When it was last tried, 0 for never.
    pub last_attempt: Millis,
    /// How long each recipient's mailbox deferred it while taking other mail.
    pub alone_ms: &'a BTreeMap<String, Millis>,
    /// From how long on that's a refusal, if the mailbox took other mail since the last attempt too.
    pub max_ms: Option<Millis>,
    /// Any `4xx` is a refusal: `drain.deferred_limit` or `drain.deferred_room` is reached.
    pub out: bool,
}

/// Whether a reply says the mailbox, or the server's storage, is full. It may still take smaller mail, so that's no sign that
/// this message is what's wrong. A bare `552` may also mean the message is too large; it counts as
/// full, since that's the reading that never deletes anything.
fn full(r: &Reply) -> bool {
    r.code == 452
        || r.enhanced.ends_with(".2.2")
        || r.enhanced.ends_with(".3.1")
        || r.code == 552 && r.enhanced.is_empty()
}

/// Opens and delivers.
pub struct Processor {
    opener: Arc<Opener>,
    downstream: Downstream,
    junk_header: String,
    add_headers: Vec<(String, String)>,
    /// `drain.deliver.fallback`.
    fallback: Option<String>,
    metrics: DrainMetrics,
    hash: HashKey,
    /// When each mailbox last took a message meant for it, since this start, by both clocks.
    taken: Mutex<HashMap<String, (Millis, Instant)>>,
}

impl std::fmt::Debug for Processor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Processor")
            .field("downstream", &self.downstream)
            .finish_non_exhaustive()
    }
}

/// `s` for a header of a message that may not claim SMTPUTF8: anything but printable ASCII is `?`.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if (' '..='~').contains(&c) { c } else { '?' })
        .collect()
}

/// Removes CR and LF, so a value can't start a new header line.
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

/// `s` on one line of a header. If `ascii`, anything beyond ASCII is `?`.
fn header_text(s: &str, ascii: bool) -> String {
    let line = one_line(s);
    if ascii {
        line.replace(|c: char| !c.is_ascii(), "?")
    } else {
        line
    }
}

/// Whether downstream itself answered, rather than the connection failing.
fn own_reply(o: &Outcome) -> bool {
    matches!(o, Outcome::TempFail(r) if r.code >= 400)
}

/// Ends a word that may be an address: whitespace, and the brackets and punctuation servers put
/// around one (`<a@b>:`, `(a@b)`, `"a@b",`).
fn ends_word(c: char) -> bool {
    c.is_whitespace() || matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | ',' | ';' | ':' | '"')
}

/// A downstream reply as the logs may show it: code, enhanced code, and the text with every
/// address in it replaced by its keyed hash. Servers routinely quote the recipient in a refusal
/// (Postfix's `<user@domain>: Recipient address rejected`), and that is the target mailbox.
///
/// Any word holding an `@` counts as an address, bracketed or not, less a sentence's trailing
/// `.`: hashing a word that wasn't one costs only readability.
fn redacted(reply: &Reply, hash: &HashKey) -> String {
    let mut text = String::with_capacity(reply.text.len());
    let mut rest = reply.text.as_str();
    while let Some(start) = rest.find(|c| !ends_word(c)) {
        text.push_str(&rest[..start]);
        rest = &rest[start..];
        let end = rest.find(ends_word).unwrap_or(rest.len());
        let word = &rest[..end];
        let address = word.trim_end_matches('.');
        if address.contains('@') {
            text.push_str(&hash.address(address));
            text.push_str(&word[address.len()..]);
        } else {
            text.push_str(word);
        }
        rest = &rest[end..];
    }
    text.push_str(rest);
    format!("{} {} {text}", reply.code, reply.enhanced)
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
        fallback: Option<String>,
        metrics: DrainMetrics,
        hash: HashKey,
    ) -> Self {
        Self {
            opener,
            downstream,
            junk_header,
            add_headers,
            fallback,
            metrics,
            hash,
            taken: Mutex::default(),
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

    /// The drain's own headers. If `ascii`, so is all that comes from the envelope; what the operator
    /// chose (a note, `junk_header`, `add_headers`) is always as written.
    fn headers(
        &self,
        meta: &Meta,
        original: &str,
        note: Option<&str>,
        junk: bool,
        ascii: bool,
    ) -> SecretVec {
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
            header_text(&meta.helo, ascii),
            one_line(&meta.client_ip),
            one_line(&meta.received_by),
            meta.id,
            header_text(original, ascii),
            rfc5322_date(&meta.received_at),
        );
        if !meta.authentication_results.is_empty() {
            let _ = write!(
                h,
                "Authentication-Results: {}\r\n",
                header_text(&meta.authentication_results, ascii)
            );
        }
        let _ = write!(h, "X-Hopmail-Id: {}\r\n", meta.id);
        let _ = write!(
            h,
            "X-Hopmail-Original-To: {}\r\n",
            header_text(original, ascii)
        );
        let (for_domain, tag) = note.map_or_default(|n| self.note(n));
        if let Some(d) = for_domain {
            let _ = write!(h, "X-Hopmail-Alias-For: {d}\r\n");
        }
        if let Some(t) = tag {
            let _ = write!(h, "X-Hopmail-Tag: {t}\r\n");
        }
        if let Some(hand) = &meta.handoff {
            let _ = write!(h, "X-Hopmail-Handoff: {}\r\n", header_text(hand, ascii));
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

    /// After downstream refused `target` for good with `refusal`: delivers to the fallback
    /// mailbox instead, if there is one. `Err` holds the outcome that stands: `refusal` itself
    /// when there's no fallback or it refuses too, or the fallback's own deferral.
    ///
    /// Offered in up to three forms: as it came, then from the null sender, then as an attachment to a
    /// plain message.
    /// If `target` is the fallback mailbox itself, it has refused the first of these already.
    ///
    /// A `4xx` to any of it, or a full mailbox, `refusal` included, makes the whole outcome a
    /// deferral: only what is refused for good every time may ever be deleted (`drain.refused_max`).
    async fn fall_back(
        &self,
        meta: &Meta,
        target: &str,
        refusal: &Reply,
        mail: Mail<'_>,
        rcpt: &str,
        patient: bool,
    ) -> Result<Reply, Outcome> {
        let stands = || Outcome::PermFail(refusal.clone());
        let Some(fallback) = self.fallback.as_deref() else {
            return Err(stands());
        };
        let mut temporary = (refusal.code < 500 || full(refusal)).then(|| refusal.clone());
        // The codes only: the text often quotes the address.
        let why = format!(
            "X-Hopmail-Fallback: refused; code={} {}",
            refusal.code,
            one_line(&refusal.enhanced)
        );
        let explained = |headers: &[u8]| {
            let mut h = SecretVec::with_capacity(headers.len() + why.len() + 2);
            h.extend_from_slice(headers);
            h.extend_from_slice(why.trim_end().as_bytes());
            h.extend_from_slice(b"\r\n");
            h
        };
        let (h, ascii) = (explained(mail.headers), explained(mail.ascii_headers));
        let from = format!(
            "X-Hopmail-Original-From: {}\r\n",
            printable(&meta.mail_from)
        );
        let mut unsent = SecretVec::with_capacity(ascii.len() + from.len());
        unsent.extend_from_slice(&ascii);
        unsent.extend_from_slice(from.as_bytes());
        // The whole body is the attachment, so nothing has to follow the message.
        let cover = format!(
            "From: <{fallback}>\r\nTo: <{fallback}>\r\nDate: {}\r\nMessage-ID: <{}.fallback@hopmail.invalid>\r\n\
             Subject: A message your mail server refuses\r\nX-Hopmail-Id: {}\r\n{}\r\nMIME-Version: 1.0\r\n\
             Content-Type: application/octet-stream; name=\"message.eml\"\r\n\
             Content-Disposition: attachment; filename=\"message.eml\"\r\n\
             Content-Transfer-Encoding: 8bit\r\n\r\n",
            rfc5322_date(&meta.received_at),
            meta.id,
            meta.id,
            why.trim_end(),
        );
        let mut attached = SecretVec::with_capacity(cover.len() + unsent.len());
        attached.extend_from_slice(cover.as_bytes());
        attached.extend_from_slice(&unsent);
        // Without the sender, the drain's headers are ASCII whatever is offered, so they ask for
        // nothing. An attached message's own headers are content.
        let as_it_came = Mail {
            headers: &h,
            ascii_headers: &ascii,
            ..mail
        };
        let without_sender = Mail {
            headers: &unsent,
            ascii_headers: &unsent,
            utf8_original: false,
            ..mail
        };
        let as_attachment = Mail {
            headers: &attached,
            ascii_headers: &attached,
            utf8_headers: false,
            ..without_sender
        };
        for (sender, mail) in [
            (meta.mail_from.as_str(), as_it_came),
            ("", without_sender),
            ("", as_attachment),
        ]
        .into_iter()
        .skip(usize::from(fallback.eq_ignore_ascii_case(target)))
        {
            match self.downstream.hand_over(sender, fallback, mail).await {
                Outcome::Delivered(reply) => {
                    warn!(
                        kind = kind::FALLBACK,
                        rcpt,
                        refused_code = refusal.code,
                        refused_enhanced = %refusal.enhanced,
                        "downstream refused a recipient for good; delivered to the fallback mailbox"
                    );
                    return Ok(reply);
                }
                deferred @ Outcome::TempFail(_) if patient || !own_reply(&deferred) => {
                    return Err(deferred);
                }
                Outcome::PermFail(reply) | Outcome::TempFail(reply) => {
                    let reply_text = redacted(&reply, &self.hash);
                    info!(rcpt, reply = %reply_text, "the fallback mailbox refused one form of it");
                    // A full mailbox takes it once there's room, even if it says so with a 5xx.
                    if reply.code < 500 || full(&reply) {
                        temporary = Some(reply);
                    }
                }
            }
        }
        error!(
            kind = kind::DELIVERY,
            rcpt, "the fallback mailbox refused it in every form"
        );
        Err(temporary.map_or_else(stands, Outcome::TempFail))
    }

    /// Tells the fallback mailbox that a message refused with `refusal` is about to be deleted:
    /// whose it was, to whom, when and how large. True once the mailbox has the notice. A
    /// second try leaves the addresses out.
    pub async fn notice(&self, sealed: &[u8], refusal: &Reply) -> bool {
        let (Some(fallback), Ok(opened)) = (&self.fallback, self.opener.open(sealed)) else {
            return false;
        };
        let meta = &opened.meta;
        let mut addresses = format!("From: {}\r\n", printable(&meta.mail_from));
        for r in &meta.recipients {
            addresses.push_str("To: ");
            addresses.push_str(&printable(&r.original));
            addresses.push_str("\r\n");
        }
        let text = format!(
            "Your mail server refused this message in every form, and there is no more room to\r\n\
             keep such messages (drain.refused_max), so it was deleted.\r\n\r\n\
             Received: {}\r\nSize: {} bytes\r\nRefused with: {} {}\r\nId: {}\r\n",
            meta.received_at,
            opened.message.len(),
            refusal.code,
            printable(&refusal.enhanced),
            meta.id,
        );
        let headers = format!(
            "From: <{fallback}>\r\nTo: <{fallback}>\r\nDate: {}\r\nMessage-ID: <{}.deleted@hopmail.invalid>\r\n\
             Subject: A message your mail server refused was deleted\r\nX-Hopmail-Id: {}\r\n\r\n",
            rfc5322_date(&meta.received_at),
            meta.id,
            meta.id,
        );
        for text in [format!("{text}{addresses}"), text] {
            let sent = self
                .downstream
                .deliver("", fallback, headers.as_bytes(), text.as_bytes())
                .await;
            if matches!(sent, Outcome::Delivered(_)) {
                return true;
            }
        }
        false
    }

    /// Opens and delivers the sealed message `id` from custody, recording each recipient that
    /// gets it.
    ///
    /// `patience`: what a `4xx` means by now.
    pub async fn handle(
        &self,
        custody: &Custody,
        id: &str,
        sealed: &[u8],
        patience: &Patience<'_>,
    ) -> Handled {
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
        let mut already = {
            let (c, id) = (custody.clone(), id.to_owned());
            match tokio::task::spawn_blocking(move || c.delivered(&id)).await {
                Ok(Ok(d)) => d,
                Ok(Err(e)) => return self.custody_failed(&e.to_string()),
                Err(e) => return self.custody_failed(&e.to_string()),
            }
        };
        let internationalized = meta.smtputf8 && utf8_headers(&opened.message);
        // Every recipient is tried whatever became of the others: one inbox that refuses never
        // costs another its copy.
        let (mut deferred, mut refused, mut unopenable) = (None::<Reply>, None, None);
        let mut alone = Vec::new();
        let mut last_ok = None;
        for r in &meta.recipients {
            let target = match self.target_of(r) {
                Ok(t) => t,
                Err(e) => {
                    self.metrics.error(kind::OPEN);
                    error!(kind = kind::OPEN, error = %e, "a recipient's target can't be opened; the message stays in custody");
                    unopenable = Some(e);
                    continue;
                }
            };
            let who = format!("{}\0{}", r.original, target);
            let who_key = Custody::recipient_key(id, &who);
            // The fallback mailbox's own copy for this recipient, whether as its fallback or as
            // one of its inboxes: one is enough.
            let fallback = self
                .fallback
                .as_ref()
                .map(|f| format!("{}\0{f}", r.original));
            let has_fallback = fallback
                .as_ref()
                .is_some_and(|f| already.contains(&Custody::recipient_key(id, f)));
            let is_fallback = self
                .fallback
                .as_ref()
                .is_some_and(|f| f.eq_ignore_ascii_case(&target));
            if already.contains(&who_key) || (is_fallback && has_fallback) {
                continue;
            }
            let took_other =
                patience.last_attempt > 0 && self.took_since(&target, patience.last_attempt);
            let waited = patience.alone_ms.get(&who_key).copied().unwrap_or(0);
            let given_up =
                patience.out || took_other && patience.max_ms.is_some_and(|max| waited >= max);
            let (note, junk) = (r.note.as_deref(), meta.junk || r.state == "disabled");
            let headers = self.headers(meta, &r.original, note, junk, false);
            let ascii_headers = self.headers(meta, &r.original, note, junk, true);
            let mail = Mail {
                headers: &headers,
                ascii_headers: &ascii_headers,
                utf8_original: !r.original.is_ascii(),
                message: &opened.message,
                utf8_headers: internationalized,
            };
            let outcome = self
                .downstream
                .hand_over(&meta.mail_from, &target, mail)
                .await;
            let outcome = match outcome {
                Outcome::TempFail(r)
                    if r.code >= 400 && (patience.out || given_up && !full(&r)) =>
                {
                    Outcome::PermFail(r)
                }
                o => o,
            };
            let rcpt = self.hash.address(&r.original);
            let (outcome, result) = match outcome {
                Outcome::PermFail(_) if has_fallback => {
                    info!(
                        rcpt,
                        "downstream refused a recipient for good; the fallback mailbox already has this message for it"
                    );
                    let reply = Reply {
                        code: 250,
                        enhanced: "2.0.0".into(),
                        text: "already in the fallback mailbox".into(),
                    };
                    (Outcome::Delivered(reply), "fallback")
                }
                Outcome::PermFail(refusal) => match self
                    .fall_back(meta, &target, &refusal, mail, &rcpt, !given_up)
                    .await
                {
                    Ok(reply) => (Outcome::Delivered(reply), "fallback"),
                    Err(o) => (o, ""),
                },
                o => (o, "delivered"),
            };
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
                    inc(&self.metrics.deliveries, &[("result", result)]);
                    let mut done = vec![who];
                    if result == "fallback" || is_fallback {
                        done.extend(fallback);
                    }
                    if result == "delivered" {
                        self.took(&target);
                    }
                    already.extend(done.iter().map(|w| Custody::recipient_key(id, w)));
                    let (c, id2) = (custody.clone(), id.to_owned());
                    let marked =
                        tokio::task::spawn_blocking(move || c.mark_delivered(&id2, &done)).await;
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
                    let reply_text = redacted(reply, &self.hash);
                    warn!(kind = kind::DELIVERY, rcpt, reply = %reply_text, "downstream deferred; will retry");
                    if took_other && reply.code >= 400 && !full(reply) {
                        alone.push(who_key);
                    }
                    if reply.code >= 400 || deferred.is_none() {
                        deferred = Some(reply.clone());
                    }
                    if reply.unreached() {
                        // Nor would it be for the others.
                        break;
                    }
                }
                Outcome::PermFail(reply) => {
                    inc(&self.metrics.deliveries, &[("result", "permfail")]);
                    self.metrics.error(kind::DELIVERY);
                    let reply_text = redacted(reply, &self.hash);
                    error!(kind = kind::DELIVERY, rcpt, reply = %reply_text, "downstream refused; the message stays in custody (hopmail never bounces)");
                    refused = Some(reply.clone());
                }
            }
        }
        // A deferral comes first, so that recipient is retried on its own schedule instead of
        // waiting out the hour a refusal gets.
        if let Some(reply) = deferred {
            Handled::Retry { reply, alone }
        } else if let Some(e) = unopenable {
            Handled::Unopenable(e)
        } else if let Some(r) = refused {
            Handled::Refused(r)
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
        Handled::Retry {
            // Not downstream's reply, so not one that counts.
            reply: Reply {
                code: 0,
                enhanced: "4.3.0".into(),
                text: "custody unavailable".into(),
            },
            alone: Vec::new(),
        }
    }

    /// Whether `target` took a message meant for it after `t`. The wall clock may have been stepped since:
    /// then its order and the time that really passed don't agree, and it says no.
    fn took_since(&self, target: &str, t: Millis) -> bool {
        let taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        taken
            .get(&target.to_ascii_lowercase())
            .is_some_and(|(at, clock)| {
                let since = u64::try_from(now_ms().saturating_sub(t)).unwrap_or(0);
                *at > t && clock.elapsed() <= Duration::from_millis(since)
            })
    }

    fn took(&self, target: &str) {
        let mut taken = self.taken.lock().unwrap_or_else(PoisonError::into_inner);
        taken.insert(target.to_ascii_lowercase(), (now_ms(), Instant::now()));
    }

    /// The id inside `sealed`, if the drain's keys open it.
    pub fn id_of(&self, sealed: &[u8]) -> Option<String> {
        self.opener.open(sealed).ok().map(|o| o.meta.id.to_string())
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
    use crate::test_log::{Events, field};
    use hopmail_core::seal::{Recipients, SealedRecipient, generate, seal_all};
    use hopmail_core::secret::ExposeSecret as _;
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

    /// An SMTP server that offers `extensions`, takes each message and answers its end with `last`.
    /// Also returns every line it was sent.
    async fn downstream(
        extensions: &'static [&'static str],
        last: &'static str,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&lines);
        let hello = format!("250-{}\r\n250 ok\r\n", extensions.join("\r\n250-"));
        tokio::spawn(async move {
            // The drain opens a connection for each delivery, one after the other.
            loop {
                let (s, _) = l.accept().await.unwrap();
                converse(s, &hello, last, &seen).await;
            }
        });
        (addr, lines)
    }

    async fn converse(
        s: tokio::net::TcpStream,
        hello: &str,
        last: &str,
        seen: &Mutex<Vec<String>>,
    ) {
        let (r, mut w) = s.into_split();
        let mut r = BufReader::new(r);
        w.write_all(b"220 mail.internal\r\n").await.unwrap();
        let (mut line, mut in_data) = (String::new(), false);
        while r.read_line(&mut line).await.unwrap() > 0 {
            seen.lock().unwrap().push(line.trim_end().to_owned());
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
                (false, l) if l.starts_with("EHLO") => hello,
                (false, _) => "250 ok\r\n",
            };
            w.write_all(answer.as_bytes()).await.unwrap();
            line.clear();
        }
    }

    /// What is delivered, and to what server.
    #[derive(Clone, Copy)]
    struct Case {
        mail_from: &'static str,
        original: &'static str,
        smtputf8: bool,
        junk: bool,
        /// The alias's state.
        state: &'static str,
        message: &'static str,
        authentication_results: &'static str,
        extensions: &'static [&'static str],
        /// The server's answer to the message.
        last: &'static str,
        fallback: Option<&'static str>,
    }

    const PLAIN: Case = Case {
        mail_from: "a@shop.test",
        original: "shop@example.org",
        smtputf8: false,
        junk: false,
        state: "enabled",
        message: "Subject: t\r\n\r\nhello\r\n",
        authentication_results: "",
        extensions: &[],
        last: "250 2.0.0 Saved\r\n",
        fallback: None,
    };

    /// How [`deliver`] went.
    struct Ran {
        handled: Handled,
        events: Events,
        hash: HashKey,
        /// Every line the server was sent.
        lines: Vec<String>,
    }

    impl Ran {
        /// The `MAIL` commands.
        fn mail(&self) -> Vec<&str> {
            let lines = self.lines.iter().map(String::as_str);
            lines.filter(|l| l.starts_with("MAIL FROM:")).collect()
        }
    }

    /// Delivers one message for `shop@example.org` (target `me@mail.internal`) to a downstream
    /// that answers its end with `last`, recording what gets logged.
    async fn deliver_once(last: &'static str) -> (Handled, Events, HashKey) {
        let r = deliver(Case { last, ..PLAIN }).await;
        (r.handled, r.events, r.hash)
    }

    async fn deliver(case: Case) -> Ran {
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
            mail_from: case.mail_from.into(),
            recipients: vec![SealedRecipient {
                original: case.original.into(),
                target: "me@mail.internal".into(),
                sealed_target: None,
                state: case.state.into(),
                note: None,
            }],
            authentication_results: case.authentication_results.into(),
            handoff: None,
            smtputf8: case.smtputf8,
            junk: case.junk,
        };
        let sealed = seal_all(&to, case.message.as_bytes(), &meta).unwrap();
        let (addr, lines) = downstream(case.extensions, case.last).await;
        let deliver = hopmail_core::config::Deliver {
            lmtp: None,
            smtp: Some(addr),
            tls: false,
            starttls: hopmail_core::config::StartTls::Off,
            ca: None,
            cert: None,
            key: None,
            timeout: hopmail_core::units::Span(std::time::Duration::from_secs(5)),
            helo: "drain.test".into(),
            fallback: case.fallback.map(Into::into),
            add_headers: std::collections::BTreeMap::new(),
        };
        let mut registry = prometheus_client::registry::Registry::default();
        let metrics = DrainMetrics::new(&mut registry);
        let hash = HashKey::generate();
        let proc = Processor::new(
            opener,
            Downstream::new(&deliver).unwrap(),
            JUNK.into(),
            Vec::new(),
            deliver.fallback.clone(),
            metrics,
            hash.clone(),
        );
        let custody = Custody::open(dir.path()).unwrap();

        let events = Events::default();
        let _guard = tracing::subscriber::set_default(events.clone());
        let id = meta.id.to_string();
        let handled = proc
            .handle(
                &custody,
                &id,
                &sealed,
                &Patience {
                    last_attempt: 0,
                    alone_ms: &BTreeMap::new(),
                    max_ms: None,
                    out: false,
                },
            )
            .await;
        let lines = lines.lock().unwrap().clone();
        Ran {
            handled,
            events,
            hash,
            lines,
        }
    }

    const JUNK: &str = "X-Spam-Flag: YES";

    /// The relay's mark and a disabled alias both give `junk_header`, in the fallback mailbox too.
    #[tokio::test]
    async fn junk_is_marked_for_the_mail_server() {
        for (junk, state, marked) in [
            (false, "enabled", false),
            (true, "enabled", true),
            (false, "disabled", true),
            (true, "disabled", true),
        ] {
            let case = Case {
                junk,
                state,
                ..PLAIN
            };
            let ran = deliver(case).await;
            assert!(matches!(ran.handled, Handled::Delivered(_)));
            let count = ran.lines.iter().filter(|l| *l == JUNK).count();
            assert_eq!(count, usize::from(marked), "{junk} {state}");
        }
        // An address the server can't take, so the fallback mailbox gets it.
        let ran = deliver(Case {
            mail_from: "\u{fc}@shop.test",
            junk: true,
            fallback: Some("fallback@mail.internal"),
            ..PLAIN
        })
        .await;
        assert!(matches!(ran.handled, Handled::Delivered(_)));
        assert!(ran.lines.iter().any(|l| l == JUNK), "{:?}", ran.lines);
    }

    const UTF8_HEADER: &str = "Subject: \u{fc}\r\n\r\nhello\r\n";

    /// DRN.5: only what needs `SMTPUTF8` asks for it.
    #[tokio::test]
    async fn smtputf8_is_asked_for_when_an_address_or_a_marked_header_needs_it() {
        let offers = Case {
            extensions: &["8BITMIME", "SMTPUTF8"],
            ..PLAIN
        };
        let marked = Case {
            smtputf8: true,
            ..offers
        };
        for (case, asks) in [
            (offers, false),
            (marked, false),
            (
                Case {
                    message: "Subject: t\r\n\r\n\u{fc}\r\n",
                    ..marked
                },
                false,
            ),
            (
                Case {
                    message: UTF8_HEADER,
                    ..marked
                },
                true,
            ),
            // The sender never said so: it goes as it came. So does one sealed before the mark.
            (
                Case {
                    message: UTF8_HEADER,
                    ..offers
                },
                false,
            ),
            // Nor is it asked for because of what was checked.
            (
                Case {
                    authentication_results: "mx.example.org; dkim=pass header.d=b\u{fc}cher.test",
                    ..offers
                },
                false,
            ),
            (
                Case {
                    original: "sh\u{f6}p@example.org",
                    ..marked
                },
                true,
            ),
            (
                Case {
                    mail_from: "\u{fc}@shop.test",
                    ..offers
                },
                true,
            ),
        ] {
            let ran = deliver(case).await;
            assert!(matches!(ran.handled, Handled::Delivered(_)));
            let params = if asks { " SMTPUTF8" } else { "" };
            assert_eq!(
                ran.mail(),
                [format!(
                    "MAIL FROM:<{}> BODY=8BITMIME{params}",
                    case.mail_from
                )],
                "{:?}",
                case.message
            );
        }
    }

    /// DRN.5: a header that needs `SMTPUTF8` is never sent without it, except inside an attachment.
    #[tokio::test]
    async fn a_marked_header_is_refused_where_smtputf8_is_missing() {
        let case = Case {
            smtputf8: true,
            message: UTF8_HEADER,
            extensions: &["8BITMIME"],
            ..PLAIN
        };
        let ran = deliver(case).await;
        let Handled::Refused(reply) = &ran.handled else {
            panic!("{:?}", ran.handled);
        };
        assert_eq!((reply.code, reply.enhanced.as_str()), (553, "5.6.7"));
        assert!(reply.text.contains("headers"), "{}", reply.text);
        assert!(ran.mail().is_empty(), "nothing was sent");

        let ran = deliver(Case {
            fallback: Some("fallback@mail.internal"),
            ..case
        })
        .await;
        assert!(matches!(ran.handled, Handled::Delivered(_)));
        assert_eq!(ran.mail(), ["MAIL FROM:<> BODY=8BITMIME"]);
        let end = ran.lines.iter().position(String::is_empty).unwrap();
        let (cover, attached) = ran.lines.split_at(end);
        assert!(cover.iter().all(|l| l.is_ascii()), "{cover:?}");
        assert!(attached.contains(&"Subject: \u{fc}".to_owned()));
    }

    /// DRN.5: what the drain writes itself never gets a message refused, nor goes without `SMTPUTF8`
    /// unless it's ASCII.
    #[tokio::test]
    async fn an_original_address_is_written_in_ascii_where_smtputf8_is_missing() {
        for (extensions, params, written) in [
            (&[][..], "", "sh?p@example.org"),
            (&["8BITMIME"], " BODY=8BITMIME", "sh?p@example.org"),
            (
                &["8BITMIME", "SMTPUTF8"],
                " BODY=8BITMIME SMTPUTF8",
                "sh\u{f6}p@example.org",
            ),
        ] {
            let ran = deliver(Case {
                original: "sh\u{f6}p@example.org",
                smtputf8: true,
                extensions,
                ..PLAIN
            })
            .await;
            assert!(matches!(ran.handled, Handled::Delivered(_)));
            assert_eq!(ran.mail(), [format!("MAIL FROM:<a@shop.test>{params}")]);
            let named: Vec<_> = ran.lines.iter().filter(|l| l.contains(written)).collect();
            assert_eq!(named.len(), 2, "both headers name it: {:?}", ran.lines);
        }
    }

    /// DRN.5: without the sender, a message that is ASCII asks for nothing, and the address in
    /// `Authentication-Results` is ASCII too.
    #[tokio::test]
    async fn the_fallback_form_without_a_sender_is_ascii() {
        let ran = deliver(Case {
            mail_from: "\u{fc}@shop.test",
            smtputf8: true,
            authentication_results: "mx.example.org; spf=pass smtp.mailfrom=\u{fc}@shop.test",
            extensions: &["8BITMIME"],
            fallback: Some("fallback@mail.internal"),
            ..PLAIN
        })
        .await;
        assert!(matches!(ran.handled, Handled::Delivered(_)));
        assert_eq!(ran.mail(), ["MAIL FROM:<> BODY=8BITMIME"]);
        assert!(ran.lines.iter().all(|l| l.is_ascii()), "{:?}", ran.lines);
        let results = "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=?@shop.test";
        assert!(ran.lines.iter().any(|l| l == results), "{:?}", ran.lines);
        let cover = "Subject: A message your mail server refuses";
        assert!(!ran.lines.iter().any(|l| l == cover), "not attached");
    }

    fn assert_no_plaintext_address(line: &impl std::fmt::Debug) {
        let text = format!("{line:?}");
        assert!(
            !text.contains("example.org") && !text.contains("mail.internal"),
            "no plaintext address: {text}"
        );
    }

    #[tokio::test]
    async fn each_recipients_reply_is_logged_with_its_address_hashed() {
        let (handled, events, hash) = deliver_once("250 2.0.0 <me@mail.internal> Saved\r\n").await;
        assert!(matches!(handled, Handled::Delivered(_)), "{handled:?}");

        let line = events.find("downstream accepted").unwrap();
        let address = hash.address("shop@example.org");
        assert_eq!(field(&line, "rcpt"), Some(address.as_str()));
        assert_eq!(field(&line, "code"), Some("250"));
        assert_eq!(field(&line, "enhanced"), Some("2.0.0"));
        assert_no_plaintext_address(&line);
    }

    #[tokio::test]
    async fn a_refusal_is_logged_with_the_address_in_its_text_hashed() {
        let (handled, events, hash) = deliver_once(
            "550 5.1.1 <me@mail.internal>: Recipient address rejected: User unknown\r\n",
        )
        .await;
        assert!(matches!(handled, Handled::Refused(_)), "{handled:?}");

        let line = events
            .find("downstream refused; the message stays in custody (hopmail never bounces)")
            .unwrap();
        let target = hash.address("me@mail.internal");
        assert_eq!(
            field(&line, "reply"),
            Some(
                format!("550 5.1.1 <{target}>: Recipient address rejected: User unknown").as_str()
            )
        );
        assert_no_plaintext_address(&line);
    }

    #[tokio::test]
    async fn a_deferral_is_logged_with_the_address_in_its_text_hashed() {
        let (handled, events, hash) =
            deliver_once("452 4.2.2 Mailbox full for me@mail.internal.\r\n").await;
        assert!(matches!(handled, Handled::Retry { .. }), "{handled:?}");

        let line = events.find("downstream deferred; will retry").unwrap();
        let target = hash.address("me@mail.internal");
        assert_eq!(
            field(&line, "reply"),
            Some(format!("452 4.2.2 Mailbox full for {target}.").as_str())
        );
        assert_no_plaintext_address(&line);
    }

    #[test]
    fn redaction_hashes_every_address_and_keeps_the_rest() {
        let hash = HashKey::new([7; 32]);
        let reply = |text: &str| Reply {
            code: 550,
            enhanced: "5.1.1".into(),
            text: text.into(),
        };
        let (a, b) = (hash.address("a@x.test"), hash.address("b@y.test"));
        let cases = [
            ("User unknown", "User unknown".to_owned()),
            ("<a@x.test>: rejected", format!("<{a}>: rejected")),
            ("(A@X.test), \"b@y.test\";", format!("({a}), \"{b}\";")),
            ("to a@x.test.", format!("to {a}.")),
            ("  spaced   out  ", "  spaced   out  ".to_owned()),
            ("", String::new()),
        ];
        for (text, want) in cases {
            assert_eq!(redacted(&reply(text), &hash), format!("550 5.1.1 {want}"));
        }
    }
}
