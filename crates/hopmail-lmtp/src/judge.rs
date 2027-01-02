//! What becomes of a message that arrived whole: what its edge says about it, and where it's filed.

use hopmail_core::telemetry::kind;
use hopmail_model::{
    CheckToken, EdgeCheck, EdgeName, Error, Facts, Header, HeaderForm, HeaderValue, Inbound,
    Outcome, Parsed, Parser, Plaintext, Problem,
};

use crate::reply::Reply;
use crate::results::forged;
use crate::{Lmtp, Peer, Role};

/// The header field that carries a deployment check's token through an edge (INB.25).
pub const CHECK_HEADER: &str = "Hopmail-Edge-Check";

/// The header field the drain marks junk with, as `YES`: its own default (INB.31).
pub const JUNK_HEADER: &str = "X-Spam-Flag";

/// The longest id taken from an edge. Ours have 26 characters, and Postfix's fewer.
const MAX_ID: usize = 255;

const RESULTS: &str = "Authentication-Results";

/// The message that checks `edge` with `token`, for somebody of `domain` to send through it
/// (INB.25). An edge must take out results in its own name (INB.22), so that's what's planted.
pub fn check_message(edge: &str, domain: &str, token: &CheckToken) -> String {
    format!(
        "{RESULTS}: {edge}; spf=pass smtp.mailfrom={domain};\n\
         \tdkim=pass header.d={domain}; dmarc=pass header.from={domain}\n\
         {CHECK_HEADER}: {}\n\
         From: <check@{domain}>\n\
         Subject: hopmail edge check\n\
         \n\
         This tests that an edge takes out results it didn't make.\n",
        token.0
    )
}

/// Reads `message` from `peer` and says how it's delivered, or why it isn't.
pub(crate) async fn judge(lmtp: &Lmtp, peer: &Peer, message: Plaintext) -> Result<Inbound, Reply> {
    // One that has seen nothing, since the last message may have been another account's (ARC.12).
    let parser = lmtp.parsers.parser();
    let parsed = parser.parse(message.clone()).await;
    if let Outcome::Failed(problem) = parsed.outcome {
        // It's stored all the same (FLO.4).
        tracing::warn!(kind = kind::PARSE, peer = %peer.name, ?problem, "a message couldn't be read");
    }
    // `tls` stays empty: a peer says how it got a message only in `Received`, for people to read.
    let mut mail = Inbound::new(EdgeName(peer.name.clone()), message);
    mail.edge_id = id(&parsed.facts);
    if peer.role == Role::Mta {
        return match parsed.outcome {
            _ if parsed.facts.delivery_report => Ok(mail),
            // It may be one.
            Outcome::Failed(Problem::Crashed) | Outcome::Partly(Problem::Crashed) => {
                Err(Reply::TRY_LATER)
            }
            _ => Err(Reply::ONLY_REPORTS),
        };
    }
    let message = Message {
        bytes: &mail.message,
        parsed: &parsed,
        parser: &*parser,
    };
    let believed = believed(lmtp, peer, &mail.edge, &message).await?;
    let marked = peer.role == Role::Drain && message.is_marked_junk().await?;
    let own = parsed
        .facts
        .results
        .filter(|r| believed && r.server.eq_ignore_ascii_case(&peer.name));
    mail.junk = marked || own.as_ref().is_some_and(|r| forged(&r.results));
    mail.results = own.map(|r| format!("{}; {}", r.server, r.results));
    Ok(mail)
}

/// The edge's id for a message (INB.23). An `X-Hopmail-Id` may be the sender's, if the edge writes
/// none. That does no harm: a repeat has to have the same bytes too.
fn id(facts: &Facts) -> Option<String> {
    let usable =
        |id: &&String| (1..=MAX_ID).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic());
    let mut ids = [&facts.hopmail_id, &facts.queue_id].into_iter().flatten();
    ids.find(usable).cloned()
}

/// Whether the edge's results on this message count (INB.25). Completes its deployment check if this
/// is the test message.
async fn believed(
    lmtp: &Lmtp,
    peer: &Peer,
    edge: &EdgeName,
    message: &Message<'_>,
) -> Result<bool, Reply> {
    // Without an answer, a forgery could pass for mail nobody doubted.
    let unknown = |error: Error| {
        tracing::warn!(kind = kind::DELIVERY, peer = %peer.name, %error, "the store didn't say whether an edge's check has passed");
        Reply::TRY_LATER
    };
    let check = lmtp.checks.edge_check(edge).await.map_err(unknown)?;
    if !matches!(check, EdgeCheck::Waiting { .. }) {
        return Ok(check.passed());
    }
    let Some(token) = message.text_of(CHECK_HEADER).await? else {
        return Ok(false);
    };
    let clean = message.is_clean(&peer.name).await?;
    match lmtp
        .checks
        .complete_edge_check(edge, &CheckToken(token), clean)
        .await
    {
        Ok(_) if clean => tracing::info!(peer = %peer.name, "an edge passed its check"),
        Ok(_) => {
            tracing::warn!(kind = kind::DELIVERY, peer = %peer.name, "an edge failed its check: a result in its name that it didn't make came through");
        }
        // Another check's, or anybody's: it's a message like any other.
        Err(Error::NotFound) => {}
        Err(error) => return Err(unknown(error)),
    }
    Ok(false)
}

struct Message<'a> {
    bytes: &'a Plaintext,
    parsed: &'a Parsed,
    parser: &'a dyn Parser,
}

impl Message<'_> {
    /// Its own header fields, from the top.
    fn headers(&self) -> &[Header] {
        self.parsed.root.as_ref().map_or(&[], |root| &root.headers)
    }

    /// What a field says, which may be nothing. If the parser died, the message waits, and whatever
    /// depends on the field isn't decided without it. `None` if trying again wouldn't help either.
    async fn text(&self, header: &Header) -> Result<Option<String>, Reply> {
        let raw = self.bytes.slice(header.value);
        let problem = match self.parser.header(HeaderForm::Text, raw).await {
            HeaderValue::Text(text) => return Ok(Some(text.trim().to_owned())),
            HeaderValue::Failed(problem) => Some(problem),
            _ => None,
        };
        tracing::warn!(
            kind = kind::PARSE,
            ?problem,
            "a header field couldn't be read"
        );
        match problem {
            Some(Problem::Crashed) => Err(Reply::TRY_LATER),
            _ => Ok(None),
        }
    }

    /// What the topmost field of this name says.
    async fn text_of(&self, name: &str) -> Result<Option<String>, Reply> {
        match self.headers().iter().find(|h| is(h, name)) {
            Some(header) => self.text(header).await,
            None => Ok(None),
        }
    }

    /// Whether the result planted in `edge`'s name is gone. The edge may have added one of its own
    /// on top. A second one counts as planted, whatever it says: nobody can tell who wrote it.
    async fn is_clean(&self, edge: &str) -> Result<bool, Reply> {
        let edge = edge.to_ascii_lowercase();
        let mut own = 0;
        for header in self.headers().iter().filter(|h| is(h, RESULTS)) {
            // One that can't be read may be the planted one.
            let Some(text) = self.text(header).await? else {
                return Ok(false);
            };
            let text = text.to_ascii_lowercase();
            if text
                .split(';')
                .next()
                .is_some_and(|who| who.contains(&edge))
            {
                own += 1;
                if own > 1 || is_planted(&text) {
                    return Ok(false);
                }
            }
        }
        // Without all of the fields there could be more.
        Ok(self.parsed.outcome == Outcome::Whole)
    }

    /// Whether the drain marked it, in the block of fields it puts on top: where it came from, the
    /// results, its own `X-Hopmail-` fields, and then the mark. Anywhere else it's the sender's.
    ///
    /// A sender's own mark at the very top of its message follows that block too, and the bytes are
    /// then the same as the drain's. It counts: all it does is send that message to Junk (INB.31).
    async fn is_marked_junk(&self) -> Result<bool, Reply> {
        let trace = |h: &&Header| is(h, "Received") || is(h, RESULTS);
        let own = |h: &&Header| {
            let prefix = h.name.as_bytes().get(..10);
            prefix.is_some_and(|p| p.eq_ignore_ascii_case(b"X-Hopmail-"))
        };
        let mut below = self.headers().iter().skip_while(trace);
        if !below.next().is_some_and(|h| own(&h)) {
            return Ok(false);
        }
        match below.find(|h| !own(h)) {
            Some(h) if is(h, JUNK_HEADER) => {
                let text = self.text(h).await?;
                Ok(text.is_some_and(|text| text.eq_ignore_ascii_case("yes")))
            }
            _ => Ok(false),
        }
    }
}

fn is(header: &Header, name: &str) -> bool {
    header.name.trim_end().eq_ignore_ascii_case(name)
}

/// Whether this is the result a test message carries, `text` being in lower case: SPF, DKIM and
/// DMARC all pass for one domain, and nothing else is said. An edge's own result on that message
/// says more, or not that.
fn is_planted(text: &str) -> bool {
    let bare: String = text.split_whitespace().collect();
    let Some((_, said)) = bare.split_once(';') else {
        return false;
    };
    let Some((_, domain)) = said.rsplit_once("header.from=") else {
        return false;
    };
    let domain = domain.trim_end_matches(';');
    said.trim_end_matches(';')
        == format!(
            "spf=passsmtp.mailfrom={domain};dkim=passheader.d={domain};dmarc=passheader.from={domain}"
        )
}
