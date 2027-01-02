//! Whether what's stored is what was sent.

use std::collections::BTreeMap;

use super::ledger::Sent;
use super::message::{find, message, number};

/// The mail in each mailbox, whole.
pub type Stored = BTreeMap<String, Vec<Vec<u8>>>;

/// What was found. Anything in `wrong` fails the run.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Verdict {
    /// What may not be.
    pub wrong: Vec<String>,
    /// Copies that came on top of a first one because the sender had heard no `250` and sent the
    /// message again.
    pub own_repeats: usize,
    /// Messages there that the sender never heard a `250` for. Nothing is wrong with that.
    pub unheard: usize,
}

/// Compares what's stored with what was sent in the run with this seed:
///
/// - Each message that got `250` is in each of its mailboxes, and every copy has the sent bytes at its
///   end, with nothing but whole header fields above.
/// - Two copies with the same `X-Hopmail-Id` are one delivery that was stored twice, which FLO.3 rules
///   out. So there's no good explanation for them.
/// - Copies with different ids were different messages to the relay. There may be as many as there were
///   attempts to send all of it, unless one was refused for good.
pub fn check(seed: u64, sent: &BTreeMap<u64, Sent>, stored: &Stored) -> Verdict {
    let mut verdict = Verdict::default();
    let mut copies: BTreeMap<(u64, &str), Vec<&[u8]>> = BTreeMap::new();
    for (mailbox, all) in stored {
        for one in all {
            match number(seed, one) {
                Some(n) if sent.contains_key(&n) => {
                    copies.entry((n, mailbox)).or_default().push(one);
                }
                // The deployment check's message (INB.25).
                None if subject_is(one, "hopmail edge check") => {}
                _ => verdict.wrong.push(format!(
                    "{mailbox} has a message that wasn't sent: {}",
                    start(one)
                )),
            }
        }
    }
    for (&n, sent) in sent {
        let message = message(seed, n);
        if let Some(how) = &sent.refused {
            verdict
                .wrong
                .push(format!("message {n} was refused: {how}"));
        }
        for mailbox in message.mailboxes {
            let copies = copies.remove(&(n, *mailbox)).unwrap_or_default();
            if copies.is_empty() && sent.accepted {
                let text = format!("message {n} got 250 and isn't in {mailbox}");
                verdict.wrong.push(text);
            }
            if !copies.is_empty() && !sent.accepted {
                verdict.unheard += 1;
            }
            let mut ids = BTreeMap::<String, usize>::new();
            for copy in &copies {
                let above = copy.strip_suffix(&message.bytes[..]);
                match above.map(fields) {
                    None => verdict.wrong.push(format!(
                        "message {n} in {mailbox} doesn't end with what was sent"
                    )),
                    Some(None) => verdict.wrong.push(format!(
                        "message {n} in {mailbox} has something above it that's no header field"
                    )),
                    Some(Some(fields)) => {
                        let id = fields.iter().find_map(|f| value(f, "X-Hopmail-Id"));
                        match id {
                            Some(id) => *ids.entry(id).or_default() += 1,
                            None => verdict.wrong.push(format!(
                                "message {n} in {mailbox} has no X-Hopmail-Id above it"
                            )),
                        }
                    }
                }
            }
            for (id, times) in ids.iter().filter(|(_, times)| **times > 1) {
                verdict.wrong.push(format!(
                    "message {n} is {times} times in {mailbox} with the same X-Hopmail-Id {id}"
                ));
            }
            let may = sent.unheard as usize + usize::from(sent.accepted);
            if ids.len() > may {
                verdict.wrong.push(format!(
                    "message {n} is in {mailbox} under {} ids, and was sent {may} times",
                    ids.len()
                ));
            }
            verdict.own_repeats += ids.len().saturating_sub(1);
        }
    }
    for ((n, mailbox), _) in copies {
        let text = format!("message {n} is in {mailbox}, which it wasn't for");
        verdict.wrong.push(text);
    }
    verdict
}

/// The header fields that these bytes are, each with its continuations. `None` if they're anything else.
fn fields(above: &[u8]) -> Option<Vec<String>> {
    let text = std::str::from_utf8(above).ok()?;
    let mut all: Vec<String> = Vec::new();
    for line in text.split_inclusive("\r\n") {
        let line = line.strip_suffix("\r\n")?;
        if line.starts_with([' ', '\t']) {
            all.last_mut()?.push_str(line);
            continue;
        }
        let (name, _) = line.split_once(':')?;
        let printable = |b: u8| (33..=126).contains(&b);
        if name.is_empty() || !name.bytes().all(printable) {
            return None;
        }
        all.push(line.to_owned());
    }
    Some(all)
}

fn value(field: &str, name: &str) -> Option<String> {
    let (is, value) = field.split_once(':')?;
    is.eq_ignore_ascii_case(name)
        .then(|| value.trim().to_owned())
}

fn subject_is(stored: &[u8], subject: &str) -> bool {
    let header = &stored[..find(stored, b"\r\n\r\n").unwrap_or(stored.len())];
    find(header, format!("\nSubject: {subject}").as_bytes()).is_some()
}

fn start(stored: &[u8]) -> String {
    let start = &stored[..stored.len().min(300)];
    format!("{:?}", String::from_utf8_lossy(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: u64 = 5;
    const ADA: &str = "ada@example.org";
    const BOB: &str = "bob@example.org";

    fn accepted() -> Sent {
        Sent {
            accepted: true,
            attempts: 1,
            ..Sent::default()
        }
    }

    /// As the drain hands it over, with this id.
    fn delivered(n: u64, id: &str) -> Vec<u8> {
        let top = format!("Received: from a\r\n\tby b\r\nX-Hopmail-Id: {id}\r\n");
        [top.as_bytes(), &message(SEED, n).bytes].concat()
    }

    /// The first 30 messages, all accepted, and each where it belongs.
    fn all_well() -> (BTreeMap<u64, Sent>, Stored) {
        let mut stored = Stored::from([(ADA.to_owned(), vec![]), (BOB.to_owned(), vec![])]);
        let mut sent = BTreeMap::new();
        for n in 0..30 {
            sent.insert(n, accepted());
            for mailbox in message(SEED, n).mailboxes {
                let copy = delivered(n, &format!("id-{n}"));
                stored.get_mut(*mailbox).unwrap().push(copy);
            }
        }
        (sent, stored)
    }

    /// The one thing that's wrong.
    fn wrong(sent: &BTreeMap<u64, Sent>, stored: &Stored) -> String {
        let verdict = check(SEED, sent, stored);
        let [one] = &verdict.wrong[..] else {
            panic!("{verdict:?}")
        };
        one.clone()
    }

    /// Any message for Ada.
    fn adas() -> u64 {
        (0..30)
            .find(|n| message(SEED, *n).mailboxes == [ADA])
            .unwrap()
    }

    fn place(stored: &mut Stored, n: u64) -> &mut Vec<u8> {
        let mut all = stored.get_mut(ADA).unwrap().iter_mut();
        all.find(|m| number(SEED, m) == Some(n)).unwrap()
    }

    #[test]
    fn nothing_is_wrong_when_all_is_there() {
        let (sent, stored) = all_well();
        assert_eq!(check(SEED, &sent, &stored), Verdict::default());
    }

    #[test]
    fn a_lost_message_is_noticed_in_either_mailbox() {
        let (sent, mut stored) = all_well();
        stored.get_mut(ADA).unwrap().remove(3);
        assert!(wrong(&sent, &stored).contains("isn't in ada@"));
        let (sent, mut stored) = all_well();
        stored.get_mut(BOB).unwrap().pop();
        assert!(wrong(&sent, &stored).contains("isn't in bob@"));
    }

    #[test]
    fn a_changed_message_is_noticed() {
        let n = adas();
        for change in [
            |m: &mut Vec<u8>| m.extend(b"\r\n"),
            |m: &mut Vec<u8>| m.truncate(m.len() - 2),
            |m: &mut Vec<u8>| {
                let at = find(m, b"Subject: Parcel").unwrap();
                m[at + 10] = b'p';
            },
        ] {
            let (sent, mut stored) = all_well();
            change(place(&mut stored, n));
            assert!(wrong(&sent, &stored).contains("doesn't end with"));
        }
    }

    #[test]
    fn only_header_fields_may_be_above() {
        let n = adas();
        let (sent, mut stored) = all_well();
        place(&mut stored, n).splice(0..0, *b"no field\r\n");
        assert!(wrong(&sent, &stored).contains("no header field"));
        let (sent, mut stored) = all_well();
        *place(&mut stored, n) = message(SEED, n).bytes;
        assert!(wrong(&sent, &stored).contains("no X-Hopmail-Id"));
    }

    #[test]
    fn a_delivery_stored_twice_is_wrong_and_a_senders_repeat_is_counted() {
        let n = adas();
        let (mut sent, mut stored) = all_well();
        let again = delivered(n, &format!("id-{n}"));
        stored.get_mut(ADA).unwrap().push(again);
        assert!(wrong(&sent, &stored).contains("same X-Hopmail-Id"));

        stored.get_mut(ADA).unwrap().pop();
        stored.get_mut(ADA).unwrap().push(delivered(n, "other"));
        assert!(wrong(&sent, &stored).contains("under 2 ids"));
        // Unless the sender had reason to send it again.
        sent.get_mut(&n).unwrap().unheard = 1;
        let verdict = check(SEED, &sent, &stored);
        assert_eq!((verdict.wrong.len(), verdict.own_repeats), (0, 1));
    }

    #[test]
    fn a_message_without_250_may_be_there_or_not() {
        let n = adas();
        let (mut sent, mut stored) = all_well();
        let it = sent.get_mut(&n).unwrap();
        (it.accepted, it.unheard) = (false, 1);
        let verdict = check(SEED, &sent, &stored);
        assert_eq!((verdict.wrong.len(), verdict.unheard), (0, 1));
        stored
            .get_mut(ADA)
            .unwrap()
            .retain(|m| number(SEED, m) != Some(n));
        assert_eq!(check(SEED, &sent, &stored), Verdict::default());
    }

    #[test]
    fn what_was_refused_or_never_sent_is_wrong() {
        let (mut sent, stored) = all_well();
        sent.get_mut(&1).unwrap().refused = Some("550 no".into());
        assert!(wrong(&sent, &stored).contains("550 no"));
        let (sent, mut stored) = all_well();
        stored.get_mut(BOB).unwrap().push(delivered(99, "x"));
        assert!(wrong(&sent, &stored).contains("wasn't sent"));
        let (sent, mut stored) = all_well();
        stored.get_mut(BOB).unwrap().push(delivered(adas(), "x"));
        assert!(wrong(&sent, &stored).contains("wasn't for"));
    }
}
