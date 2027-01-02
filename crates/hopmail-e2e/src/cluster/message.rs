//! The mail that's sent. A seed and a number always make the same message, so nothing else has to be
//! kept to know what was sent.

use std::fmt::Write as _;

use super::random::Random;

/// The field that says which message it is.
const MARK: &str = "X-Cluster-Message: ";

/// Where mail is sent, and whose mailboxes it then has to be in. `install.sh` makes them.
const ALIASES: [(&str, &[&str]); 3] = [
    ("shop@example.org", &["ada@example.org"]),
    ("club@example.org", &["bob@example.org"]),
    ("both@example.org", &["ada@example.org", "bob@example.org"]),
];

/// A message to send.
#[derive(Clone, Debug)]
pub struct Message {
    /// The one recipient in the envelope.
    pub to: &'static str,
    /// The mailboxes it's for.
    pub mailboxes: &'static [&'static str],
    /// All of it, each line with its end.
    pub bytes: Vec<u8>,
}

/// Message `number` of the run with this seed.
pub fn message(seed: u64, number: u64) -> Message {
    let mut random = Random::new(seed, number.wrapping_add(1 << 32));
    let (to, mailboxes) = random.pick(&ALIASES).unwrap_or(ALIASES[0]);
    let mut text = String::new();
    // Writing to a String can't fail.
    let _ = write!(
        text,
        "From: Ann <ann@shop.example>\r\nTo: {to}\r\nSubject: Parcel {number}\r\n\
         Date: Fri, 1 Jan 2027 12:00:00 +0000\r\nMessage-ID: <{number}.{seed}@shop.example>\r\n\
         {MARK}{seed}-{number}\r\nMIME-Version: 1.0\r\n\
         Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
    );
    // Mostly small. One in 50 has more than fits into anyone's buffers.
    let lines = match random.within(1, 50) {
        1 => random.within(1000, 4000),
        2..=10 => random.within(50, 200),
        _ => random.within(0, 30),
    };
    for _ in 0..lines {
        // What a line that's changed on the way would be: dots at its start, spaces at its end, beyond
        // ASCII, empty.
        match random.within(1, 12) {
            1 => text.push('.'),
            2 => text.push_str("..two dots, and spaces  \t "),
            3 => text.push_str("Größe: 5 €, 世界"),
            4 => {}
            _ => {
                let _ = write!(text, "{:016x}", random.number());
                for _ in 0..random.within(0, 3) {
                    let _ = write!(text, " {:016x}", random.number());
                }
            }
        }
        text.push_str("\r\n");
    }
    Message {
        to,
        mailboxes,
        bytes: text.into_bytes(),
    }
}

/// Which message of this run a stored one says it is.
pub fn number(seed: u64, stored: &[u8]) -> Option<u64> {
    let header = &stored[..find(stored, b"\r\n\r\n")?];
    let value = find(header, format!("\r\n{MARK}{seed}-").as_bytes())?;
    let value = &header[value + 2 + MARK.len()..];
    let line = &value[..find(value, b"\r\n").unwrap_or(value.len())];
    let (_, number) = std::str::from_utf8(line).ok()?.split_once('-')?;
    number.parse().ok()
}

/// Where `what` first is.
pub fn find(all: &[u8], what: &[u8]) -> Option<usize> {
    all.windows(what.len()).position(|w| w == what)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_the_same_each_time_and_says_which_it_is() {
        for n in 0..500 {
            let one = message(3, n);
            assert_eq!(one.bytes, message(3, n).bytes);
            assert_eq!(number(3, &one.bytes), Some(n));
            assert_eq!(number(4, &one.bytes), None, "another run's");
            assert!(one.bytes.ends_with(b"\r\n"));
        }
        assert_ne!(message(3, 1).bytes, message(4, 1).bytes);
    }

    #[test]
    fn only_the_header_says_which_message_it_is() {
        let quoted = b"Subject: x\r\n\r\nhi\r\nX-Cluster-Message: 3-7\r\n\r\n";
        assert_eq!(number(3, quoted), None);
    }
}
