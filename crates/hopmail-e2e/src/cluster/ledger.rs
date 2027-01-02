//! What was sent, and what the relay said to it: written down outside the machines, and synced, before
//! the message goes and before the next one does.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use serde::Serialize;

/// How one attempt to send a message went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    /// `250`. From here on the message is hopmail's to lose.
    Accepted,
    /// `4xx` to all of it, after the final dot. It may be there all the same.
    Later(String),
    /// `5xx`, somewhere.
    Refused(String),
    /// Not all of it was sent: there was no connection, or it ended, or a `4xx` came first.
    NotSent(String),
    /// All of it was sent, and then nothing was heard. It may be there or not.
    Unknown(String),
}

/// What's known of one message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sent {
    /// The relay said `250`, once: after that it isn't sent again.
    pub accepted: bool,
    /// Attempts that sent all of it and heard no `250`, so it may be there all the same.
    pub unheard: u32,
    /// The `5xx` it got, if it did.
    pub refused: Option<String>,
    /// All attempts.
    pub attempts: u32,
}

impl Sent {
    /// Takes an answer into account.
    pub fn add(&mut self, answer: &Answer) {
        self.attempts += 1;
        match answer {
            Answer::Accepted => self.accepted = true,
            Answer::Unknown(_) | Answer::Later(_) => self.unheard += 1,
            Answer::Refused(how) => self.refused = Some(how.clone()),
            Answer::NotSent(_) => {}
        }
    }
}

/// All of it. Several senders write to one.
pub struct Ledger {
    file: Mutex<File>,
    sent: Mutex<BTreeMap<u64, Sent>>,
}

#[derive(Serialize)]
struct Line<'a> {
    message: u64,
    at_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    answer: Option<&'a Answer>,
}

fn locked<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Ledger {
    /// A new one in this file.
    pub fn create(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .open(path)?;
        Ok(Self {
            file: Mutex::new(file),
            sent: Mutex::default(),
        })
    }

    fn write(&self, message: u64, answer: Option<&Answer>) -> io::Result<()> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let at_ms = now.unwrap_or_default().as_millis();
        let mut line = serde_json::to_vec(&Line {
            message,
            at_ms,
            answer,
        })?;
        line.push(b'\n');
        let mut file = locked(&self.file);
        file.write_all(&line)?;
        file.sync_data()
    }

    /// The message is about to be sent.
    pub fn intend(&self, message: u64) -> io::Result<()> {
        self.write(message, None)?;
        locked(&self.sent).entry(message).or_default();
        Ok(())
    }

    /// This is what became of it.
    pub fn answer(&self, message: u64, answer: &Answer) -> io::Result<()> {
        self.write(message, Some(answer))?;
        locked(&self.sent).entry(message).or_default().add(answer);
        Ok(())
    }

    /// Everything up to now.
    pub fn sent(&self) -> BTreeMap<u64, Sent> {
        locked(&self.sent).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_attempt_that_sent_all_of_it_may_have_left_a_copy() {
        let why = String::new;
        for (answer, unheard) in [
            (Answer::Accepted, 0),
            (Answer::Later(why()), 1),
            (Answer::Unknown(why()), 1),
            (Answer::NotSent(why()), 0),
            (Answer::Refused(why()), 0),
        ] {
            let mut sent = Sent::default();
            sent.add(&answer);
            assert_eq!((sent.unheard, sent.attempts), (unheard, 1), "{answer:?}");
        }
    }

    #[test]
    fn each_line_is_there_before_the_call_returns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger");
        let ledger = Ledger::create(&path).unwrap();
        ledger.intend(4).unwrap();
        let lines = || std::fs::read_to_string(&path).unwrap();
        assert!(lines().starts_with("{\"message\":4,"), "{}", lines());
        let no_answer = Answer::Unknown("gone".into());
        ledger.answer(4, &no_answer).unwrap();
        ledger.intend(4).unwrap();
        ledger.answer(4, &Answer::Accepted).unwrap();
        assert_eq!(lines().lines().count(), 4);
        assert!(lines().ends_with("\"answer\":\"accepted\"}\n"));
        let sent = &ledger.sent()[&4];
        assert!(sent.accepted);
        assert_eq!((sent.unheard, sent.attempts), (1, 2));
        assert!(Ledger::create(&path).is_err(), "never over another");
    }
}
