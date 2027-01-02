//! Mail that keeps flowing, whatever happens to the machines. Like any mail server, each sender tries a
//! message again until it hears `250`.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use super::ledger::{Answer, Ledger};
use super::message::message;
use super::random::Random;
use super::wire::{Smtp, Ways};

/// Connections at once.
const SENDERS: u64 = 3;
/// How long a sender waits after a message that wasn't accepted.
const AGAIN: Duration = Duration::from_millis(700);

struct Shared {
    seed: u64,
    ways: Ways,
    ledger: Ledger,
    next: AtomicU64,
    /// Whether new messages are made. Those that are on their way are tried again either way.
    flowing: AtomicBool,
    over: AtomicBool,
    /// Messages that weren't accepted yet, and how many a sender has in hand.
    waiting: Mutex<(VecDeque<u64>, usize)>,
    /// Why nothing can be written down any more. Nothing is sent from then on.
    broken: Mutex<Option<String>>,
}

fn locked<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The senders.
pub struct Load {
    shared: Arc<Shared>,
    senders: Vec<JoinHandle<()>>,
}

impl Load {
    /// Senders that wait for [`Load::flow`].
    pub fn new(seed: u64, ways: Ways, ledger: Ledger) -> Self {
        let shared = Arc::new(Shared {
            seed,
            ways,
            ledger,
            next: AtomicU64::new(1),
            flowing: AtomicBool::new(false),
            over: AtomicBool::new(false),
            waiting: Mutex::default(),
            broken: Mutex::default(),
        });
        let sender = |which| {
            let shared = shared.clone();
            std::thread::spawn(move || shared.send_all(Random::new(seed, which + 100)))
        };
        let senders = (0..SENDERS).map(sender).collect();
        Self { shared, senders }
    }

    /// Makes new messages, or stops making them.
    pub fn flow(&self, flowing: bool) {
        self.shared.flowing.store(flowing, Ordering::SeqCst);
    }

    /// How many messages still have to be accepted. An error if the ledger can't be written.
    pub fn unfinished(&self) -> Result<usize, String> {
        if let Some(why) = &*locked(&self.shared.broken) {
            return Err(format!("the ledger: {why}"));
        }
        let waiting = locked(&self.shared.waiting);
        Ok(waiting.0.len() + waiting.1)
    }

    /// What was sent.
    pub fn ledger(&self) -> &Ledger {
        &self.shared.ledger
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        self.shared.over.store(true, Ordering::SeqCst);
        for sender in self.senders.drain(..) {
            let _ = sender.join();
        }
    }
}

impl Shared {
    fn take(&self) -> Option<u64> {
        let mut waiting = locked(&self.waiting);
        let again = waiting.0.pop_front();
        let next = || {
            let flowing = self.flowing.load(Ordering::SeqCst);
            flowing.then(|| self.next.fetch_add(1, Ordering::SeqCst))
        };
        let n = again.or_else(next)?;
        waiting.1 += 1;
        Some(n)
    }

    fn send_all(&self, mut random: Random) {
        let mut connection = None;
        while !self.over.load(Ordering::SeqCst) && locked(&self.broken).is_none() {
            let Some(n) = self.take() else {
                connection = None;
                std::thread::sleep(Duration::from_millis(50));
                continue;
            };
            let sent = self.send(n, &mut connection);
            let done = matches!(sent, Ok(Answer::Accepted | Answer::Refused(_)));
            let mut waiting = locked(&self.waiting);
            waiting.1 -= 1;
            if !done {
                waiting.0.push_back(n);
            }
            drop(waiting);
            if let Err(e) = sent {
                *locked(&self.broken) = Some(e.to_string());
            }
            let pause = Duration::from_millis(random.within(100, 500));
            std::thread::sleep(if done { pause } else { AGAIN });
        }
    }

    fn send(&self, n: u64, connection: &mut Option<Smtp>) -> std::io::Result<Answer> {
        self.ledger.intend(n)?;
        let smtp = match connection.take() {
            Some(smtp) => Ok(smtp),
            None => Smtp::connect(&self.ways),
        };
        let answer = match smtp {
            Err(e) => Answer::NotSent(e.to_string()),
            Ok(mut smtp) => {
                let (answer, good) = smtp.send(&message(self.seed, n));
                *connection = good.then_some(smtp);
                answer
            }
        };
        self.ledger.answer(n, &answer)?;
        Ok(answer)
    }
}
