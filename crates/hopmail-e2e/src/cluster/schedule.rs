//! What's broken, and in which order.

use std::fmt;
use std::str::FromStr;

use super::random::Random;

/// A machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    /// The relay's, a cluster of its own.
    Relay,
    /// The drain's, in the private cluster.
    Drain,
    /// The server's, which also runs the private cluster.
    Server,
}

impl Machine {
    /// All three.
    pub const ALL: [Self; 3] = [Self::Relay, Self::Drain, Self::Server];

    /// What it's called, as are its chart and its program.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Relay => "relay",
            Self::Drain => "drain",
            Self::Server => "server",
        }
    }
}

/// One thing that goes wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// A program's first process is killed. The server's is its supervisor.
    Process(Machine),
    /// One of the server's other processes is killed, by its role.
    Role(&'static str),
    /// A pod is deleted.
    Pod(Machine),
    /// A machine loses its power, and gets it back.
    Power(Machine),
    /// Nothing passes between relay and drain for seconds.
    Cut,
    /// The same for minutes.
    LongCut,
    /// The server's disk is filled by something else, which is then deleted.
    DiskFull,
    /// A chart is upgraded to the same code under another version.
    Upgrade(Machine),
}

impl Fault {
    /// Every one.
    pub const ALL: [Self; 20] = [
        Self::Process(Machine::Relay),
        Self::Process(Machine::Drain),
        Self::Process(Machine::Server),
        Self::Role("store"),
        Self::Role("parse"),
        Self::Role("lmtp"),
        Self::Role("imap"),
        Self::Role("jmap"),
        Self::Pod(Machine::Relay),
        Self::Pod(Machine::Drain),
        Self::Pod(Machine::Server),
        Self::Power(Machine::Relay),
        Self::Power(Machine::Drain),
        Self::Power(Machine::Server),
        Self::Cut,
        Self::LongCut,
        Self::DiskFull,
        Self::Upgrade(Machine::Relay),
        Self::Upgrade(Machine::Drain),
        Self::Upgrade(Machine::Server),
    ];
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process(machine) => write!(f, "kill-{}", machine.name()),
            Self::Role(role) => write!(f, "kill-server-{role}"),
            Self::Pod(machine) => write!(f, "pod-{}", machine.name()),
            Self::Power(machine) => write!(f, "power-{}", machine.name()),
            Self::Cut => f.write_str("link-seconds"),
            Self::LongCut => f.write_str("link-minutes"),
            Self::DiskFull => f.write_str("disk-full"),
            Self::Upgrade(machine) => write!(f, "upgrade-{}", machine.name()),
        }
    }
}

impl FromStr for Fault {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        let all = Self::ALL.iter().copied();
        let mut named = all.filter(|fault| fault.to_string() == name);
        named.next().ok_or_else(|| {
            let all: Vec<_> = Self::ALL.iter().map(Self::to_string).collect();
            format!("there's no fault `{name}`, only {}", all.join(", "))
        })
    }
}

/// One fault per round: each of `faults` once, in some order, and then any of them, up to `rounds`.
/// With fewer rounds than faults, some never come.
pub fn schedule(seed: u64, rounds: usize, faults: &[Fault]) -> Vec<Fault> {
    let mut random = Random::new(seed, 1);
    let mut all = faults.to_vec();
    random.shuffle(&mut all);
    all.truncate(rounds);
    while let (true, Some(fault)) = (all.len() < rounds, random.pick(faults)) {
        all.push(fault);
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_fault_comes_once_before_any_comes_again() {
        for seed in 0..200 {
            let rounds = schedule(seed, 30, &Fault::ALL);
            assert_eq!(rounds.len(), 30);
            for fault in Fault::ALL {
                let times = rounds[..20].iter().filter(|f| **f == fault).count();
                assert_eq!(times, 1, "{fault} with seed {seed}");
            }
        }
    }

    #[test]
    fn a_seed_repeats_the_order_and_another_gives_another() {
        let one = schedule(7, 40, &Fault::ALL);
        assert_eq!(one, schedule(7, 40, &Fault::ALL));
        assert_ne!(one, schedule(8, 40, &Fault::ALL));
        // More rounds only add to the end, so a failure in round 5 is there with 5 rounds too.
        assert_eq!(one[..5], schedule(7, 5, &Fault::ALL));
    }

    #[test]
    fn only_the_faults_asked_for_come() {
        let power = Fault::Power(Machine::Server);
        assert_eq!(schedule(1, 3, &[power]), [power; 3]);
        assert_eq!(schedule(1, 3, &[]), []);
    }

    #[test]
    fn every_fault_is_found_by_its_name() {
        for fault in Fault::ALL {
            assert_eq!(fault.to_string().parse(), Ok(fault));
        }
        assert!("power".parse::<Fault>().is_err());
    }
}
