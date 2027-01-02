//! A whole install on virtual machines, broken again and again while mail flows, and the mail counted.
//! `cluster/run.sh` makes the machines; this is what happens to them.
//!
//! A power cut here is a SIGKILL of QEMU. The guest's memory is lost, and with it everything that
//! hopmail wrote without syncing it. What the guest did hand to its disk may survive although nobody
//! flushed it, where a real disk could lose that from its own cache. So a missing fsync is found, and
//! a guest's filesystem that forgets to flush the disk isn't.

pub mod check;
pub mod lab;
pub mod ledger;
pub mod load;
pub mod message;
pub mod random;
pub mod schedule;
pub mod wire;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hopmail_core::cli::out;
use serde::Deserialize;

use check::{Stored, Verdict, check};
use lab::{Lab, wait_for};
use ledger::{Ledger, Sent};
use load::Load;
use random::Random;
use schedule::{Fault, schedule};
use wire::Ways;

/// How long everything may take to be well again. Kubernetes waits up to 5 minutes before it starts
/// something again that keeps ending, and a node that was away costs more.
const RECOVERY: Duration = Duration::from_mins(15);

/// What to do.
pub struct Plan {
    /// The directory that `install.sh` filled.
    pub run: PathBuf,
    /// `hopmail-reader`.
    pub reader: PathBuf,
    /// How many faults.
    pub rounds: usize,
    /// For the order of the faults, and the mail.
    pub seed: u64,
    /// Which faults there may be.
    pub faults: Vec<Fault>,
}

/// What `install.sh` says about the machines.
#[derive(Deserialize)]
struct Installed {
    container: String,
    passwords: BTreeMap<String, String>,
}

struct Test {
    lab: Lab,
    ways: Ways,
    load: Load,
    passwords: BTreeMap<String, String>,
    seed: u64,
    run: PathBuf,
}

/// Runs the test. An error is what went wrong, after its evidence was kept.
pub fn run(plan: &Plan) -> Result<(), String> {
    let seed = plan.seed;
    out(&format!(
        "cluster: seed {seed}. It repeats the order of faults and the mail, not the timing"
    ));
    out(
        "cluster: a power cut loses what a machine hadn't written to its disk. What it wrote and \
         never flushed may survive",
    );
    let rounds = schedule(seed, plan.rounds, &plan.faults);
    let missing: Vec<_> = Fault::ALL.iter().filter(|f| !rounds.contains(f)).collect();
    if !missing.is_empty() {
        let missing: Vec<_> = missing.iter().map(ToString::to_string).collect();
        out(&format!("cluster: without {}", missing.join(", ")));
    }
    let text = std::fs::read(plan.run.join("lab.json")).map_err(|e| format!("lab.json: {e}"))?;
    let installed: Installed = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
    let ways = Ways::new(&plan.run)?;
    let ledger = Ledger::create(&plan.run.join("ledger.jsonl")).map_err(|e| e.to_string())?;
    let test = Test {
        lab: Lab::new(installed.container, &plan.run, plan.reader.clone()),
        load: Load::new(seed, ways.clone(), ledger),
        ways,
        passwords: installed.passwords,
        seed,
        run: plan.run.clone(),
    };
    let begun = Instant::now();
    let mut random = Random::new(seed, 2);
    let mut round = || -> Result<(), String> {
        test.deployment_check()?;
        let counted = test.count(0);
        let counted = counted.map_err(|e| format!("before any fault: {e}"))?;
        out(&format!("cluster:   {counted}, before any fault"));
        for (n, fault) in (1..).zip(&rounds) {
            out(&format!("cluster: round {n} of {}: {fault}", rounds.len()));
            let broken = test.round(n, *fault, &mut random);
            broken.map_err(|e| format!("round {n}, {fault}: {e}"))?;
        }
        Ok(())
    };
    if let Err(why) = round() {
        test.load.flow(false);
        test.lab.collect(&test.run);
        let run = test.run.display();
        out(&format!("cluster: FAILED with seed {seed}, {why}"));
        let sent = test.load.ledger().sent();
        out(&format!("cluster: {} until then", totals(&sent)));
        return Err(format!("the ledger, logs, keys and disks are in {run}"));
    }
    for fault in Fault::ALL {
        let times = rounds.iter().filter(|f| **f == fault).count();
        if times > 0 {
            out(&format!("cluster: {times} x {fault}"));
        }
    }
    let sent = test.load.ledger().sent();
    out(&format!(
        "cluster: passed with seed {seed}: {} rounds in {} min, {}",
        rounds.len(),
        begun.elapsed().as_secs() / 60,
        totals(&sent)
    ));
    Ok(())
}

fn totals(sent: &BTreeMap<u64, Sent>) -> String {
    let accepted = sent.values().filter(|s| s.accepted).count();
    let attempts: u32 = sent.values().map(|s| s.attempts).sum();
    format!("{accepted} messages accepted in {attempts} attempts")
}

impl Test {
    /// INB.25, with the message that `install.sh` had the server print.
    fn deployment_check(&self) -> Result<(), String> {
        let printed = std::fs::read(self.run.join("edge-check.eml")).map_err(|e| e.to_string())?;
        let limit = Duration::from_secs(120);
        wait_for("the relay to take the deployment check", limit, || {
            wire::deployment_check(&self.ways, &printed)
        })?;
        wait_for("the check to pass", limit, || self.lab.edge_checked())?;
        out("cluster: the drain passed the deployment check");
        Ok(())
    }

    fn round(&self, n: usize, fault: Fault, random: &mut Random) -> Result<(), String> {
        self.lab.sync_systems()?;
        self.load.flow(true);
        std::thread::sleep(Duration::from_secs(random.within(8, 20)));
        let begun = Instant::now();
        let seen = self.lab.strike(fault, random)?;
        out(&format!("cluster:   {seen}"));
        std::thread::sleep(Duration::from_secs(random.within(5, 15)));
        let counted = self.count(n)?;
        out(&format!(
            "cluster:   {counted}, {} s after the fault",
            begun.elapsed().as_secs()
        ));
        Ok(())
    }

    /// Stops new mail, waits until all there is has arrived, and compares.
    fn count(&self, round: usize) -> Result<String, String> {
        // Something to compare before the first fault too.
        if round == 0 {
            self.load.flow(true);
            std::thread::sleep(Duration::from_secs(15));
        }
        self.load.flow(false);
        wait_for("every message to be accepted", RECOVERY, || {
            match self.load.unfinished()? {
                0 => Ok(()),
                left => Err(format!("{left} aren't")),
            }
        })?;
        self.lab.settle(RECOVERY)?;
        let sent = self.load.ledger().sent();
        let (by_imap, by_jmap) = (self.read(wire::imap)?, self.read(wire::jmap)?);
        let verdict = check(self.seed, &sent, &by_imap);
        report("IMAP", &verdict)?;
        report("JMAP", &check(self.seed, &sent, &by_jmap))?;
        let gaps = self.lab.gaps()?;
        if gaps > 0.0 {
            return Err(format!("the drain misses {gaps} messages"));
        }
        let volume = self.run.join(format!("volume-{round}"));
        let notes = self.lab.verify(&volume)?;
        std::fs::write(self.run.join(format!("reader-{round}.txt")), &notes)
            .map_err(|e| e.to_string())?;
        out(&format!("cluster:   hopmail-reader: {}", summary(&notes)));
        self.lab.settle(RECOVERY)?;
        let copies: usize = by_imap.values().map(Vec::len).sum();
        Ok(format!(
            "{}, {copies} copies, {} of them because the sender heard no 250, {} never heard of",
            totals(&sent),
            verdict.own_repeats,
            verdict.unheard
        ))
    }

    fn read(&self, by: wire::Read) -> Result<Stored, String> {
        let mut all = Stored::new();
        for (address, password) in &self.passwords {
            // A front end may have just been started again.
            let limit = Duration::from_secs(120);
            let read = wait_for(&format!("the mail of {address}"), limit, || {
                by(&self.ways, address, password).map_err(|e| e.to_string())
            })?;
            all.insert(address.clone(), read);
        }
        Ok(all)
    }
}

/// What `hopmail-reader` said, in one line: its last, and how often it noted what. Only the output of a
/// run that passes outlives it, and a cut write is worth knowing of.
fn summary(said: &str) -> String {
    let mut kinds = BTreeMap::<&str, usize>::new();
    for line in said.lines() {
        if let Some(note) = line.strip_prefix("note: ") {
            let what = note.split_once(": ").map_or(note, |(_, what)| what);
            *kinds.entry(what).or_default() += 1;
        }
    }
    let notes: usize = kinds.values().sum();
    let kinds = kinds.iter().map(|(what, n)| format!("; {n} x {what}"));
    let last = said.lines().next_back().unwrap_or("nothing");
    format!("{last}, {notes} notes{}", kinds.collect::<String>())
}

fn report(by: &str, verdict: &Verdict) -> Result<(), String> {
    let wrong = &verdict.wrong;
    if wrong.is_empty() {
        return Ok(());
    }
    // All of them are of use, and nobody reads thousands.
    let some = wrong.iter().take(20).map(|w| format!("\n  {w}"));
    let some: String = some.collect();
    Err(format!("{} things are wrong by {by}:{some}", wrong.len()))
}

/// The plan that these arguments ask for: the run's directory, then `--reader FILE`, and as wanted
/// `--rounds N`, `--seed N` and `--fault NAME`, which may come several times.
pub fn plan(arguments: impl IntoIterator<Item = String>) -> Result<Plan, String> {
    let mut arguments = arguments.into_iter();
    let run = arguments.next().ok_or("which run?")?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let mut plan = Plan {
        run: Path::new(&run).to_owned(),
        reader: PathBuf::from("hopmail-reader"),
        // Each once, and a few more.
        rounds: 0,
        seed: now.map_or(1, |now| u64::from(now.subsec_nanos())),
        faults: Vec::new(),
    };
    while let Some(name) = arguments.next() {
        let value = arguments.next().ok_or(format!("{name} needs a value"))?;
        let number = || value.parse::<u64>().map_err(|e| format!("{name}: {e}"));
        match &name[..] {
            "--reader" => plan.reader = PathBuf::from(value),
            "--rounds" => plan.rounds = usize::try_from(number()?).map_err(|e| e.to_string())?,
            "--seed" => plan.seed = number()?,
            "--fault" => plan.faults.push(value.parse()?),
            _ => return Err(format!("there's no {name}")),
        }
    }
    if plan.faults.is_empty() {
        plan.faults = Fault::ALL.to_vec();
    }
    if plan.rounds == 0 {
        plan.rounds = plan.faults.len() + plan.faults.len().div_ceil(5);
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn planned(arguments: &[&str]) -> Result<Plan, String> {
        plan(arguments.iter().map(ToString::to_string))
    }

    #[test]
    fn a_summary_counts_the_notes_of_each_kind() {
        let said = "note: a/1: a write was cut\nnote: b: odd\nnote: a/2: a write was cut\n\
                    9 files read, 0 damaged places";
        let counted = "9 files read, 0 damaged places, 3 notes; 2 x a write was cut; 1 x odd";
        assert_eq!(summary(said), counted);
        let none = "9 files read, 0 damaged places";
        assert_eq!(summary(none), format!("{none}, 0 notes"));
    }

    #[test]
    fn without_arguments_every_fault_comes() {
        let plan = planned(&["dir"]).unwrap();
        assert_eq!(plan.rounds, 24);
        let rounds = schedule(plan.seed, plan.rounds, &plan.faults);
        assert!(Fault::ALL.iter().all(|f| rounds.contains(f)));
    }

    #[test]
    fn arguments_are_taken_or_refused() {
        let plan = planned(&[
            "d",
            "--seed",
            "9",
            "--fault",
            "power-server",
            "--rounds",
            "2",
        ]);
        let plan = plan.unwrap();
        assert_eq!((plan.seed, plan.rounds, plan.faults.len()), (9, 2, 1));
        for wrong in [
            &["d", "--seed"][..],
            &["d", "--fault", "x"],
            &["d", "-x", "1"],
            &[],
        ] {
            assert!(planned(wrong).is_err());
        }
    }
}
