//! The three machines, seen from outside: what's asked of them, and what's done to them.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::random::Random;
use super::schedule::{Fault, Machine};

/// How long one command may take. Some wait for something themselves.
const COMMAND: &str = "150";
/// How long something may take that Kubernetes does: making a pod again, for example.
const KUBERNETES: Duration = Duration::from_secs(300);
/// The versions `build.sh` gives to the same code.
const VERSIONS: [&str; 2] = ["0.0.0-cluster.1", "0.0.0-cluster.2"];

/// Where a program runs.
struct Place {
    /// The machine whose `kubectl` knows it.
    by: Machine,
    namespace: &'static str,
    pod: &'static str,
    /// Its command line, from the start.
    process: &'static str,
    metrics: u16,
}

const fn place(program: Machine) -> Place {
    match program {
        Machine::Relay => Place {
            by: Machine::Relay,
            namespace: "edge",
            pod: "mx-relay-0",
            process: "/usr/local/bin/hopmail-relay run",
            metrics: 9090,
        },
        Machine::Drain => Place {
            by: Machine::Server,
            namespace: "mail",
            pod: "drain-drain-0",
            process: "/usr/local/bin/hopmail-drain run",
            metrics: 9091,
        },
        Machine::Server => Place {
            by: Machine::Server,
            namespace: "mail",
            pod: "hopmail-server-0",
            process: "/usr/local/bin/hopmail-server run",
            metrics: 9092,
        },
    }
}

/// The machines of a run.
pub struct Lab {
    container: String,
    run: PathBuf,
    reader: PathBuf,
}

/// Asks until there's an answer, or the time is up: then the last thing that was in the way.
pub fn wait_for<T>(
    what: &str,
    limit: Duration,
    mut ask: impl FnMut() -> Result<T, String>,
) -> Result<T, String> {
    let until = Instant::now() + limit;
    loop {
        match ask() {
            Ok(answer) => return Ok(answer),
            Err(why) if Instant::now() > until => {
                let limit = limit.as_secs();
                return Err(format!("waited {limit} s in vain for {what}: {why}"));
            }
            Err(_) => std::thread::sleep(Duration::from_secs(1)),
        }
    }
}

impl Lab {
    /// The machines in this container, of the run in this directory. `reader` is `hopmail-reader`.
    pub fn new(container: String, run: &Path, reader: PathBuf) -> Self {
        let run = run.to_owned();
        Self {
            container,
            run,
            reader,
        }
    }

    fn machine(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new("timeout");
        command.args([COMMAND, "podman", "exec", &self.container, "machine"]);
        command.args(arguments).stdin(Stdio::null());
        command
    }

    fn ask(&self, arguments: &[&str]) -> Result<String, String> {
        let out = self.machine(arguments).output();
        let out = out.map_err(|e| e.to_string())?;
        let said = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if out.status.success() {
            return Ok(said);
        }
        let why = String::from_utf8_lossy(&out.stderr);
        let what = arguments.join(" ");
        Err(format!("`{what}`: {}: {} {said}", out.status, why.trim()))
    }

    /// Has a machine's shell run this.
    pub fn shell(&self, on: Machine, script: &str) -> Result<String, String> {
        self.ask(&["ssh", on.name(), script])
    }

    fn kubectl(&self, program: Machine, arguments: &str) -> Result<String, String> {
        let Place { by, namespace, .. } = place(program);
        self.shell(by, &format!("k3s kubectl -n {namespace} {arguments}"))
    }

    fn pod(&self, program: Machine, path: &str) -> Result<String, String> {
        let pod = place(program).pod;
        self.kubectl(program, &format!("get pod {pod} -o 'jsonpath={path}'"))
    }

    /// The sum of a program's metric, over its labels.
    fn metric(&self, program: Machine, name: &str) -> Result<f64, String> {
        let Place {
            by,
            namespace,
            pod,
            metrics,
            ..
        } = place(program);
        let path = format!("/api/v1/namespaces/{namespace}/pods/{pod}:{metrics}/proxy/metrics");
        let all = self.shell(by, &format!("k3s kubectl get --raw {path}"))?;
        sum(&all, name).ok_or_else(|| format!("{pod} has no metric {name}"))
    }

    /// How many messages the relay or the drain has, by their files: what the metrics say may be 15
    /// seconds old.
    fn held(&self, holder: Machine) -> Result<u32, String> {
        let directory = match holder {
            Machine::Relay => "/data/*_data-mx-relay-0/spool",
            _ => "/data/*_data-drain-drain-0/custody",
        };
        // Fails if the directory isn't there, rather than finding nothing in it.
        let count = format!("cd {directory} && find . -type f ! -path './tmp/*' | wc -l");
        let count = self.shell(holder, &count)?;
        count.parse().map_err(|_| format!("`{count}` messages"))
    }

    /// Whether every program is up and ready, as Kubernetes sees it.
    fn up(&self) -> Result<(), String> {
        for program in Machine::ALL {
            let state = self.pod(
                program,
                "{.metadata.deletionTimestamp}/{.status.containerStatuses[0].ready}",
            )?;
            if state != "/true" {
                let pod = place(program).pod;
                return Err(format!("{pod} isn't ready ({state})"));
            }
        }
        // A node that was away counts as ready for a while, and its pods with it.
        for machine in Machine::ALL {
            self.shell(machine, "true")?;
        }
        Ok(())
    }

    /// Waits until everything is up, and all mail has gone on to the server.
    pub fn settle(&self, limit: Duration) -> Result<(), String> {
        let settled = wait_for("everything to settle", limit, || {
            self.up()?;
            // In the order that mail takes, or it could slip past.
            for holder in [Machine::Relay, Machine::Drain] {
                let left = self.held(holder)?;
                if left > 0 {
                    return Err(format!("the {} has {left} messages", holder.name()));
                }
            }
            Ok(())
        });
        // One that doesn't start says why in its last words.
        settled.map_err(|why| {
            let last = |program| {
                let pod = place(program).pod;
                let log = self.kubectl(program, &format!("logs {pod} --tail 1"));
                format!("{pod}: {}", log.unwrap_or_else(|why| why))
            };
            let [relay, drain, server] = Machine::ALL.map(last);
            format!("{why}\n  {relay}\n  {drain}\n  {server}")
        })
    }

    /// Makes safe what k3s wrote so far. It doesn't sync all that it can't start without, and a power
    /// cut would then say nothing about hopmail, whose files are on another disk.
    pub fn sync_systems(&self) -> Result<(), String> {
        for machine in Machine::ALL {
            self.shell(machine, "sync -f /etc")?;
        }
        Ok(())
    }

    /// Does it, makes sure that it took effect, and undoes it where hopmail couldn't. Returns what was
    /// seen.
    pub fn strike(&self, fault: Fault, random: &mut Random) -> Result<String, String> {
        match fault {
            Fault::Process(program) => {
                let on = program;
                self.kill_process(on, place(program).process, 1)
            }
            // A parser lives for one message or a few, so there may be none at the moment.
            Fault::Role(role) => {
                self.kill_process(Machine::Server, &format!("hopmail-server role {role}"), 600)
            }
            Fault::Pod(program) => self.replaced(program, || {
                let pod = place(program).pod;
                self.kubectl(program, &format!("delete pod {pod} --wait=false"))
            }),
            Fault::Power(machine) => self.power(machine, random.within(1, 20)),
            Fault::Cut => self.cut(random.within(5, 40)),
            Fault::LongCut => self.cut(random.within(120, 240)),
            Fault::DiskFull => self.fill(random.within(20, 60)),
            Fault::Upgrade(program) => self.upgrade(program),
        }
    }

    fn kill_process(&self, on: Machine, process: &str, tries: u32) -> Result<String, String> {
        // By its start time it's told from another that gets the same number.
        let script = format!(
            "for try in $(seq {tries}); do \
               for p in $(pgrep -f '^{process}'); do \
                 was=$(cut -d' ' -f22 /proc/$p/stat) && kill -9 $p || continue; \
                 for i in $(seq 50); do \
                   [ \"$(cut -d' ' -f22 /proc/$p/stat 2>/dev/null)\" = \"$was\" ] || {{ echo $p; exit 0; }}; \
                   [ \"$(cut -d' ' -f3 /proc/$p/stat 2>/dev/null)\" != Z ] || {{ echo $p; exit 0; }}; \
                   usleep 100000; \
                 done; exit 4; \
               done; usleep 50000; \
             done; exit 3"
        );
        let pid = self.shell(on, &script)?;
        Ok(format!("killed process {pid}"))
    }

    /// Waits until another pod has taken the place of the one there was before `act`.
    fn replaced(
        &self,
        program: Machine,
        act: impl FnOnce() -> Result<String, String>,
    ) -> Result<String, String> {
        let uid = "{.metadata.uid}";
        let before = self.pod(program, uid)?;
        act()?;
        wait_for("another pod", KUBERNETES, || {
            let now = self.pod(program, uid)?;
            if now == before {
                return Err("it's the same".into());
            }
            Ok(format!("pod {before} became {now}"))
        })
    }

    fn power(&self, machine: Machine, dark: u64) -> Result<String, String> {
        let boot = || self.shell(machine, "cat /proc/sys/kernel/random/boot_id");
        let before = boot()?;
        self.ask(&["kill", machine.name()])?;
        std::thread::sleep(Duration::from_secs(dark));
        self.ask(&["start", machine.name()])?;
        wait_for("the machine", KUBERNETES, || {
            if boot()? == before {
                return Err("it never went away".into());
            }
            Ok(format!("dark for {dark} s, then booted again"))
        })
    }

    fn cut(&self, seconds: u64) -> Result<String, String> {
        // `ping` fails without a reply, and so does ssh when it can't ask for one. Only what `ping` itself
        // counted says which it was.
        let replies = || {
            let said = self.shell(Machine::Drain, "ping -c 2 -W 1 10.9.1.1 2>&1 || true")?;
            replies(&said).ok_or_else(|| format!("ping said: {said}"))
        };
        let back = || match replies()? {
            0 => Err("no reply".to_owned()),
            _ => Ok(()),
        };
        back()?;
        self.ask(&["link", "down"])?;
        let through = replies();
        std::thread::sleep(Duration::from_secs(seconds));
        self.ask(&["link", "up"])?;
        if through? > 0 {
            return Err("the link was cut, and the drain still reached the relay".into());
        }
        wait_for("the link", KUBERNETES, back)?;
        Ok(format!("nothing passed for {seconds} s"))
    }

    fn fill(&self, seconds: u64) -> Result<String, String> {
        // Most of it at once, and the rest in ever smaller pieces.
        let filled = self.shell(
            Machine::Server,
            "free() { df -k /data | awk 'END { print $4 }'; }; \
             fallocate -l $(($(free) - 4096))k /data/filler; \
             for size in 1024k 4k; do dd if=/dev/zero bs=$size >>/data/filler 2>/dev/null; done; \
             sync -f /data; \
             if echo more 2>/dev/null >/data/more; then rm /data/more; exit 3; fi; free",
        );
        // Full is only what the server noticed, and it says so with each delivery that it puts off. Mail
        // in the drain's custody alone could be on its way.
        let begun = Instant::now();
        let until = begun + Duration::from_secs(seconds);
        let pod = place(Machine::Drain).pod;
        let (mut held, mut refused) = (0, Ok(0));
        while filled.is_ok() && (Instant::now() < until || !matches!(refused, Ok(1..))) {
            if let Ok(now) = self.held(Machine::Drain) {
                held = held.max(now);
            }
            let since = begun.elapsed().as_secs() + 1;
            let log = self.kubectl(Machine::Drain, &format!("logs {pod} --since={since}s"));
            refused = log.map(|log| refusals(&log));
            if Instant::now() > until + Duration::from_secs(60) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        self.shell(
            Machine::Server,
            "rm -f /data/filler /data/more; sync -f /data",
        )?;
        let (free, refused) = (filled?, refused?);
        if refused == 0 {
            return Err("the disk was full, and the server never said so to the drain".into());
        }
        Ok(format!(
            "{free} KiB free for {seconds} s: {refused} deliveries put off for it, and up to {held} \
             messages with the drain"
        ))
    }

    fn upgrade(&self, program: Machine) -> Result<String, String> {
        let name = program.name();
        let image = "{.spec.containers[0].image}";
        let now = self.pod(program, image)?;
        let other = VERSIONS.iter().find(|v| !now.ends_with(*v));
        let to = other.ok_or("there's no other version")?;
        self.replaced(program, || {
            let patch = format!(r#"{{"spec":{{"ref":{{"tag":"{to}"}}}}}}"#);
            self.kubectl(
                program,
                &format!("patch ocirepository hopmail-{name} --type merge -p '{patch}'"),
            )
        })?;
        let now = self.pod(program, image)?;
        if !now.ends_with(to) {
            return Err(format!("the new pod has the image {now}, not {to}"));
        }
        Ok(format!("now {to}"))
    }

    /// Stops the store, reads its volume with the recovery key and none of hopmail's own code, and
    /// starts the store again. Returns what the reader said.
    pub fn verify(&self, into: &Path) -> Result<String, String> {
        let set = "statefulset hopmail-server";
        self.kubectl(Machine::Server, &format!("scale {set} --replicas=0"))?;
        wait_for("the store to stop", KUBERNETES, || {
            let none = "if pgrep -f '^(/usr/local/bin/)?hopmail-server'; then exit 1; fi";
            self.shell(Machine::Server, none)
        })?;
        let copied = self.copy_volume(into);
        self.kubectl(Machine::Server, &format!("scale {set} --replicas=1"))?;
        copied?;
        let out = Command::new(&self.reader)
            .args(["verify", "--key-file"])
            .arg(self.run.join("keys/offline/volume-recovery.key"))
            .arg(into)
            .output()
            .map_err(|e| format!("hopmail-reader: {e}"))?;
        let said = [out.stdout, out.stderr].concat();
        let said = String::from_utf8_lossy(&said).trim().to_owned();
        if !out.status.success() {
            let copy = into.display();
            return Err(format!("hopmail-reader, on {copy}: {}: {said}", out.status));
        }
        std::fs::remove_dir_all(into).map_err(|e| e.to_string())?;
        Ok(said)
    }

    fn copy_volume(&self, into: &Path) -> Result<(), String> {
        let said = |e: std::io::Error| e.to_string();
        std::fs::create_dir(into).map_err(said)?;
        let archive = into.with_extension("tar");
        let script = "cd /data/*_mail_hopmail-mail && tar -c .";
        let mut tar = self.machine(&["ssh", "server", script]);
        let status = tar.stdout(File::create(&archive).map_err(said)?).status();
        let copied = status.map_err(said)?.success();
        let mut untar = Command::new("tar");
        untar.arg("-xf").arg(&archive).arg("-C").arg(into);
        let unpacked = untar.status().map_err(said)?.success();
        std::fs::remove_file(&archive).map_err(said)?;
        if copied && unpacked {
            Ok(())
        } else {
            Err("the volume couldn't be copied".into())
        }
    }

    /// Messages that the drain says were accepted and are nowhere, since it started.
    pub fn gaps(&self) -> Result<f64, String> {
        let name = "hopmail_drain_ledger_gaps_total{class=\"lost\"}";
        // It isn't there as long as there are none.
        match self.metric(Machine::Drain, name) {
            Err(why) if why.ends_with(name) => Ok(0.0),
            other => other,
        }
    }

    /// Whether the edge's deployment check has passed (INB.25).
    pub fn edge_checked(&self) -> Result<(), String> {
        let pod = place(Machine::Server).pod;
        let status = format!("exec {pod} -- hopmail-server edge status mx.example.org");
        let status = self.kubectl(Machine::Server, &status)?;
        if status.starts_with("passed") {
            return Ok(());
        }
        Err(status)
    }

    /// Keeps every log there is, as far as the machines still answer.
    pub fn collect(&self, into: &Path) {
        for machine in Machine::ALL {
            let name = machine.name();
            let script = "k3s kubectl get pods,events -A -o wide 2>/dev/null >/tmp/cluster.txt; \
                          dmesg >/tmp/dmesg.txt; df -h >/tmp/df.txt; \
                          tar -c /var/log /tmp/*.txt 2>/dev/null";
            if let Ok(file) = File::create(into.join(format!("{name}-logs.tar"))) {
                let _ = self.machine(&["ssh", name, script]).stdout(file).status();
            }
        }
    }
}

/// How many replies `ping` counted. `None` if it didn't get as far as counting.
fn replies(ping: &str) -> Option<u32> {
    let (before, _) = ping.split_once(" packets received")?;
    before.rsplit(' ').next()?.parse().ok()
}

/// How many deliveries the server put off for want of space, by the drain's log.
fn refusals(log: &str) -> usize {
    log.lines().filter(|l| l.contains("452 4.3.1 Ins")).count()
}

/// The sum of a metric's values in the text that Prometheus reads. `name` may end in the labels wanted.
fn sum(all: &str, name: &str) -> Option<f64> {
    let values = all.lines().filter_map(|line| {
        let rest = line.strip_prefix(name)?;
        let value = match rest.strip_prefix('{') {
            Some(labels) => labels.split_once("} ")?.1,
            None => rest.strip_prefix(' ')?,
        };
        value.split(' ').next()?.parse::<f64>().ok()
    });
    values.fold(None, |sum, value| Some(sum.unwrap_or(0.0) + value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_metric_is_the_sum_over_its_labels() {
        let all = "# TYPE a gauge\na 3\na_b 9\nc_total{x=\"lost\"} 2\nc_total{x=\"other\"} 5\n";
        assert_eq!(sum(all, "a"), Some(3.0));
        assert_eq!(sum(all, "c_total"), Some(7.0));
        assert_eq!(sum(all, "c_total{x=\"lost\"}"), Some(2.0));
        assert_eq!(sum(all, "d"), None, "never taken for none");
    }

    #[test]
    fn a_ping_that_never_ran_is_no_silence() {
        let some = "2 packets transmitted, 2 packets received, 0% packet loss\nround-trip";
        assert_eq!(replies(some), Some(2));
        let none = "PING 10.9.1.1\n\n2 packets transmitted, 0 packets received, 100% packet loss";
        assert_eq!(replies(none), Some(0));
        assert_eq!(replies("ping: sendto: Network unreachable"), None);
        assert_eq!(replies(""), None);
    }

    #[test]
    fn only_a_full_disk_counts_as_one() {
        let line = |reply| format!("{{\"level\":\"WARN\",\"reply\":\"{reply}\"}}\n");
        let log = [
            line("452 4.3.1 Insufficient storage, try again later"),
            line("452 4.3.1 Too much mail at once, try again later"),
            line("421 4.3.2 Not ready"),
            line("452 4.3.1 Insufficient storage, try again later"),
        ];
        assert_eq!(refusals(&log.concat()), 2);
        assert_eq!(refusals(""), 0);
    }

    #[test]
    fn waiting_ends_and_says_what_was_in_the_way() {
        let mut asked = 0;
        let got = wait_for("it", Duration::from_secs(5), || {
            asked += 1;
            if asked == 2 {
                Ok(asked)
            } else {
                Err("no".into())
            }
        });
        assert_eq!(got, Ok(2));
        let never = wait_for::<()>("it", Duration::ZERO, || Err("no".into()));
        assert_eq!(never, Err("waited 0 s in vain for it: no".into()));
    }
}
