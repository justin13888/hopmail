//! What a person types at `init` and `restore`, on a terminal like the one a container gets: all
//! that it shows is in the container's log, so the recovery key must not be.

#![allow(clippy::unwrap_used, reason = "test code")]

use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::process::{Pid, Signal};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{LocalModes, tcgetattr};

/// Far more than anything here takes, on a busy machine too.
const PATIENCE: Duration = Duration::from_secs(60);

/// Asks until it's so.
fn wait_for(what: &str, mut is_so: impl FnMut() -> bool) {
    let until = Instant::now() + PATIENCE;
    while !is_so() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// A command on a terminal of its own.
struct Session {
    terminal: File,
    /// Keeps the terminal there once the command is gone.
    _other_end: File,
    child: Child,
    shown: Arc<Mutex<Vec<u8>>>,
}

impl Session {
    fn start(dir: &Path, command: &str) -> Self {
        let terminal = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&terminal).unwrap();
        unlockpt(&terminal).unwrap();
        let name = ptsname(&terminal, Vec::new()).unwrap();
        let name = Path::new(std::ffi::OsStr::from_bytes(name.as_bytes()));
        let end = File::options().read(true).write(true).open(name).unwrap();
        let on = || end.try_clone().unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_hopmail-server"))
            .arg("--config")
            .arg(dir.join("server.toml"))
            .arg(command)
            .env_clear()
            .stdin(on())
            .stdout(on())
            .stderr(on())
            .spawn()
            .unwrap();
        let (terminal, shown) = (File::from(terminal), Arc::new(Mutex::new(Vec::new())));
        let (mut reading, all) = (terminal.try_clone().unwrap(), shown.clone());
        // Until the process ends.
        std::thread::spawn(move || {
            let mut some = [0; 4096];
            while let Ok(n @ 1..) = reading.read(&mut some) {
                all.lock().unwrap().extend_from_slice(&some[..n]);
            }
        });
        Self {
            terminal,
            _other_end: end,
            child,
            shown,
        }
    }

    /// All that the terminal has shown, which is what a container's log would have.
    fn shown(&self) -> String {
        String::from_utf8_lossy(&self.shown.lock().unwrap()).into_owned()
    }

    fn until_shown(&self, text: &str) {
        let until = Instant::now() + PATIENCE;
        while !self.shown().contains(text) {
            let shown = self.shown();
            assert!(Instant::now() < until, "waiting for {text}: {shown}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn types(&mut self, text: &str) {
        self.terminal.write_all(text.as_bytes()).unwrap();
    }

    fn echoes(&self) -> bool {
        let modes = tcgetattr(&self.terminal).unwrap();
        modes.local_modes.contains(LocalModes::ECHO)
    }

    /// Waits for its end, after which the terminal is as it was.
    fn ends(&mut self) -> ExitStatus {
        let mut ended = None;
        wait_for("its end", || {
            ended = self.child.try_wait().unwrap();
            ended.is_some()
        });
        assert!(self.echoes(), "the terminal is left without an echo");
        ended.unwrap()
    }
}

fn place() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let at = dir.path().display();
    let config = format!(
        r#"
[server]
hostname = "localhost"
domains = ["example.org"]
volume = "{at}/volume"
root_key = "{at}/keys/root.key"
control = "{at}/run/server.sock"
tls = {{ cert = "{at}/tls/tls.crt", key = "{at}/tls/tls.key" }}
imap = {{}}
"#
    );
    fs::write(dir.path().join("server.toml"), config).unwrap();
    dir
}

/// KEY.5: the recovery key is shown once, by `init`, and never because someone typed it.
#[test]
fn a_recovery_key_that_is_typed_never_shows() {
    let dir = place();
    let mut init = Session::start(dir.path(), "init");
    init.until_shown("Press Enter");
    let shown = init.shown();
    let key = shown.lines().find(|l| l.starts_with("HOPRECOVERY1-"));
    let key = key.unwrap().trim();
    assert!(!init.echoes());
    init.types("\n");
    init.until_shown("Type it back");
    init.types(&format!("{key}\n"));
    assert!(init.ends().success());
    init.until_shown("The volume is ready.");
    assert_eq!(init.shown().matches(key).count(), 1, "only as it was given");

    fs::remove_dir_all(dir.path().join("keys")).unwrap();
    let mut restore = Session::start(dir.path(), "restore");
    restore.until_shown("Type the recovery key");
    assert!(!restore.echoes());
    // Pasted once too often.
    restore.types(&format!("no key\n{key}\n"));
    restore.until_shown("Type `yes`");
    wait_for("an echo", || restore.echoes());
    restore.types("\nyes\n");
    assert!(restore.ends().success());
    restore.until_shown("Restored: 0 account(s)");
    let said = restore.shown();
    assert!(said.lines().any(|line| line.ends_with("yes")), "{said}");
    assert!(!said.contains(key) && !said.contains("no key\r"), "{said}");
}

#[test]
fn a_signal_leaves_the_terminal_as_it_was() {
    for signal in [Signal::INT, Signal::TERM, Signal::HUP, Signal::QUIT] {
        let dir = place();
        let mut init = Session::start(dir.path(), "init");
        init.until_shown("Press Enter");
        assert!(!init.echoes());
        rustix::process::kill_process(Pid::from_child(&init.child), signal).unwrap();
        assert_eq!(init.ends().code(), Some(128 + signal.as_raw()));
    }
}
