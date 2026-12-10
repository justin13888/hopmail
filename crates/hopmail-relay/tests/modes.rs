//! The real `hopmail-relay` binary, started under a permissive umask, still leaves its data
//! directory and `state.redb` owner-only: `main` sets the umask redb's creation relies on.

#![cfg(unix)]
#![allow(clippy::unwrap_used, reason = "test code")]

use std::ffi::OsStr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The binary with `args`, under umask 022, so whatever it creates owner-only, it made so itself.
fn relay(args: &[&OsStr]) -> Command {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "umask 022 && exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_hopmail-relay"))
        .args(args);
    cmd
}

/// Runs the binary to completion and returns its stdout.
fn relay_ok(args: &[&OsStr]) -> String {
    let out = relay(args).output().unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn state_redb_is_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let p = |f: &str| dir.path().join(f);
    let key = |cmd: &str, f: &str| relay_ok(&[cmd.as_ref(), "--out".as_ref(), p(f).as_os_str()]);
    key("directory-key", "directory.key");
    key("link-key", "relay-link.key");
    // Any Ed25519 public key will do for the drain's: nothing connects.
    let drain_key = key("link-key", "drain-link.key");
    let recipient = hopmail_core::seal::generate().recipient;
    std::fs::write(
        p("relay.toml"),
        format!(
            r#"
[sandbox]
enabled = false

[relay]
hostname = "mx.example.org"
domains = ["example.org"]
listen = "127.0.0.1:0"
data_dir = "{data}"
directory_key_file = "{dkey}"
default_target = "me@mail.internal"
seal = {{ recipients = ["{recipient}"] }}

[relay.link]
listen = "127.0.0.1:0"
key = "{key}"
drain_key = "{drain_key}"
"#,
            data = p("data").display(),
            dkey = p("directory.key").display(),
            key = p("relay-link.key").display(),
            drain_key = drain_key.trim(),
        ),
    )
    .unwrap();

    let config = p("relay.toml");
    let mut child = relay(&["-c".as_ref(), config.as_os_str(), "run".as_ref()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The spool is opened after state.redb, so once it exists the database does too.
    let deadline = Instant::now() + Duration::from_secs(30);
    while !p("data/spool").exists() {
        if let Some(status) = child.try_wait().unwrap() {
            let err = std::io::read_to_string(child.stderr.take().unwrap()).unwrap();
            panic!("the relay exited before opening its spool: {status}: {err}");
        }
        assert!(
            Instant::now() < deadline,
            "the relay never opened its spool"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();

    assert_eq!(mode(&p("data")), 0o700);
    assert_eq!(mode(&p("data/spool")), 0o700);
    assert_eq!(mode(&p("data/state.redb")), 0o600);
}
