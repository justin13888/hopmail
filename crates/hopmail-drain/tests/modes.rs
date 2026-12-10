//! The real `hopmail-drain` binary, started under a permissive umask, still leaves its data
//! directory and `custody.redb` owner-only: `main` sets the umask redb's creation relies on.

#![cfg(unix)]
#![allow(clippy::unwrap_used, reason = "test code")]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

/// Runs the binary with `args` under umask 022, so whatever it creates owner-only, it made so
/// itself.
fn drain(args: &[&std::ffi::OsStr]) -> Output {
    let out = Command::new("sh")
        .args(["-c", "umask 022 && exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_hopmail-drain"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[test]
fn custody_redb_is_owner_only() {
    let dir = tempfile::tempdir().unwrap();
    let p = |f: &str| dir.path().join(f);
    drain(&[
        "keygen".as_ref(),
        "--out".as_ref(),
        p("drain.key").as_os_str(),
    ]);
    drain(&[
        "link-key".as_ref(),
        "--out".as_ref(),
        p("drain-link.key").as_os_str(),
    ]);
    // Any Ed25519 public key will do for the relay's: nothing connects.
    let relay_key = drain(&[
        "link-key".as_ref(),
        "--out".as_ref(),
        p("relay-link.key").as_os_str(),
    ]);
    let relay_key = String::from_utf8(relay_key.stdout).unwrap();
    std::fs::write(
        p("drain.toml"),
        format!(
            r#"
[drain]
data_dir = "{data}"
identities = ["{id}"]
expect_stanzas = 1
deliver = {{ lmtp = "127.0.0.1:24" }}

[drain.link]
relay = "127.0.0.1:1"
key = "{key}"
relay_key = "{relay_key}"
"#,
            data = p("data").display(),
            id = p("drain.key").display(),
            key = p("drain-link.key").display(),
            relay_key = relay_key.trim(),
        ),
    )
    .unwrap();

    // `config check` opens custody.redb, through the same `main` as `run`.
    drain(&[
        "-c".as_ref(),
        p("drain.toml").as_os_str(),
        "config".as_ref(),
        "check".as_ref(),
    ]);

    assert_eq!(mode(&p("data")), 0o700);
    assert_eq!(mode(&p("data/custody")), 0o700);
    assert_eq!(mode(&p("data/custody.redb")), 0o600);
}
