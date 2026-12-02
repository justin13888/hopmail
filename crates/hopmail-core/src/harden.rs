//! Process hardening, applied by both binaries at startup.
//!
//! - [`process`]: no core dumps, and the process isn't dumpable (no ptrace from same-uid
//!   processes, `/proc/<pid>/mem` closed). A crash must not write plaintext or keys to disk.
//! - [`Sandbox`]: Landlock. After it's applied, the process can read only its config, keys,
//!   certificates and the system files it needs, and write only its `data_dir`. A code execution
//!   bug in the SMTP parser then can't read the service account token or write anywhere else.
//!
//! Panics abort (the release profile), and the panic hook never logs the payload
//! ([`crate::telemetry`]).

use std::path::{Path, PathBuf};

/// Turns off core dumps and makes the process undumpable. Call first thing in `main`, before any
/// key is read. On non-Linux systems this does nothing.
pub fn process() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{
            DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit,
        };
        setrlimit(
            Resource::Core,
            Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        )
        .map_err(|e| format!("can't disable core dumps: {e}"))?;
        set_dumpable_behavior(DumpableBehavior::NotDumpable)
            .map_err(|e| format!("can't make the process undumpable: {e}"))?;
    }
    Ok(())
}

/// System paths both binaries read: CA roots, name resolution, time zones, the dynamic loader's
/// libraries (glibc loads NSS modules at run time), and their own `/proc` and cgroup entries
/// (thread count, memory limit).
const SYSTEM_READ: &[&str] = &[
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/usr/share/ca-certificates",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/etc/host.conf",
    "/etc/localtime",
    "/usr/share/zoneinfo",
    "/etc/ld.so.cache",
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/proc/self",
    "/sys/fs/cgroup",
    "/sys/devices/system/cpu",
];

/// What the process may touch once sandboxed.
#[derive(Clone, Debug, Default)]
pub struct Sandbox {
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
}

/// How much of the sandbox the kernel enforced.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxStatus {
    /// Every requested restriction is in force.
    Full,
    /// The kernel's Landlock is older than requested; the rest is in force.
    Partial,
    /// No Landlock (kernel too old, disabled, or not Linux).
    None,
    /// Turned off in the config.
    Off,
}

impl Sandbox {
    /// An empty sandbox: only the system paths are readable.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allows reading `path` (a file, or a directory and everything under it). For a file,
    /// its directory is allowed instead, so certificates and keys can be replaced by renaming
    /// (how Kubernetes updates mounted secrets).
    pub fn read(&mut self, path: &Path) -> &mut Self {
        let p = if path.is_dir() {
            path.to_owned()
        } else {
            path.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map_or_else(|| PathBuf::from("."), Path::to_owned)
        };
        self.read.push(p);
        self
    }

    /// Allows reading and writing everything under the directory `path`.
    pub fn write(&mut self, path: &Path) -> &mut Self {
        self.write.push(path.to_owned());
        self
    }

    /// Restricts this thread and every thread it starts afterwards. Call before starting the
    /// runtime. Paths that don't exist are skipped.
    pub fn apply(&self) -> Result<SandboxStatus, String> {
        #[cfg(target_os = "linux")]
        {
            use landlock::{
                ABI, Access, AccessFs, Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetStatus,
                path_beneath_rules,
            };
            let abi = ABI::V6;
            let read: Vec<&Path> = SYSTEM_READ
                .iter()
                .map(Path::new)
                .chain(self.read.iter().map(PathBuf::as_path))
                .filter(|p| p.exists())
                .collect();
            let write: Vec<&Path> = self
                .write
                .iter()
                .map(PathBuf::as_path)
                .filter(|p| p.exists())
                .collect();
            let status = Ruleset::default()
                .handle_access(AccessFs::from_all(abi))
                .and_then(landlock::Ruleset::create)
                .and_then(|r| r.add_rules(path_beneath_rules(&read, AccessFs::from_read(abi))))
                .and_then(|r| r.add_rules(path_beneath_rules(&write, AccessFs::from_all(abi))))
                .and_then(landlock::RulesetCreated::restrict_self)
                .map_err(|e| format!("sandbox: {e}"))?;
            Ok(match status.ruleset {
                RulesetStatus::FullyEnforced => SandboxStatus::Full,
                RulesetStatus::PartiallyEnforced => SandboxStatus::Partial,
                RulesetStatus::NotEnforced => SandboxStatus::None,
            })
        }
        #[cfg(not(target_os = "linux"))]
        Ok(SandboxStatus::None)
    }
}

/// Logs how the sandbox came out: a warning when it isn't fully in force. Call once logging is
/// up.
pub fn report(status: SandboxStatus) {
    use crate::telemetry::kind;
    match status {
        SandboxStatus::Full => tracing::info!("sandbox: Landlock fully enforced"),
        SandboxStatus::Partial => tracing::warn!(
            kind = kind::SANDBOX,
            "sandbox: Landlock partly enforced; the kernel lacks some of its features"
        ),
        SandboxStatus::None => tracing::warn!(
            kind = kind::SANDBOX,
            "sandbox: not enforced; the kernel has no Landlock (Linux 5.13 or newer, with it enabled)"
        ),
        SandboxStatus::Off => tracing::warn!(
            kind = kind::SANDBOX,
            "sandbox: turned off by `sandbox = false`"
        ),
    }
}
