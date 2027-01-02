//! The volume's directory: whose it is, what wrote it, and making one (KEY.5, UPG.1 to UPG.5).

use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use hopmail_container::{
    Error as Sealed, Keyring, KeyringFile, RecoveryFile, RecoveryKey, Restored, RootKey, RootKeys,
    SERVER, Why, is_temporary, random_id,
};
use hopmail_core::secret::{ExposeSecret as _, Zeroizing};
use hopmail_core::telemetry::kind;
use hopmail_model::{AccountId, Confirmation, SecretText, Time, VolumeStatus};
use rustix::fs::{FlockOperation, flock, fstatfs};
use rustix::io::Errno;

use crate::account::directory;
use crate::error::OpenError;

const FORMAT: &str = "FORMAT";
const LOCK: &str = "lock";

/// What this build writes, and all it reads.
const FORMATS: [(&str, u32); 3] = [("hopmail-volume", 1), ("container", 1), ("schema", 1)];

/// The server's own account.
pub(crate) const SERVER_ACCOUNT: AccountId = AccountId::from_bytes(SERVER);

/// A line more, while a backup is put back (BAK.7). No build that doesn't know it opens such a volume,
/// or makes a new one of it.
const RESTORING: &str = "restoring 1";

const UNFINISHED: &str =
    "a restore of this volume wasn't finished: run `hopmail-server restore` again";

type Result<T, E = OpenError> = std::result::Result<T, E>;

/// How far a volume is, by what's there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Is(VolumeStatus),
    /// Between the first and the last change of a restore.
    Restoring,
}

/// The volume's exclusive lock. The kernel lets go of it with the process (UPG.1).
pub(crate) struct Lock {
    _file: File,
}

/// A volume's directory, held by this process alone.
pub(crate) struct Held {
    pub dir: PathBuf,
    pub root_key: PathBuf,
    _lock: Lock,
}

impl Held {
    /// Takes the volume in `dir`, whatever state it's in, unless it's on a filesystem that can't be
    /// trusted or another process has it.
    pub fn take(dir: PathBuf, root_key: PathBuf) -> Result<Self> {
        let directory = File::open(&dir).map_err(OpenError::io(&dir))?;
        let found = fstatfs(&directory).map_err(|e| OpenError::io(&dir)(e.into()))?;
        // The kernel's type is signed on some machines, and 32 bits of it are meant.
        #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
        check_filesystem(found.f_type as u32)?;
        let path = dir.join(LOCK);
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(OpenError::io(&path))?;
        flock(&file, FlockOperation::NonBlockingLockExclusive).map_err(|e| match e {
            Errno::WOULDBLOCK => OpenError::Held,
            e => OpenError::io(&path)(e.into()),
        })?;
        let held = Self {
            dir,
            root_key,
            _lock: Lock { _file: file },
        };
        held.clean().map_err(OpenError::io(&held.dir))?;
        Ok(held)
    }

    /// Deletes what a crash left half written here.
    fn clean(&self) -> io::Result<()> {
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            if is_temporary(&entry.file_name()) {
                std::fs::remove_file(entry.path())?;
            }
        }
        Ok(())
    }

    fn there(&self, name: &str) -> Result<bool> {
        let path = self.dir.join(name);
        path.try_exists().map_err(OpenError::io(path))
    }

    /// How far it is. Refuses one that a later version wrote, or that's half restored.
    pub fn status(&self) -> Result<VolumeStatus> {
        match self.stage()? {
            Stage::Is(status) => Ok(status),
            Stage::Restoring => Err(unfinished(&self.dir)),
        }
    }

    /// How far it is. Refuses one that a later version wrote.
    pub fn stage(&self) -> Result<Stage> {
        let path = self.dir.join(FORMAT);
        let status = match std::fs::read_to_string(&path) {
            Ok(text) if restoring(&text) => {
                let rest = text.lines().filter(|line| line.trim() != RESTORING);
                let rest: Vec<_> = rest.collect();
                return read_format(&rest.join("\n")).map(|()| Stage::Restoring);
            }
            Ok(text) => read_format(&text).map(|()| VolumeStatus::Ready),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                // The last that's made before the key is shown.
                let [_, last] = RECOVERY;
                Ok(if self.there(last)? {
                    VolumeStatus::Unconfirmed
                } else {
                    VolumeStatus::Absent
                })
            }
            Err(e) if e.kind() == ErrorKind::InvalidData => {
                Err(OpenError::Format("text that isn't".to_owned()))
            }
            Err(e) => Err(OpenError::io(path)(e)),
        };
        status.map(Stage::Is)
    }

    /// Makes the keys of a new volume, and gives the one to write down. What an earlier attempt left
    /// is thrown away; the caller has checked that the volume isn't ready.
    pub fn create(&self, now: Time) -> Result<SecretText> {
        if inhabited(&self.dir)? {
            return Err(OpenError::Accounts);
        }
        let accounts = self.dir.join("accounts");
        let server = directory(&self.dir, SERVER_ACCOUNT);
        for name in RECOVERY.into_iter().rev().chain(KEYRING) {
            let path = self.dir.join(name);
            crate::object::remove(&path).map_err(OpenError::io(&path))?;
        }
        match std::fs::remove_dir_all(&server) {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(OpenError::io(server)(e)),
            _ => {}
        }

        let root = self.make_root()?;
        let recovery = RecoveryKey::generate().map_err(OpenError::Keyring)?;
        let mut keyring = Keyring::default();
        keyring.add(SERVER, now.0).map_err(OpenError::Keyring)?;
        KeyringFile::create(&self.dir, keyring, &root, now.0).map_err(OpenError::Keyring)?;
        make_dir(&accounts).map_err(OpenError::io(&accounts))?;
        let keys = RootKeys::one(root);
        RecoveryFile::create(&self.dir, keys, &recovery, now.0).map_err(OpenError::Keyring)?;
        Ok(recovery.written().expose_secret().into())
    }

    /// Checks a recovery key as it was typed.
    pub fn check(&self, typed: &SecretText) -> Result<Confirmation> {
        let Ok(key) = RecoveryKey::from_written(typed.expose()) else {
            return Ok(Confirmation::Mistyped);
        };
        let keys = match RecoveryFile::open(&self.dir, &[&key]) {
            Ok((keys, restored)) => {
                report(restored);
                keys
            }
            Err(Sealed::OtherKey) => return Ok(Confirmation::Wrong),
            Err(e) => return Err(OpenError::Keyring(e)),
        };
        // It has to yield the key that's in use, or it recovers nothing.
        let root = self.root()?.as_ref().id();
        let yields = keys
            .contents()
            .keys()
            .iter()
            .any(|k| k.as_ref().id() == root);
        Ok(if yields {
            Confirmation::Confirmed
        } else {
            Confirmation::Wrong
        })
    }

    /// Says that the volume is whole. The last thing that's done to a new one, and to one that's
    /// restored.
    pub fn finish(&self) -> Result<()> {
        self.write_format(None)
    }

    /// Says that it's being restored, until [`finish`](Self::finish).
    pub fn begin_restoring(&self) -> Result<()> {
        self.write_format(Some(RESTORING))
    }

    fn write_format(&self, more: Option<&str>) -> Result<()> {
        let mut text = String::from(
            "# A volume of hopmail-server: mail, sealed. docs/storage/ in its source says how to\n\
             # read it. What follows are the versions of its formats.\n",
        );
        for (name, version) in FORMATS {
            text.push_str(name);
            text.push(' ');
            text.push_str(&version.to_string());
            text.push('\n');
        }
        if let Some(more) = more {
            text.push_str(more);
            text.push('\n');
        }
        write_small(&self.dir.join(FORMAT), text.as_bytes())
    }

    /// The root key, from its mount.
    pub fn root(&self) -> Result<RootKey> {
        let path = &self.root_key;
        let text = std::fs::read_to_string(path).map_err(OpenError::io(path))?;
        RootKey::from_written(&Zeroizing::new(text)).map_err(OpenError::RootKey)
    }

    /// Makes the root key, unless there's one: it may be another volume's, or a person may have put
    /// it there.
    fn make_root(&self) -> Result<RootKey> {
        let path = &self.root_key;
        if path.try_exists().map_err(OpenError::io(path))? {
            return self.root();
        }
        let root = RootKey::generate().map_err(OpenError::Keyring)?;
        self.write_root(&root)?;
        Ok(root)
    }

    /// Writes the root key to its mount, where the caller has seen that there's none.
    pub fn write_root(&self, root: &RootKey) -> Result<()> {
        write_small(&self.root_key, root.written().expose_secret().as_bytes())
    }

    /// The root key and the keyring it opens.
    pub fn keys(&self) -> Result<(RootKey, KeyringFile)> {
        let root = self.root()?;
        let (keyring, restored) =
            KeyringFile::open(&self.dir, &[&root]).map_err(OpenError::Keyring)?;
        report(restored);
        Ok((root, keyring))
    }

    /// The accounts there are directories for, but the server's own.
    pub fn accounts(&self) -> Result<Vec<AccountId>> {
        let dir = self.dir.join("accounts");
        let all = list(&dir).map_err(OpenError::io(&dir))?;
        let all = all.iter().filter_map(|path| path.file_name()?.to_str());
        let all = all.filter_map(|name| name.parse().ok());
        Ok(all.filter(|id| *id != SERVER_ACCOUNT).collect())
    }
}

/// What can be seen of a volume without taking it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// There's none, or one whose making wasn't finished (KEY.5).
    Unmade,
    /// It's made, and another process has it.
    Busy,
    /// It's made, and nobody has it.
    Free,
}

/// Looks at the volume in `dir`, and changes nothing. One that has accounts but no `FORMAT` is an
/// error: it was made, and isn't to be taken for a new one. So is one that's half restored.
pub fn look(dir: &Path) -> Result<Found> {
    // Looked at first: `FORMAT` is there before any account is.
    let inhabited = inhabited(dir)?;
    let format = dir.join(FORMAT);
    match std::fs::read(&format) {
        Ok(text) if restoring(&String::from_utf8_lossy(&text)) => return Err(unfinished(dir)),
        // What else it says is for whoever takes the volume.
        Ok(_) => {}
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(OpenError::io(format)(e)),
        Err(_) if inhabited => return Err(OpenError::Accounts),
        Err(_) => return Ok(Found::Unmade),
    }
    let path = dir.join(LOCK);
    let file = match File::open(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Found::Free),
        file => file.map_err(OpenError::io(&path))?,
    };
    // Shared, and let go of at once.
    match flock(&file, FlockOperation::NonBlockingLockShared) {
        Ok(()) => Ok(Found::Free),
        Err(Errno::WOULDBLOCK) => Ok(Found::Busy),
        Err(e) => Err(OpenError::io(path)(e.into())),
    }
}

/// Whether anyone has an account here. An unfinished volume has only the server's own, so whatever
/// else there is counts as someone's.
fn inhabited(dir: &Path) -> Result<bool> {
    let accounts = dir.join("accounts");
    let server = directory(dir, SERVER_ACCOUNT);
    let all = list(&accounts).map_err(OpenError::io(accounts))?;
    Ok(all.iter().any(|path| *path != server))
}

/// Makes a root key at `path`, for a volume that will be made later. Whatever is there stays.
pub fn make_root_key(path: &Path) -> Result<()> {
    let root = RootKey::generate().map_err(OpenError::Keyring)?;
    let written = root.written();
    hopmail_core::cli::write_private(path, written.expose_secret().as_bytes())
        .and_then(|()| sync_above(path))
        .map_err(OpenError::io(path))
}

const KEYRING: [&str; 2] = ["keyring", "keyring.2"];
const RECOVERY: [&str; 2] = ["recovery", "recovery.2"];

/// Filesystems whose locks and fsync depend on another host, or on a program that won't say. FUSE is
/// among them because most of what it's used for is remote, and nothing here can tell.
const REFUSED: [u32; 14] = [
    0x6969,      // NFS
    0x517b,      // SMB
    0xff53_4d42, // CIFS
    0xfe53_4d42, // SMB2
    0x00c3_6400, // Ceph
    0x5346_414f, // AFS
    0x6b41_4653, // kAFS
    0x7375_7245, // Coda
    0x0102_1997, // 9P
    0x6573_5546, // FUSE
    0x0bd0_0bd0, // Lustre
    0x0116_1970, // GFS2
    0x7461_636f, // OCFS2
    0x4750_4653, // GPFS
];

/// UPG.3.
fn check_filesystem(kind: u32) -> Result<()> {
    if REFUSED.contains(&kind) {
        return Err(OpenError::Network(kind.into()));
    }
    Ok(())
}

/// Whether a `FORMAT` says that the volume is half restored.
fn restoring(text: &str) -> bool {
    text.lines().any(|line| line.trim() == RESTORING)
}

fn unfinished(dir: &Path) -> OpenError {
    OpenError::io(dir.join(FORMAT))(io::Error::other(UNFINISHED))
}

/// Checks that this build knows every format there is (UPG.5).
fn read_format(text: &str) -> Result<()> {
    let lines = text.lines().map(str::trim);
    let lines: Vec<_> = lines
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let known = FORMATS.map(|(name, version)| format!("{name} {version}"));
    if let Some(line) = lines.iter().find(|line| !known.iter().any(|k| k == *line)) {
        return Err(OpenError::Format((*line).to_owned()));
    }
    if let Some(missing) = known.iter().find(|k| !lines.contains(&k.as_str())) {
        return Err(OpenError::Format(format!("a file without `{missing}`")));
    }
    Ok(())
}

/// Says why a copy of a key file had to be written again. Only damage needs anyone.
fn report(restored: Option<Restored>) {
    let Some(Restored { path, why }) = restored else {
        return;
    };
    let file = path.display();
    match why {
        Why::Older => tracing::info!(%file, "an interrupted write: made again from its copy"),
        Why::Missing => {
            tracing::warn!(kind = kind::DAMAGE, %file, "it was missing: made again from its copy");
        }
        Why::Damaged(error) => {
            tracing::error!(kind = kind::DAMAGE, %file, %error, "damaged: made again from its copy");
        }
    }
}

fn list(dir: &Path) -> io::Result<Vec<PathBuf>> {
    match std::fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        entries => entries?.map(|e| Ok(e?.path())).collect(),
    }
}

fn sync_above(path: &Path) -> io::Result<()> {
    let above = match path.parent() {
        // A bare name is in the current directory, and "" can't be opened.
        Some(above) if above.as_os_str().is_empty() => Path::new("."),
        above => above.unwrap_or(path),
    };
    File::open(above)?.sync_all()
}

/// Makes a directory only the server can open, unless it's there, and makes it durable.
pub(crate) fn make_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    sync_above(path)
}

/// Writes a small file, whole or not at all. One that's there is replaced in one step.
pub(crate) fn write_small(path: &Path, bytes: &[u8]) -> Result<()> {
    let write = || {
        let id = u128::from_be_bytes(random_id()?);
        let temporary = path.with_file_name(format!(".tmp-{id:032x}"));
        let written = (|| {
            let options = &mut OpenOptions::new();
            let options = options.write(true).create_new(true).mode(0o600);
            let mut file = options.open(&temporary)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            std::fs::rename(&temporary, path)
        })();
        if written.is_err() {
            // Best effort: one that stays is known by its name.
            let _ = std::fs::remove_file(&temporary);
        }
        written?;
        sync_above(path)
    };
    write().map_err(OpenError::io(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// UPG.5.
    #[test]
    fn only_known_formats_are_read() {
        let good = "# hello\nhopmail-volume 1\n\ncontainer 1\nschema 1\n";
        assert!(read_format(good).is_ok());
        for (from, to) in [
            ("schema 1", "schema 2"),
            ("schema 1", "schema 1\nindex 1"),
            ("schema 1\n", ""),
            (good, ""),
        ] {
            let refused = read_format(&good.replace(from, to));
            assert!(matches!(refused, Err(OpenError::Format(_))), "{to}");
        }
    }

    /// UPG.3.
    #[test]
    fn network_filesystems_are_refused() {
        for (kind, refused) in [
            (0x6969, true),
            (0xff53_4d42, true),
            (0x6573_5546, true),
            (0xef53, false),      // ext4
            (0x5846_5342, false), // XFS
            (0x9123_683e, false), // Btrfs
            (0x0102_1994, false), // tmpfs
        ] {
            assert_eq!(check_filesystem(kind).is_err(), refused, "{kind:#x}");
        }
    }
}
