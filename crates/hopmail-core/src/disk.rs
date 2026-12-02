//! Free space on a filesystem.

use std::path::Path;

/// Bytes an unprivileged process can still write on the filesystem holding `path`.
pub fn available(path: &Path) -> std::io::Result<u64> {
    let s = rustix::fs::statvfs(path)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests")]

    #[test]
    fn the_temp_dir_has_room() {
        assert!(super::available(&std::env::temp_dir()).unwrap() > 0);
    }
}
