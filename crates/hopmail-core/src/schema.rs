//! Versions of what hopmail keeps on disk, and how a newer hopmail reads an older one.
//!
//! The rules, for every format here:
//!
//! - **Databases** (`state.redb`, `custody.redb`) record a `schema_version`. A newer hopmail
//!   migrates an older database forward, one version at a time, in the same transaction that
//!   records the new version; it refuses a database from a newer hopmail rather than misread it.
//!   Rows are JSON, so a field added with `#[serde(default)]` needs no migration.
//! - **The seal frame** (`HOPMAIL1`, see [`crate::seal`]) changes its magic only when an older
//!   reader would misread it. Fields added to the metadata don't: readers ignore what they don't
//!   know. A drain keeps reading every frame version a released relay ever wrote.
//! - **The link** is versioned by ALPN (`hopmail/1`); frames ignore unknown fields and answer
//!   unknown requests with `unknown`.
//!
//! Each release commits fixtures of all of these under `crates/hopmail-e2e/fixtures/<version>/`,
//! and a test opens every one with the current code.

/// Which migrations to run: the versions to step through, from `stored` (none for a new
/// database) to `current`. Each step `v` migrates from `v - 1` to `v`.
///
/// # Errors
/// When `stored` is newer than `current`: the database was written by a newer hopmail.
pub fn steps(stored: Option<u64>, current: u64, what: &str) -> Result<Vec<u64>, String> {
    match stored {
        None => Ok(Vec::new()),
        Some(v) if v > current => Err(format!(
            "{what} is schema version {v}, newer than this hopmail's {current}: run the newer version. An older copy may lack what arrived since"
        )),
        Some(v) => Ok((v + 1..=current).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_forward_only() {
        assert_eq!(
            steps(None, 3, "x").unwrap(),
            Vec::<u64>::new(),
            "new: nothing to migrate"
        );
        assert_eq!(steps(Some(1), 3, "x").unwrap(), vec![2, 3]);
        assert_eq!(steps(Some(3), 3, "x").unwrap(), Vec::<u64>::new());
        assert!(steps(Some(4), 3, "x").unwrap_err().contains("newer"));
    }
}
