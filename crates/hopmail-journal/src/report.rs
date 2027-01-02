//! What opening a journal found.

use std::path::PathBuf;

use hopmail_core::telemetry::kind;

/// Where a journal stands. Two that stand at the same place hold the same commits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    /// The last commit; 0 before the first.
    pub commit: u64,
    /// The chain hash at that commit (JRN.4).
    pub chain: [u8; 32],
}

/// What was found on the way to that place.
#[derive(Debug)]
pub struct Opened {
    /// The last commit that verifies.
    pub position: Position,
    /// The oldest commit whose tombstones are all still there.
    pub oldest: u64,
    /// The highest writer's term so far; 0 in a journal without a segment or checkpoint.
    pub term: u64,
    /// When the last commit was made, or a later checkpoint, in milliseconds since 1970. `None` in a
    /// journal without either.
    pub time: Option<i64>,
    /// Whether commits after `position` that may have been acknowledged are gone. Only
    /// [`read`](crate::read) and [`read_copy`](crate::read_copy) give this: a journal like that isn't
    /// opened for writing.
    pub lost: bool,
    /// How many bytes there are of a commit after `position` that was copied halfway. Only
    /// [`read_copy`](crate::read_copy) and [`Journal::open_copy`](crate::Journal::open_copy) give
    /// this; to others such a journal is `lost`.
    pub cut: Option<u64>,
    /// Everything that wasn't as a clean stop leaves it. Already logged, but for a copy's.
    pub findings: Vec<Finding>,
}

/// One file that wasn't as it should be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The file.
    pub path: PathBuf,
    /// What was found.
    pub what: What,
}

/// What can be wrong with a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum What {
    /// A crash or a failed write cut it short. Nothing that was acknowledged is missing (JRN.6). Or
    /// it was copied while it was written to, and what's missing is in the other copy or was cut.
    Interrupted,
    /// Its bytes aren't those that were written.
    Damaged(&'static str),
    /// Its writer's term is lower than that of a file before it (UPG.2).
    TermWentBack,
    /// Its key is from an earlier epoch than that of a file before it (KEY.9).
    EpochWentBack,
}

impl Finding {
    /// Logs it: damage as an error, since a person must act on it.
    pub(crate) fn log(&self) {
        let file = self.path.display();
        match self.what {
            What::Interrupted => tracing::info!(%file, "an interrupted write in the journal"),
            What::Damaged(why) => {
                tracing::error!(kind = kind::DAMAGE, %file, why, "a journal file is damaged");
            }
            What::TermWentBack => {
                tracing::error!(kind = kind::ROLLBACK, %file, "the writer's term goes backwards");
            }
            What::EpochWentBack => {
                tracing::error!(kind = kind::DAMAGE, %file, "the key epoch goes backwards");
            }
        }
    }
}
