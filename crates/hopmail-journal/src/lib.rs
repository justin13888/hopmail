//! The journal: everything about messages that changes, as numbered commits in two copies.
//!
//! The design and the bytes are `docs/storage/journal.md`, and what's inside the seal
//! `docs/storage/schema.md`. Nothing here knows what a record means, when to make a checkpoint, or
//! who holds the volume's lock: those are the store's.
//!
//! | To | Use |
//! | --- | --- |
//! | Start a journal, or open one and replay it | [`Journal::create`], [`Journal::open`] |
//! | Add a commit | [`Journal::commit`] |
//! | Write down the whole state, and list what that replaced | [`Journal::checkpoint`], [`Journal::replaced`] |
//! | Read one without changing anything | [`read`] |
//! | Judge, and open, one that was copied while it was written to | [`read_copy`], [`Journal::open_copy`] |
//! | Know what a crash or damage did | [`Opened`], [`Finding`] |
//!
//! Each module uses only those before it in this list: `report`, `error`, `record`, `format`,
//! `disk`, `files`, `segment`, `checkpoint`, `recover` and `journal`.
//!
//! # Torn or damaged
//!
//! Every write is durable in the first copy before the second is touched, and a new file has its
//! name only once it's whole. So after a crash the second copy never has anything that the first
//! lacks, and only the last thing written can be incomplete. Whatever else is found is damage
//! (JRN.6).

mod checkpoint;
mod disk;
mod error;
mod files;
mod format;
mod journal;
mod record;
mod recover;
mod report;
mod segment;

#[cfg(test)]
mod tests;

pub use error::{Error, Result};
pub use files::Place;
pub use format::Commit;
pub use journal::{Journal, Options, Replaced, read, read_copy};
pub use record::Record;
pub use recover::Replay;
pub use report::{Finding, Opened, Position, What};

/// Every point where a test can kill the process with [`hopmail_core::crash`], in the order they come
/// in. The container's own points come before the first of a checkpoint's.
pub const CRASH_POINTS: [&[&str]; 9] = [
    &segment::START[0],
    &segment::START[1],
    &segment::COMMIT[0],
    &segment::COMMIT[1],
    &segment::CLOSE[0],
    &segment::CLOSE[1],
    &[checkpoint::FIRST],
    &checkpoint::SECOND,
    &recover::REPAIR,
];
