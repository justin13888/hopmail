//! What an account's journal adds up to, in memory, and quick to ask.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::{Arc, OnceLock};

use hopmail_journal::Record;
use hopmail_model::{
    Commit, Counts, Incarnation, Keyword, Mailbox, MailboxId, Message, MessageId, ObjectId,
    Protocol, Role, ThreadId, Time, Uid, UidValidity, WriteId, Written,
};

use super::record::{Change, Folder, Letter, Loose, Removal, Seen, SeenKey, ThreadKey, tombstones};
use crate::ledger;
use crate::object::Commitment;
use crate::time::{self, passed};

/// What one commit touched, so that clients can be told (ACC.5).
pub(super) struct Touched {
    /// When. `None` if that isn't known any more, after a checkpoint.
    at: Option<Time>,
    /// Made or changed. What's gone is in the commit's [`Removal`].
    pub messages: Vec<MessageId>,
    pub mailboxes: Vec<MailboxId>,
    /// Those whose counts may have changed.
    pub counts: BTreeSet<MailboxId>,
}

/// A mailbox or message that was there.
#[derive(Clone, Copy)]
pub(super) struct Gone {
    pub made: Commit,
    pub removed: Commit,
    /// A message's.
    pub thread: Option<ThreadId>,
}

/// An account's mail.
pub(crate) struct MailState {
    pub incarnation: Incarnation,
    pub commit: Commit,
    /// The newest commit whose removals may have been forgotten.
    pub(super) forgotten: Commit,

    folders: BTreeMap<MailboxId, Folder>,
    letters: BTreeMap<MessageId, Arc<Letter>>,
    loose: BTreeMap<ObjectId, Loose>,
    seen: BTreeMap<SeenKey, Seen>,
    /// By commit and part.
    pub(super) removals: BTreeMap<(Commit, u32), Removal>,
    /// The highest `UIDVALIDITY` there was.
    pub(super) validity: u32,

    // All below follows from the above, or is only remembered for a while.
    pub(super) touched: BTreeMap<Commit, Touched>,
    /// Ids that aren't to be used again.
    pub(super) gone: BTreeMap<[u8; 16], Gone>,
    /// The commits that made and removed each message of a thread.
    pub(super) gone_from: BTreeMap<ThreadId, Vec<(Commit, Commit)>>,
    places: BTreeMap<MailboxId, BTreeMap<Uid, MessageId>>,
    threads: BTreeMap<ThreadId, BTreeSet<(Time, MessageId)>>,
    by_key: BTreeMap<ThreadKey, BTreeSet<(Time, MessageId)>>,
    users: BTreeMap<ObjectId, BTreeSet<MessageId>>,
    uploads: BTreeMap<WriteId, ObjectId>,
    counts: BTreeMap<MailboxId, OnceLock<Counts>>,
}

/// Mail as it is, or as it would be after some changes.
pub(super) trait View {
    fn mailbox(&self, id: MailboxId) -> Option<&Mailbox>;
    fn all_mailboxes(&self) -> Vec<&Mailbox>;
    fn letter(&self, id: MessageId) -> Option<&Arc<Letter>>;
    /// The messages in a mailbox.
    fn members(&self, mailbox: MailboxId) -> Vec<&Letter>;
    /// The messages in a thread, in the order they arrived.
    fn thread(&self, id: ThreadId) -> Vec<&Letter>;

    fn with_role(&self, role: Role) -> Option<MailboxId> {
        let all = self.all_mailboxes();
        all.iter().find(|m| m.role == Some(role)).map(|m| m.id)
    }

    fn count(&self, id: MailboxId) -> Counts {
        let unread = |m: &Message| !m.has(Keyword::SEEN) && !m.has(Keyword::DRAFT);
        let trash = self.with_role(Role::Trash);
        // For the unread threads: the trash is a world of its own.
        let same_side = |m: &Message| {
            let mut places = m.places.iter().filter(|(_, p)| !p.deleted);
            if Some(id) == trash {
                places.any(|(b, _)| *b == id)
            } else {
                places.any(|(b, _)| Some(*b) != trash)
            }
        };
        let mut counts = Counts::default();
        let mut threads = BTreeSet::new();
        for letter in self.members(id) {
            let message = &letter.message;
            let deleted = message.places.get(&id).is_some_and(|p| p.deleted);
            counts.messages += 1;
            counts.size += message.size;
            counts.deleted += u64::from(deleted);
            counts.unseen += u64::from(!message.has(Keyword::SEEN));
            if !deleted {
                counts.emails += 1;
                counts.unread_emails += u64::from(unread(message));
                threads.insert(message.thread);
            }
        }
        counts.threads = threads.len() as u64;
        let has_unread = |thread: &&ThreadId| {
            let thread = self.thread(**thread);
            let mut messages = thread.iter().map(|l| &l.message);
            messages.any(|m| unread(m) && same_side(m))
        };
        counts.unread_threads = threads.iter().filter(has_unread).count() as u64;
        counts
    }
}

impl View for MailState {
    fn mailbox(&self, id: MailboxId) -> Option<&Mailbox> {
        self.folders.get(&id).map(|f| &f.mailbox)
    }

    fn all_mailboxes(&self) -> Vec<&Mailbox> {
        self.folders.values().map(|f| &f.mailbox).collect()
    }

    fn letter(&self, id: MessageId) -> Option<&Arc<Letter>> {
        self.letters.get(&id)
    }

    fn members(&self, mailbox: MailboxId) -> Vec<&Letter> {
        let ids = self.places.get(&mailbox).into_iter().flatten();
        ids.filter_map(|(_, id)| self.letters.get(id).map(|l| &**l))
            .collect()
    }

    fn thread(&self, id: ThreadId) -> Vec<&Letter> {
        let ids = self.threads.get(&id).into_iter().flatten();
        ids.filter_map(|(_, id)| self.letters.get(id).map(|l| &**l))
            .collect()
    }
}

/// Takes one entry out of an index, and what it was in if nothing's left there.
fn take<K: Ord, V: Ord>(index: &mut BTreeMap<K, BTreeSet<V>>, key: &K, value: &V) {
    if let Some(set) = index.get_mut(key) {
        set.remove(value);
        if set.is_empty() {
            index.remove(key);
        }
    }
}

impl MailState {
    /// Nothing at all, before the first commit.
    pub fn new(incarnation: Incarnation) -> Self {
        Self {
            incarnation,
            commit: Commit::ZERO,
            forgotten: Commit::ZERO,
            folders: BTreeMap::new(),
            letters: BTreeMap::new(),
            loose: BTreeMap::new(),
            seen: BTreeMap::new(),
            removals: BTreeMap::new(),
            validity: 0,
            touched: BTreeMap::new(),
            gone: BTreeMap::new(),
            gone_from: BTreeMap::new(),
            places: BTreeMap::new(),
            threads: BTreeMap::new(),
            by_key: BTreeMap::new(),
            users: BTreeMap::new(),
            uploads: BTreeMap::new(),
            counts: BTreeMap::new(),
        }
    }

    /// Where the account is.
    pub fn now(&self) -> hopmail_model::State {
        hopmail_model::State {
            incarnation: self.incarnation,
            commit: self.commit,
        }
    }

    pub(super) fn folder(&self, id: MailboxId) -> Option<&Folder> {
        self.folders.get(&id)
    }

    /// Every mailbox, with its counts.
    pub fn mailboxes(&self) -> Vec<Mailbox> {
        let counted = self.folders.iter().map(|(id, folder)| {
            let counts = self.counts.get(id);
            let counts = counts.map_or_default(|c| *c.get_or_init(|| self.count(*id)));
            Mailbox {
                counts,
                ..folder.mailbox.clone()
            }
        });
        counted.collect()
    }

    /// A message.
    pub fn letter(&self, id: MessageId) -> Option<&Arc<Letter>> {
        View::letter(self, id)
    }

    /// Every message.
    pub fn letters(&self) -> impl Iterator<Item = &Arc<Letter>> {
        self.letters.values()
    }

    /// The messages in a thread, in the order they arrived.
    pub fn thread(&self, id: ThreadId) -> Vec<&Letter> {
        View::thread(self, id)
    }

    /// The messages in a mailbox with a UID after `after`, in UID order. `None` if there's no such
    /// mailbox.
    pub fn listed(
        &self,
        mailbox: MailboxId,
        after: Option<Uid>,
    ) -> Option<impl Iterator<Item = &Letter>> {
        use std::ops::Bound::{Excluded, Unbounded};
        let after = (after.map_or(Unbounded, Excluded), Unbounded);
        let ids = self.places.get(&mailbox)?.range(after);
        Some(ids.filter_map(|(_, id)| self.letters.get(id).map(|l| &**l)))
    }

    /// The messages an object is the bytes of.
    pub fn users(&self, object: ObjectId) -> impl Iterator<Item = MessageId> {
        self.users.get(&object).into_iter().flatten().copied()
    }

    /// The messages that share a key with one that has `keys`, the oldest first for each key.
    pub(super) fn related(&self, keys: &[ThreadKey]) -> impl Iterator<Item = (Time, MessageId)> {
        let sets = keys.iter().filter_map(|key| self.by_key.get(key));
        sets.flatten().copied()
    }

    /// An object's commitment and size, if `protocol` may read it (PWD.5).
    pub fn object(&self, id: ObjectId, protocol: Protocol) -> Option<(Commitment, u64)> {
        if protocol == Protocol::Mail
            && let Some(user) = self.users(id).next()
        {
            let letter = self.letters.get(&user)?;
            return Some((letter.commitment, letter.message.size));
        }
        let loose = self.loose.get(&id)?;
        let may = loose.gone.is_none() && loose.protocol == protocol;
        may.then_some((loose.commitment, loose.size))
    }

    pub(super) fn is_loose(&self, id: ObjectId) -> bool {
        self.loose.contains_key(&id)
    }

    /// The object an earlier upload with this id made.
    pub fn uploaded(&self, write: WriteId, protocol: Protocol) -> Option<(ObjectId, u64)> {
        let id = *self.uploads.get(&write)?;
        let (_, size) = self.object(id, protocol)?;
        Some((id, size))
    }

    /// Whether this was delivered before.
    pub fn delivered(&self, key: SeenKey) -> bool {
        self.seen.contains_key(&key)
    }

    /// What an earlier write with this id was answered.
    pub fn answered(&self, write: WriteId) -> Option<Written> {
        let parts = SeenKey::Write(write, 0)..=SeenKey::Write(write, u32::MAX);
        let mut parts = self
            .seen
            .range(parts)
            .filter_map(|(_, s)| s.answer.as_deref());
        let mut all = parts.next()?.clone();
        for part in parts {
            all.answers.extend_from_slice(&part.answers);
        }
        Some(all)
    }

    /// Every object that has a file, or may still have one: whether it has to, and its id.
    pub fn named(&self) -> BTreeMap<ObjectId, bool> {
        let loose = self.loose.iter().map(|(id, l)| (*id, l.gone.is_none()));
        let used = self.users.keys().map(|id| (*id, true));
        loose.chain(used).collect()
    }

    /// Every object that has to have a file, and what has to be in it (JRN.7).
    pub fn objects(&self) -> BTreeMap<ObjectId, Commitment> {
        let loose = self.loose.iter().filter(|(_, l)| l.gone.is_none());
        let loose = loose.map(|(id, l)| (*id, l.commitment));
        let letters = self.letters.values();
        let used = letters.map(|l| (l.message.object, l.commitment));
        loose.chain(used).collect()
    }

    /// Gives every mailbox a `UIDVALIDITY` that none had before, and that's no less than the time in
    /// seconds: the clock may have given any up to then to mailboxes that aren't known here (BAK.7).
    /// Each has one of its own, as new ones do, so that two can still swap names. `None` if there
    /// are none left.
    pub fn renumbered(&self, at: Commit, now: Time) -> Option<Vec<Change>> {
        let time = u32::try_from(now.0 / 1000).unwrap_or(0);
        let mut last = self.validity.max(time.saturating_sub(1));
        let folders = self.folders.iter().map(|(id, folder)| {
            last = last.checked_add(1)?;
            let mut folder = folder.clone();
            folder.mailbox.uid_validity = UidValidity(NonZeroU32::new(last)?);
            folder.mailbox.modified = at;
            Some(Change::Folder(*id, Some(folder)))
        });
        folders.collect()
    }

    /// What's to become of uploads and of objects nothing uses, and which files are to be deleted
    /// first.
    pub fn sweep(&self, now: Time) -> (Vec<ObjectId>, Vec<Change>) {
        let (mut files, mut changes) = (Vec::new(), Vec::new());
        for (&id, loose) in &self.loose {
            if let Some(gone) = loose.gone {
                if passed(gone, time::REPLACED, now) {
                    files.push(id);
                    changes.push(Change::Loose(id, None));
                }
            } else if loose.upload.is_none_or(|u| passed(u.at, time::UPLOAD, now)) {
                let used = self.users.contains_key(&id);
                let gone = (!used).then_some(Loose {
                    gone: Some(now),
                    ..*loose
                });
                changes.push(Change::Loose(id, gone));
            }
        }
        (files, changes)
    }

    /// Forgets what has been remembered for long enough.
    pub fn forget(&mut self, now: Time) {
        self.seen.retain(|key, seen| {
            let long = match key {
                SeenKey::Write(..) => time::WRITE,
                SeenKey::Delivery(_) => time::DELIVERY,
            };
            !passed(seen.at, long, now)
        });
        let old = |at: Time| passed(at, time::TOMBSTONE, now);
        let removed = self.removals.iter().filter(|(_, r)| old(r.at));
        let touched = self.touched.iter().filter(|(_, t)| t.at.is_some_and(old));
        let last = removed
            .map(|((c, _), _)| *c)
            .chain(touched.map(|(c, _)| *c));
        // A checkpoint has to be complete from its own commit on, at least.
        let Some(last) = last.max().filter(|c| *c > self.forgotten) else {
            return;
        };
        let last = last.min(Commit(self.commit.0.saturating_sub(1)));
        self.forgotten = last;
        self.touched = self.touched.split_off(&last.next());
        let kept = self.removals.split_off(&(last.next(), 0));
        for removal in std::mem::replace(&mut self.removals, kept).values() {
            for (id, _, thread) in &removal.messages {
                self.gone.remove(&id.to_bytes());
                if let Some(list) = self.gone_from.get_mut(thread) {
                    list.retain(|(_, removed)| *removed > last);
                    if list.is_empty() {
                        self.gone_from.remove(thread);
                    }
                }
            }
            for (id, ..) in &removal.mailboxes {
                self.gone.remove(&id.to_bytes());
            }
        }
    }

    fn link(&mut self, letter: &Arc<Letter>) {
        let message = &letter.message;
        let (id, when) = (message.id, (message.received, message.id));
        for (mailbox, place) in &message.places {
            self.places
                .entry(*mailbox)
                .or_default()
                .insert(place.uid, id);
        }
        self.threads.entry(message.thread).or_default().insert(when);
        self.users.entry(message.object).or_default().insert(id);
        for key in &letter.keys {
            self.by_key.entry(*key).or_default().insert(when);
        }
    }

    fn unlink(&mut self, letter: &Letter) {
        let message = &letter.message;
        let (id, when) = (message.id, (message.received, message.id));
        for (mailbox, place) in &message.places {
            if let Some(places) = self.places.get_mut(mailbox) {
                places.remove(&place.uid);
            }
        }
        take(&mut self.threads, &message.thread, &when);
        take(&mut self.users, &message.object, &id);
        for key in &letter.keys {
            take(&mut self.by_key, key, &when);
        }
    }

    fn put(&mut self, change: Change) {
        match change {
            Change::Folder(id, Some(folder)) => {
                self.validity = self.validity.max(folder.mailbox.uid_validity.0.get());
                self.places.entry(id).or_default();
                self.folders.insert(id, folder);
                self.counts.insert(id, OnceLock::new());
            }
            Change::Folder(id, None) => {
                self.folders.remove(&id);
                self.places.remove(&id);
                self.counts.remove(&id);
            }
            Change::Letter(id, letter) => {
                if let Some(old) = self.letters.remove(&id) {
                    self.unlink(&old);
                }
                if let Some(letter) = letter {
                    self.link(&letter);
                    self.letters.insert(id, letter);
                }
            }
            Change::Seen(key, Some(seen)) => {
                self.seen.insert(key, seen);
            }
            Change::Seen(key, None) => {
                self.seen.remove(&key);
            }
            Change::Loose(id, loose) => {
                let old = self.loose.remove(&id).and_then(|l| l.upload);
                if let Some(old) = old {
                    self.uploads.remove(&old.write);
                }
                if let Some(loose) = loose {
                    if let Some(upload) = loose.upload {
                        self.uploads.insert(upload.write, id);
                    }
                    self.loose.insert(id, loose);
                }
            }
            Change::Removal((commit, part), Some(removal)) => {
                let gone = |made, thread| Gone {
                    made,
                    removed: commit,
                    thread,
                };
                for &(id, made, thread) in &removal.messages {
                    self.gone.insert(id.to_bytes(), gone(made, Some(thread)));
                    let thread = self.gone_from.entry(thread).or_default();
                    thread.push((made, commit));
                }
                for &(id, made, validity) in &removal.mailboxes {
                    self.gone.insert(id.to_bytes(), gone(made, None));
                    self.validity = self.validity.max(validity.0.get());
                }
                self.removals.insert((commit, part), removal);
            }
            Change::Removal(key, None) => {
                self.removals.remove(&key);
            }
        }
    }

    /// Adds every mailbox these threads are in. An unread message counts in all of them, so a change
    /// to one message can change the counts of a mailbox it isn't in.
    fn count_threads(&self, threads: &BTreeSet<ThreadId>, counts: &mut BTreeSet<MailboxId>) {
        for &thread in threads {
            for letter in self.thread(thread) {
                counts.extend(letter.message.places.keys());
            }
        }
    }

    fn touch(&mut self, commit: Commit, at: Option<Time>) -> &mut Touched {
        self.touched.entry(commit).or_insert_with(|| Touched {
            at,
            messages: Vec::new(),
            mailboxes: Vec::new(),
            counts: BTreeSet::new(),
        })
    }
}

impl ledger::State for MailState {
    type Change = Change;

    fn write(change: &Change) -> Record {
        change.write()
    }

    fn read(&self, record: &Record) -> Option<Change> {
        Change::read(record, self.incarnation)
    }

    fn apply(&mut self, commit: Commit, time: Time, changes: Vec<Change>) {
        let (mut messages, mut mailboxes) = (Vec::new(), Vec::new());
        let (mut threads, mut counts) = (BTreeSet::new(), BTreeSet::new());
        for change in &changes {
            match change {
                Change::Letter(id, new) => {
                    threads.extend(self.letters.get(id).map(|l| l.message.thread));
                    threads.extend(new.as_ref().map(|l| l.message.thread));
                    messages.extend(new.is_some().then_some(*id));
                }
                // It's here as well when only its next UID changed.
                Change::Folder(id, Some(f)) if f.mailbox.modified == commit => {
                    mailboxes.push(*id);
                }
                _ => {}
            }
        }
        let trash = self.with_role(Role::Trash);
        self.count_threads(&threads, &mut counts);
        for change in changes {
            self.put(change);
        }
        self.count_threads(&threads, &mut counts);
        if self.with_role(Role::Trash) != trash {
            // Its unread threads count apart, so this can change any mailbox's.
            counts.extend(self.folders.keys());
        }
        for id in &counts {
            if let Some(folder) = self.folders.get_mut(id) {
                folder.counted = commit;
                self.counts.insert(*id, OnceLock::new());
            }
        }
        self.commit = commit;
        let touched = self.touch(commit, Some(time));
        touched.messages = messages;
        touched.mailboxes = mailboxes;
        touched.counts = counts;
    }

    fn restore(&mut self, changes: Vec<Change>) {
        for change in changes {
            self.put(change);
        }
        // Each thing where it was last touched: what happened to it before then makes no difference
        // to a client that hears of it now.
        let letters: Vec<_> = self.letters.values().cloned().collect();
        for letter in letters {
            let message = &letter.message;
            for commit in BTreeSet::from([letter.made, message.modified]) {
                self.touch(commit, None).messages.push(message.id);
            }
        }
        let folders: Vec<_> = self.folders.values().cloned().collect();
        for folder in folders {
            let id = folder.mailbox.id;
            for commit in BTreeSet::from([folder.made, folder.mailbox.modified]) {
                self.touch(commit, None).mailboxes.push(id);
            }
            self.touch(folder.counted, None).counts.insert(id);
        }
    }

    fn settle(&mut self, last: Commit, forgotten: Commit) {
        self.commit = last;
        self.forgotten = forgotten;
        self.touched = self.touched.split_off(&forgotten.next());
    }

    fn whole(&self) -> (Commit, Vec<Change>) {
        let folders = self.folders.iter();
        let folders = folders.map(|(id, f)| Change::Folder(*id, Some(f.clone())));
        let letters = self.letters.iter();
        let letters = letters.map(|(id, l)| Change::Letter(*id, Some(l.clone())));
        let seen = self.seen.iter();
        let seen = seen.map(|(key, s)| Change::Seen(*key, Some(s.clone())));
        let loose = self.loose.iter();
        let loose = loose.map(|(id, l)| Change::Loose(*id, Some(*l)));
        let removals = self.removals.iter().flat_map(|(key, removal)| {
            let whole = Change::Removal(*key, Some(removal.clone()));
            tombstones(removal).chain([whole])
        });
        let all = removals.chain(folders).chain(letters).chain(seen);
        (self.forgotten.next(), all.chain(loose).collect())
    }
}
