//! `changes`, for all three kinds of record (RFC 8620 section 5.2), and `ifInState`.
//!
//! The account has one state, whatever the type: its incarnation and commit. A page of changes
//! ends after a commit, as the store's does. One commit can have more changes than a client wants
//! at once, though, so there are states within one too: after so many of the changes that lead
//! from one commit to the next.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use hopmail_model::{Commit, Error, Mail, MailChanges, Message, MessageId, State, ThreadId};
use serde_json::json;

use crate::args::required;
use crate::core::answer;
use crate::table::Answer;
use crate::{Args, Call, Failure};

/// How many pages without anything of the type are skipped before the client has to ask again.
const MAX_EMPTY: usize = 64;

/// What `changes` is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Mailbox,
    Thread,
    Email,
}

/// Where a client is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct At {
    state: State,
    /// How many of the changes that lead from there to this commit it has too, counting places.
    /// See [`fates`].
    within: Option<(Commit, usize)>,
}

impl fmt::Display for At {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.state.fmt(f)?;
        match self.within {
            Some((to, done)) => write!(f, "-{to}-{done}"),
            None => Ok(()),
        }
    }
}

impl FromStr for At {
    type Err = ();
    fn from_str(s: &str) -> Result<Self, ()> {
        let mut pieces = s.splitn(3, '-');
        let (incarnation, commit) = (pieces.next(), pieces.next());
        let state = format!("{}-{}", incarnation.ok_or(())?, commit.ok_or(())?);
        let within = match pieces.next() {
            None => None,
            Some(rest) => {
                let (to, done) = rest.split_once('-').ok_or(())?;
                let to = Commit(to.parse().map_err(|_| ())?);
                Some((to, done.parse().map_err(|_| ())?))
            }
        };
        let at = Self {
            state: state.parse().map_err(|_| ())?,
            within,
        };
        if at.to_string() == s { Ok(at) } else { Err(()) }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fate {
    Created,
    Updated,
    /// Only the counts of a mailbox may be others.
    Counted,
    Destroyed,
}

/// What has become of the records of one kind.
///
/// Each has a place that's the same every time these changes are asked for, whatever has happened
/// since, because a client may come back for the rest. A place is empty if there's nothing to tell.
async fn fates(
    call: &Call<'_>,
    kind: Kind,
    changes: &MailChanges,
) -> Result<Vec<Option<(Fate, String)>>, Error> {
    fn list<T: ToString>(fate: Fate, ids: &[T]) -> impl Iterator<Item = (Fate, String)> {
        ids.iter().map(move |id| (fate, id.to_string()))
    }
    fn all<T: ToString>(changes: &hopmail_model::IdChanges<T>) -> Vec<(Fate, String)> {
        let created = list(Fate::Created, &changes.created);
        let updated = list(Fate::Updated, &changes.updated);
        let destroyed = list(Fate::Destroyed, &changes.destroyed);
        created.chain(updated).chain(destroyed).collect()
    }
    let messages = &changes.messages;
    let all = match kind {
        Kind::Mailbox => {
            let mut all = all(&changes.mailboxes);
            all.extend(list(Fate::Counted, &changes.counts));
            all
        }
        Kind::Email => {
            let hidden = hidden(call, &[&messages.created[..], &messages.updated].concat()).await?;
            let hidden: BTreeSet<_> = hidden.iter().map(ToString::to_string).collect();
            let mut all = all(messages);
            for (fate, id) in &mut all {
                if hidden.contains(id) {
                    *fate = Fate::Destroyed;
                }
            }
            all
        }
        Kind::Thread => {
            let mut all: Vec<_> = all(&changes.threads).into_iter().map(Some).collect();
            all.extend(rethreaded(call, changes).await?);
            return Ok(all);
        }
    };
    Ok(all.into_iter().map(Some).collect())
}

/// The threads that JMAP may show other emails of, though the store lists no change of them: one
/// place for each message that changed, and the thread at the first of its messages.
///
/// An email leaves its thread when IMAP marks it deleted, and is back when the mark is taken away.
/// The store doesn't tell that from any other change of a message, so every thread with one is told.
async fn rethreaded(
    call: &Call<'_>,
    changes: &MailChanges,
) -> Result<Vec<Option<(Fate, String)>>, Error> {
    let listed = &changes.threads;
    let listed = [&listed.created, &listed.updated, &listed.destroyed];
    let mut seen: BTreeSet<ThreadId> = listed.into_iter().flatten().copied().collect();
    let updated = &changes.messages.updated;
    let thread = |m: Message| Some((m.id, (m.thread, m.visible())));
    let messages = super::pick(call.session, updated, thread).await?;
    let messages: BTreeMap<_, _> = messages.into_iter().collect();
    let shown = messages.values().filter(|(_, visible)| *visible);
    let shown: BTreeSet<_> = shown.map(|(thread, _)| *thread).collect();
    let firsts = updated.iter().map(|id| {
        let thread = messages.get(id)?.0;
        seen.insert(thread).then_some(thread)
    });
    let firsts: Vec<_> = firsts.collect();
    let unsure = firsts.iter().flatten().filter(|id| !shown.contains(id));
    let unsure: Vec<_> = unsure.copied().collect();
    let emails = super::thread::emails(call, &unsure).await?;
    let empty = unsure.iter().zip(emails).filter(|(_, all)| all.is_empty());
    let empty: BTreeSet<_> = empty.map(|(id, _)| *id).collect();
    let fate = |id| {
        if empty.contains(&id) {
            Fate::Destroyed
        } else {
            Fate::Updated
        }
    };
    let told = firsts.into_iter();
    Ok(told
        .map(|id| id.map(|id| (fate(id), id.to_string())))
        .collect())
}

/// Those of `ids` that are there but not for JMAP.
async fn hidden(call: &Call<'_>, ids: &[MessageId]) -> Result<Vec<MessageId>, Error> {
    let hidden = |m: Message| (!m.visible()).then_some(m.id);
    super::pick(call.session, ids, hidden).await
}

/// Some changes.
struct Page {
    to: At,
    more: bool,
    fates: Vec<(Fate, String)>,
}

/// At most `max` changes since `since`.
async fn page(
    call: &Call<'_>,
    mail: &dyn Mail,
    kind: Kind,
    since: At,
    max: usize,
) -> Result<Page, Error> {
    let mut since = since;
    let mut ask = if since.within.is_some() { 1 } else { max };
    for empty in 1.. {
        let changes = mail.changes(since.state, Some(ask)).await?;
        let skip = match since.within {
            None => 0,
            // What followed has undone some of it, so the same list can't be had again.
            Some((to, _)) if to != changes.state.commit => return Err(Error::CannotCalculate),
            Some((_, done)) => done,
        };
        let places = fates(call, kind, &changes).await?;
        if places.iter().skip(skip).flatten().count() > max && ask > 1 {
            // Ask for the next commit alone, or as close to that as can be.
            ask = 1;
            continue;
        }
        // Where the first one is that no longer fits.
        let told = places.iter().enumerate().skip(skip);
        let told = told.filter(|(_, fate)| fate.is_some());
        let rest = told.map(|(at, _)| at).nth(max);
        let fates = places.into_iter().take(rest.unwrap_or(usize::MAX));
        let fates: Vec<_> = fates.skip(skip).flatten().collect();
        let after = At {
            state: changes.state,
            within: None,
        };
        if let Some(rest) = rest {
            let to = At {
                within: Some((changes.state.commit, rest)),
                ..since
            };
            return Ok(Page {
                to,
                more: true,
                fates,
            });
        }
        if !fates.is_empty() || !changes.more || empty >= MAX_EMPTY {
            return Ok(Page {
                to: after,
                more: changes.more,
                fates,
            });
        }
        (since, ask) = (after, max);
    }
    Err(Error::CannotCalculate)
}

/// The method.
pub(crate) async fn changes(call: &mut Call<'_>, mut args: Args, kind: Kind) -> Answer {
    let account = call.account(&mut args)?;
    let since = required("sinceState", args.text("sinceState")?)?;
    let max = args.count("maxChanges")?;
    args.finish()?;
    if max == Some(0) {
        return Err(Failure::arguments("maxChanges must be more than 0"));
    }
    let at = since.parse().map_err(|()| Error::CannotCalculate)?;
    let most = call.limits().changes;
    let max = max.map_or(most, |max| usize::try_from(max).unwrap_or(most).min(most));
    let page = page(call, call.mail()?, kind, at, max).await?;
    let of = |fates: &[Fate]| {
        let some = page.fates.iter().filter(|(fate, _)| fates.contains(fate));
        some.map(|(_, id)| id.as_str()).collect::<Vec<_>>()
    };
    let updated = of(&[Fate::Updated, Fate::Counted]);
    let mut all = json!({
        "accountId": account.to_string(),
        "oldState": since,
        "newState": page.to.to_string(),
        "hasMoreChanges": page.more,
        "created": of(&[Fate::Created]),
        "updated": updated,
        "destroyed": of(&[Fate::Destroyed]),
    });
    if kind == Kind::Mailbox {
        let only_counts = !updated.is_empty() && of(&[Fate::Updated]).is_empty();
        all["updatedProperties"] = json!(only_counts.then_some(super::mailbox::COUNTS));
    }
    answer(all)
}

/// Refuses with `stateMismatch` unless nothing of `kind` has changed between the state a client
/// gave and `now`. The commits of other types don't count against it (FLO.8).
pub(crate) async fn check_state(
    call: &Call<'_>,
    kind: Kind,
    given: Option<&str>,
    now: State,
) -> Result<(), Failure> {
    let Some(given) = given.filter(|given| *given != now.to_string()) else {
        return Ok(());
    };
    let stale = || Failure::new("stateMismatch");
    let since: At = given.parse().map_err(|()| stale())?;
    let page = match page(call, call.mail()?, kind, since, call.limits().changes).await {
        Err(Error::CannotCalculate) => return Err(stale()),
        page => page?,
    };
    if page.fates.is_empty() && !page.more && page.to.state == now {
        Ok(())
    } else {
        Err(stale())
    }
}

#[cfg(test)]
mod tests {
    use hopmail_model::Incarnation;

    use super::*;

    #[test]
    fn a_place_within_a_commit_has_one_spelling() {
        let state = State {
            incarnation: Incarnation::random(),
            commit: Commit(7),
        };
        let whole = At {
            state,
            within: None,
        };
        let within = At {
            state,
            within: Some((Commit(8), 50)),
        };
        assert_eq!(whole.to_string(), state.to_string());
        for at in [whole, within] {
            assert_eq!(at.to_string().parse(), Ok(at));
        }
        for bad in ["-", "-8", "-8-", "-8-050", "-+8-50", "-8-50-1"] {
            assert!(format!("{state}{bad}").parse::<At>().is_err(), "{bad}");
        }
    }
}
