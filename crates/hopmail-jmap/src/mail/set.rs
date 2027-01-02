//! What the `set` methods share (RFC 8620 section 5.3): one call is one commit (FLO.6).

use hopmail_model::{Applied, Error, MailChange, MailWrite, OnRefusal, Refusal, State, Written};
use serde_json::{Map, Value, json};

use super::changes::{Kind, check_state};
use crate::core::{answer, at_most, or_null};
use crate::table::Answer;
use crate::{Args, Call, Failure};

/// How often a write is made anew because something else was written since its reading.
const TRIES: usize = 8;

/// The arguments.
pub(crate) struct Set {
    pub(crate) if_in_state: Option<String>,
    pub(crate) create: Map<String, Value>,
    pub(crate) update: Map<String, Value>,
    pub(crate) destroy: Vec<String>,
}

impl Set {
    pub(crate) fn take(call: &Call<'_>, args: &mut Args) -> Result<Self, Failure> {
        call.account(args)?;
        let set = Self {
            if_in_state: args.text("ifInState")?,
            create: args.object("create")?.unwrap_or_default(),
            update: args.object("update")?.unwrap_or_default(),
            destroy: args.texts("destroy")?.unwrap_or_default(),
        };
        let all = set.create.len() + set.update.len() + set.destroy.len();
        at_most(all, call.limits().objects_in_set)?;
        Ok(set)
    }

    /// Whether `id`, as the client wrote it or by what it stands for, is to be destroyed too.
    pub(crate) fn destroys<T: std::str::FromStr + PartialEq>(
        &self,
        call: &Call<'_>,
        id: &T,
    ) -> bool {
        let mut all = self.destroy.iter();
        all.any(|other| call.id::<T>(other).as_ref() == Some(id))
    }
}

/// Which record of the call a change is for.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum For {
    /// The one with this creation id.
    Create(String),
    /// The one with this id, as the client wrote it.
    Update(String),
    /// The one with this id, as the client wrote it.
    Destroy(String),
    /// None: it only makes way for others.
    Nothing,
}

/// What to write, and what's refused already.
#[derive(Default)]
pub(crate) struct Plan {
    pub(crate) changes: Vec<(For, MailChange)>,
    pub(crate) outcome: Outcome,
}

impl Plan {
    pub(crate) fn add(&mut self, what: For, change: MailChange) {
        self.changes.push((what, change));
    }
}

/// What has become of each record.
#[derive(Default)]
pub(crate) struct Outcome {
    pub(crate) created: Map<String, Value>,
    pub(crate) updated: Map<String, Value>,
    pub(crate) destroyed: Vec<String>,
    not_created: Map<String, Value>,
    not_updated: Map<String, Value>,
    not_destroyed: Map<String, Value>,
}

impl Outcome {
    pub(crate) fn refuse(&mut self, what: For, why: &Failure) {
        let (list, id) = match what {
            For::Create(id) => (&mut self.not_created, id),
            For::Update(id) => (&mut self.not_updated, id),
            For::Destroy(id) => (&mut self.not_destroyed, id),
            For::Nothing => return,
        };
        list.entry(id).or_insert_with(|| why.to_json().into());
    }

    /// The answer, with both states.
    pub(crate) fn answer(self, call: &Call<'_>, states: &(Value, State)) -> Answer {
        answer(json!({
            "accountId": call.account.to_string(),
            "oldState": states.0,
            "newState": states.1.to_string(),
            "created": or_null(self.created),
            "updated": or_null(self.updated),
            "destroyed": if self.destroyed.is_empty() { Value::Null } else { json!(self.destroyed) },
            "notCreated": or_null(self.not_created),
            "notUpdated": or_null(self.not_updated),
            "notDestroyed": or_null(self.not_destroyed),
        }))
    }
}

/// The tries a `set` has.
///
/// A write is planned from what was read, and made only if nothing has changed since: so the old
/// state told to the client is the one right before the new. Under a stream of other writes the
/// last try goes ahead all the same, and tells no old state.
pub(crate) struct Tries {
    left: usize,
    now: Option<State>,
}

impl Tries {
    pub(crate) fn new() -> Self {
        Self {
            left: TRIES,
            now: None,
        }
    }

    /// Checks `ifInState` alone, and gives the state there is.
    pub(crate) async fn check(
        &self,
        call: &Call<'_>,
        kind: Kind,
        if_in_state: Option<&str>,
    ) -> Result<State, Failure> {
        let now = call.state().await?;
        check_state(call, kind, if_in_state, now).await?;
        Ok(now)
    }

    /// Starts the next one: checks `ifInState`. Read what's needed afterwards.
    pub(crate) async fn next(
        &mut self,
        call: &Call<'_>,
        kind: Kind,
        if_in_state: Option<&str>,
    ) -> Result<(), Failure> {
        self.left = self.left.saturating_sub(1);
        let now = self.check(call, kind, if_in_state).await?;
        // A client that named a state never gets its write made on another.
        let last = self.left == 0 && if_in_state.is_none();
        self.now = (!last).then_some(now);
        Ok(())
    }

    /// Whether the write is made only if everything is still as it was read.
    pub(crate) fn is_sure(&self) -> bool {
        self.now.is_some()
    }

    /// Makes the changes. `None` if something else was written in between: plan anew.
    pub(crate) async fn write(
        &self,
        call: &Call<'_>,
        changes: &[(For, MailChange)],
        on_refusal: OnRefusal,
    ) -> Result<Option<((Value, State), Vec<Result<Applied, Refusal>>)>, Failure> {
        if changes.is_empty() {
            let now = match self.now {
                Some(now) => now,
                None => call.state().await?,
            };
            return Ok(Some(((json!(now.to_string()), now), Vec::new())));
        }
        let all = changes.iter().map(|(_, change)| change.clone());
        let mut write = MailWrite::new(all.collect());
        write.if_state = self.now;
        write.on_refusal = on_refusal;
        match make(call, &write).await {
            Err(Error::Stale) if self.left > 0 => Ok(None),
            Err(Error::Stale) => Err(Failure::new("serverUnavailable")),
            Ok(written) => {
                let old = self.now.map(|now| now.to_string());
                Ok(Some(((json!(old), written.state), written.answers)))
            }
            Err(error) => Err(error.into()),
        }
    }
}

/// Writes, and asks again under the same id if the answer was lost (FLO.9).
async fn make(call: &Call<'_>, write: &MailWrite) -> Result<Written, Error> {
    let mail = call.session.mail()?;
    match mail.write(write).await {
        Err(Error::Unavailable) => mail.write(write).await,
        answer => answer,
    }
}
