//! Making, changing and destroying emails (RFC 8621 sections 4.6 to 4.8).

use std::collections::{BTreeMap, BTreeSet};

use hopmail_model::{
    Applied, HeaderForm, HeaderValue, Keyword, MailChange, MailboxId, Message, MessageId,
    MessageUpdate, NewMessage, ObjectId, OnRefusal, Outcome, Parsed, Plaintext, Problem, Refusal,
    SetChange, Time,
};
use serde_json::{Map, Value, json};

use super::changes::Kind;
use super::compose::{Blobs, blobs_of, compose};
use super::email::{View, show};
use super::search::read_utc_date;
use super::set::{For, Outcome as Done, Plan, Set, Tries};
use super::{mailboxes_of, visible};
use crate::args::required;
use crate::blob::{BlobId, not_kept, upload};
use crate::core::{accounts, at_most};
use crate::record::{Record, text};
use crate::table::Answer;
use crate::{Args, Call, Failure};

/// A set as JMAP writes it: an object whose every value is `true`.
fn members<T: Ord>(value: Value, read: impl Fn(&str) -> Option<T>) -> Option<BTreeSet<T>> {
    let Value::Object(map) = value else {
        return None;
    };
    let one = |(name, value): (&String, &Value)| (*value == json!(true)).then(|| read(name))?;
    map.iter().map(one).collect()
}

fn keyword(name: &str) -> Option<Keyword> {
    name.parse().ok()
}

/// Takes what only the store knows of a new email: its mailboxes, keywords and when it came.
fn new_message(call: &Call<'_>, record: &mut Record) -> NewMessage {
    let mailboxes = record.take("mailboxIds", |v| members(v, |id| call.id(id)));
    let mailboxes = mailboxes.unwrap_or_default();
    if mailboxes.is_empty() {
        record.wrong("mailboxIds");
    }
    // Both are filled in, or the email is refused.
    let mut new = NewMessage::new(ObjectId::random(), MailboxId::random());
    new.mailboxes = mailboxes;
    let keywords = record.take("keywords", |v| members(v, keyword));
    new.keywords = keywords.unwrap_or_default();
    new.received = record.take("receivedAt", |v| read_utc_date(&text(v)?));
    new
}

/// What a client is told of an email it made.
fn made(message: &Message) -> Value {
    json!({
        "id": message.id.to_string(),
        "blobId": BlobId::whole(message.object).to_string(),
        "threadId": message.thread.to_string(),
        "size": message.size,
    })
}

/// Why the store refused a change, in the client's terms.
fn refused(change: &MailChange, why: Refusal) -> Failure {
    let too_many = |keywords: bool, mailboxes: bool| {
        Failure::new(match (keywords, mailboxes) {
            (true, _) => "tooManyKeywords",
            (_, true) => "tooManyMailboxes",
            _ => "overQuota",
        })
    };
    match (why, change) {
        (Refusal::NotFound, _) => Failure::new("notFound"),
        (Refusal::NoSuchMailbox | Refusal::NoMailbox, _) => Failure::properties(["mailboxIds"]),
        (Refusal::NoSuchObject, _) => Failure::properties(["blobId"]),
        (Refusal::OverLimit, MailChange::AddMessage(new)) => {
            too_many(!new.keywords.is_empty(), new.mailboxes.len() > 1)
        }
        (Refusal::OverLimit, MailChange::UpdateMessage(update)) => too_many(
            update.keywords != SetChange::Keep,
            update.mailboxes != SetChange::Keep,
        ),
        _ => Failure::new("serverFail"),
    }
}

/// Reads the blobs an email to create is made from, if they aren't too large together. One that's
/// in it twice counts twice.
async fn read_blobs(call: &mut Call<'_>, email: &Map<String, Value>) -> Result<Blobs, Failure> {
    let objects = call.session.objects();
    let mut blobs = Blobs::new();
    let mut room = call.limits.attachments_size();
    let mut open = None;
    for (name, times) in blobs_of(email) {
        let mut bytes = None;
        // Creation ids can be any number of names for one part, and each time it's decoded.
        open = open.filter(|_| !name.starts_with('#'));
        if let Some(id) = call.id::<BlobId>(&name)
            && let part = id.read_part(call, &mut open).await?
            && let Some(size) = match &part {
                Some(part) => Some(part.len() as u64),
                None if id.as_object().is_none() => None,
                None => id.size(objects, call.parser).await?,
            }
        {
            room = size
                .checked_mul(times)
                .and_then(|size| room.checked_sub(size))
                .ok_or_else(|| Failure::new("tooLarge"))?;
            bytes = match part {
                None => id.read(objects, call.parser).await?,
                part => part,
            };
        }
        blobs.insert(name, bytes);
    }
    Ok(blobs)
}

/// Writes the message for an email to create, and keeps it.
async fn create(call: &mut Call<'_>, email: &Value, host: &str) -> Result<NewMessage, Failure> {
    let mut record = Record::new(email.clone())?;
    let mut new = new_message(call, &mut record);
    let blobs = match email {
        Value::Object(email) => read_blobs(call, email).await?,
        _ => Blobs::new(),
    };
    let message = compose(record, &blobs, host, call.limits.upload_size)?;
    if message.len() as u64 > call.limits.upload_size {
        return Err(Failure::new("tooLarge"));
    }
    new.object = upload(call.session.objects(), message)
        .await
        .map_err(not_kept)?
        .id;
    Ok(new)
}

/// What a client wants an email to be, still in its own words.
#[derive(Default)]
struct Patch {
    keywords: Wish<Keyword>,
    mailboxes: Wish<MailboxId>,
    /// What can't change. It may be given if it's as it was.
    others: Map<String, Value>,
}

/// What's to become of a set.
struct Wish<T> {
    whole: Option<BTreeSet<T>>,
    add: BTreeSet<T>,
    remove: BTreeSet<T>,
}

impl<T> Default for Wish<T> {
    fn default() -> Self {
        Self {
            whole: None,
            add: BTreeSet::new(),
            remove: BTreeSet::new(),
        }
    }
}

impl<T: Ord + Clone> Wish<T> {
    fn after(&self, now: &BTreeSet<T>) -> BTreeSet<T> {
        match &self.whole {
            Some(whole) => whole.clone(),
            None => now
                .difference(&self.remove)
                .chain(&self.add)
                .cloned()
                .collect(),
        }
    }
}

impl Patch {
    fn read(call: &Call<'_>, patch: &Value) -> Result<Self, Failure> {
        let mut record = Record::new(patch.clone())?;
        let mut read = Self::default();
        for path in record.names() {
            let value = record.value(&path).unwrap_or_default();
            let mut steps = path.split('/');
            let property = steps.next().unwrap_or_default();
            let Some(step) = steps.next() else {
                let good = match property {
                    "keywords" => {
                        // By default there are none.
                        read.keywords.whole = if value.is_null() {
                            Some(BTreeSet::new())
                        } else {
                            members(value, keyword)
                        };
                        read.keywords.whole.is_some()
                    }
                    "mailboxIds" => {
                        read.mailboxes.whole = members(value, |id| call.id(id));
                        read.mailboxes.whole.is_some()
                    }
                    _ => {
                        read.others.insert(path.clone(), value);
                        true
                    }
                };
                if !good {
                    record.wrong(&path);
                }
                continue;
            };
            let whole = patch.get(property).is_some();
            if steps.next().is_some() || whole || !["keywords", "mailboxIds"].contains(&property) {
                return Err(Failure::new("invalidPatch"));
            }
            let name = step.replace("~1", "/").replace("~0", "~");
            let good = match (property, &value) {
                ("keywords", Value::Null) => {
                    read.keywords.remove.extend(keyword(&name));
                    true
                }
                ("keywords", Value::Bool(true)) => {
                    let keyword = keyword(&name);
                    let good = keyword.is_some();
                    read.keywords.add.extend(keyword);
                    good
                }
                (_, Value::Null) => {
                    read.mailboxes.remove.extend(call.id::<MailboxId>(&name));
                    true
                }
                (_, Value::Bool(true)) => {
                    let id = call.id::<MailboxId>(&name);
                    read.mailboxes.add.extend(id);
                    id.is_some()
                }
                _ => false,
            };
            if !good {
                record.wrong(&path);
            }
        }
        record.finish()?;
        Ok(read)
    }

    /// The changes that make `message` what's wished for. All but the last take away marks that
    /// IMAP has set, which JMAP doesn't show.
    fn changes(&self, message: &Message) -> Result<Vec<MessageUpdate>, Failure> {
        let mut update = MessageUpdate::new(message.id);
        let keywords = self.keywords.after(&message.keywords);
        let add = keywords.difference(&message.keywords).cloned().collect();
        let remove = message.keywords.difference(&keywords).cloned().collect();
        update.keywords = patch(add, remove);
        let now: BTreeSet<_> = mailboxes_of(message).collect();
        let mailboxes = self.mailboxes.after(&now);
        if mailboxes.is_empty() {
            return Err(Failure::properties(["mailboxIds"]).because("it has to be in one"));
        }
        let add: BTreeSet<_> = mailboxes.difference(&now).copied().collect();
        let back = add.iter().filter(|id| message.places.contains_key(id));
        let back = back.map(|id| {
            let mut update = MessageUpdate::new(message.id);
            update.deleted = Some((*id, false));
            update
        });
        let mut all: Vec<_> = back.collect();
        update.mailboxes = patch(add, now.difference(&mailboxes).copied().collect());
        all.push(update);
        Ok(all)
    }
}

fn patch<T: Ord>(add: BTreeSet<T>, remove: BTreeSet<T>) -> SetChange<T> {
    if add.is_empty() && remove.is_empty() {
        SetChange::Keep
    } else {
        SetChange::Patch { add, remove }
    }
}

/// Names what a client wants to be other than it is, though it can't change.
async fn check_others(
    call: &mut Call<'_>,
    message: &Message,
    others: &Map<String, Value>,
) -> Result<(), Failure> {
    // All in one view, so that the message is read once.
    let known = |name: &&String| View::of(vec![(*name).clone()]).is_ok();
    let view = View::of(others.keys().filter(known).cloned().collect())?;
    let shown = show(call, &view, std::slice::from_ref(message)).await?;
    let mut wrong = Vec::new();
    for (name, value) in others {
        if shown.first().and_then(|email| email.get(name)) != Some(value) {
            wrong.push(name.as_str());
        }
    }
    if wrong.is_empty() {
        Ok(())
    } else {
        Err(Failure::properties(wrong))
    }
}

/// Plans one try of the updates and removals, from what the emails are now.
async fn plan(call: &mut Call<'_>, set: &Set) -> Result<Plan, Failure> {
    let mut plan = Plan::default();
    let ids = set.update.keys().chain(&set.destroy);
    let ids: BTreeSet<MessageId> = ids.filter_map(|id| call.id(id)).collect();
    let ids: Vec<_> = ids.into_iter().collect();
    let messages = visible(call.session, &ids).await?;
    let messages: BTreeMap<_, _> = messages.iter().map(|m| (m.id, m)).collect();
    for (id, patch) in &set.update {
        let what = For::Update(id.clone());
        let message = call.id::<MessageId>(id).and_then(|id| messages.get(&id));
        let Some(message) = message else {
            plan.outcome.refuse(what, &Failure::new("notFound"));
            continue;
        };
        if set.destroys(call, &message.id) {
            plan.outcome.refuse(what, &Failure::new("willDestroy"));
            continue;
        }
        let changes = match Patch::read(call, patch) {
            Ok(patch) => match check_others(call, message, &patch.others).await {
                Ok(()) => patch.changes(message),
                Err(why) => Err(why),
            },
            Err(why) => Err(why),
        };
        match changes {
            Ok(mut changes) => {
                let last = changes.pop();
                for change in changes {
                    plan.add(For::Nothing, MailChange::UpdateMessage(change));
                }
                if let Some(last) = last {
                    plan.add(what, MailChange::UpdateMessage(last));
                }
            }
            Err(why) => plan.outcome.refuse(what, &why),
        }
    }
    let mut seen = BTreeSet::new();
    for id in &set.destroy {
        let what = For::Destroy(id.clone());
        let message = call
            .id::<MessageId>(id)
            .filter(|id| messages.contains_key(id));
        let Some(message) = message else {
            plan.outcome.refuse(what, &Failure::new("notFound"));
            continue;
        };
        if seen.insert(message) {
            let change = MailChange::RemoveMessage {
                message,
                unchanged_since: None,
            };
            plan.add(what, change);
        }
    }
    Ok(plan)
}

/// Writes down what became of each change.
fn note(
    call: &mut Call<'_>,
    done: &mut Done,
    changes: &[(For, MailChange)],
    answers: Vec<Result<Applied, Refusal>>,
) {
    for ((what, change), answer) in changes.iter().zip(answers) {
        match (what, answer) {
            (_, Err(why)) => done.refuse(what.clone(), &refused(change, why)),
            (For::Create(creation), Ok(Applied::Message(message))) => {
                call.made(creation, &message.id);
                done.created.insert(creation.clone(), made(&message));
            }
            (For::Update(id), Ok(_)) => {
                done.updated.insert(id.clone(), Value::Null);
            }
            (For::Destroy(id), Ok(_)) => done.destroyed.push(id.clone()),
            _ => {}
        }
    }
}

/// `Email/set`.
pub(crate) async fn set(call: &mut Call<'_>, mut args: Args) -> Answer {
    let set = Set::take(call, &mut args)?;
    args.finish()?;
    let mut tries = Tries::new();
    // Before any message is written for nothing.
    tries
        .check(call, Kind::Email, set.if_in_state.as_deref())
        .await?;
    let host = host(call).await?;
    let mut new = Vec::new();
    for (creation, email) in &set.create {
        new.push((creation, create(call, email, &host).await));
    }
    loop {
        tries
            .next(call, Kind::Email, set.if_in_state.as_deref())
            .await?;
        let Plan {
            changes,
            mut outcome,
        } = plan(call, &set).await?;
        let mut all = Vec::new();
        for (creation, new) in &new {
            let what = For::Create((*creation).clone());
            match new {
                Ok(new) => all.push((what, MailChange::AddMessage(new.clone()))),
                Err(why) => outcome.refuse(what, why),
            }
        }
        all.extend(changes);
        if let Some((states, answers)) = tries.write(call, &all, OnRefusal::MakeTheRest).await? {
            note(call, &mut outcome, &all, answers);
            return outcome.answer(call, &states);
        }
    }
}

/// What the account's `Message-ID`s end in.
async fn host(call: &Call<'_>) -> Result<String, Failure> {
    let profile = call.session.profile().await?;
    let address = profile.addresses.first();
    let host = address.map(|address| address.domain().to_owned());
    Ok(host.unwrap_or_else(|| "localhost".to_owned()))
}

/// When a message came, by its newest `Received` field.
async fn received(call: &Call<'_>, parsed: &Parsed, message: &Plaintext) -> Option<Time> {
    let mut all = parsed.root.as_ref()?.headers.iter();
    let newest = all.find(|h| h.name.eq_ignore_ascii_case("Received"))?;
    let value = message.slice(newest.value);
    let date = value.iter().rposition(|b| *b == b';')? + 1;
    let date = value[date..].to_vec().into();
    match call.parser.header(HeaderForm::Date, date).await {
        HeaderValue::Date(Some(date)) => Some(date.at),
        _ => None,
    }
}

/// An `EmailImport`.
async fn read_import(call: &Call<'_>, email: &Value) -> Result<NewMessage, Failure> {
    let mut record = Record::new(email.clone())?;
    let mut new = new_message(call, &mut record);
    let blob = record.take("blobId", |v| call.id::<BlobId>(&text(v)?));
    if blob.is_none() {
        record.wrong("blobId");
    }
    record.finish()?;
    let missing = || Failure::properties(["blobId"]);
    let blob = blob.ok_or_else(missing)?;
    let objects = call.session.objects();
    let size = blob.size(objects, call.parser).await?.ok_or_else(missing)?;
    if size > call.limits.upload_size {
        return Err(Failure::new("tooLarge"));
    }
    let bytes = blob.read(objects, call.parser).await?.ok_or_else(missing)?;
    let parsed = call.parser.parse(bytes.clone()).await;
    if parsed.outcome == Outcome::Failed(Problem::Malformed) {
        return Err(Failure::new("invalidEmail"));
    }
    if new.received.is_none() {
        new.received = received(call, &parsed, &bytes).await;
    }
    new.object = match blob.as_object() {
        Some(object) => object,
        // A message that was attached to another isn't an object of its own yet.
        None => upload(objects, bytes).await.map_err(not_kept)?.id,
    };
    Ok(new)
}

/// `Email/import`.
pub(crate) async fn import(call: &mut Call<'_>, mut args: Args) -> Answer {
    call.account(&mut args)?;
    let state = args.text("ifInState")?;
    let emails = required("emails", args.object("emails")?)?;
    args.finish()?;
    at_most(emails.len(), call.limits.objects_in_set)?;
    let mut tries = Tries::new();
    tries.check(call, Kind::Email, state.as_deref()).await?;
    let mut new = Vec::new();
    for (creation, email) in &emails {
        new.push((creation, read_import(call, email).await));
    }
    loop {
        tries.next(call, Kind::Email, state.as_deref()).await?;
        let mut done = Done::default();
        let mut all = Vec::new();
        for (creation, new) in &new {
            let what = For::Create((*creation).clone());
            match new {
                Ok(new) => all.push((what, MailChange::AddMessage(new.clone()))),
                Err(why) => done.refuse(what, why),
            }
        }
        if let Some((states, answers)) = tries.write(call, &all, OnRefusal::MakeTheRest).await? {
            note(call, &mut done, &all, answers);
            let mut answer = done.answer(call, &states)?;
            answer.retain(|name, _| !name.contains("pdated") && !name.contains("estroyed"));
            return Ok(answer);
        }
    }
}

/// `Email/copy`. A copy goes from one account to another, and there's only one to see.
pub(crate) fn copy(call: &Call<'_>, mut args: Args) -> Answer {
    accounts(call, &mut args)?;
    Err(Failure::arguments(
        "emails are copied between two different accounts",
    ))
}
