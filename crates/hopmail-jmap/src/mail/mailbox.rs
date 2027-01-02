//! Mailboxes (RFC 8621 section 2).

use std::collections::{BTreeMap, BTreeSet};

use hopmail_model::{
    Applied, Contents, MailChange, Mailbox, MailboxId, MailboxName, MailboxUpdate, NewMailbox,
    OnRefusal, Refusal, Role,
};
use serde_json::{Map, Value, json};

use super::changes::Kind;
use super::set::{For, Plan, Set, Tries};
use crate::core::{Get, answer};
use crate::record::{Record, text};
use crate::table::Answer;
use crate::{Args, Call, Failure};

/// The properties that change with a mailbox's emails.
pub(crate) const COUNTS: [&str; 4] = [
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
];

const PROPERTIES: [&str; 11] = [
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
];

pub(crate) fn role_name(role: Role) -> Option<&'static str> {
    Some(match role {
        Role::Inbox => "inbox",
        Role::Archive => "archive",
        Role::Drafts => "drafts",
        Role::Junk => "junk",
        Role::Sent => "sent",
        Role::Trash => "trash",
        _ => return None,
    })
}

fn role(name: &str) -> Option<Role> {
    let mut all = Role::ALL.into_iter();
    all.find(|role| role_name(*role) == Some(name))
}

/// One property of a mailbox.
fn show(mailbox: &Mailbox, property: &str) -> Value {
    let counts = &mailbox.counts;
    match property {
        "id" => json!(mailbox.id.to_string()),
        "name" => json!(mailbox.name.as_str()),
        "parentId" => json!(mailbox.parent.map(|id| id.to_string())),
        "role" => json!(mailbox.role.and_then(role_name)),
        "sortOrder" => json!(mailbox.sort_order),
        "totalEmails" => json!(counts.emails),
        "unreadEmails" => json!(counts.unread_emails),
        "totalThreads" => json!(counts.threads),
        "unreadThreads" => json!(counts.unread_threads),
        "isSubscribed" => json!(mailbox.subscribed),
        "myRights" => {
            // The inbox stays what it is, and so does everything with its owner.
            let free = mailbox.role != Some(Role::Inbox);
            json!({
                "mayReadItems": true,
                "mayAddItems": true,
                "mayRemoveItems": true,
                "maySetSeen": true,
                "maySetKeywords": true,
                "mayCreateChild": true,
                "mayRename": free,
                "mayDelete": free,
                "maySubmit": true,
            })
        }
        _ => Value::Null,
    }
}

pub(crate) async fn get(call: &mut Call<'_>, mut args: Args) -> Answer {
    let get = Get::take(call, &mut args)?;
    get.check(&PROPERTIES)?;
    args.finish()?;
    let all = call.mail()?.mailboxes().await?;
    let shown = |mailbox: &Mailbox| {
        let wanted = PROPERTIES.into_iter().filter(|p| get.wants(p));
        let shown = wanted.map(|p| (p.to_owned(), show(mailbox, p)));
        Value::Object(shown.collect())
    };
    let (mut list, mut not_found) = (Vec::new(), Vec::new());
    match &get.ids {
        None => list.extend(all.mailboxes.iter().map(shown)),
        Some(ids) => {
            let by_id: BTreeMap<_, _> = all.mailboxes.iter().map(|m| (m.id, m)).collect();
            for id in ids {
                match call.id(id).and_then(|id: MailboxId| by_id.get(&id)) {
                    Some(mailbox) => list.push(shown(mailbox)),
                    None => not_found.push(id),
                }
            }
        }
    }
    answer(json!({
        "accountId": call.account.to_string(),
        "state": all.state.to_string(),
        "list": list,
        "notFound": not_found,
    }))
}

/// Where a mailbox is, and what for: nothing else may be the same.
#[derive(Clone, PartialEq, Eq)]
struct Spot {
    parent: Option<MailboxId>,
    name: String,
    role: Option<Role>,
}

impl Spot {
    fn of(mailbox: &Mailbox) -> Self {
        Self {
            parent: mailbox.parent,
            name: mailbox.name.as_str().to_owned(),
            role: mailbox.role,
        }
    }

    /// What `update` makes of it.
    fn after(&self, update: &MailboxUpdate) -> Self {
        let name = update.name.as_ref();
        Self {
            parent: update.parent.unwrap_or(self.parent),
            name: name.map_or_else(|| self.name.clone(), |name| name.as_str().to_owned()),
            role: update.role.unwrap_or(self.role),
        }
    }

    /// Whether it has the name that's kept for the inbox.
    fn is_reserved(&self) -> bool {
        let inbox = self.name.eq_ignore_ascii_case("inbox");
        inbox && self.parent.is_none() && self.role != Some(Role::Inbox)
    }

    fn clashes(&self, other: &Self) -> bool {
        (self.parent == other.parent && self.name == other.name)
            || (self.role.is_some() && self.role == other.role)
    }
}

type Spots = BTreeMap<MailboxId, Spot>;

/// How many mailboxes are above this one. `None` if it's inside itself, or in one that isn't there.
fn depth(spots: &Spots, id: MailboxId) -> Option<usize> {
    let (mut above, mut depth) = (spots.get(&id)?.parent, 0);
    while let Some(parent) = above {
        above = spots.get(&parent)?.parent;
        depth += 1;
        if depth > spots.len() {
            return None;
        }
    }
    Some(depth)
}

/// Whether `id` is somewhere in `outer`, at most 100 above it: this is asked for each pair of
/// updates. The store refuses any loop, however deep.
fn is_inside(spots: &Spots, id: MailboxId, outer: MailboxId) -> bool {
    let above = |id: &MailboxId| spots.get(id).and_then(|spot| spot.parent);
    let mut all = std::iter::successors(above(&id), above).take(100);
    all.any(|id| id == outer)
}

/// Whether mailboxes could be like this.
fn is_valid(spots: &Spots) -> bool {
    spots.iter().all(|(id, spot)| {
        let alone = spots
            .iter()
            .all(|(other, s)| id == other || !s.clashes(spot));
        alone && !spot.is_reserved() && depth(spots, *id).is_some()
    })
}

/// One call of `Mailbox/set`, planned from what the mailboxes are now.
struct Planner<'a, 'c> {
    call: &'a Call<'c>,
    set: &'a Set,
    now: BTreeMap<MailboxId, Mailbox>,
    spots: Spots,
    /// The ids for what's to be made, by creation id.
    new: &'a BTreeMap<String, MailboxId>,
    /// What the store has refused already, in a write that was then not made.
    given_up: &'a BTreeMap<For, Failure>,
    /// Whether what's read is still so when it's written.
    sure: bool,
    /// Whether a mailbox may step aside for others.
    may_step: bool,
    /// Whether one has. If then a change is refused, none may be made: nobody is to be left aside.
    stepped: bool,
    plan: Plan,
}

impl Planner<'_, '_> {
    /// A `parentId`: `null`, an id, or a creation id, also one of this same call.
    fn parent(&self, value: &Value) -> Result<Option<MailboxId>, ()> {
        match value {
            Value::Null => Ok(None),
            Value::String(id) => {
                let new = id.strip_prefix('#').and_then(|id| self.new.get(id));
                let id = new.copied().or_else(|| self.call.id(id));
                id.map(Some).ok_or(())
            }
            _ => Err(()),
        }
    }

    fn create(&self, id: MailboxId, mailbox: Value) -> Result<NewMailbox, Failure> {
        let mut record = Record::new(mailbox)?;
        let name = record.take("name", |v| text(v)?.parse::<MailboxName>().ok());
        let Some(name) = name else {
            record.wrong("name");
            return Err(record
                .finish()
                .err()
                .unwrap_or(Failure::properties(["name"])));
        };
        let mut new = NewMailbox::new(name);
        new.id = id;
        new.parent = record.take("parentId", |v| self.parent(&v).ok()).flatten();
        new.role = record.take("role", |v| role(&text(v)?));
        new.sort_order = record.take("sortOrder", |v| sort_order(&v)).unwrap_or(0);
        new.subscribed = record.take("isSubscribed", |v| v.as_bool()).unwrap_or(true);
        record.finish()?;
        Ok(new)
    }

    /// Plans what's to be made, each after the one it goes in.
    fn creates(&mut self) {
        let mut waiting = Vec::new();
        for (creation, mailbox) in &self.set.create {
            if self.given_up.contains_key(&For::Create(creation.clone())) {
                continue;
            }
            match self.create(self.new[creation], mailbox.clone()) {
                Ok(new) => waiting.push((creation.clone(), new)),
                Err(why) => self
                    .plan
                    .outcome
                    .refuse(For::Create(creation.clone()), &why),
            }
        }
        while !waiting.is_empty() {
            let inside = |new: &NewMailbox| waiting.iter().any(|(_, n)| Some(n.id) == new.parent);
            let Some(next) = waiting.iter().position(|(_, new)| !inside(new)) else {
                // They're all inside each other.
                for (creation, _) in waiting {
                    let why = Failure::properties(["parentId"]);
                    self.plan.outcome.refuse(For::Create(creation), &why);
                }
                return;
            };
            let (creation, new) = waiting.remove(next);
            let spot = Spot {
                parent: new.parent,
                name: new.name.as_str().to_owned(),
                role: new.role,
            };
            self.spots.insert(new.id, spot);
            let change = MailChange::CreateMailbox(new);
            self.plan.add(For::Create(creation), change);
        }
    }

    fn update(&self, mailbox: &Mailbox, patch: Value) -> Result<MailboxUpdate, Failure> {
        let mut record = Record::new(patch)?;
        let names = record.names();
        if names.iter().any(|name| name.contains('/')) {
            // No property has anything inside that could be set.
            return Err(Failure::new("invalidPatch"));
        }
        let mut update = MailboxUpdate::new(mailbox.id);
        for name in names {
            let Some(value) = record.value(&name) else {
                continue;
            };
            let good = match name.as_str() {
                "name" => {
                    update.name = text(value).and_then(|name| name.parse().ok());
                    update.name.is_some()
                }
                "parentId" => {
                    update.parent = self.parent(&value).ok();
                    update.parent.is_some()
                }
                "role" => {
                    update.role = match value {
                        Value::Null => Some(None),
                        value => text(value).and_then(|name| role(&name)).map(Some),
                    };
                    update.role.is_some()
                }
                "sortOrder" if value.is_null() => {
                    update.sort_order = Some(0);
                    true
                }
                "sortOrder" => {
                    update.sort_order = sort_order(&value);
                    update.sort_order.is_some()
                }
                "isSubscribed" => {
                    update.subscribed = if value.is_null() {
                        Some(true)
                    } else {
                        value.as_bool()
                    };
                    update.subscribed.is_some()
                }
                // What only the server sets may be sent back as it is.
                other => PROPERTIES.contains(&other) && value == show(mailbox, other),
            };
            if !good {
                record.wrong(&name);
            }
        }
        record.finish()?;
        let before = Spot::of(mailbox);
        if mailbox.role == Some(Role::Inbox) && before.after(&update) != before {
            return Err(Failure::new("forbidden").because("the inbox stays what it is"));
        }
        Ok(update)
    }

    /// Plans the updates so that each finds its new name, place and role free. Mailboxes may take
    /// each other's: if the result is as it should be, what's in between doesn't matter.
    fn updates(&mut self) {
        let mut waiting: Vec<(String, MailboxUpdate)> = Vec::new();
        for (id, patch) in &self.set.update {
            if self.given_up.contains_key(&For::Update(id.clone())) {
                continue;
            }
            let known = self.call.id(id).and_then(|id| self.now.get(&id));
            let update = match known {
                None => Err(Failure::new("notFound")),
                Some(m) if self.set.destroys(self.call, &m.id) => Err(Failure::new("willDestroy")),
                Some(m) => self.update(m, patch.clone()),
            };
            match update {
                Ok(update) => waiting.push((id.clone(), update)),
                Err(why) => self.plan.outcome.refuse(For::Update(id.clone()), &why),
            }
        }
        let mut after = self.spots.clone();
        for (_, update) in &waiting {
            if let Some(spot) = after.get_mut(&update.id) {
                *spot = spot.after(update);
            }
        }
        let valid = self.may_step && is_valid(&after);
        while !waiting.is_empty() {
            let blocker = |update: &MailboxUpdate| {
                let wanted = self.spots[&update.id].after(update);
                let others = waiting.iter().map(|(_, other)| other.id);
                let mut others = others.filter(|id| *id != update.id);
                others.find(|id| self.spots[id].clashes(&wanted))
            };
            // A mailbox can go into one of its own only once that has left.
            let loops = |update: &MailboxUpdate| {
                let to = update.parent.flatten();
                to.is_some_and(|to| to == update.id || is_inside(&self.spots, to, update.id))
            };
            let free = waiting
                .iter()
                .position(|(_, update)| blocker(update).is_none() && !loops(update));
            if free.is_none()
                && valid
                && let Some(first) = waiting.iter().find_map(|(_, update)| blocker(update))
            {
                // They wait for each other, so one steps aside.
                self.stepped = true;
                let mut aside = MailboxUpdate::new(first);
                aside.name = MailboxId::random().to_string().parse().ok();
                aside.role = self.spots[&first].role.map(|_| None);
                self.spots.insert(first, self.spots[&first].after(&aside));
                self.plan
                    .add(For::Nothing, MailChange::UpdateMailbox(aside));
                // It goes back to the role it had, unless it gets another.
                let role = after[&first].role;
                for (_, update) in &mut waiting {
                    if update.id == first {
                        update.role = Some(role);
                        update.name = after[&first].name.parse().ok();
                    }
                }
                continue;
            }
            let (id, update) = waiting.remove(free.unwrap_or(0));
            self.spots
                .insert(update.id, self.spots[&update.id].after(&update));
            self.plan
                .add(For::Update(id), MailChange::UpdateMailbox(update));
        }
    }

    /// Plans what's to be destroyed, the innermost first.
    fn destroys(&mut self, take_out: bool) {
        let mut all = Vec::new();
        let mut seen = BTreeSet::new();
        for id in &self.set.destroy {
            if self.given_up.contains_key(&For::Destroy(id.clone())) {
                continue;
            }
            let known = self.call.id(id).filter(|id| self.now.contains_key(id));
            match known {
                Some(mailbox) if seen.insert(mailbox) => all.push((id.clone(), mailbox)),
                Some(_) => {}
                None => {
                    let why = Failure::new("notFound");
                    self.plan.outcome.refuse(For::Destroy(id.clone()), &why);
                }
            }
        }
        all.sort_by_key(|(_, mailbox)| std::cmp::Reverse(depth(&self.spots, *mailbox)));
        for (id, mailbox) in all {
            // For JMAP there's nothing in it if IMAP has marked everything deleted.
            let empty = self.now[&mailbox].counts.emails == 0;
            // Mail may have come since, unless the write is refused then.
            let contents = if take_out || (empty && self.sure) {
                Contents::TakeOut
            } else {
                Contents::Refuse
            };
            let change = MailChange::RemoveMailbox {
                mailbox,
                contents,
                unchanged_since: None,
            };
            self.plan.add(For::Destroy(id), change);
        }
    }

    /// Why the store refused a change, in the client's terms.
    fn refused(&self, change: &MailChange, why: Refusal) -> Failure {
        match why {
            Refusal::NotFound => Failure::new("notFound"),
            Refusal::NoSuchMailbox | Refusal::Loop => Failure::properties(["parentId"]),
            Refusal::AlreadyExists => {
                let wanted = match change {
                    MailChange::CreateMailbox(new) => new.role,
                    MailChange::UpdateMailbox(update) => update.role.flatten(),
                    _ => None,
                };
                let taken = |role| self.now.values().any(|m| m.role == Some(role));
                let role = wanted.is_some_and(taken);
                Failure::properties([if role { "role" } else { "name" }])
                    .because("another mailbox has it")
            }
            Refusal::HasChildren => Failure::new("mailboxHasChild"),
            Refusal::NotEmpty => Failure::new("mailboxHasEmail"),
            Refusal::Inbox => Failure::new("forbidden").because("the inbox stays what it is"),
            Refusal::OverLimit => Failure::new("overQuota"),
            _ => Failure::new("serverFail"),
        }
    }
}

fn sort_order(value: &Value) -> Option<u32> {
    let order = u32::try_from(value.as_u64()?).ok()?;
    (order < 1 << 31).then_some(order)
}

pub(crate) async fn set(call: &mut Call<'_>, mut args: Args) -> Answer {
    let set = Set::take(call, &mut args)?;
    let take_out = args.flag("onDestroyRemoveEmails")?;
    args.finish()?;
    let creations = set.create.keys();
    let new: BTreeMap<_, _> = creations
        .map(|c| (c.clone(), MailboxId::random()))
        .collect();
    let mut tries = Tries::new();
    let (mut given_up, mut may_step) = (BTreeMap::new(), true);
    loop {
        tries
            .next(call, Kind::Mailbox, set.if_in_state.as_deref())
            .await?;
        let now = call.mail()?.mailboxes().await?.mailboxes;
        let mut planner = Planner {
            call,
            set: &set,
            spots: now.iter().map(|m| (m.id, Spot::of(m))).collect(),
            now: now.into_iter().map(|m| (m.id, m)).collect(),
            new: &new,
            given_up: &given_up,
            sure: tries.is_sure(),
            may_step,
            stepped: false,
            plan: Plan::default(),
        };
        planner.creates();
        planner.updates();
        planner.destroys(take_out);
        let changes = std::mem::take(&mut planner.plan.changes);
        let on_refusal = if planner.stepped {
            OnRefusal::MakeNone
        } else {
            OnRefusal::MakeTheRest
        };
        let Some((states, answers)) = tries.write(call, &changes, on_refusal).await? else {
            continue;
        };
        if planner.stepped && answers.iter().any(Result::is_err) {
            // Nothing was written. Plan anew without what was refused, or if that was only the
            // step aside, without one.
            let refused = changes
                .iter()
                .zip(answers)
                .filter_map(|((what, change), answer)| {
                    let why = answer.err().filter(|why| *why != Refusal::Abandoned)?;
                    (*what != For::Nothing).then(|| (what.clone(), planner.refused(change, why)))
                });
            let refused: Vec<_> = refused.collect();
            may_step = !refused.is_empty();
            given_up.extend(refused);
            continue;
        }
        let mut outcome = std::mem::take(&mut planner.plan.outcome);
        for (what, why) in &given_up {
            outcome.refuse(what.clone(), why);
        }
        let mut made = Vec::new();
        for ((what, change), answer) in changes.iter().zip(answers) {
            let applied = match answer {
                Ok(applied) => applied,
                Err(why) => {
                    outcome.refuse(what.clone(), &planner.refused(change, why));
                    continue;
                }
            };
            match (what, applied) {
                (For::Create(creation), Applied::Mailbox(mailbox)) => {
                    made.push((creation.clone(), mailbox.id));
                    let sent = &set.create[creation];
                    let unsent = |p: &&str| sent.get(*p) != Some(&show(&mailbox, p));
                    let shown = PROPERTIES.into_iter().filter(unsent);
                    let shown: Map<_, _> =
                        shown.map(|p| (p.to_owned(), show(&mailbox, p))).collect();
                    outcome.created.insert(creation.clone(), shown.into());
                }
                (For::Update(id), Applied::Mailbox(mailbox)) => {
                    // A name may be written in another way than it was sent.
                    let name = json!(mailbox.name.as_str());
                    let other = set.update[id].get("name").is_some_and(|sent| *sent != name);
                    let change = if other {
                        json!({ "name": name })
                    } else {
                        Value::Null
                    };
                    outcome.updated.insert(id.clone(), change);
                }
                (For::Destroy(id), _) => outcome.destroyed.push(id.clone()),
                _ => {}
            }
        }
        for (creation, id) in made {
            call.made(&creation, &id);
        }
        return outcome.answer(call, &states);
    }
}

#[test]
fn a_loop_is_looked_for_only_so_far_up() {
    let ids: Vec<_> = (0..200).map(|_| MailboxId::random()).collect();
    let spot = |n: usize| Spot {
        parent: n.checked_sub(1).map(|n| ids[n]),
        name: String::new(),
        role: None,
    };
    let spots = (0..200).map(|n| (ids[n], spot(n))).collect();
    assert!(is_inside(&spots, ids[199], ids[99]));
    assert!(!is_inside(&spots, ids[199], ids[98]));
}
