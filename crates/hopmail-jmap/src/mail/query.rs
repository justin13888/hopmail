//! What the `query` methods share (RFC 8620 sections 5.5 and 5.6), and those of mailboxes.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use hopmail_model::{Filter, Mailbox, MailboxId, State};
use serde_json::{Value, json};

use crate::args::required;
use crate::core::answer;
use crate::table::Answer;
use crate::{Args, Call, Failure};

/// A filter: conditions, combined.
pub(crate) enum Tree<T> {
    /// Every one must match.
    All(Vec<Tree<T>>),
    /// One must.
    Any(Vec<Tree<T>>),
    /// None may.
    None(Vec<Tree<T>>),
    One(T),
}

impl<T> Tree<T> {
    /// Reads a `FilterOperator` or `FilterCondition`. `read` understands one property of a
    /// condition.
    pub(crate) fn read(
        filter: Option<Value>,
        read: &dyn Fn(&str, Value) -> Result<T, Failure>,
    ) -> Result<Self, Failure> {
        match filter {
            None => Ok(Self::All(Vec::new())),
            Some(filter) => Self::within(filter, read, Filter::MAX_DEPTH),
        }
    }

    fn within(
        filter: Value,
        read: &dyn Fn(&str, Value) -> Result<T, Failure>,
        left: usize,
    ) -> Result<Self, Failure> {
        let bad = |why: &str| Failure::arguments(format!("filter: {why}"));
        if left == 0 {
            return Err(Failure::new("unsupportedFilter").because("it's nested too deep"));
        }
        let Value::Object(mut filter) = filter else {
            return Err(bad("it must be an object"));
        };
        let Some(operator) = filter.remove("operator") else {
            let all = filter.into_iter().map(|(p, v)| Ok(Self::One(read(&p, v)?)));
            return Ok(Self::All(all.collect::<Result<_, Failure>>()?));
        };
        let conditions = filter.remove("conditions");
        let (Some(Value::Array(conditions)), true) = (conditions, filter.is_empty()) else {
            return Err(bad("an operator has conditions, and nothing else"));
        };
        let all = conditions.into_iter();
        let all = all.map(|c| Self::within(c, read, left - 1));
        let all = all.collect::<Result<_, Failure>>()?;
        match operator.as_str() {
            Some("AND") => Ok(Self::All(all)),
            Some("OR") => Ok(Self::Any(all)),
            Some("NOT") => Ok(Self::None(all)),
            _ => Err(bad("the operator must be AND, OR or NOT")),
        }
    }

    /// Whether there's such a condition anywhere in it.
    pub(crate) fn any(&self, one: &dyn Fn(&T) -> bool) -> bool {
        self.count(one) > 0
    }

    /// How many such conditions there are in it.
    pub(crate) fn count(&self, one: &dyn Fn(&T) -> bool) -> usize {
        match self {
            Self::All(all) | Self::Any(all) | Self::None(all) => {
                all.iter().map(|f| f.count(one)).sum()
            }
            Self::One(condition) => usize::from(one(condition)),
        }
    }

    fn matches(&self, one: &dyn Fn(&T) -> bool) -> bool {
        match self {
            Self::All(all) => all.iter().all(|f| f.matches(one)),
            Self::Any(all) => all.iter().any(|f| f.matches(one)),
            Self::None(all) => !all.iter().any(|f| f.matches(one)),
            Self::One(condition) => one(condition),
        }
    }
}

/// A condition of the wrong type.
pub(crate) fn bad_condition(name: &str) -> Failure {
    Failure::arguments(format!("filter: {name} has a value of the wrong type"))
}

/// A condition nobody knows.
pub(crate) fn no_condition(name: &str) -> Failure {
    Failure::new("unsupportedFilter").because(format!("there is no condition {name:.64}"))
}

/// What to sort by, as the client says it.
pub(crate) struct Comparator {
    pub(crate) property: String,
    pub(crate) ascending: bool,
    pub(crate) keyword: Option<String>,
}

impl Comparator {
    /// Takes `sort`. The properties in `texts` could have a collation, but none is supported.
    pub(crate) fn take(args: &mut Args, texts: &[&str]) -> Result<Vec<Self>, Failure> {
        let bad = || Failure::arguments("sort must be a Comparator[]");
        let all = match args.value("sort") {
            None => return Ok(Vec::new()),
            Some(Value::Array(all)) => all,
            Some(_) => return Err(bad()),
        };
        let one = |comparator| {
            let Value::Object(map) = comparator else {
                return Err(bad());
            };
            let mut map = Args::new(map);
            let property = required("property", map.text("property")?)?;
            let ascending = match map.value("isAscending") {
                None => true,
                Some(value) => value.as_bool().ok_or_else(bad)?,
            };
            let collation = map.text("collation")?;
            if collation.is_some() && texts.contains(&property.as_str()) {
                return Err(Failure::new("unsupportedSort").because("no collation is supported"));
            }
            let keyword = map.text("keyword")?;
            map.finish()?;
            Ok(Self {
                property,
                ascending,
                keyword,
            })
        };
        all.into_iter().map(one).collect()
    }
}

/// Keeps the first comparator of each property: it leaves nothing for the others to tell apart.
fn distinct(mut sort: Vec<Comparator>) -> Vec<Comparator> {
    let mut seen = BTreeSet::new();
    sort.retain(|by| seen.insert(by.property.clone()));
    sort
}

/// A property nothing is sorted by.
pub(crate) fn no_sort(name: &str) -> Failure {
    Failure::new("unsupportedSort").because(format!("nothing is sorted by {name:.64}"))
}

/// Which results `query` gives.
pub(crate) struct Window {
    pub(crate) position: i64,
    pub(crate) anchor: Option<String>,
    pub(crate) anchor_offset: i64,
    /// At most how many, and whether that's our limit and not the client's.
    pub(crate) limit: (usize, bool),
    pub(crate) total: bool,
}

impl Window {
    pub(crate) fn take(call: &Call<'_>, args: &mut Args) -> Result<Self, Failure> {
        let most = call.limits().results;
        let asked = args.count("limit")?;
        let fits = asked.and_then(|n| usize::try_from(n).ok());
        let fits = fits.filter(|n| *n <= most);
        Ok(Self {
            position: args.int("position")?.unwrap_or(0),
            anchor: args.text("anchor")?,
            anchor_offset: args.int("anchorOffset")?.unwrap_or(0),
            limit: (fits.unwrap_or(most), fits.is_none()),
            total: args.flag("calculateTotal")?,
        })
    }

    /// The answer, except for what's in it.
    pub(crate) fn answer(
        &self,
        call: &Call<'_>,
        state: State,
        (position, ids): (u64, &[String]),
        total: Option<u64>,
        can_calculate: bool,
    ) -> Answer {
        let mut all = json!({
            "accountId": call.account.to_string(),
            "queryState": state.to_string(),
            "canCalculateChanges": can_calculate,
            "position": position,
            "ids": ids,
        });
        if let Some(total) = total.filter(|_| self.total) {
            all["total"] = json!(total);
        }
        if self.limit.1 {
            all["limit"] = json!(self.limit.0);
        }
        answer(all)
    }
}

/// The arguments only `queryChanges` has.
pub(crate) struct Since {
    pub(crate) state: String,
    pub(crate) max: Option<u64>,
    pub(crate) up_to: Option<String>,
    pub(crate) total: bool,
}

impl Since {
    pub(crate) fn take(args: &mut Args) -> Result<Self, Failure> {
        Ok(Self {
            state: required("sinceQueryState", args.text("sinceQueryState")?)?,
            max: args.count("maxChanges")?,
            up_to: args.text("upToId")?,
            total: args.flag("calculateTotal")?,
        })
    }

    pub(crate) fn since(&self) -> Result<State, Failure> {
        let state = self.state.parse();
        state.map_err(|_| Failure::new("cannotCalculateChanges"))
    }

    pub(crate) fn answer(
        &self,
        call: &Call<'_>,
        state: State,
        removed: &[String],
        added: &[(u64, String)],
        total: u64,
    ) -> Answer {
        let all = (removed.len() + added.len()) as u64;
        if self.max.is_some_and(|max| all > max) {
            return Err(Failure::new("tooManyChanges"));
        }
        let added = added.iter().map(|(at, id)| json!({"id": id, "index": at}));
        let mut all = json!({
            "accountId": call.account.to_string(),
            "oldQueryState": self.state,
            "newQueryState": state.to_string(),
            "removed": removed,
            "added": added.collect::<Vec<_>>(),
        });
        if self.total {
            all["total"] = json!(total);
        }
        answer(all)
    }
}

enum Condition {
    Parent(Option<String>),
    Name(String),
    Role(Option<String>),
    AnyRole(bool),
    Subscribed(bool),
}

impl Condition {
    fn read(name: &str, value: Value) -> Result<Self, Failure> {
        let text = |value| match value {
            Value::Null => Ok(None),
            Value::String(text) => Ok(Some(text)),
            _ => Err(bad_condition(name)),
        };
        let flag = |value: &Value| value.as_bool().ok_or_else(|| bad_condition(name));
        Ok(match name {
            "parentId" => Self::Parent(text(value)?),
            "name" => Self::Name(text(value)?.ok_or_else(|| bad_condition(name))?),
            "role" => Self::Role(text(value)?),
            "hasAnyRole" => Self::AnyRole(flag(&value)?),
            "isSubscribed" => Self::Subscribed(flag(&value)?),
            _ => return Err(no_condition(name)),
        })
    }

    fn matches(&self, call: &Call<'_>, mailbox: &Mailbox) -> bool {
        match self {
            Self::Parent(None) => mailbox.parent.is_none(),
            Self::Parent(Some(id)) => {
                let id = call.id::<MailboxId>(id);
                id.is_some() && mailbox.parent == id
            }
            Self::Name(part) => {
                let name = mailbox.name.as_str().to_lowercase();
                name.contains(&part.to_lowercase())
            }
            Self::Role(role) => mailbox.role.and_then(super::mailbox::role_name) == role.as_deref(),
            Self::AnyRole(any) => mailbox.role.is_some() == *any,
            Self::Subscribed(yes) => mailbox.subscribed == *yes,
        }
    }
}

/// A search for mailboxes.
struct Search {
    filter: Tree<Condition>,
    /// By name rather than order, and whether ascending.
    sort: Vec<(bool, bool)>,
    sort_as_tree: bool,
    filter_as_tree: bool,
}

type All<'m> = BTreeMap<MailboxId, &'m Mailbox>;

impl Search {
    fn take(call: &Call<'_>, args: &mut Args) -> Result<Self, Failure> {
        call.account(args)?;
        let sort = distinct(Comparator::take(args, &["name"])?);
        let sort = sort.iter().map(|by| match by.property.as_str() {
            "sortOrder" => Ok((false, by.ascending)),
            "name" => Ok((true, by.ascending)),
            other => Err(no_sort(other)),
        });
        Ok(Self {
            filter: Tree::read(args.value("filter"), &Condition::read)?,
            sort: sort.collect::<Result<_, _>>()?,
            sort_as_tree: args.flag("sortAsTree")?,
            filter_as_tree: args.flag("filterAsTree")?,
        })
    }

    fn compare(&self, a: &Mailbox, b: &Mailbox) -> Ordering {
        let name = |m: &Mailbox| m.name.as_str().to_lowercase();
        let mut order = Ordering::Equal;
        for (by_name, ascending) in &self.sort {
            let this = if *by_name {
                name(a).cmp(&name(b))
            } else {
                a.sort_order.cmp(&b.sort_order)
            };
            order = order.then(if *ascending { this } else { this.reverse() });
        }
        order.then_with(|| a.id.cmp(&b.id))
    }

    /// The mailbox itself and all it's in, up to the top.
    fn up<'m>(all: &All<'m>, mailbox: &'m Mailbox) -> impl Iterator<Item = &'m Mailbox> {
        std::iter::successors(Some(mailbox), |m| all.get(&m.parent?).copied())
    }

    fn run(&self, call: &mut Call<'_>, mailboxes: &[Mailbox]) -> Result<Vec<MailboxId>, Failure> {
        let all: All<'_> = mailboxes.iter().map(|m| (m.id, m)).collect();
        if self.sort_as_tree {
            // Each can be inside the one before, and then all the ways down are long.
            let steps: usize = mailboxes.iter().map(|m| Self::up(&all, m).count()).sum();
            call.spend(steps.saturating_mul(size_of::<&Mailbox>()))?;
        }
        let call = &*call;
        let matches = |m: &Mailbox| self.filter.matches(&|c| c.matches(call, m));
        let mut found: Vec<_> = mailboxes
            .iter()
            .filter(|m| {
                if self.filter_as_tree {
                    Self::up(&all, m).all(&matches)
                } else {
                    matches(m)
                }
            })
            .map(|m| {
                // From the top down, if that's what it's sorted by.
                let mut path = Vec::new();
                if self.sort_as_tree {
                    path.extend(Self::up(&all, m));
                    path.reverse();
                }
                (path, m)
            })
            .collect();
        found.sort_by(|(a_path, a), (b_path, b)| {
            if !self.sort_as_tree {
                return self.compare(a, b);
            }
            let apart = a_path.iter().zip(b_path).find(|(a, b)| a.id != b.id);
            // Without one, one of them is above the other.
            apart.map_or(a_path.len().cmp(&b_path.len()), |(a, b)| self.compare(a, b))
        });
        Ok(found.iter().map(|(_, m)| m.id).collect())
    }
}

/// `Mailbox/query`.
pub(crate) async fn mailboxes(call: &mut Call<'_>, mut args: Args) -> Answer {
    let search = Search::take(call, &mut args)?;
    let window = Window::take(call, &mut args)?;
    args.finish()?;
    let all = call.mail()?.mailboxes().await?;
    let found = search.run(call, &all.mailboxes)?;
    let at = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
    let start = match &window.anchor {
        Some(anchor) => {
            let anchor = call.id(anchor);
            let anchor = found.iter().position(|id| Some(*id) == anchor);
            let anchor = anchor.ok_or_else(|| Failure::new("anchorNotFound"))?;
            at(anchor).saturating_add(window.anchor_offset)
        }
        None if window.position < 0 => at(found.len()).saturating_add(window.position),
        None => window.position,
    };
    let start = usize::try_from(start.max(0)).unwrap_or(usize::MAX);
    let start = start.min(found.len());
    let ids = found[start..].iter().take(window.limit.0);
    let ids: Vec<_> = ids.map(ToString::to_string).collect();
    let total = Some(found.len() as u64);
    window.answer(call, all.state, (start as u64, &ids), total, true)
}

/// `Mailbox/queryChanges`. There are few mailboxes, so what might have moved is given again.
pub(crate) async fn mailboxes_changed(call: &mut Call<'_>, mut args: Args) -> Answer {
    let search = Search::take(call, &mut args)?;
    let since = Since::take(&mut args)?;
    args.finish()?;
    let mail = call.mail()?;
    // What changes after this is told next time, or twice.
    let mut at = since.since()?;
    let (mut created, mut touched, mut gone) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    loop {
        let page = mail.changes(at, Some(call.limits().changes)).await?;
        created.extend(page.mailboxes.created);
        touched.extend(page.mailboxes.updated);
        gone.extend(page.mailboxes.destroyed);
        at = page.state;
        if !page.more {
            break;
        }
    }
    let now = mail.mailboxes().await?;
    if now.state.commit != at.commit && now.state.incarnation == at.incarnation {
        let later = mail.changes(at, None).await?;
        if !later.mailboxes.is_empty() {
            // Mailboxes change too fast to follow: let the client start over.
            return Err(Failure::new("cannotCalculateChanges"));
        }
    }
    let changed = !(created.is_empty() && touched.is_empty() && gone.is_empty());
    if changed && (search.sort_as_tree || search.filter_as_tree) {
        // One that moves takes those in it along.
        touched.extend(now.mailboxes.iter().map(|m| m.id));
    }
    let found = search.run(call, &now.mailboxes)?;
    let added = (0..).zip(&found);
    let added = added.filter(|(_, id)| created.contains(id) || touched.contains(id));
    let added: Vec<_> = added.map(|(at, id)| (at, id.to_string())).collect();
    let removed = touched.union(&gone).filter(|id| !created.contains(id));
    let removed: Vec<_> = removed.map(ToString::to_string).collect();
    since.answer(call, at, &removed, &added, found.len() as u64)
}

#[test]
fn a_property_is_sorted_by_once() {
    let sort = json!([{"property": "name"}, {"property": "sortOrder"}, {"property": "name"}]);
    let mut args = Args::new([("sort".to_owned(), sort)].into_iter().collect());
    let sort = Comparator::take(&mut args, &[]).ok().unwrap();
    assert_eq!(distinct(sort).len(), 2);
}
