//! Finding emails: `Email/query`, `Email/queryChanges` and `SearchSnippet/get` (RFC 8621
//! sections 4.4, 4.5 and 5).

use std::collections::{BTreeMap, BTreeSet};

use hopmail_model::{
    Error, Filter, Keyword, MailboxId, Marked, Matching, MessageId, Query, Sort, SortKey, State,
    TextField, ThreadId, Time, Window as Place,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::query::{Comparator, Since, Tree, Window, bad_condition, no_condition, no_sort};
use super::{pick, visible_ids};
use crate::args::required;
use crate::core::{answer, at_most};
use crate::json::weight;
use crate::table::Answer;
use crate::{Args, Call, Failure};

/// What emails are sorted by.
pub(crate) const SORTS: [&str; 9] = [
    "receivedAt",
    "size",
    "from",
    "to",
    "subject",
    "sentAt",
    "hasKeyword",
    "allInThreadHaveKeyword",
    "someInThreadHaveKeyword",
];

/// The most emails whose changes are followed through a query. Asking anew is faster then.
const MAX_CHANGED: usize = 10_000;

/// How often a list is asked for again because mail came in between.
const TRIES: usize = 8;

/// The largest `preview` of a snippet.
const MAX_PREVIEW: usize = 255;

/// How much of the text before the first match a snippet shows, at most.
const BEFORE: usize = 60;

enum Condition {
    /// It's the same for as long as the email exists.
    Fixed(Filter),
    Changing(Filter),
    /// It depends on the other emails of the thread.
    Thread(Filter),
    OtherThan(Vec<MailboxId>),
}

/// A `UTCDate`.
pub(crate) fn read_utc_date(text: &str) -> Option<Time> {
    let good = text.ends_with('Z') && text.as_bytes().get(10) == Some(&b'T');
    let time = OffsetDateTime::parse(text, &Rfc3339)
        .ok()
        .filter(|_| good)?;
    let millis = time.unix_timestamp_nanos().div_euclid(1_000_000);
    i64::try_from(millis).ok().map(Time)
}

/// Turns what a person looks for into what the store reads: words, and phrases in double quotes.
/// JMAP has single quotes too, and a backslash before a quote that is only a character.
fn terms(text: &str) -> String {
    let mut all = String::new();
    let mut rest = text;
    let mut starts = true;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        if starts
            && matches!(c, '"' | '\'')
            && let Some((phrase, others)) = quoted(after, c)
        {
            all.push('"');
            all.push_str(&phrase);
            all.push('"');
            rest = others;
            continue;
        }
        // A quote that isn't around anything is no word.
        all.push(if c == '"' { ' ' } else { c });
        starts = c.is_whitespace();
        rest = after;
    }
    all
}

/// What's before the closing quote, and what's after it. `None` if it isn't closed.
fn quoted(text: &str, quote: char) -> Option<(String, &str)> {
    let mut phrase = String::new();
    let mut all = text.char_indices();
    while let Some((at, c)) = all.next() {
        let c = match c {
            '\\' => all.next()?.1,
            c if c == quote => return Some((phrase, &text[at + 1..])),
            c => c,
        };
        phrase.push(if c == '"' { ' ' } else { c });
    }
    None
}

impl Condition {
    fn read(call: &Call<'_>, name: &str, value: Value) -> Result<Self, Failure> {
        let bad = || bad_condition(name);
        let text = || value.as_str().ok_or_else(bad);
        let count = || value.as_u64().ok_or_else(bad);
        let keyword = || text()?.parse::<Keyword>().map_err(|_| bad());
        let date = || read_utc_date(text()?).ok_or_else(bad);
        let words = |field| {
            Ok::<_, Failure>(Self::Fixed(Filter::Text {
                field,
                text: terms(text()?),
                matching: Matching::Words,
            }))
        };
        let not = |filter| Filter::Not(Box::new(filter));
        Ok(match name {
            "inMailbox" => Self::Changing(match call.id(text()?) {
                Some(id) => in_mailbox(id),
                None => Filter::Or(Vec::new()),
            }),
            "inMailboxOtherThan" => {
                let ids: Vec<String> = serde_json::from_value(value).map_err(|_| bad())?;
                Self::OtherThan(ids.iter().filter_map(|id| call.id(id)).collect())
            }
            "before" => Self::Fixed(Filter::ReceivedBefore(date()?)),
            "after" => Self::Fixed(Filter::ReceivedSince(date()?)),
            "minSize" => Self::Fixed(Filter::SizeAtLeast(count()?)),
            "maxSize" => Self::Fixed(Filter::SizeBelow(count()?)),
            "allInThreadHaveKeyword" => Self::Thread(Filter::AllInThread(keyword()?)),
            "someInThreadHaveKeyword" => Self::Thread(Filter::SomeInThread(keyword()?)),
            "noneInThreadHaveKeyword" => Self::Thread(not(Filter::SomeInThread(keyword()?))),
            "hasKeyword" => Self::Changing(Filter::Keyword(keyword()?)),
            "notKeyword" => Self::Changing(not(Filter::Keyword(keyword()?))),
            "hasAttachment" => Self::Fixed(if value.as_bool().ok_or_else(bad)? {
                Filter::HasAttachment
            } else {
                not(Filter::HasAttachment)
            }),
            "text" => words(TextField::Anywhere)?,
            "from" => words(TextField::From)?,
            "to" => words(TextField::To)?,
            "cc" => words(TextField::Cc)?,
            "bcc" => words(TextField::Bcc)?,
            "subject" => words(TextField::Subject)?,
            "body" => words(TextField::Body)?,
            "header" => {
                let given: Vec<String> = serde_json::from_value(value).map_err(|_| bad())?;
                let mut given = given.into_iter();
                let (Some(name), value, None) = (given.next(), given.next(), given.next()) else {
                    return Err(bad());
                };
                let value = value.unwrap_or_default();
                Self::Fixed(Filter::Header { name, value })
            }
            _ => return Err(no_condition(name)),
        })
    }

    fn filter(&self, mailboxes: &[MailboxId]) -> Filter {
        match self {
            Self::Fixed(filter) | Self::Changing(filter) | Self::Thread(filter) => filter.clone(),
            Self::OtherThan(ids) => {
                let others = mailboxes.iter().filter(|id| !ids.contains(id));
                Filter::Or(others.copied().map(in_mailbox).collect())
            }
        }
    }
}

/// In a mailbox as far as JMAP can see.
fn in_mailbox(id: MailboxId) -> Filter {
    let deleted = Filter::Not(Box::new(Filter::MarkedDeleted(id)));
    Filter::And(vec![Filter::InMailbox(id), deleted])
}

fn sort_key(by: &Comparator) -> Result<SortKey, Failure> {
    let keyword = || {
        let keyword = by.keyword.as_ref().and_then(|k| k.parse().ok());
        let why = "sort: this property needs a keyword";
        keyword.ok_or_else(|| Failure::arguments(why))
    };
    Ok(match by.property.as_str() {
        "receivedAt" => SortKey::Received,
        "sentAt" => SortKey::Sent,
        "size" => SortKey::Size,
        "from" => SortKey::From,
        "to" => SortKey::To,
        "subject" => SortKey::Subject,
        "hasKeyword" => SortKey::Keyword(keyword()?),
        "allInThreadHaveKeyword" => SortKey::AllInThread(keyword()?),
        "someInThreadHaveKeyword" => SortKey::SomeInThread(keyword()?),
        other => return Err(no_sort(other)),
    })
}

fn take_filter(call: &Call<'_>, args: &mut Args) -> Result<Tree<Condition>, Failure> {
    Tree::read(args.value("filter"), &|name, value| {
        Condition::read(call, name, value)
    })
}

fn build(tree: &Tree<Condition>, mailboxes: &[MailboxId]) -> Filter {
    let all = |all: &[Tree<Condition>]| all.iter().map(|t| build(t, mailboxes)).collect();
    match tree {
        Tree::All(some) => Filter::And(all(some)),
        Tree::Any(some) => Filter::Or(all(some)),
        Tree::None(some) => Filter::Not(Box::new(Filter::Or(all(some)))),
        Tree::One(condition) => condition.filter(mailboxes),
    }
}

/// The store's filter for a client's.
async fn filter(call: &mut Call<'_>, tree: &Tree<Condition>) -> Result<Filter, Failure> {
    let mut mailboxes = Vec::new();
    let lists = tree.count(&|c| matches!(c, Condition::OtherThan(_)));
    if lists > 0 {
        let all = call.mail()?.mailboxes().await?.mailboxes;
        mailboxes.extend(all.iter().map(|m| m.id));
        // Each such condition becomes a list of the other mailboxes, and there can be many of both.
        // `in_mailbox` makes four filters of one.
        let each = mailboxes.len().saturating_mul(4 * size_of::<Filter>());
        call.spend(lists.saturating_mul(each))?;
    }
    let filter = Filter::And(vec![Filter::Visible, build(tree, &mailboxes)]);
    let deep = |_| Failure::new("unsupportedFilter").because("it's nested too deep");
    filter.check().map_err(deep)?;
    Ok(filter)
}

/// A search for emails.
struct Search {
    query: Query,
    /// Whether an email's place only depends on what never changes.
    fixed: bool,
    /// Whether it depends on the other emails of its thread.
    threads: bool,
}

impl Search {
    async fn take(call: &mut Call<'_>, args: &mut Args) -> Result<Self, Failure> {
        call.account(args)?;
        call.mail()?;
        let tree = take_filter(call, args)?;
        let sort = Comparator::take(args, &["from", "to", "subject"])?;
        let collapse = args.flag("collapseThreads")?;
        let mut query = Query::new(filter(call, &tree).await?);
        query.collapse_threads = collapse;
        for by in &sort {
            query.sort.push(Sort {
                key: sort_key(by)?,
                descending: !by.ascending,
            });
        }
        let mut keys = query.sort.iter().map(|sort| &sort.key);
        let by_keyword = keys.clone().any(|key| {
            use SortKey::{AllInThread, Keyword, SomeInThread};
            matches!(key, Keyword(_) | AllInThread(_) | SomeInThread(_))
        });
        let by_thread =
            keys.any(|key| matches!(key, SortKey::AllInThread(_) | SortKey::SomeInThread(_)));
        let changes = tree.any(&|c| !matches!(c, Condition::Fixed(_)));
        Ok(Self {
            query,
            fixed: !(changes || by_keyword || collapse),
            threads: collapse || by_thread || tree.any(&|c| matches!(c, Condition::Thread(_))),
        })
    }
}

/// `Email/query`.
pub(crate) async fn query(call: &mut Call<'_>, mut args: Args) -> Answer {
    let Search { mut query, .. } = Search::take(call, &mut args).await?;
    let window = Window::take(call, &mut args)?;
    args.finish()?;
    let lost = || Failure::new("anchorNotFound");
    query.window = match &window.anchor {
        Some(anchor) => Place::Around(call.id(anchor).ok_or_else(lost)?, window.anchor_offset),
        None => Place::At(window.position),
    };
    query.limit = Some(window.limit.0);
    query.count = window.total;
    let found = match call.mail()?.query(&query).await {
        Err(Error::NotFound) => return Err(lost()),
        found => found?,
    };
    let ids: Vec<_> = found.messages.iter().map(ToString::to_string).collect();
    let place = (found.position, &ids[..]);
    window.answer(call, found.state, place, found.total, !found.partial)
}

/// The emails that may have come into a list, moved in it or left it.
#[derive(Default)]
struct Touched {
    /// Those that came since, so that no client has them.
    created: BTreeSet<MessageId>,
    /// The others that are still there.
    changed: BTreeSet<MessageId>,
    gone: BTreeSet<MessageId>,
    threads: BTreeSet<ThreadId>,
}

impl Touched {
    /// Adds all that changed since `at`, and gives the state after.
    async fn follow(&mut self, call: &Call<'_>, mut at: State) -> Result<State, Failure> {
        loop {
            let page = call.mail()?.changes(at, Some(call.limits.changes)).await?;
            self.created.extend(page.messages.created);
            let there = |id: &MessageId| !self.created.contains(id);
            self.changed
                .extend(page.messages.updated.into_iter().filter(there));
            for id in page.messages.destroyed {
                self.changed.remove(&id);
                if !self.created.remove(&id) {
                    self.gone.insert(id);
                }
            }
            let threads = page.threads;
            self.threads.extend(threads.created);
            self.threads.extend(threads.updated);
            if self.created.len() + self.changed.len() + self.gone.len() > MAX_CHANGED {
                return Err(Failure::new("cannotCalculateChanges"));
            }
            at = page.state;
            if !page.more {
                return Ok(at);
            }
        }
    }

    /// Adds the other emails of every thread with a change in it.
    async fn spread(&mut self, call: &Call<'_>) -> Result<(), Failure> {
        let ids: Vec<_> = self.created.union(&self.changed).copied().collect();
        let threads = pick(call.session, &ids, |m| Some(m.thread)).await?;
        self.threads.extend(threads);
        let threads: Vec<_> = self.threads.iter().copied().collect();
        let others = super::thread::emails(call, &threads).await?;
        let others = others.into_iter().flatten();
        self.changed
            .extend(others.filter(|id| !self.created.contains(id)));
        if self.changed.len() > MAX_CHANGED {
            return Err(Failure::new("cannotCalculateChanges"));
        }
        Ok(())
    }
}

/// Where each of `wanted` is among the results, and how many there are. `None` if the results are
/// no longer those at `at`.
async fn places(
    call: &Call<'_>,
    query: &Query,
    at: State,
    mut wanted: BTreeSet<MessageId>,
) -> Result<Option<(BTreeMap<MessageId, u64>, u64)>, Failure> {
    let mail = call.mail()?;
    let size = call.limits.results.max(1);
    let mut query = query.clone();
    query.limit = Some(size);
    query.count = true;
    let mut places = BTreeMap::new();
    let mut next = 0;
    loop {
        query.window = Place::At(i64::try_from(next).unwrap_or(i64::MAX));
        let page = mail.query(&query).await?;
        if page.partial {
            return Err(Failure::new("cannotCalculateChanges"));
        }
        if page.state != at {
            return Ok(None);
        }
        for (place, id) in (next..).zip(&page.messages) {
            if wanted.remove(id) {
                places.insert(*id, place);
            }
        }
        next += page.messages.len() as u64;
        let total = page.total.unwrap_or(next);
        if wanted.is_empty() || next >= total || page.messages.is_empty() {
            return Ok(Some((places, total)));
        }
        let pages = (total - next).div_ceil(size as u64);
        if (wanted.len() as u64) < pages {
            // It takes less to ask for each.
            query.limit = Some(1);
            for id in wanted {
                query.window = Place::Around(id, 0);
                let found = match mail.query(&query).await {
                    Err(Error::NotFound) => continue,
                    found => found?,
                };
                if found.state != at {
                    return Ok(None);
                }
                places.insert(id, found.position);
            }
            return Ok(Some((places, total)));
        }
    }
}

/// `Email/queryChanges`.
pub(crate) async fn changes(call: &mut Call<'_>, mut args: Args) -> Answer {
    let search = Search::take(call, &mut args).await?;
    let since = Since::take(&mut args)?;
    args.finish()?;
    let mut touched = Touched::default();
    let mut at = since.since()?;
    let up_to = since.up_to.as_ref().filter(|_| search.fixed);
    let up_to = up_to.and_then(|id| call.id::<MessageId>(id));
    for _ in 0..TRIES {
        at = touched.follow(call, at).await?;
        if search.threads {
            touched.spread(call).await?;
        }
        let ours: BTreeSet<_> = touched.created.union(&touched.changed).copied().collect();
        let wanted = ours.iter().copied().chain(up_to).collect();
        let Some((places, total)) = places(call, &search.query, at, wanted).await? else {
            continue;
        };
        // What's behind the last one a client has needn't be told, if nothing moves.
        let last = up_to.and_then(|id| places.get(&id)).copied();
        let told = |place: u64| last.is_none_or(|last| place <= last);
        let mut added: Vec<_> = places
            .iter()
            .filter(|(id, place)| ours.contains(id) && told(**place))
            .map(|(id, place)| (*place, id.to_string()))
            .collect();
        added.sort_unstable();
        let removed = touched.changed.union(&touched.gone);
        let removed = removed.filter(|id| places.get(id).is_none_or(|place| told(*place)));
        let removed: Vec<_> = removed.map(ToString::to_string).collect();
        return since.answer(call, at, &removed, &added, total);
    }
    // Mail comes faster than it can be listed.
    Err(Failure::new("cannotCalculateChanges"))
}

/// Shows a text with its matches as HTML, in at most `most` bytes.
fn html(marked: &Marked, most: usize) -> String {
    // As HTML it's no shorter, and it can be all of a large message.
    if marked.text.len() <= most {
        let all = html_from(marked, 0, usize::MAX);
        if all.len() <= most {
            return all;
        }
    }
    let first = marked.marks.first().map_or(0, |(start, _)| *start);
    let text = &marked.text;
    let mut from = text.floor_char_boundary(first.saturating_sub(BEFORE));
    if from > 0
        && let Some(space) = text.get(from..first).and_then(|t| t.find(' '))
    {
        from += space + 1;
    }
    html_from(marked, from, most)
}

fn html_from(marked: &Marked, from: usize, most: usize) -> String {
    const MORE: &str = "\u{2026}";
    let (open, close) = ("<mark>", "</mark>");
    let mut shown = String::new();
    if from > 0 {
        shown.push_str(MORE);
    }
    let mut marks = marked
        .marks
        .iter()
        .filter(|(_, end)| *end > from)
        .peekable();
    let mut inside = false;
    for (at, c) in marked.text.char_indices().skip_while(|(at, _)| *at < from) {
        if inside && marks.next_if(|(_, end)| *end <= at).is_some() {
            shown.push_str(close);
            inside = false;
        }
        let enters = !inside && marks.peek().is_some_and(|(start, _)| *start <= at);
        let c = match c {
            '&' => "&amp;".to_owned(),
            '<' => "&lt;".to_owned(),
            '>' => "&gt;".to_owned(),
            c => c.to_string(),
        };
        // There must always be room to end it properly.
        let ends = MORE.len() + if inside || enters { close.len() } else { 0 };
        let needs = c.len() + if enters { open.len() } else { 0 } + ends;
        if shown.len().saturating_add(needs) > most {
            if inside {
                shown.push_str(close);
            }
            shown.push_str(MORE);
            return shown;
        }
        if enters {
            shown.push_str(open);
            inside = true;
        }
        shown.push_str(&c);
    }
    if inside {
        shown.push_str(close);
    }
    shown
}

/// `SearchSnippet/get`.
pub(crate) async fn snippets(call: &mut Call<'_>, mut args: Args) -> Answer {
    let account = call.account(&mut args)?;
    let tree = take_filter(call, &mut args)?;
    let asked = required("emailIds", args.texts("emailIds")?)?;
    args.finish()?;
    at_most(asked.len(), call.limits.objects_in_get)?;
    let filter = filter(call, &tree).await?;
    let ids: BTreeMap<MessageId, &String> = asked
        .iter()
        .filter_map(|id| Some((call.id(id)?, id)))
        .collect();
    let known: Vec<_> = ids.keys().copied().collect();
    let mut list = Vec::new();
    let mut found = BTreeSet::new();
    let known = visible_ids(call.session, &known).await?;
    for some in known.chunks(super::AT_A_TIME) {
        let snippets = call.mail()?.snippets(&filter, some).await?;
        for (id, snippet) in some.iter().zip(snippets) {
            let Some(snippet) = snippet else { continue };
            found.insert(*id);
            let snippet = json!({
                "emailId": id.to_string(),
                "subject": snippet.subject.map(|m| html(&m, usize::MAX)),
                "preview": snippet.body.map(|m| html(&m, MAX_PREVIEW)),
            });
            call.spend(weight(&snippet))?;
            list.push(snippet);
        }
    }
    let lost = asked.iter().filter(|asked| {
        let id = call.id::<MessageId>(asked);
        id.is_none_or(|id| !found.contains(&id))
    });
    let lost: BTreeSet<_> = lost.collect();
    answer(json!({
        "accountId": account.to_string(),
        "list": list,
        "notFound": if lost.is_empty() { Value::Null } else { json!(lost) },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_date_must_be_in_utc() {
        assert_eq!(read_utc_date("1970-01-01T00:00:01Z"), Some(Time(1000)));
        assert_eq!(read_utc_date("1970-01-01T00:00:00.5Z"), Some(Time(500)));
        for bad in [
            "",
            "1970-01-01",
            "1970-01-01T00:00:00+00:00",
            "1970-01-01t00:00:00Z",
            "1970-01-01 00:00:00Z",
            "1970-02-30T00:00:00Z",
        ] {
            assert_eq!(read_utc_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_phrase_is_in_either_kind_of_quotes() {
        for (text, read) in [
            ("foo bar", "foo bar"),
            ("\"foo bar\" baz", "\"foo bar\" baz"),
            ("'foo bar' baz", "\"foo bar\" baz"),
            ("it's Bob's", "it's Bob's"),
            ("'it\\'s here'", "\"it's here\""),
            ("'say \"hi\"'", "\"say  hi \""),
            ("\"a \\\\ b\"", "\"a \\ b\""),
            ("say \"hi", "say  hi"),
            ("5\" nail", "5  nail"),
            ("'open", "'open"),
            ("\"a\"'b'", "\"a\"\"b\""),
        ] {
            assert_eq!(terms(text), read, "{text}");
        }
    }

    #[test]
    fn a_snippet_is_html_and_fits() {
        let marked = |text: &str, words: &[&str]| {
            let marks = words.iter().map(|word| {
                let at = text.find(word).unwrap();
                (at, at + word.len())
            });
            Marked {
                text: text.to_owned(),
                marks: marks.collect(),
            }
        };
        let short = marked("1 < 2 & foo>bar", &["foo", "bar"]);
        assert_eq!(
            html(&short, 255),
            "1 &lt; 2 &amp; <mark>foo</mark>&gt;<mark>bar</mark>"
        );
        let long = format!("{}needle {}", "some words ".repeat(50), "<&> ".repeat(50));
        let shown = html(&marked(&long, &["needle"]), 255);
        assert!(shown.len() <= 255 && shown.len() > 240, "{shown}");
        assert!(shown.starts_with("\u{2026}some ") || shown.starts_with("\u{2026}words "));
        assert!(shown.contains(" <mark>needle</mark> &lt;&amp;&gt;"));
        assert!(shown.ends_with('\u{2026}'));
        // A match that's larger than what there's room for.
        let huge = "\u{e9}".repeat(500);
        let shown = html(&marked(&huge, &[&huge]), 255);
        assert!(
            shown.len() <= 255 && shown.ends_with("</mark>\u{2026}"),
            "{shown}"
        );
    }
}
