//! `urn:ietf:params:jmap:mail` (RFC 8621).

use std::future::ready;

use async_trait::async_trait;
use hopmail_model::{Error, MailboxName, Message, MessageId, ObjectId, Session, State};
use serde_json::json;

use self::changes::Kind;
use crate::{Capability, Changed, DataTypes, Limits};

mod change;
mod changes;
mod compose;
mod email;
mod header;
mod mailbox;
mod query;
mod search;
mod set;
mod thread;
mod write;

const MAIL: &str = "urn:ietf:params:jmap:mail";

/// Messages asked for at a time. The store's answer must fit what one may be.
const AT_A_TIME: usize = 250;

pub(crate) fn capability(limits: &Limits) -> Capability {
    let account = json!({
        "maxMailboxesPerEmail": null,
        "maxMailboxDepth": null,
        "maxSizeMailboxName": MailboxName::MAX,
        "maxSizeAttachmentsPerEmail": limits.attachments_size(),
        "emailQuerySortOptions": search::SORTS,
        "mayCreateTopLevelMailbox": true,
    });
    Capability::new(MAIL, json!({}), account)
        .types(MailTypes)
        .method("Mailbox/get", |c, args| Box::pin(mailbox::get(c, args)))
        .method("Mailbox/changes", |c, args| {
            Box::pin(changes::changes(c, args, Kind::Mailbox))
        })
        .method("Mailbox/query", |c, args| {
            Box::pin(query::mailboxes(c, args))
        })
        .method("Mailbox/queryChanges", |c, args| {
            Box::pin(query::mailboxes_changed(c, args))
        })
        .method("Mailbox/set", |c, args| Box::pin(mailbox::set(c, args)))
        .method("Thread/get", |c, args| Box::pin(thread::get(c, args)))
        .method("Thread/changes", |c, args| {
            Box::pin(changes::changes(c, args, Kind::Thread))
        })
        .method("Email/get", |c, args| Box::pin(email::get(c, args)))
        .method("Email/query", |c, args| Box::pin(search::query(c, args)))
        .method("Email/queryChanges", |c, args| {
            Box::pin(search::changes(c, args))
        })
        .method("SearchSnippet/get", |c, args| {
            Box::pin(search::snippets(c, args))
        })
        .method("Email/set", |c, args| Box::pin(change::set(c, args)))
        .method("Email/import", |c, args| Box::pin(change::import(c, args)))
        .method("Email/copy", |c, args| {
            Box::pin(ready(change::copy(c, args)))
        })
        .method("Email/parse", |c, args| Box::pin(email::parse(c, args)))
        .method("Email/changes", |c, args| {
            Box::pin(changes::changes(c, args, Kind::Email))
        })
}

/// What `take` makes of each message that's still there. Nothing else is kept of them: there can
/// be as many as the account has.
pub(crate) async fn pick<T, I: IntoIterator<Item = T>>(
    session: &dyn Session,
    ids: &[MessageId],
    take: impl Fn(Message) -> I,
) -> Result<Vec<T>, Error> {
    let mut all = Vec::new();
    for some in ids.chunks(AT_A_TIME) {
        let messages = session.mail()?.messages(some).await?;
        all.extend(messages.into_iter().flatten().flat_map(&take));
    }
    Ok(all)
}

/// Messages by id, as many as are still there and JMAP may show.
pub(crate) async fn visible(
    session: &dyn Session,
    ids: &[MessageId],
) -> Result<Vec<Message>, Error> {
    pick(session, ids, |m| m.visible().then_some(m)).await
}

/// Those of `ids` that are still there and JMAP may show.
pub(crate) async fn visible_ids(
    session: &dyn Session,
    ids: &[MessageId],
) -> Result<Vec<MessageId>, Error> {
    pick(session, ids, |m| m.visible().then_some(m.id)).await
}

/// The mailboxes JMAP shows a message in.
pub(crate) fn mailboxes_of(message: &Message) -> impl Iterator<Item = hopmail_model::MailboxId> {
    let places = message.places.iter();
    places
        .filter(|(_, place)| !place.deleted)
        .map(|(id, _)| *id)
}

pub(crate) struct MailTypes;

const MAILBOX: &str = "Mailbox";
const THREAD: &str = "Thread";
const EMAIL: &str = "Email";
/// Changes only when there's a new message, to wake a phone for no less (RFC 8621 section 1.5).
const EMAIL_DELIVERY: &str = "EmailDelivery";

#[async_trait]
impl DataTypes for MailTypes {
    fn pushed(&self) -> &'static [&'static str] {
        &[MAILBOX, THREAD, EMAIL, EMAIL_DELIVERY]
    }

    async fn changed(&self, session: &dyn Session, mut since: State) -> Result<Changed, Error> {
        // Which of `pushed`.
        let mut any = [false; 4];
        loop {
            let page = session.mail()?.changes(since, Some(AT_A_TIME)).await?;
            let email = !page.messages.is_empty();
            any[0] |= !(page.mailboxes.is_empty() && page.counts.is_empty());
            // `Thread/changes` tells the thread of every message that changed.
            any[1] |= !(page.threads.is_empty() && page.messages.updated.is_empty());
            any[2] |= email;
            any[3] |= !page.messages.created.is_empty();
            since = page.state;
            if !page.more {
                break;
            }
        }
        let types = self.pushed().iter().zip(any);
        Ok(Changed {
            state: since,
            types: types.filter(|(_, any)| *any).map(|(t, _)| *t).collect(),
        })
    }

    fn with_blobs(&self) -> &'static [&'static str] {
        &[MAILBOX, THREAD, EMAIL]
    }

    async fn holding(
        &self,
        session: &dyn Session,
        name: &str,
        objects: &[ObjectId],
    ) -> Result<Vec<Vec<String>>, Error> {
        let mut all = Vec::with_capacity(objects.len());
        for messages in session.mail()?.holding(objects).await? {
            let ids = |message: Message| -> Vec<String> {
                if !message.visible() {
                    return Vec::new();
                }
                match name {
                    MAILBOX => mailboxes_of(&message).map(|id| id.to_string()).collect(),
                    THREAD => vec![message.thread.to_string()],
                    _ => vec![message.id.to_string()],
                }
            };
            let mut ids = pick(session, &messages, ids).await?;
            ids.sort_unstable();
            ids.dedup();
            all.push(ids);
        }
        Ok(all)
    }
}
