//! `urn:ietf:params:jmap:core` (RFC 8620): the methods that belong to no kind of data, and what
//! the standard ones share.

use std::collections::BTreeSet;

use serde_json::{Map, Value, json};

use crate::args::required;
use crate::blob::BlobId;
use crate::table::Answer;
use crate::{Args, Call, Capability, Failure, Limits};

pub(crate) const CORE: &str = "urn:ietf:params:jmap:core";

pub(crate) fn capability(limits: &Limits) -> Capability {
    Capability::new(CORE, limits.published(), None)
        .method("Core/echo", |_, args| Box::pin(async { Ok(args.all()) }))
        .method("Blob/copy", |call, args| Box::pin(copy_blobs(call, args)))
}

/// An answer with these members.
pub(crate) fn answer(value: Value) -> Answer {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(Failure::new("serverFail")),
    }
}

/// An object, or `null` if it's empty: how `set` and `copy` give their lists.
pub(crate) fn or_null(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        map.into()
    }
}

/// Takes `fromAccountId` and `accountId`. Every session has one account, so there's none to copy
/// from but the one that's copied to.
pub(crate) fn accounts(call: &Call<'_>, args: &mut Args) -> Result<(), Failure> {
    call.account(args)?;
    let from = required("fromAccountId", args.text("fromAccountId")?)?;
    if from.parse() == Ok(call.account) {
        Ok(())
    } else {
        Err(Failure::new("fromAccountNotFound"))
    }
}

/// RFC 8620 section 6.3. Nothing says that the two accounts must differ, so what's here is copied
/// by being here.
async fn copy_blobs(call: &mut Call<'_>, mut args: Args) -> Answer {
    accounts(call, &mut args)?;
    let ids = required("blobIds", args.texts("blobIds")?)?;
    args.finish()?;
    at_most(ids.len(), call.limits.objects_in_set)?;
    let (mut copied, mut not_copied) = (Map::new(), Map::new());
    for id in ids {
        let blob = call.id::<BlobId>(&id);
        let size = match &blob {
            Some(blob) => blob.size(call.session.objects(), call.parser).await?,
            None => None,
        };
        match blob.filter(|_| size.is_some()) {
            Some(blob) => copied.insert(id, json!(blob.to_string())),
            None => not_copied.insert(id, Failure::new("notFound").to_json().into()),
        };
    }
    answer(json!({
        "fromAccountId": call.account.to_string(),
        "accountId": call.account.to_string(),
        "copied": or_null(copied),
        "notCopied": or_null(not_copied),
    }))
}

/// Refuses more records than one call may ask for.
pub(crate) fn at_most(asked: usize, max: usize) -> Result<(), Failure> {
    if asked > max {
        return Err(Failure::new("requestTooLarge").because(format!("at most {max} at a time")));
    }
    Ok(())
}

/// What every `get` takes.
pub(crate) struct Get {
    /// Each once. `None` is all there are.
    pub ids: Option<Vec<String>>,
    /// As asked for.
    pub properties: Option<Vec<String>>,
}

impl Get {
    pub(crate) fn take(call: &Call<'_>, args: &mut Args) -> Result<Self, Failure> {
        call.account(args)?;
        Self::without_account(call, args)
    }

    pub(crate) fn without_account(call: &Call<'_>, args: &mut Args) -> Result<Self, Failure> {
        let mut ids = args.texts("ids")?;
        if let Some(ids) = &mut ids {
            let mut seen = BTreeSet::new();
            ids.retain(|id| seen.insert(id.clone()));
            at_most(ids.len(), call.limits.objects_in_get)?;
        }
        Ok(Self {
            ids,
            properties: args.texts("properties")?,
        })
    }

    /// Whether `property` is wanted.
    pub(crate) fn wants(&self, property: &str) -> bool {
        let wanted = self.properties.as_ref();
        property == "id" || wanted.is_none_or(|all| all.iter().any(|p| p == property))
    }

    /// Refuses a property that isn't among `known`.
    pub(crate) fn check(&self, known: &[&str]) -> Result<(), Failure> {
        let mut wanted = self.properties.iter().flatten();
        match wanted.find(|p| !known.contains(&p.as_str())) {
            None => Ok(()),
            Some(other) => Err(no_property(other)),
        }
    }
}

pub(crate) fn no_property(name: &str) -> Failure {
    Failure::arguments(format!("there is no property {name:.64}"))
}
