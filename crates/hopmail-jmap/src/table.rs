//! What the server can do: a table that each capability adds its own rows to.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use futures_util::future::BoxFuture;
use hopmail_model::{ObjectId, Result, Session, State};
use serde_json::{Map, Value};

use crate::{Args, Call, Failure};

/// What a method answers.
pub type Answer = Result<Map<String, Value>, Failure>;

/// A method: an async function of a call and its arguments, boxed.
pub type Method = for<'a> fn(&'a mut Call<'_>, Args) -> BoxFuture<'a, Answer>;

/// A capability: what the session says of it, its methods and its data types.
///
/// Whoever adds one names it in the table ([`Jmap::with`](crate::Jmap::with)) and changes nothing
/// else: requests, references, limits and push work the same for all.
#[derive(Clone)]
pub struct Capability {
    pub(crate) uri: &'static str,
    pub(crate) server: Value,
    pub(crate) account: Option<Value>,
    pub(crate) methods: Vec<(&'static str, Method)>,
    pub(crate) types: Option<Arc<dyn DataTypes>>,
}

impl Capability {
    /// One called `uri`, with `server` as what the session has of it, and `account` as what an
    /// account has.
    pub fn new(uri: &'static str, server: Value, account: impl Into<Option<Value>>) -> Self {
        Self {
            uri,
            server,
            account: account.into(),
            methods: Vec::new(),
            types: None,
        }
    }

    /// The same with a method more.
    #[must_use]
    pub fn method(mut self, name: &'static str, method: Method) -> Self {
        self.methods.push((name, method));
        self
    }

    /// The same with its data types.
    #[must_use]
    pub fn types(mut self, types: impl DataTypes + 'static) -> Self {
        self.types = Some(Arc::new(types));
        self
    }
}

/// What has changed for push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changed {
    /// The state this goes up to.
    pub state: State,
    /// The types something happened to.
    pub types: Vec<&'static str>,
}

/// The data types of a capability, for what reaches over all of them: push and `Blob/lookup`.
#[async_trait]
pub trait DataTypes: Send + Sync {
    /// The names push has for them.
    fn pushed(&self) -> &'static [&'static str];

    /// Which of them have changed since `since`.
    async fn changed(&self, session: &dyn Session, since: State) -> Result<Changed>;

    /// The types whose records can have blobs.
    fn with_blobs(&self) -> &'static [&'static str] {
        &[]
    }

    /// For each object, the ids of the records of type `name` that have it.
    async fn holding(
        &self,
        _session: &dyn Session,
        _name: &str,
        objects: &[ObjectId],
    ) -> Result<Vec<Vec<String>>> {
        Ok(vec![Vec::new(); objects.len()])
    }
}

/// Every capability.
#[derive(Clone, Default)]
pub(crate) struct Table {
    capabilities: Vec<Capability>,
    methods: BTreeMap<&'static str, (&'static str, Method)>,
}

impl Table {
    /// Adds a capability. One that's there already, or a method that is, is replaced.
    pub(crate) fn add(&mut self, new: Capability) {
        let uri = new.uri;
        self.capabilities.retain(|c| c.uri != uri);
        self.methods.retain(|_, (of, _)| *of != uri);
        let methods = new.methods.iter().map(|(name, m)| (*name, (uri, *m)));
        self.methods.extend(methods);
        self.capabilities.push(new);
    }

    pub(crate) fn has(&self, uri: &str) -> bool {
        self.capabilities.iter().any(|c| c.uri == uri)
    }

    /// The method called `name`, if a capability in `using` has it. `None` is every one.
    pub(crate) fn method(&self, name: &str, using: Option<&[String]>) -> Option<Method> {
        let (uri, method) = self.methods.get(name)?;
        let used = using.is_none_or(|all| all.iter().any(|u| u == uri));
        used.then_some(*method)
    }

    pub(crate) fn all(&self) -> &[Capability] {
        &self.capabilities
    }

    pub(crate) fn types(&self) -> impl Iterator<Item = &dyn DataTypes> {
        self.capabilities.iter().filter_map(|c| c.types.as_deref())
    }
}
