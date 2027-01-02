//! Working through a request: its method calls in order, each with what earlier ones made.

use std::collections::BTreeMap;

use hopmail_model::{AccountId, Mail, Parser, Session, State};
use serde_json::{Map, Value, json};

use crate::json::{weight, weight_of, weight_of_member};
use crate::table::{DataTypes, Table};
use crate::{Args, Failure, Limits};

/// A request that was read and may run.
#[derive(Debug)]
pub(crate) struct Request {
    using: Vec<String>,
    calls: Vec<(String, Map<String, Value>, String)>,
    created: Option<BTreeMap<String, String>>,
}

/// Why a request as a whole can't run (RFC 8620 section 3.6.1).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BadRequest {
    /// It isn't what a request looks like.
    Shape(&'static str),
    /// It uses a capability that isn't here.
    Capability,
    /// It has too many calls.
    Calls,
}

impl Request {
    pub(crate) fn read(request: Value, table: &Table, limits: &Limits) -> Result<Self, BadRequest> {
        let Value::Object(mut request) = request else {
            return Err(BadRequest::Shape("a request is an object"));
        };
        let using = request.remove("using").map(serde_json::from_value);
        let Some(Ok(using)): Option<Result<Vec<String>, _>> = using else {
            return Err(BadRequest::Shape("using must be a String[]"));
        };
        let calls = request.remove("methodCalls").map(serde_json::from_value);
        let Some(Ok(calls)) = calls else {
            return Err(BadRequest::Shape("methodCalls must be an Invocation[]"));
        };
        let calls: Vec<_> = calls;
        let created = match request.remove("createdIds") {
            None | Some(Value::Null) => None,
            Some(ids) => match serde_json::from_value(ids) {
                Ok(ids) => Some(ids),
                Err(_) => return Err(BadRequest::Shape("createdIds must be an Id[Id]")),
            },
        };
        if !using.iter().all(|uri| table.has(uri)) {
            return Err(BadRequest::Capability);
        }
        if calls.len() > limits.calls {
            return Err(BadRequest::Calls);
        }
        Ok(Self {
            using,
            calls,
            created,
        })
    }
}

/// Where methods run: one account, for the length of one request.
pub struct Call<'a> {
    pub(crate) account: AccountId,
    pub(crate) session: &'a dyn Session,
    pub(crate) parser: &'a dyn Parser,
    pub(crate) limits: &'a Limits,
    pub(crate) table: &'a Table,
    using: Vec<String>,
    created: BTreeMap<String, String>,
    next: Vec<(String, Map<String, Value>)>,
    room: usize,
}

impl<'a> Call<'a> {
    pub(crate) fn new(
        account: AccountId,
        session: &'a dyn Session,
        parser: &'a dyn Parser,
        limits: &'a Limits,
        table: &'a Table,
    ) -> Self {
        Self {
            account,
            session,
            parser,
            limits,
            table,
            using: Vec::new(),
            created: BTreeMap::new(),
            next: Vec::new(),
            room: limits.answer_size,
        }
    }

    /// The account's session with the store.
    pub fn session(&self) -> &'a dyn Session {
        self.session
    }

    /// Reads messages.
    pub fn parser(&self) -> &'a dyn Parser {
        self.parser
    }

    /// The limits to keep.
    pub fn limits(&self) -> &'a Limits {
        self.limits
    }

    /// The account's mail.
    pub(crate) fn mail(&self) -> Result<&'a dyn Mail, Failure> {
        let mail = self.session.mail();
        mail.map_err(|_| Failure::new("accountNotSupportedByMethod"))
    }

    /// The account's newest state. Ask before reading.
    pub async fn state(&self) -> Result<State, Failure> {
        Ok(self.session.state().await?)
    }

    /// Takes `accountId`, which has to be this account.
    pub fn account(&self, args: &mut Args) -> Result<AccountId, Failure> {
        let given = args.text("accountId")?;
        let given = crate::args::required("accountId", given)?;
        if given.parse() == Ok(self.account) {
            Ok(self.account)
        } else {
            Err(Failure::new("accountNotFound"))
        }
    }

    /// Remembers the id of a record just made, for `#creation` in the rest of the request.
    pub fn made(&mut self, creation: &str, id: &impl ToString) {
        self.created.insert(creation.to_owned(), id.to_string());
    }

    /// The id that `id` stands for: what `#creation` made, or itself.
    pub fn real<'i>(&'i self, id: &'i str) -> Option<&'i str> {
        match id.strip_prefix('#') {
            Some(creation) => self.created.get(creation).map(String::as_str),
            None => Some(id),
        }
    }

    /// The id of something, if `id` can be one.
    pub fn id<T: std::str::FromStr>(&self, id: &str) -> Option<T> {
        self.real(id)?.parse().ok()
    }

    /// Calls another method after this one. Its response has the same call id, and it runs whether
    /// or not the request's `using` has its capability.
    pub fn then(&mut self, method: impl Into<String>, args: Map<String, Value>) {
        self.next.push((method.into(), args));
    }

    /// Takes `bytes` of what the answers may hold. Refused if there isn't as much.
    pub fn spend(&mut self, bytes: usize) -> Result<(), Failure> {
        match self.room.checked_sub(bytes) {
            Some(left) => {
                self.room = left;
                Ok(())
            }
            None => Err(no_room()),
        }
    }

    /// Puts a property in `shown`, and takes what it weighs from what the answers may hold.
    pub(crate) fn show(
        &mut self,
        shown: &mut Map<String, Value>,
        name: impl Into<String>,
        value: Value,
    ) -> Result<(), Failure> {
        self.spend(weight(&value))?;
        self.show_counted(shown, name, value)
    }

    /// The same for a value that was counted while it was made.
    pub(crate) fn show_counted(
        &mut self,
        shown: &mut Map<String, Value>,
        name: impl Into<String>,
        value: Value,
    ) -> Result<(), Failure> {
        let name = name.into();
        self.spend(weight_of_member(&name, shown.len()))?;
        shown.insert(name, value);
        Ok(())
    }

    /// The data types of the capabilities the request uses.
    pub(crate) fn types(&self) -> impl Iterator<Item = &'a dyn DataTypes> {
        let used = self.table.all().iter();
        let used = used.filter(|c| self.using.iter().any(|uri| uri == c.uri));
        used.filter_map(|c| c.types.as_deref().map(|t| t as &dyn DataTypes))
    }

    async fn one(
        &mut self,
        name: &str,
        args: Map<String, Value>,
        implied: bool,
        done: &[Response],
    ) -> Result<Map<String, Value>, Failure> {
        let method = self.table.method(name, (!implied).then_some(&self.using));
        let method = method.ok_or_else(|| Failure::new("unknownMethod"))?;
        if self.room == 0 {
            return Err(no_room());
        }
        let args = self.resolve(args, done)?;
        method(self, Args::new(args)).await
    }

    /// Runs `request`, and gives the responses, and the ids made if the client asked for those.
    pub(crate) async fn run(mut self, request: Request) -> Value {
        let told = request.created.is_some();
        self.using = request.using;
        self.created = request.created.unwrap_or_default();
        let mut done: Vec<Response> = Vec::new();
        for (name, args, id) in request.calls {
            let mut calls = vec![(name, args, false)];
            while let Some((name, args, implied)) = calls.pop() {
                let before = self.room;
                let answer = self.one(&name, args, implied, &done).await;
                let (name, answer) = match answer {
                    Ok(answer) => (name, answer),
                    Err(failure) => ("error".to_owned(), failure.to_json()),
                };
                // A method may have counted some of it, or all, while it made it.
                let left = before.saturating_sub(weight_of(&answer));
                self.room = self.room.min(left);
                done.push(Response {
                    name,
                    answer: Value::Object(answer),
                    id: id.clone(),
                });
                let next = self.next.drain(..).rev();
                calls.extend(next.map(|(name, args)| (name, args, true)));
            }
        }
        // Moved, where `json!` would copy every answer.
        let responses = done.into_iter();
        let responses = responses.map(|r| Value::Array(vec![r.name.into(), r.answer, r.id.into()]));
        let mut all = Map::new();
        all.insert("methodResponses".to_owned(), responses.collect());
        if told {
            all.insert("createdIds".to_owned(), json!(self.created));
        }
        all.into()
    }

    /// Puts what earlier calls answered in place of references to it (RFC 8620 section 3.7).
    fn resolve(
        &mut self,
        args: Map<String, Value>,
        done: &[Response],
    ) -> Result<Map<String, Value>, Failure> {
        let mut all = Map::new();
        for (name, value) in args {
            let (name, value) = match name.strip_prefix('#') {
                None => (name, value),
                Some(real) => {
                    let found =
                        find(&value, done).ok_or_else(|| Failure::new("invalidResultReference"))?;
                    // One answer may be taken many times over.
                    self.spend(found.weight())?;
                    (real.to_owned(), found.into_value())
                }
            };
            if all.insert(name, value).is_some() {
                let twice = "an argument is given both as it is and as a reference";
                return Err(Failure::arguments(twice));
            }
        }
        Ok(all)
    }
}

fn no_room() -> Failure {
    Failure::new("requestTooLarge")
        .because("the answers to this request would be too large together")
}

struct Response {
    name: String,
    answer: Value,
    id: String,
}

enum Found<'v> {
    One(&'v Value),
    Many(Vec<&'v Value>),
}

impl Found<'_> {
    fn weight(&self) -> usize {
        match self {
            Self::One(value) => weight(value),
            Self::Many(all) => weight(&Value::Null) + all.iter().map(|v| weight(v)).sum::<usize>(),
        }
    }

    fn into_value(self) -> Value {
        match self {
            Self::One(value) => value.clone(),
            Self::Many(all) => all.into_iter().cloned().collect(),
        }
    }
}

fn find<'v>(reference: &Value, done: &'v [Response]) -> Option<Found<'v>> {
    let text = |name| reference.get(name)?.as_str();
    let (of, name, path) = (text("resultOf")?, text("name")?, text("path")?);
    let response = done.iter().find(|r| r.id == of)?;
    if response.name != name {
        return None;
    }
    follow(&response.answer, path)
}

/// Follows a JSON Pointer, in which `*` is every item of an array.
fn follow<'v>(value: &'v Value, path: &str) -> Option<Found<'v>> {
    if path.is_empty() {
        return Some(Found::One(value));
    }
    let path = path.strip_prefix('/')?;
    let (step, rest) = path.find('/').map_or((path, ""), |at| path.split_at(at));
    match value {
        Value::Object(map) => {
            let step = step.replace("~1", "/").replace("~0", "~");
            follow(map.get(&step)?, rest)
        }
        Value::Array(all) if step == "*" => {
            let mut found = Vec::new();
            for item in all {
                match follow(item, rest)? {
                    Found::One(Value::Array(items)) => found.extend(items),
                    Found::One(item) => found.push(item),
                    Found::Many(items) => found.extend(items),
                }
            }
            Some(Found::Many(found))
        }
        Value::Array(all) => {
            let at: usize = step.parse().ok()?;
            follow(all.get(at).filter(|_| at.to_string() == step)?, rest)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(value: &Value, path: &str) -> Option<Value> {
        follow(value, path).map(Found::into_value)
    }

    /// The one in RFC 8620 section 3.7, and what JSON Pointer has besides.
    #[test]
    fn a_path_goes_through_arrays() {
        let value = json!({"list": [
            {"id": "a", "ids": ["1", "2"]},
            {"id": "b", "ids": ["3"]},
        ], "a/b~c": 7, "": 8});
        assert_eq!(at(&value, "/list/*/id"), Some(json!(["a", "b"])));
        assert_eq!(at(&value, "/list/*/ids"), Some(json!(["1", "2", "3"])));
        assert_eq!(at(&value, "/list/*/ids/*"), Some(json!(["1", "2", "3"])));
        assert_eq!(at(&value, "/list/1/id"), Some(json!("b")));
        assert_eq!(at(&value, "/a~1b~0c"), Some(json!(7)));
        assert_eq!(at(&value, "/"), Some(json!(8)));
        assert_eq!(at(&value, ""), Some(value.clone()));
        for lost in [
            "list",
            "/nothing",
            "/list/2",
            "/list/01",
            "/list/-",
            "/list/*/x",
            "/list/0/id/x",
        ] {
            assert_eq!(at(&value, lost), None, "{lost}");
        }
    }
}
