//! Mailboxes (RFC 8621 section 2).

use hopmail_model::{MailChange, Mailbox, MailboxUpdate, MessageUpdate, Role};
use serde_json::{Value, json};

use super::{Setup, response};

const NONE: Value = Value::Null;

impl Setup {
    /// The id of the mailbox with this role.
    async fn role(&self, role: Role) -> String {
        self.desk.role(role).await.to_string()
    }

    async fn all(&self) -> Vec<Mailbox> {
        self.desk.mail().mailboxes().await.unwrap().mailboxes
    }

    /// Makes mailboxes, each as `(name, parent)`, where a parent is the place of one made before.
    pub(super) async fn tree(&self, all: &[(&str, Option<usize>)]) -> Vec<String> {
        let mut create = json!({});
        for (n, (name, parent)) in all.iter().enumerate() {
            let parent = parent.map(|p| format!("#{p}"));
            create[n.to_string()] = json!({"name": name, "parentId": parent, "sortOrder": 50});
        }
        let made = self.call("Mailbox/set", json!({"create": create})).await;
        let id = |n: usize| {
            made["created"][n.to_string()]["id"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        (0..all.len()).map(id).collect()
    }

    /// The names of the mailboxes a query finds.
    async fn names(&self, query: Value) -> Vec<String> {
        let found = self.call("Mailbox/query", query).await;
        let args = json!({"ids": found["ids"], "properties": ["name"]});
        let got = self.call("Mailbox/get", args).await;
        let names = got["list"].as_array().unwrap().iter();
        names
            .map(|m| m["name"].as_str().unwrap().to_owned())
            .collect()
    }
}

#[tokio::test]
async fn a_mailbox_has_every_property() {
    let setup = Setup::new().await;
    setup.mail("one").await;
    let read = setup.mail("two").await;
    setup.desk.mark(read, &["$seen"]).await;
    let inbox = setup.role(Role::Inbox).await;
    let got = setup
        .call("Mailbox/get", json!({"ids": [inbox, "x"]}))
        .await;
    assert_eq!(got["state"], setup.state().await);
    assert_eq!(got["notFound"], json!(["x"]));
    let mut mailbox = got["list"][0].clone();
    let rights = mailbox["myRights"].take();
    let name = mailbox["name"].take();
    assert!(name.is_string());
    let order = mailbox["sortOrder"].take();
    assert!(order.is_u64());
    let expected = json!({
        "id": inbox, "name": null, "parentId": null, "role": "inbox", "sortOrder": null,
        "totalEmails": 2, "unreadEmails": 1, "totalThreads": 2, "unreadThreads": 1,
        "myRights": null, "isSubscribed": true,
    });
    assert_eq!(mailbox, expected);
    assert_eq!(rights.as_object().unwrap().len(), 9);
    assert_eq!(rights["mayReadItems"], true);
    assert_eq!(rights["mayRename"], false);

    // All there are, and only what's asked for.
    let args = json!({"ids": null, "properties": ["role"]});
    let got = setup.call("Mailbox/get", args).await;
    let all = got["list"].as_array().unwrap();
    assert_eq!(all.len(), setup.all().await.len());
    assert!(all.iter().all(|m| m.as_object().unwrap().len() == 2));
    let args = json!({"properties": ["colour"]});
    assert_eq!(setup.fails("Mailbox/get", args).await, "invalidArguments");
}

/// A message that IMAP has marked deleted is no longer there.
#[tokio::test]
async fn what_is_marked_deleted_is_not_counted() {
    let setup = Setup::new().await;
    let inbox = setup.desk.role(Role::Inbox).await;
    let id = setup.mail("one").await;
    let mut update = MessageUpdate::new(id);
    update.deleted = Some((inbox, true));
    setup
        .desk
        .changed_message(MailChange::UpdateMessage(update))
        .await;
    let args = json!({"ids": [inbox.to_string()], "properties": ["totalEmails", "totalThreads"]});
    let got = setup.call("Mailbox/get", args).await;
    assert_eq!(got["list"][0]["totalEmails"], 0);
    assert_eq!(got["list"][0]["totalThreads"], 0);
}

/// RFC 8621 section 2.5, and RFC 8620 section 5.3.
#[tokio::test]
async fn mailboxes_are_made_changed_and_destroyed_in_one_commit() {
    let setup = Setup::new().await;
    let ids = setup.tree(&[("Old", None), ("Gone", None)]).await;
    let old = setup.state().await;
    let args = json!({
        "ifInState": old,
        // The first is in the last: the order is the server's to find.
        "create": {
            "a": {"name": "Inner", "parentId": "#z", "isSubscribed": false},
            "z": {"name": "Outer", "sortOrder": 3},
        },
        "update": {&ids[0]: {"name": "New", "parentId": "#z"}},
        "destroy": [ids[1]],
    });
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["oldState"], old);
    assert_eq!(set["newState"], setup.state().await);
    for none in ["notCreated", "notUpdated", "notDestroyed"] {
        assert_eq!(set[none], NONE);
    }
    let created = &set["created"];
    assert_eq!(created["z"].get("name"), None, "the client knows it");
    assert_eq!(created["z"]["isSubscribed"], true);
    assert_eq!(created["z"]["totalEmails"], 0);
    // What `#z` stands for is worth telling.
    assert_eq!(created["a"]["parentId"], created["z"]["id"]);
    assert_eq!(set["updated"], json!({&ids[0]: null}));
    assert_eq!(set["destroyed"], json!([ids[1]]));
    let got = setup
        .call("Mailbox/get", json!({"ids": [ids[0], created["a"]["id"]]}))
        .await;
    assert_eq!(got["list"][0]["name"], "New");
    for mailbox in got["list"].as_array().unwrap() {
        assert_eq!(mailbox["parentId"], created["z"]["id"]);
    }
    let changes = setup.call(
        "Mailbox/changes",
        json!({"sinceState": old, "maxChanges": 1}),
    );
    let changes = changes.await;
    assert_eq!(changes["hasMoreChanges"], true);
    // FLO.6: a page that ends within a commit says so.
    let one = old.rsplit_once('-').unwrap().1.parse::<u64>().unwrap() + 1;
    assert_eq!(
        setup.state().await.rsplit_once('-').unwrap().1,
        one.to_string()
    );
}

#[tokio::test]
async fn nothing_to_do_changes_no_state() {
    let setup = Setup::new().await;
    let set = setup.call("Mailbox/set", json!({})).await;
    assert_eq!(set["oldState"], set["newState"]);
    assert_eq!(set["created"], NONE);
    let inbox = setup.role(Role::Inbox).await;
    let got = setup.call("Mailbox/get", json!({"ids": [inbox]})).await;
    // All a client got may be sent back.
    let args = json!({"update": {&inbox: got["list"][0]}});
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["updated"], json!({&inbox: null}));
    assert_eq!(set["oldState"], set["newState"]);
}

#[tokio::test]
async fn a_bad_mailbox_is_refused_and_says_why() {
    let setup = Setup::new().await;
    setup.tree(&[("Work", None)]).await;
    let long = "x".repeat(256);
    let fits = "x".repeat(255);
    let create = json!({
        "none": {},
        "empty": {"name": ""},
        "long": {"name": long},
        "fits": {"name": fits},
        "type": {"name": "a", "sortOrder": -1, "isSubscribed": "yes", "parentId": 7},
        "role": {"name": "b", "role": "flagged"},
        "other": {"name": "c", "colour": "red", "totalEmails": 1},
        "lost": {"name": "d", "parentId": "#nobody"},
        "missing": {"name": "e", "parentId": "00000000000000000000000000000000"},
        "self": {"name": "f", "parentId": "#self"},
        "itself": {"name": "g", "parentId": "#self"},
        "taken": {"name": "Work"},
        "inbox": {"name": "h", "role": "inbox"},
        "array": [],
    });
    let set = setup.call("Mailbox/set", json!({"create": create})).await;
    assert_eq!(
        set["created"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        ["fits"]
    );
    let why = |id: &str| {
        let error = &set["notCreated"][id];
        assert_eq!(error["type"], "invalidProperties", "{id}: {error}");
        let mut names: Vec<_> =
            serde_json::from_value::<Vec<String>>(error["properties"].clone()).unwrap();
        names.sort();
        names.join(" ")
    };
    assert_eq!(why("none"), "name");
    assert_eq!(why("empty"), "name");
    assert_eq!(why("long"), "name");
    assert_eq!(why("type"), "isSubscribed parentId sortOrder");
    assert_eq!(why("role"), "role");
    assert_eq!(why("other"), "colour totalEmails");
    for id in ["lost", "missing", "self", "itself"] {
        assert_eq!(why(id), "parentId");
    }
    assert_eq!(why("taken"), "name");
    assert_eq!(why("inbox"), "role");
    assert_eq!(why("array"), "");
}

#[tokio::test]
async fn a_bad_update_is_refused_and_says_why() {
    let setup = Setup::new().await;
    let ids = setup
        .tree(&[("A", None), ("B", Some(0)), ("C", None)])
        .await;
    let inbox = setup.role(Role::Inbox).await;
    let refused = async |id: &str, patch: Value| {
        let set = setup
            .call("Mailbox/set", json!({"update": {id: patch}}))
            .await;
        assert_eq!(set["oldState"], set["newState"]);
        let error = &set["notUpdated"][id];
        let property = error["properties"][0].as_str().unwrap_or_default();
        format!("{} {property}", error["type"].as_str().unwrap())
            .trim()
            .to_owned()
    };
    assert_eq!(refused("x", json!({"name": "D"})).await, "notFound");
    assert_eq!(
        refused(&ids[0], json!({"parentId": ids[1]})).await,
        "invalidProperties parentId"
    );
    assert_eq!(
        refused(&ids[0], json!({"parentId": ids[0]})).await,
        "invalidProperties parentId"
    );
    assert_eq!(
        refused(&ids[0], json!({"name": "C"})).await,
        "invalidProperties name"
    );
    assert_eq!(
        refused(&ids[0], json!({"name": null})).await,
        "invalidProperties name"
    );
    assert_eq!(
        refused(&ids[0], json!({"role": "sent"})).await,
        "invalidProperties role"
    );
    assert_eq!(
        refused(&ids[0], json!({"totalEmails": 5})).await,
        "invalidProperties totalEmails"
    );
    assert_eq!(
        refused(&ids[0], json!({"colour": 1})).await,
        "invalidProperties colour"
    );
    assert_eq!(
        refused(&ids[0], json!({"myRights/mayRename": true})).await,
        "invalidPatch"
    );
    assert_eq!(refused(&inbox, json!({"role": null})).await, "forbidden");
    assert_eq!(refused(&inbox, json!({"name": "Post"})).await, "forbidden");
    let args = json!({"update": {&ids[2]: {"name": "D"}}, "destroy": [ids[2]]});
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["notUpdated"][&ids[2]]["type"], "willDestroy");
    assert_eq!(set["destroyed"], json!([ids[2]]));
    // What was left out goes back to what it is by default.
    let patch = json!({"sortOrder": null, "isSubscribed": null, "role": null, "parentId": null});
    setup
        .call("Mailbox/set", json!({"update": {&ids[1]: patch}}))
        .await;
    let got = setup.call("Mailbox/get", json!({"ids": [ids[1]]})).await;
    assert_eq!(got["list"][0]["sortOrder"], 0);
    assert_eq!(got["list"][0]["parentId"], NONE);
}

#[tokio::test]
async fn mailboxes_take_each_others_names_places_and_roles() {
    let setup = Setup::new().await;
    let ids = setup
        .tree(&[("A", None), ("B", None), ("C", None), ("D", None)])
        .await;
    let sent = setup.role(Role::Sent).await;
    let args = json!({"update": {
        // A chain, a ring, and a role that moves.
        &ids[0]: {"name": "B"},
        &ids[1]: {"name": "C"},
        &ids[2]: {"name": "A", "role": "sent"},
        &sent: {"role": null},
        &ids[3]: {"name": "E"},
    }});
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["notUpdated"], NONE);
    assert_eq!(set["updated"].as_object().unwrap().len(), 5);
    let got = setup.call("Mailbox/get", json!({"ids": ids})).await;
    let names = got["list"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap());
    assert_eq!(names.collect::<Vec<_>>(), ["B", "C", "A", "E"]);
    assert_eq!(setup.role(Role::Sent).await, ids[2]);

    // Two swap roles, and one is turned inside out.
    let archive = setup.role(Role::Archive).await;
    let inner = setup.tree(&[("X", None), ("Y", Some(0))]).await;
    let args = json!({"update": {
        &ids[2]: {"role": "archive"},
        &archive: {"role": "sent"},
        &inner[0]: {"parentId": inner[1]},
        &inner[1]: {"parentId": null},
    }});
    let set = setup.call("Mailbox/set", args).await;
    assert_eq!(set["notUpdated"], NONE);
    assert_eq!(setup.role(Role::Archive).await, ids[2]);
    assert_eq!(setup.role(Role::Sent).await, archive);
    // Nobody is left under a name made up on the way.
    assert!(setup.all().await.iter().all(|m| m.name.as_str().len() < 20));
}

#[tokio::test]
async fn a_mailbox_with_something_in_it_is_kept() {
    let setup = Setup::new().await;
    let ids = setup.tree(&[("A", None), ("B", Some(0))]).await;
    let destroy = async |args: Value| setup.call("Mailbox/set", args).await;
    let set = destroy(json!({"destroy": [ids[0], "x"]})).await;
    assert_eq!(set["notDestroyed"][&ids[0]]["type"], "mailboxHasChild");
    assert_eq!(set["notDestroyed"]["x"]["type"], "notFound");
    // Both together, the outer one first.
    let set = destroy(json!({"destroy": ids})).await;
    assert_eq!(set["destroyed"].as_array().unwrap().len(), 2);

    let full = setup.tree(&[("Full", None)]).await.remove(0);
    let (only, both) = (setup.mail("one").await, setup.mail("two").await);
    let full_id = full.parse().unwrap();
    setup.desk.copy(both, full_id).await;
    let mut update = MessageUpdate::new(only);
    update.mailboxes = hopmail_model::SetChange::Replace([full_id].into());
    setup
        .desk
        .changed_message(MailChange::UpdateMessage(update))
        .await;
    let set = destroy(json!({"destroy": [full]})).await;
    assert_eq!(set["notDestroyed"][&full]["type"], "mailboxHasEmail");
    let set = destroy(json!({"destroy": [full], "onDestroyRemoveEmails": true})).await;
    assert_eq!(set["destroyed"], json!([full]));
    assert!(setup.desk.find(only).await.is_none());
    assert!(setup.desk.find(both).await.is_some());
    let inbox = setup.role(Role::Inbox).await;
    let set = destroy(json!({"destroy": [inbox], "onDestroyRemoveEmails": true})).await;
    assert_eq!(set["notDestroyed"][&inbox]["type"], "forbidden");
}

/// FLO.8: and what other types did since doesn't make a state stale.
#[tokio::test]
async fn a_stale_state_is_refused() {
    let setup = Setup::new().await;
    let before = setup.state().await;
    let create = json!({"a": {"name": "A"}});
    let args = json!({"ifInState": before, "create": create});
    setup.call("Mailbox/set", args.clone()).await;
    assert_eq!(setup.fails("Mailbox/set", args).await, "stateMismatch");
    let now = setup.state().await;
    setup.desk.upload(b"only a blob".to_vec()).await;
    let args = json!({"ifInState": now, "create": {"b": {"name": "B"}}});
    setup.call("Mailbox/set", args).await;
    for bad in ["", "x", "0-0"] {
        let args = json!({"ifInState": bad, "create": create});
        assert_eq!(
            setup.fails("Mailbox/set", args).await,
            "stateMismatch",
            "{bad}"
        );
    }
}

#[tokio::test]
async fn a_set_may_change_as_many_as_published() {
    let setup = Setup::with(|limits| {
        limits.objects_in_set = 2;
        limits.objects_in_get = 2;
    })
    .await;
    let create = json!({"a": {"name": "A"}, "b": {"name": "B"}});
    setup.call("Mailbox/set", json!({"create": create})).await;
    let args = json!({"create": {"c": {"name": "C"}}, "update": {"x": {}}, "destroy": ["y"]});
    assert_eq!(setup.fails("Mailbox/set", args).await, "requestTooLarge");
    setup
        .call("Mailbox/get", json!({"ids": ["a", "b", "a"]}))
        .await;
    let args = json!({"ids": ["a", "b", "c"]});
    assert_eq!(setup.fails("Mailbox/get", args).await, "requestTooLarge");
}

/// RFC 8621 section 2.3.
#[tokio::test]
async fn mailboxes_are_found_and_sorted() {
    let setup = Setup::new().await;
    let all = [
        ("b", None),
        ("a", Some(0)),
        ("C", None),
        ("aa", Some(2)),
        ("d", Some(1)),
    ];
    let ids = setup.tree(&all).await;
    let mine = json!({"hasAnyRole": false});
    let names = async |more: Value| {
        let mut args = json!({"filter": mine, "sort": [{"property": "name"}]});
        for (name, value) in more.as_object().unwrap() {
            args[name] = value.clone();
        }
        setup.names(args).await.join(" ")
    };
    assert_eq!(names(json!({})).await, "a aa b C d");
    let down = json!([{"property": "sortOrder"}, {"property": "name", "isAscending": false}]);
    assert_eq!(names(json!({"sort": down})).await, "d C b aa a");
    assert_eq!(names(json!({"sortAsTree": true})).await, "b a d C aa");
    assert_eq!(names(json!({"filter": {"parentId": ids[0]}})).await, "a");
    assert_eq!(
        names(json!({"filter": {"name": "A", "hasAnyRole": false}})).await,
        "a aa"
    );
    assert_eq!(
        names(json!({"filter": {"role": "sent"}}))
            .await
            .split(' ')
            .count(),
        1
    );
    let not = json!({"operator": "NOT", "conditions": [{"hasAnyRole": true}, {"name": "b"}]});
    assert_eq!(names(json!({"filter": not})).await, "a aa C d");
    let any = json!({"operator": "OR", "conditions": [{"name": "d"}, {"name": "c"}]});
    let both = json!({"operator": "AND", "conditions": [mine, any]});
    assert_eq!(names(json!({"filter": both})).await, "C d");
    // `d` is in `a`, whose name doesn't match.
    let args = json!({"filter": {"operator": "OR", "conditions": [{"name": "d"}, {"name": "b"}]},
        "filterAsTree": true});
    assert_eq!(names(args).await, "b Drafts Inbox");
    assert_eq!(names(json!({"filter": {"isSubscribed": false}})).await, "");
    // Windows.
    assert_eq!(names(json!({"position": 1, "limit": 2})).await, "aa b");
    assert_eq!(names(json!({"position": -2})).await, "C d");
    assert_eq!(names(json!({"position": -9, "limit": 1})).await, "a");
    assert_eq!(names(json!({"position": 9})).await, "");
    let anchor = json!({"anchor": ids[2], "anchorOffset": -1, "limit": 2, "position": 4});
    assert_eq!(names(anchor).await, "b C");
}

#[tokio::test]
async fn a_query_for_mailboxes_says_where_it_is() {
    let setup = Setup::new().await;
    let many = setup.all().await.len();
    let args = json!({"position": 2, "limit": 1, "calculateTotal": true});
    let found = setup.call("Mailbox/query", args).await;
    assert_eq!(found["position"], 2);
    assert_eq!(found["total"], many);
    assert_eq!(found["canCalculateChanges"], true);
    assert_eq!(found["queryState"], setup.state().await);
    assert_eq!(found.get("limit"), None);
    let found = setup.call("Mailbox/query", json!({})).await;
    assert_eq!(found.get("total"), None);
    for (args, error) in [
        (json!({"anchor": "x"}), "anchorNotFound"),
        (json!({"filter": {"colour": "red"}}), "unsupportedFilter"),
        (json!({"filter": {"name": 7}}), "invalidArguments"),
        (json!({"filter": []}), "invalidArguments"),
        (
            json!({"filter": {"operator": "XOR", "conditions": []}}),
            "invalidArguments",
        ),
        (json!({"filter": {"operator": "AND"}}), "invalidArguments"),
        (json!({"sort": [{"property": "colour"}]}), "unsupportedSort"),
        (
            json!({"sort": [{"property": "name", "collation": "i;x"}]}),
            "unsupportedSort",
        ),
        (json!({"sort": [{}]}), "invalidArguments"),
        (json!({"limit": -1}), "invalidArguments"),
        (json!({"accountId": "x"}), "accountNotFound"),
    ] {
        assert_eq!(
            setup.fails("Mailbox/query", args.clone()).await,
            error,
            "{args}"
        );
    }
    let mut deep = json!({"hasAnyRole": true});
    for _ in 0..40 {
        deep = json!({"operator": "AND", "conditions": [deep]});
    }
    let args = json!({"filter": deep});
    assert_eq!(
        setup.fails("Mailbox/query", args).await,
        "unsupportedFilter"
    );
}

/// Applies what `queryChanges` says to a list, as RFC 8620 section 5.6 tells a client to.
pub(super) fn apply(ids: &Value, changes: &Value) -> Vec<String> {
    let mut ids: Vec<String> = serde_json::from_value(ids.clone()).unwrap();
    let removed: Vec<String> = serde_json::from_value(changes["removed"].clone()).unwrap();
    ids.retain(|id| !removed.contains(id));
    for added in changes["added"].as_array().unwrap() {
        let at = usize::try_from(added["index"].as_u64().unwrap()).unwrap();
        ids.insert(at, added["id"].as_str().unwrap().to_owned());
    }
    ids
}

#[tokio::test]
async fn a_list_of_mailboxes_is_kept_up_to_date() {
    let setup = Setup::new().await;
    let ids = setup
        .tree(&[("b", None), ("a", Some(0)), ("c", None), ("d", None)])
        .await;
    for more in [
        json!({}),
        json!({"sortAsTree": true}),
        json!({"filterAsTree": true}),
    ] {
        let mut query = json!({
            "filter": {"hasAnyRole": false},
            "sort": [{"property": "name"}],
            "calculateTotal": true,
        });
        query
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let before = setup.call("Mailbox/query", query.clone()).await;
        let (first, last) = (&ids[0], &ids[2]);
        let got = setup.call("Mailbox/get", json!({"ids": [first]})).await;
        let name = format!("{}z", got["list"][0]["name"].as_str().unwrap());
        let args = json!({
            "update": {first: {"name": name}, last: {"sortOrder": 9}},
            "create": {"n": {"name": format!("aa{name}")}},
        });
        setup.call("Mailbox/set", args).await;
        let after = setup.call("Mailbox/query", query.clone()).await;
        query["sinceQueryState"] = before["queryState"].clone();
        let changes = setup.call("Mailbox/queryChanges", query.clone()).await;
        assert_eq!(json!(apply(&before["ids"], &changes)), after["ids"]);
        assert_eq!(changes["oldQueryState"], before["queryState"]);
        assert_eq!(changes["newQueryState"], after["queryState"]);
        assert_eq!(changes["total"], after["total"]);
        query["maxChanges"] = json!(1);
        assert_eq!(
            setup.fails("Mailbox/queryChanges", query.clone()).await,
            "tooManyChanges"
        );
        query["sinceQueryState"] = json!("x");
        let error = setup.fails("Mailbox/queryChanges", query).await;
        assert_eq!(error, "cannotCalculateChanges");
    }
    assert_eq!(
        setup.fails("Mailbox/queryChanges", json!({})).await,
        "invalidArguments"
    );
}

/// RFC 8621 section 2.2.
#[tokio::test]
async fn new_mail_changes_only_the_counts() {
    let setup = Setup::new().await;
    let since = setup.state().await;
    setup.mail("one").await;
    let inbox = setup.role(Role::Inbox).await;
    let calls = json!([
        ["Mailbox/changes", {"accountId": setup.account(), "sinceState": since}, "a"],
        ["Mailbox/get", {
            "accountId": setup.account(),
            "#ids": {"resultOf": "a", "name": "Mailbox/changes", "path": "/updated"},
            "#properties":
                {"resultOf": "a", "name": "Mailbox/changes", "path": "/updatedProperties"},
        }, "b"],
    ]);
    let all = setup.calls(calls).await;
    let (_, changes) = response(&all, 0);
    assert_eq!(changes["updated"], json!([inbox]));
    let counts = [
        "totalEmails",
        "unreadEmails",
        "totalThreads",
        "unreadThreads",
    ];
    assert_eq!(changes["updatedProperties"], json!(counts));
    assert_eq!(response(&all, 1).1["list"][0]["totalEmails"], 1);

    let mut update = MailboxUpdate::new(inbox.parse().unwrap());
    update.sort_order = Some(77);
    setup
        .desk
        .changed_mailbox(MailChange::UpdateMailbox(update))
        .await;
    let changes = setup
        .call("Mailbox/changes", json!({"sinceState": since}))
        .await;
    assert_eq!(changes["updated"], json!([inbox]));
    assert_eq!(changes["updatedProperties"], NONE);
}
