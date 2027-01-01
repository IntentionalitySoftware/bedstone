//! Timeline, diff, blame, and explain over repositories with lineage, logs, and delegates.

mod common;

use common::*;
use serde_json::{Value, json};

struct Cast {
    founder: Key,
    author: Key,
    sec: Key,
    bot: Key,
}

fn cast() -> Cast {
    Cast {
        founder: Key::ed("founder", 1),
        author: Key::ed("author", 2),
        sec: Key::ed("sec", 3),
        bot: Key::ed("bot", 5),
    }
}

impl Cast {
    fn policy(&self, extra: Value) -> Value {
        let scoped = json!({"approvalScopes": ["security"]});
        let keys = [
            self.founder.entry(&["promoter", "steward"]),
            self.author.entry(&["contributor"]),
            merge(self.sec.entry(&["approver"]), scoped),
        ];
        policy(&keys, extra)
    }

    fn repo(&self, files: &[(&str, &str)], extra: Value) -> Repo {
        Repo::new(self.policy(extra), files, &[&self.founder])
    }
}

fn explain(repo: &Repo, digest: &str) -> Value {
    let input = json!({"subject": {"digest": digest}, "asOfMs": repo.clock});
    repo.ask("explain", input)
}

fn digests(out: &Value) -> Vec<String> {
    let entries = out["entries"].as_array().unwrap();
    entries
        .iter()
        .map(|e| e["digest"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn timeline() {
    let c = cast();
    let mut repo = c.repo(&[], json!({}));
    let root = repo.root();
    let stage = repo.stage(&[("a", "1")], &c.author);
    let vote = repo.decide(&stage, "rejected", Some("security"), &c.sec);
    let delegation = repo.delegate(&c.founder, &c.bot, json!({"claims": {"x": "y"}}));
    let members = json!({
        "topic": "note", "series": "s", "targetDigests": [root, stage], "payload": {},
    });
    let record = repo.add("record", members, &[&c.founder]);
    let members = json!({
        "topic": "note", "series": "s", "targetDigests": [record, root], "payload": {},
        "prevRecordDigest": record,
    });
    let body = repo.body("record", members);
    let reply = repo.push(sign_delegated(body, &c.bot, &delegation));
    let all = repo.ask("timeline", json!({}));
    assert_eq!(
        digests(&all),
        [&root, &stage, &vote, &delegation, &record, &reply].map(String::as_str)
    );
    assert!(all.get("nextSinceSeq").is_none());
    assert_eq!(
        all["entries"][1],
        json!({
            "seq": 2, "digest": stage, "kind": "stage", "signedAt": T0 + 1_000, "durable": true,
            "authorKeyIds": ["author"], "links": [root], "ref": "main", "refMode": "tree",
        })
    );
    assert_eq!(
        all["entries"][2],
        json!({
            "seq": 3, "digest": vote, "kind": "approval", "signedAt": T0 + 2_000, "durable": true,
            "authorKeyIds": ["sec"], "links": [stage], "decision": "rejected", "scope": "security",
        })
    );
    assert_eq!(
        all["entries"][5],
        json!({
            "seq": 6, "digest": reply, "kind": "record", "signedAt": T0 + 5_000, "durable": true,
            "authorKeyIds": ["bot"], "links": [record, root], "topic": "note", "series": "s",
            "delegation": {
                "delegationDigest": delegation, "issuerKeyId": "founder", "delegateKeyId": "bot",
            },
        })
    );
    let found = |filter: Value| digests(&repo.ask("timeline", filter));
    assert_eq!(found(json!({"ref": "main"})), [stage.as_str()]);
    assert_eq!(found(json!({"kind": "approval"})), [vote.as_str()]);
    assert_eq!(
        found(json!({"topic": "note", "series": "s", "sinceSeq": 5})),
        [reply.as_str()]
    );
    assert_eq!(
        found(json!({"authorKeyId": "founder", "kind": "record"})),
        [record.as_str()]
    );
    assert_eq!(
        found(json!({"targetDigest": stage})),
        [vote.as_str(), record.as_str()]
    );
    let page = repo.ask("timeline", json!({"limit": 4, "sinceSeq": 1}));
    assert_eq!(page["nextSinceSeq"], 5);
    assert!(
        repo.ask("timeline", json!({"limit": 1, "sinceSeq": 5}))
            .get("nextSinceSeq")
            .is_none()
    );
    let newest = repo.ask("timeline", json!({"limit": 2, "order": "desc"}));
    assert_eq!(digests(&newest), [reply.as_str(), record.as_str()]);
    assert_eq!(newest["nextBeforeSeq"], 5);
    let rest = json!({"order": "desc", "beforeSeq": 5, "sinceSeq": 1});
    let rest = repo.ask("timeline", rest);
    assert_eq!(
        digests(&rest),
        [&delegation, &vote, &stage].map(String::as_str)
    );
    assert!(rest.get("nextBeforeSeq").is_none() && rest.get("nextSinceSeq").is_none());
    for bad in [
        json!({"order": "up"}),
        json!({"externalTarget": {"digest": root}}),
        json!({"who": 1}),
        json!({"limit": 0}),
        json!({"limit": 1_001}),
        json!({"kind": "x"}),
    ] {
        assert_eq!(repo.ask("timeline", bad), refusal("InvalidManifest"));
    }
}

#[test]
fn diff_trees() {
    let c = cast();
    let mut repo = c.repo(
        &[("a", "1"), ("b", "1"), ("c", "1")],
        json!({"refModes": {"log": "log"}}),
    );
    let root = repo.root();
    let mut body = repo.stage_body(&[("a", "2"), ("b", "1"), ("d", "1")], json!({}));
    body["tree"]["b"]["mode"] = "100755".into();
    body["treeDigest"] = bedstone_verifier::jcs::digest(&body["tree"]).into();
    let stage = repo.push(sign(body, &[&c.author]));
    let file = |text: &str, mode: &str| merge(blob(text), json!({"mode": mode}));
    let at = |path: &str| merge(file("1", "100644"), json!({"path": path}));
    assert_eq!(
        repo.ask("diff", json!({"from": root, "to": stage})),
        json!({
            "ok": true, "mode": "tree", "from": root, "to": stage,
            "added": [at("d")], "deleted": [at("c")],
            "modified": [
                {"path": "a", "before": file("1", "100644"), "after": file("2", "100644")},
                {"path": "b", "before": file("1", "100644"), "after": file("1", "100755")},
            ],
            "stats": {"added": 1, "modified": 2, "deleted": 1, "unchanged": 0},
        })
    );
    let nowhere = json!({"from": root, "to": "0".repeat(64)});
    assert_eq!(repo.ask("diff", nowhere), refusal("NotFound"));
    let vote = repo.decide(&stage, "approved", None, &c.sec);
    assert_eq!(
        repo.ask("diff", json!({"from": root, "to": vote})),
        refusal("InvalidManifest")
    );
}

#[test]
fn logs() {
    let c = cast();
    let mut repo = c.repo(&[], json!({"refModes": {"events": "log", "other": "log"}}));
    let root = repo.root();
    repo.hold(["x", "y", "p", "q", "r"]);
    let commit = |name: &str, parents: Value, length: u64, contents: &[&str]| {
        merge(
            log_body(contents),
            json!({
                "ref": name, "parents": parents, "message": "", "logLength": length,
            }),
        )
    };
    let first = repo.add(
        "commit",
        commit("events", json!([]), 2, &["x", "y"]),
        &[&c.author],
    );
    let other = repo.add(
        "commit",
        commit("other", json!([]), 1, &["x"]),
        &[&c.author],
    );
    let delegation = repo.delegate(&c.founder, &c.bot, json!({}));
    let members = json!({"targetRef": "events", "baseCommit": root, "summary": ""});
    let one = repo.add(
        "stage",
        merge(log_body(&["p"]), members.clone()),
        &[&c.author],
    );
    let body = repo.body("stage", merge(log_body(&["q", "r"]), members));
    let two = repo.push(sign_delegated(body, &c.bot, &delegation));
    let pending = repo.clone();
    let members = json!({
        "ref": "events", "entries": null, "parents": [first], "sourceStages": [one, two],
        "logLength": 5,
    });
    let landed = repo.add(
        "promote",
        merge(log_body(&["p", "q", "r"]), members),
        &[&c.founder],
    );

    let line = |index: u64, text: &str, by: &str| {
        merge(blob(text), json!({"index": index, "appendedBy": by}))
    };
    let whole = json!({
        "ok": true, "mode": "log", "ref": "events", "from": first, "to": landed, "fromLength": 2,
        "toLength": 5, "truncated": false,
        "appended": [line(2, "p", &landed), line(3, "q", &landed), line(4, "r", &landed)],
    });
    let between = |from: &str, to: &str| json!({"from": from, "to": to});
    assert_eq!(repo.ask("diff", between(&first, &landed)), whole);
    let capped = merge(
        between(&first, &landed),
        json!({"bounds": {"maxEntries": 1}}),
    );
    let capped = repo.ask("diff", capped);
    assert_eq!(
        (&capped["truncated"], &capped["toLength"]),
        (&json!(true), &json!(5))
    );
    assert_eq!(capped["appended"], json!([line(2, "p", &landed)]));
    assert_eq!(
        repo.ask("diff", between(&first, &two))["appended"],
        json!([line(2, "q", &two), line(3, "r", &two)])
    );
    assert_eq!(
        repo.ask("diff", between(&first, &first))["appended"],
        json!([])
    );
    assert_eq!(
        repo.ask("diff", between(&landed, &first)),
        refusal("BindingMismatch")
    );
    assert_eq!(
        repo.ask("diff", between(&other, &landed)),
        refusal("BindingMismatch")
    );
    assert_eq!(
        repo.ask("diff", between(&one, &landed)),
        refusal("BindingMismatch")
    );
    assert_eq!(
        repo.ask("diff", between(&root, &landed)),
        refusal("RefModeMismatch")
    );

    let blame = |start: u64, end: u64, bounds: Value| {
        let range = json!({"start": start, "end": end});
        let input = json!({"subject": {"ref": "events"}, "pathOrRange": range, "bounds": bounds});
        repo.ask("blame", input)
    };
    let out = blame(1, 5, json!({}));
    assert_eq!(
        (&out["ref"], &out["subject"]),
        (&json!("events"), &json!(landed))
    );
    let of = |i: usize, name: &str| out["lines"][i][name].clone();
    assert_eq!(of(0, "origin")["digest"], first.as_str());
    assert_eq!(
        (of(0, "index"), of(0, "sourceStages")),
        (json!(1), json!([]))
    );
    assert!(
        out["lines"][0].get("stage").is_none() && out["lines"][0].get("promoterKeyIds").is_none()
    );
    assert_eq!(of(1, "stage")["digest"], one.as_str());
    assert_eq!(
        (of(1, "authorKeyIds"), of(1, "promoterKeyIds")),
        (json!(["author"]), json!(["founder"]))
    );
    assert_eq!(of(3, "stage")["digest"], two.as_str());
    assert_eq!(of(3, "sha256"), blob("r")["sha256"]);
    assert_eq!(of(3, "delegation")["issuerKeyId"], "founder");
    assert_eq!(blame(0, 6, json!({})), refusal("InvalidManifest"));
    assert_eq!(blame(3, 2, json!({})), refusal("InvalidManifest"));
    assert_eq!(blame(5, 5, json!({}))["lines"], json!([]));
    assert_eq!(
        blame(0, 5, json!({"maxEntries": 2}))["lines"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // An open log stage has no indices, never goes stale, and has an implicit gate.
    let open = explain(&pending, &two);
    assert_eq!(open["status"], "ready_to_promote");
    assert_eq!(open["entries"], json!([blob("q"), blob("r")]));
    assert_eq!(open["basis"]["headMatchesBase"], false);
    let done = explain(&repo, &two);
    assert_eq!(done["status"], "promoted");
    assert_eq!(done["promotion"]["sourceStages"], json!([one, two]));
    assert_eq!(done["promotion"]["stageDelegation"]["delegateKeyId"], "bot");
    let promote = explain(&repo, &landed);
    assert_eq!(promote["entries"][2], merge(blob("r"), json!({"index": 4})));
    assert_eq!(promote["promotion"]["stageAuthorKeyIds"], json!(["author"]));
    let subject = json!({"subject": {"ref": "ghost"}, "asOfMs": T0});
    assert_eq!(repo.ask("explain", subject), refusal("NotFound"));
}

/// Two stages on a stale base, integrated onto a moved head and promoted.
struct Integrated {
    repo: Repo,
    moved: String,
    left: String,
    right: String,
    merged: String,
    landed: String,
}

fn integrated(c: &Cast) -> Integrated {
    let mut repo = c.repo(&[("old", "0"), ("keep", "0")], json!({}));
    let old = ("old", "0");
    let keep = ("keep", "0");
    let left = repo.stage(&[old, keep, ("l", "l")], &c.author);
    let right = repo.stage(&[old, keep, ("r", "r")], &c.author);
    let moved = repo.commit("main", &[("old", "1"), keep], &c.founder);
    // It restores "old" to what both source stages carried unchanged from their stale base.
    let files = [old, keep, ("l", "l"), ("r", "r"), ("fix", "f")];
    let body = repo.stage_body(&files, json!({"sourceStages": [left, right]}));
    let merged = repo.push(sign(body, &[&c.founder]));
    let landed = repo.promote(&merged, &[], &[&c.founder]);
    Integrated {
        repo,
        moved,
        left,
        right,
        merged,
        landed,
    }
}

#[test]
fn blame_follows_lineage() {
    let c = cast();
    let Integrated {
        mut repo,
        left,
        right,
        merged,
        landed,
        ..
    } = integrated(&c);
    let root = repo.root();
    let blame = |repo: &Repo, path: &str, bounds: Value| {
        let input = json!({"subject": {"ref": "main"}, "pathOrRange": path, "bounds": bounds});
        repo.ask("blame", input)
    };
    let out = blame(&repo, "", json!({}));
    let lines = out["lines"].as_array().unwrap();
    let found: Vec<_> = lines
        .iter()
        .map(|l| {
            (
                l["path"].as_str().unwrap(),
                l["origin"]["digest"].as_str().unwrap(),
                l["stage"]["digest"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            ("fix", landed.as_str(), Some(merged.as_str())),
            ("keep", root.as_str(), None),
            ("l", landed.as_str(), Some(left.as_str())),
            ("old", landed.as_str(), Some(merged.as_str())),
            ("r", landed.as_str(), Some(right.as_str())),
        ]
    );
    assert_eq!(
        lines[2],
        json!({
            "path": "l", "sha256": blob("l")["sha256"], "size": 1, "mode": "100644",
            "origin": {
                "digest": landed, "kind": "promote", "seq": 6, "signedAt": T0 + 5_000, "ref": "main",
            },
            "sourceStages": [merged],
            "stage": {"digest": left, "seq": 2, "signedAt": T0 + 1_000},
            "authorKeyIds": ["author"], "promoterKeyIds": ["founder"],
        })
    );
    assert_eq!(lines[1]["origin"]["ref"], "main");

    // A branch keeps the history of its branch point.
    let members = json!({"ref": "a".repeat(64), "parents": [landed], "message": ""});
    repo.hold(["n"]);
    let tree = tree_body(&[("l", "l"), ("dir/n", "n"), ("dirt", "n")]);
    let tip = repo.add("commit", merge(tree, members), &[&c.author]);
    let input = json!({"subject": {"ref": "a".repeat(64)}, "pathOrRange": ""});
    let out = repo.ask("blame", input);
    assert_eq!(out["subject"], tip.as_str());
    assert_eq!(out["lines"][2]["stage"]["digest"], left.as_str());
    let input = json!({"subject": {"digest": tip}, "pathOrRange": "dir"});
    let out = repo.ask("blame", input);
    assert_eq!(out["lines"].as_array().unwrap().len(), 1);
    assert!(out.get("ref").is_none());

    // "keep" takes two steps back to the root, so the budget runs out on it.
    let short = blame(&repo, "", json!({"maxSteps": 1}));
    assert_eq!(
        (
            &short["truncated"],
            short["lines"].as_array().unwrap().len()
        ),
        (&json!(true), 1)
    );
    let capped = blame(&repo, "", json!({"maxEntries": 2}));
    assert_eq!(
        (
            &capped["truncated"],
            capped["lines"].as_array().unwrap().len()
        ),
        (&json!(true), 2)
    );
    assert_eq!(blame(&repo, "none", json!({}))["lines"], json!([]));
    assert_eq!(blame(&repo, "a/", json!({})), refusal("InvalidManifest"));
    assert_eq!(
        blame(&repo, "", json!({"maxSteps": 0})),
        refusal("InvalidManifest")
    );
    let input = json!({"subject": {"digest": left}, "pathOrRange": ""});
    assert_eq!(repo.ask("blame", input), refusal("InvalidManifest"));
}

#[test]
fn explain_integration() {
    let c = cast();
    let Integrated {
        repo,
        moved,
        left,
        right,
        merged,
        landed,
    } = integrated(&c);
    let source = explain(&repo, &left);
    assert_eq!(source["status"], "integrated");
    assert_eq!(source["basis"]["integratedBy"], landed.as_str());
    assert_eq!(
        (&source["durable"], &source["nextActions"]),
        (&json!(true), &json!([]))
    );
    let stage = explain(&repo, &merged);
    assert_eq!(stage["promotion"]["lineage"], json!([left, right]));
    assert_eq!(stage["subject"]["sourceStages"], json!([left, right]));
    assert_eq!(stage["basis"]["baseCommit"], moved.as_str());
    let input = json!({"subject": {"ref": "main"}, "asOfMs": T0});
    let head = repo.ask("explain", input);
    assert_eq!(head["subject"]["requestedRef"], "main");
    assert_eq!(head["changes"], stage["changes"]);
}

#[test]
fn explain_an_open_stage_in_full() {
    let c = cast();
    let gate = json!({"approvalGates": [{"scope": "security", "k": 1}]});
    let mut repo = c.repo(&[("a.json", "{\"n\":1}"), ("b", "one\n")], gate);
    let root = repo.root();
    let files = [("a.json", "{\"n\":2}"), ("b", "two\n")];
    let body = repo.stage_body(&files, json!({"stageId": "s-1", "ttlMs": 60_000}));
    let stage = repo.push(sign(body, &[&c.author]));
    let sha = |text: &str| blob(text)["sha256"].clone();
    let want = json!({
        "ok": true, "schemaVersion": 2,
        "subject": {
            "kind": "stage", "digest": stage, "seq": 2, "signedAt": T0 + 1_000,
            "authorKeyIds": ["author"], "ref": "main", "refMode": "tree", "stageId": "s-1",
        },
        "basis": {
            "source": "bundle", "evaluation": "open_stage", "asOfMs": repo.clock,
            "repoId": repo.id(), "repositoryVerified": true, "expectedIdMatched": null,
            "checkpoint": "absent", "freshness": "unknown",
            "stateFingerprint": repo.state.fingerprint().state_fingerprint,
            "evaluatedPolicy": root, "policySignerKeyIds": ["founder"],
            "baseCommit": root, "head": root, "headMatchesBase": true, "stagePolicy": root,
        },
        "status": "awaiting_approval", "durable": false,
        "changes": [
            {
                "path": "a.json", "pointer": "/n", "before": 1, "after": 2,
                "beforeSha256": sha(r#"{"n":1}"#), "afterSha256": sha(r#"{"n":2}"#),
            },
            {
                "path": "b", "patch": "@@ -1,1 +1,1 @@\n-one\n+two",
                "beforeSha256": sha("one\n"), "afterSha256": sha("two\n"),
            },
        ],
        "entries": [],
        "gates": [{
            "scope": "security", "required": 1, "achieved": 0, "satisfied": false,
            "requireWebAuthn": false, "deviceBoundOnly": false, "distinctFromAuthor": false,
            "approvals": [], "rejections": [],
        }],
        "nextActions": [{"kind": "request_approval", "scope": "security"}],
        "evidenceGaps": [], "truncated": false, "extensions": {},
    });
    assert_eq!(explain(&repo, &stage), want);

    let status = |repo: &Repo, as_of: u64| {
        let input = json!({"subject": {"digest": stage}, "asOfMs": as_of});
        let out = repo.ask("explain", input);
        (out["status"].clone(), out["nextActions"].clone())
    };
    let restage = |head: &str| json!([{"kind": "restage", "ref": "main", "head": head}]);
    let end = T0 + 61_000;
    assert_eq!(status(&repo, end - 1).0, "awaiting_approval");
    assert_eq!(status(&repo, end), (json!("expired"), restage(&root)));
    let mut no = repo.clone();
    no.decide(&stage, "rejected", None, &c.sec);
    assert_eq!(status(&no, T0), (json!("rejected"), json!([])));
    let vote = repo.decide(&stage, "approved", Some("security"), &c.sec);
    let ready = json!([{"kind": "promote", "stageDigest": stage, "ref": "main"}]);
    assert_eq!(
        status(&repo, repo.clock),
        (json!("ready_to_promote"), ready)
    );

    // Another promotion from the same base supersedes this stage, expired or not.
    let mut raced = repo.clone();
    let rival = raced.stage(&[("b", "x")], &c.author);
    let yes = raced.decide(&rival, "approved", Some("security"), &c.sec);
    let winner = raced.promote(&rival, &[&yes], &[&c.founder]);
    assert_eq!(status(&raced, end), (json!("superseded"), restage(&winner)));
    let late = raced.stage_body(&[], json!({"baseCommit": root}));
    let late = raced.push(sign(late, &[&c.author]));
    assert_eq!(explain(&raced, &late)["status"], "head_advanced");

    // What a promotion passed never changes.
    let landed = repo.promote(&stage, &[&vote], &[&c.founder]);
    let before = (explain(&repo, &landed), explain(&repo, &stage));
    assert_eq!(
        before.0["gates"][0]["approvals"][0]["digest"],
        vote.as_str()
    );
    assert_eq!(before.0["promotion"]["approvalDigests"], json!([vote]));
    assert_eq!(before.0["basis"]["head"], landed.as_str());
    repo.decide(&stage, "rejected", Some("security"), &c.sec);
    repo.set_policy(c.policy(json!({})), &[&c.founder]);
    repo.commit("main", &[("b", "z")], &c.founder);
    let after = (explain(&repo, &landed), explain(&repo, &stage));
    let settle = |mut out: Value| {
        out["basis"]["asOfMs"] = Value::Null;
        out["basis"]["stateFingerprint"] = Value::Null;
        out
    };
    assert_eq!(settle(after.0), settle(before.0));
    assert_eq!(settle(after.1), settle(before.1));
}

#[test]
fn explain_the_other_kinds() {
    let c = cast();
    let bound = Key::new("hw", bedstone_verifier::crypto::KeyType::WebauthnEs256, 8);
    let keys = [
        c.founder.entry(&["promoter"]),
        bound.entry(&["approver"]),
        c.author.entry(&["contributor"]),
    ];
    let rules = |extra: Value| policy(&keys, extra);
    let mut repo = Repo::new(rules(json!({})), &[("a", "1")], &[&c.founder]);
    let root = repo.root();
    let stage = repo.stage(&[("a", "2")], &c.author);
    let vote = repo.decide(&stage, "approved", None, &bound);
    let out = explain(&repo, &vote);
    assert_eq!(
        (&out["status"], &out["basis"]["evaluation"]),
        (&json!("approved"), &json!("decision"))
    );
    assert_eq!(
        out["decision"],
        json!({
            "verdict": "approved", "targetDigest": stage, "targetKind": "stage",
            "targetStatus": "ready_to_promote", "approverKeyId": "hw", "profile": "webauthn-es256",
            "deviceBound": true,
        })
    );
    let commit = repo.commit("main", &[("a", "3")], &c.founder);
    let out = explain(&repo, &commit);
    assert_eq!(
        (&out["status"], &out["basis"]["head"]),
        (&json!("committed"), &json!(commit))
    );
    let narrowed = json!({"allowedKeyTypesByKind": {"stage": ["ed25519"]}});
    let next = repo.set_policy(rules(narrowed), &[&c.founder]);
    let old = explain(&repo, &root);
    assert_eq!(
        (&old["status"], &old["details"]["replacedBy"]),
        (&json!("historical"), &json!(next))
    );
    assert_eq!(old["changes"][0]["path"], "a");
    let new = explain(&repo, &next);
    assert_eq!(new["status"], "active");
    assert_eq!(
        new["details"]["allowedKeyTypesByKind"],
        json!({"stage": ["ed25519"]})
    );
    assert_eq!(new["basis"]["policySignerKeyIds"], json!(["founder"]));
    assert!(new["details"].get("replacedBy").is_none());

    let record = repo.record(
        "note",
        json!({"schema": "x/1", "payload": {"secret": 1}}),
        &c.author,
    );
    let out = explain(&repo, &record);
    assert_eq!(out["status"], "recorded");
    assert_eq!(
        out["details"],
        json!({"schema": "x/1", "targetDigests": [], "pinned": [], "attachments": []})
    );
    assert!(!out.to_string().contains("secret"));

    let with = |extra: Value| {
        repo.ask(
            "explain",
            merge(json!({"subject": {"digest": root}, "asOfMs": T0}), extra),
        )
    };
    assert_eq!(
        with(json!({"expectedId": repo.id()}))["basis"]["expectedIdMatched"],
        true
    );
    let other = format!("bedstone:{}", "0".repeat(64));
    assert_eq!(
        with(json!({"expectedId": other})),
        refusal("DigestMismatch")
    );
    assert_eq!(
        with(json!({"bounds": {"maxChanges": 0}})),
        refusal("InvalidManifest")
    );
    assert_eq!(with(json!({"subject": root})), refusal("InvalidManifest"));
    assert_eq!(
        with(json!({"subject": {"digest": root, "ref": "main"}})),
        refusal("InvalidManifest")
    );
    assert_eq!(
        with(json!({"subject": {"digest": "0".repeat(64)}})),
        refusal("NotFound")
    );
    let bare = with(json!({"metadataOnly": true}));
    assert_eq!(bare["changes"][0]["omittedReason"], "blob_unavailable");
    assert_eq!(bare["evidenceGaps"][0]["sha256"], blob("1")["sha256"]);
}

#[test]
fn explain_reports_the_checkpoint() {
    let c = cast();
    let repo = c.repo(&[], json!({"checkpointPolicy": {"keyIds": ["founder"]}}));
    let checkpoint = repo.checkpoint(None, &[&c.founder]);
    let bundle = repo.export(None, &[(1, checkpoint)]);
    let pin = ask(&bundle, "checkpoint", json!({}))["nextPin"].clone();
    let input = json!({"subject": {"digest": repo.root()}, "asOfMs": T0});
    let unstated = ask(&bundle, "explain", input.clone())["basis"].clone();
    assert_eq!(
        (&unstated["checkpoint"], &unstated["freshness"]),
        (&json!("absent"), &json!("unknown"))
    );
    let stated = |pinned: bool| {
        let checkpoint = json!({
            "status": "verified",
            "digest": pin["checkpointDigest"],
            "version": 1,
            "pinned": pinned,
        });
        merge(input.clone(), json!({"checkpoint": checkpoint}))
    };
    let basis = ask(&bundle, "explain", stated(false))["basis"].clone();
    assert_eq!(
        (&basis["checkpoint"], &basis["freshness"]),
        (&json!("verified"), &json!("unpinned"))
    );
    assert_eq!(
        (&basis["checkpointVersion"], &basis["checkpointDigest"]),
        (&json!(1), &pin["checkpointDigest"])
    );
    assert_eq!(
        ask(&bundle, "explain", stated(true))["basis"]["freshness"],
        "pinned"
    );
}
