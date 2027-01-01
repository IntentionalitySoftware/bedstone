//! Gates, promotion, integrated stages, ref modes, and log refs.

mod common;

use bedstone_verifier::Code;
use bedstone_verifier::crypto::KeyType;
use common::*;
use serde_json::{Value, json};

struct Cast {
    founder: Key,
    author: Key,
    sec: Key,
    sec2: Key,
}

fn cast() -> Cast {
    Cast {
        founder: Key::ed("founder", 1),
        author: Key::ed("author", 2),
        sec: Key::ed("sec", 3),
        sec2: Key::ed("sec2", 4),
    }
}

impl Cast {
    fn keys(&self) -> Vec<Value> {
        let scoped = json!({"approvalScopes": ["security"]});
        vec![
            self.founder.entry(&["promoter", "steward"]),
            self.author.entry(&["contributor"]),
            merge(self.sec.entry(&["approver"]), scoped.clone()),
            merge(self.sec2.entry(&["approver"]), scoped),
        ]
    }

    fn repo(&self, extra: Value) -> Repo {
        Repo::new(policy(&self.keys(), extra), &[("a", "1")], &[&self.founder])
    }

    fn gated(&self, gate: Value) -> Repo {
        self.repo(json!({"approvalGates": [merge(json!({"scope": "security", "k": 1}), gate)]}))
    }
}

fn detail(error: bedstone_verifier::Error) -> Value {
    assert_eq!(error.code, Code::QuorumNotMet, "{error}");
    Value::Object(error.detail)
}

#[test]
fn a_gated_promotion_needs_its_gate() {
    let c = cast();
    let mut repo = c.gated(json!({}));
    let stage = repo.stage(&[("a", "2")], &c.author);
    let unmet = detail(repo.try_promote(&stage, &[], &[&c.founder]));
    assert_eq!(
        unmet,
        json!({
            "reason": "unmet_gates", "required": 1, "achieved": 0, "stageDigest": stage,
            "evaluatedPolicy": repo.root(),
            "unmetGates": [{"scope": "security", "required": 1, "achieved": 0, "distinctFromAuthor": false}],
            "nextActions": [{"kind": "request_approval", "scope": "security"}],
        })
    );
    let unscoped = repo.decide(&stage, "approved", None, &c.sec);
    assert_eq!(
        detail(repo.try_promote(&stage, &[&unscoped], &[&c.founder]))["achieved"],
        0
    );
    let yes = repo.decide(&stage, "approved", Some("security"), &c.sec);
    // An approval that is not cited does not count.
    assert_eq!(
        detail(repo.try_promote(&stage, &[], &[&c.founder]))["achieved"],
        0
    );
    assert_eq!(
        repo.try_promote(&stage, &[&yes], &[&c.author]).code,
        Code::InsufficientRole
    );
    repo.promote(&stage, &[&yes], &[&c.founder]);
    // A direct commit cannot go around a gate.
    let root = repo.head("main");
    let body = merge(
        tree_body(&[]),
        json!({"ref": "main", "parents": [root], "message": ""}),
    );
    assert_eq!(
        repo.try_add("commit", body, &[&c.founder]),
        Code::InsufficientRole
    );
}

#[test]
fn rejections_block_and_latest_decision_wins() {
    let c = cast();
    let mut repo = c.gated(json!({}));
    let stage = repo.stage(&[("a", "2")], &c.author);
    let scope = Some("security");
    let yes = repo.decide(&stage, "approved", scope, &c.sec);
    let no = repo.decide(&stage, "rejected", None, &c.sec);
    // The uncited, unscoped rejection supersedes the cited approval by the same key.
    let blocked = detail(repo.try_promote(&stage, &[&yes], &[&c.founder]));
    assert_eq!(blocked["reason"], "unmet_gates");
    let gates =
        |repo: &Repo| repo.ask("gates", json!({"stageDigest": stage, "asOfMs": repo.clock}));
    let now = gates(&repo);
    assert_eq!(
        (&now["ready"], &now["rejected"]),
        (&json!(false), &json!(true))
    );
    assert_eq!(now["missingScopes"], json!(["security"]));
    assert_eq!(now["gates"][0]["rejections"][0]["digest"], no.as_str());
    assert!(now.get("implicitGate").is_none());

    let again = repo.decide(&stage, "approved", scope, &c.sec);
    assert_eq!(
        gates(&repo)["gates"][0]["approvals"][0]["digest"],
        again.as_str()
    );
    assert_eq!(gates(&repo)["ready"], true);
    detail(repo.try_promote(&stage, &[&yes], &[&c.founder]));
    repo.clone().promote(&stage, &[&again], &[&c.founder]);

    // A standing rejection by one key is reported but does not block a gate others satisfy.
    repo.decide(&stage, "rejected", scope, &c.sec2);
    let now = gates(&repo);
    assert_eq!(
        (&now["ready"], &now["rejected"]),
        (&json!(true), &json!(false))
    );
    assert_eq!(now["gates"][0]["rejections"].as_array().unwrap().len(), 1);
    repo.promote(&stage, &[&again], &[&c.founder]);
    assert_eq!(gates(&repo), refusal("BindingMismatch"));
}

#[test]
fn decision_order_ignores_log_order() {
    let c = cast();
    let mut base = c.gated(json!({}));
    let stage = base.stage(&[("a", "2")], &c.author);
    let members = |d: &str| json!({"targetDigest": stage, "decision": d, "scope": "security"});
    let yes = sign(base.body("approval", members("approved")), &[&c.sec]);
    let no = sign(base.body("approval", members("rejected")), &[&c.sec]);
    let mut results = Vec::new();
    for order in [[&yes, &no], [&no, &yes]] {
        let mut repo = base.clone();
        let first = repo.push(order[0].clone());
        let second = repo.push(order[1].clone());
        let yes = if std::ptr::eq(order[0], &yes) {
            first
        } else {
            second
        };
        let gates = repo.ask("gates", json!({"stageDigest": stage, "asOfMs": repo.clock}));
        let blocked = detail(repo.try_promote(&stage, &[&yes], &[&c.founder]));
        results.push((gates, blocked));
    }
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0].0["rejected"], true);

    // Equal times fall back to the digest.
    let at = base.clock + 1_000;
    let tied = |d: &str, comment: u32| {
        let text = json!({"comment": comment.to_string(), "signedAt": at});
        sign(merge(merge(yes.clone(), members(d)), text), &[&c.sec])
    };
    for comment in 0..4 {
        let (yes, no) = (tied("approved", comment), tied("rejected", comment));
        let mut repo = base.clone();
        let (yes, no) = (repo.push(yes), repo.push(no));
        let gates = repo.ask("gates", json!({"stageDigest": stage, "asOfMs": at}));
        assert_eq!(gates["ready"], yes > no);
    }
}

#[test]
fn only_keys_that_may_decide_a_scope_can_reject_it() {
    let c = cast();
    let mut repo = c.gated(json!({}));
    let stage = repo.stage(&[("a", "2")], &c.author);
    // The founder has an approval role and no approval scope.
    repo.decide(&stage, "rejected", None, &c.founder);
    repo.decide(&stage, "rejected", Some("security"), &c.founder);
    let yes = repo.decide(&stage, "approved", Some("security"), &c.sec);
    let gates = repo.ask("gates", json!({"stageDigest": stage, "asOfMs": repo.clock}));
    assert_eq!(gates["gates"][0]["rejections"], json!([]));
    repo.promote(&stage, &[&yes], &[&c.founder]);
}

#[test]
fn distinct_from_author_covers_lineage_and_integrators() {
    let c = cast();
    let quorum = json!({
        "promotionQuorum": {
            "k": 1, "roles": ["promoter", "contributor", "approver"], "distinctFromAuthor": true,
        },
        "kindRoles": {
            "stage": ["promoter", "contributor", "approver"],
            "approval": ["promoter", "contributor", "approver"],
        },
    });
    let mut repo = c.repo(quorum);
    let first = repo.stage(&[("a", "1"), ("x", "x")], &c.author);
    let second = repo.stage(&[("a", "1"), ("y", "y")], &c.sec);
    let body = repo.stage_body(
        &[("a", "1"), ("x", "x"), ("y", "y")],
        json!({"sourceStages": [first, second]}),
    );
    let merged = repo.push(sign(body, &[&c.founder]));
    for author in [&c.author, &c.sec, &c.founder] {
        let refused = detail(repo.try_promote(&merged, &[], &[author]));
        assert_eq!(refused["reason"], "distinct_from_author");
        assert_eq!(
            refused["nextActions"][0],
            json!({
                "kind": "collect_quorum_signatures", "required": 1, "achieved": 0,
                "roles": ["promoter", "contributor", "approver"],
            })
        );
    }
    let vote = repo.decide(&merged, "approved", None, &c.author);
    let refused = detail(repo.try_promote(&merged, &[&vote], &[&c.founder]));
    assert_eq!(refused["reason"], "distinct_from_author");
    // No direct commit has a signer distinct from its author.
    let root = repo.root();
    let on = |name: &str| {
        merge(
            tree_body(&[]),
            json!({"ref": name, "parents": [root], "message": ""}),
        )
    };
    assert_eq!(
        repo.try_add("commit", on("main"), &[&c.author]),
        Code::InsufficientRole
    );
    repo.add("commit", on("dev"), &[&c.author]);

    let landed = repo.promote(&merged, &[], &[&c.sec2]);
    assert_eq!(repo.state.integrated_by(&first), Some(landed.as_str()));
    assert!(repo.state.is_durable(&first) && repo.state.is_durable(&second));
    let order = repo.state.durable_order();
    assert_eq!(
        &order[order.len() - 5..],
        [first, second, merged, vote, landed]
    );
}

#[test]
fn ungated_seats_and_rejections() {
    let c = cast();
    let quorum = json!({"promotionQuorum": {"k": 2, "roles": ["promoter", "approver"]}});
    let mut repo = Repo::new(
        policy(&c.keys(), quorum),
        &[("a", "1")],
        &[&c.founder, &c.sec],
    );
    let stage = repo.stage(&[("a", "2")], &c.author);
    let refused = detail(repo.try_promote(&stage, &[], &[&c.founder]));
    assert_eq!(refused["reason"], "insufficient_signatures");
    assert_eq!(
        (&refused["required"], &refused["achieved"]),
        (&json!(2), &json!(1))
    );
    // One key that both signs and approves fills one seat.
    let own = repo.decide(&stage, "approved", None, &c.founder);
    assert_eq!(
        detail(repo.try_promote(&stage, &[&own], &[&c.founder]))["achieved"],
        1
    );
    let yes = repo.decide(&stage, "approved", None, &c.sec);
    repo.clone().promote(&stage, &[&yes], &[&c.founder]);
    repo.decide(&stage, "rejected", None, &c.sec);
    let refused = detail(repo.try_promote(&stage, &[&yes], &[&c.founder]));
    assert_eq!(
        refused,
        json!({
            "reason": "active_rejection", "required": 2, "achieved": 1, "stageDigest": stage,
            "evaluatedPolicy": repo.root(), "unmetGates": [], "nextActions": [],
        })
    );
    // Scoped decisions mean nothing to an ungated stage, and enough approvals outvote a rejection.
    let yes2 = repo.decide(&stage, "approved", None, &c.sec2);
    repo.decide(&stage, "rejected", Some("security"), &c.sec2);
    repo.promote(&stage, &[&yes2], &[&c.founder]);
}

#[test]
fn an_approver_without_a_promotion_role_cannot_reject_an_ungated_stage() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let stage = repo.stage(&[("a", "2")], &c.author);
    repo.decide(&stage, "rejected", None, &c.sec);
    let gates = repo.ask("gates", json!({"stageDigest": stage, "asOfMs": 0}));
    assert_eq!(gates["ready"], true);
    assert_eq!(gates["implicitGate"]["rejections"], json!([]));
    assert!(gates["implicitGate"].get("scope").is_none());
    repo.promote(&stage, &[], &[&c.founder]);
}

#[test]
fn device_bound_approvals() {
    let c = cast();
    let synced = Key::new("synced", KeyType::WebauthnEs256, 8).with_flags(UP_UV | BACKUP_ELIGIBLE);
    let bound = Key::new("bound", KeyType::WebauthnEs256, 9).hybrid(5);
    let scoped = json!({"approvalScopes": ["security"]});
    let mut keys = c.keys();
    keys.push(merge(synced.entry(&["approver"]), scoped.clone()));
    keys.push(merge(bound.entry(&["approver"]), scoped));
    let gate = json!([{"scope": "security", "k": 1, "deviceBoundOnly": true}]);
    let rules = policy(&keys, json!({"approvalGates": gate}));
    let mut repo = Repo::new(rules, &[], &[&c.founder]);
    let stage = repo.stage(&[("a", "2")], &c.author);
    let scope = Some("security");
    let plain = repo.decide(&stage, "approved", scope, &c.sec);
    detail(repo.try_promote(&stage, &[&plain], &[&c.founder]));
    let soft = repo.decide(&stage, "approved", scope, &synced);
    let refused = repo.try_promote(&stage, &[&plain, &soft], &[&c.founder]);
    assert_eq!(refused.code, Code::DeviceBoundKeyRequired);
    // A rejection needs less assurance than an approval.
    repo.decide(&stage, "rejected", scope, &c.sec2);
    let gates = repo.ask("gates", json!({"stageDigest": stage, "asOfMs": repo.clock}));
    assert_eq!(gates["rejected"], true);
    let hard = repo.decide(&stage, "approved", scope, &bound);
    repo.promote(&stage, &[&hard], &[&c.founder]);
}

#[test]
fn executors_need_no_quorum_once_gates_pass() {
    let c = cast();
    let bot = Key::ed("bot", 7);
    let mut keys = c.keys();
    keys.push(bot.entry(&["steward"]));
    let rules = json!({
        "promotionQuorum": {"k": 2, "roles": ["promoter", "approver"]},
        "approvalGates": [{"scope": "security", "k": 1}], "approvalGateExecutorRoles": ["steward"],
    });
    let owners = [&c.founder, &c.sec];
    let mut repo = Repo::new(policy(&keys, rules), &[], &owners);
    let stage = repo.stage(&[("a", "2")], &c.author);
    let yes = repo.decide(&stage, "approved", Some("security"), &c.sec);
    let refused = detail(repo.try_promote(&stage, &[&yes], &[&c.sec2]));
    assert_eq!(
        refused["nextActions"],
        json!([{"kind": "promote", "stageDigest": stage, "ref": "main"}])
    );
    repo.promote(&stage, &[&yes], &[&bot]);
}

#[test]
fn heads_expiry_and_single_use() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let body = repo.stage_body(&[("a", "2")], json!({"ttlMs": 5_000}));
    let signed_at = body["signedAt"].as_u64().unwrap();
    let stage = repo.push(sign(body, &[&c.author]));
    let other = repo.stage(&[("a", "3")], &c.author);
    let at = |repo: &mut Repo, time: u64| {
        sign(
            merge(repo.promote_body(&stage, &[]), json!({"signedAt": time})),
            &[&c.founder],
        )
    };
    let late = at(&mut repo, signed_at + 5_000);
    assert_eq!(repo.refuse(&late), Code::BindingMismatch);
    let in_time = at(&mut repo, signed_at + 4_999);
    // Backdating passes offline and fails against the host clock.
    repo.offer(&in_time, Some(signed_at + 4_999)).unwrap();
    let refused = repo.offer(&in_time, Some(signed_at + 5_000)).unwrap_err();
    assert_eq!(refused.code, Code::BindingMismatch);
    repo.push(in_time);
    repo.clock = signed_at + 5_000;

    assert_eq!(
        repo.try_promote(&other, &[], &[&c.founder]).code,
        Code::HeadMismatch
    );
    assert_eq!(
        repo.try_promote(&stage, &[], &[&c.founder]).code,
        Code::BindingMismatch
    );
    let moved = merge(
        repo.promote_body(&stage, &[]),
        json!({"parents": [repo.root()]}),
    );
    assert_eq!(repo.refuse(&sign(moved, &[&c.founder])), Code::HeadMismatch);
    let fresh = repo.stage(&[("a", "4")], &c.author);
    let wrong_tree = merge(
        repo.promote_body(&fresh, &[]),
        json!({"treeDigest": "0".repeat(64)}),
    );
    assert_eq!(
        repo.refuse(&sign(wrong_tree, &[&c.founder])),
        Code::BindingMismatch
    );
    let elsewhere = merge(repo.promote_body(&fresh, &[]), json!({"ref": "dev"}));
    assert_eq!(
        repo.refuse(&sign(elsewhere, &[&c.founder])),
        Code::BindingMismatch
    );
}

#[test]
fn integration_rules() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let first = repo.stage(&[("a", "2")], &c.author);
    let wrong = |repo: &mut Repo, extra: Value, source: &str| {
        let body = repo.stage_body(
            &[("a", "2")],
            merge(json!({"sourceStages": [source]}), extra),
        );
        repo.refuse(&sign(body, &[&c.author]))
    };
    assert_eq!(
        wrong(&mut repo, json!({"targetRef": "dev"}), &first),
        Code::BindingMismatch
    );
    let root = repo.root();
    assert_eq!(wrong(&mut repo, json!({}), &root), Code::BindingMismatch);
    // 256 stages of lineage are allowed and 257 are not.
    let mut last = first;
    for _ in 0..256 {
        let body = repo.stage_body(&[("a", "2")], json!({"sourceStages": [last]}));
        last = repo.push(sign(body, &[&c.author]));
    }
    assert_eq!(repo.state.get(&last).unwrap().lineage.len(), 256);
    assert_eq!(wrong(&mut repo, json!({}), &last), Code::BindingMismatch);
    let landed = repo.promote(&last, &[], &[&c.founder]);
    assert_eq!(repo.state.durable_order().len(), 1 + 257 + 1);
    assert_eq!(repo.state.durable_order().last(), Some(&landed));
}

#[test]
fn path_rules_match_whole_segments() {
    let c = cast();
    let rules = json!({"pathRules": [{"prefix": "ops", "allowedRoles": ["steward"]}]});
    let mut repo = c.repo(rules);
    let root = repo.root();
    let on = |files: &[(&str, &str)]| {
        merge(
            tree_body(files),
            json!({"ref": "dev", "parents": [root], "message": ""}),
        )
    };
    let ops = on(&[("a", "1"), ("ops/x", "2")]);
    assert_eq!(
        repo.try_add("commit", ops.clone(), &[&c.author]),
        Code::InsufficientRole
    );
    repo.clone().add("commit", ops, &[&c.founder]);
    repo.add("commit", on(&[("a", "1"), ("ops2", "2")]), &[&c.author]);
}

#[test]
fn ref_modes_are_declared_by_policy_and_never_change() {
    let c = cast();
    let mut repo = c.repo(json!({"refModes": {"events": "log"}}));
    let root = repo.root();
    let append = |name: &str, parents: Value, length: u64, contents: &[&str]| {
        merge(
            log_body(contents),
            json!({
                "ref": name, "parents": parents, "message": "", "logLength": length,
            }),
        )
    };
    let tree = |name: &str| {
        merge(
            tree_body(&[]),
            json!({"ref": name, "parents": [root], "message": ""}),
        )
    };
    let author = &[&c.author][..];
    assert_eq!(
        repo.try_add("commit", append("new", json!([]), 1, &["x"]), author),
        Code::RefModeMismatch
    );
    assert_eq!(
        repo.try_add("commit", tree("events"), author),
        Code::RefModeMismatch
    );
    assert_eq!(
        repo.try_add("commit", append("events", json!([root]), 1, &["x"]), author),
        Code::BindingMismatch
    );
    assert_eq!(
        repo.try_add("commit", append("events", json!([]), 2, &["x"]), author),
        Code::BindingMismatch
    );
    let first = repo.add(
        "commit",
        append("events", json!([]), 2, &["x", "y"]),
        author,
    );
    assert_eq!(
        repo.try_add("commit", append("events", json!([]), 3, &["z"]), author),
        Code::HeadMismatch
    );

    // Log stages do not go stale, and one promotion lands several in order.
    let stage = |repo: &mut Repo, contents: &[&str], base: &str| {
        let members = json!({"targetRef": "events", "baseCommit": base, "summary": ""});
        repo.add("stage", merge(log_body(contents), members), &[&c.author])
    };
    let one = stage(&mut repo, &["p"], &root);
    let two = stage(&mut repo, &["q", "r"], &first);
    let second = repo.add(
        "commit",
        append("events", json!([first]), 3, &["z"]),
        author,
    );
    let land = |stages: &[&str], contents: &[&str], length: u64| {
        merge(
            log_body(contents),
            json!({
                "ref": "events", "entries": null, "parents": [second], "sourceStages": stages,
                "logLength": length,
            }),
        )
    };
    let founder = &[&c.founder][..];
    let out_of_order = land(&[&two, &one], &["p", "q", "r"], 6);
    assert_eq!(
        repo.try_add("promote", out_of_order, founder),
        Code::BindingMismatch
    );
    let miscounted = land(&[&one, &two], &["p", "q", "r"], 5);
    assert_eq!(
        repo.try_add("promote", miscounted, founder),
        Code::BindingMismatch
    );
    repo.add("promote", land(&[&one, &two], &["p", "q", "r"], 6), founder);
    assert_eq!(repo.state.log_length("events"), 6);
    repo.hold(["x", "y", "z", "p", "q", "r"]);
    let listed = repo.ask(
        "log_entries",
        json!({"ref": "events", "start": 2, "end": 5}),
    );
    assert_eq!(listed["entries"][0]["appendedBy"], second.as_str());
    assert_eq!(listed["entries"][2]["sha256"], blob("q")["sha256"]);
    assert_eq!(
        repo.ask("log_entries", json!({"ref": "main", "start": 0, "end": 0})),
        refusal("RefModeMismatch")
    );

    for modes in [
        json!({"events": "tree"}),
        json!({"dev2": "log", "main": "tree", "events": "tree"}),
    ] {
        let rules = policy(&c.keys(), json!({"refModes": modes}));
        assert_eq!(
            repo.try_add("policy", json!({"policy": rules}), founder),
            Code::RefModeMismatch
        );
    }
    // A tree stage on an undeclared ref is stranded when a later policy declares a log.
    let stranded = merge(
        tree_body(&[]),
        json!({"targetRef": "dev", "baseCommit": root, "summary": ""}),
    );
    let stranded = repo.add("stage", stranded, author);
    repo.set_policy(
        policy(&c.keys(), json!({"refModes": {"dev": "log"}})),
        founder,
    );
    assert!(repo.state.refs()["events"].head.is_some());
    let onto = merge(
        log_body(&["x"]),
        json!({
            "entries": null, "ref": "dev", "parents": [], "sourceStages": [stranded], "logLength": 1,
        }),
    );
    assert_eq!(
        repo.try_add("promote", onto, founder),
        Code::RefModeMismatch
    );
}

#[test]
fn a_repository_has_at_most_1024_refs() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let names = |from: usize, to: usize| {
        let modes = (from..to).map(|i| (format!("r{i}"), json!("tree")));
        Value::Object(modes.collect())
    };
    let founder = &[&c.founder][..];
    for start in [0, 256, 512, 768] {
        let end = (start + 256).min(1_022);
        repo.set_policy(
            policy(&c.keys(), json!({"refModes": names(start, end)})),
            founder,
        );
    }
    let two_more =
        json!({"policy": policy(&c.keys(), json!({"refModes": {"x": "tree", "y": "log"}}))});
    assert_eq!(
        repo.try_add("policy", two_more, founder),
        Code::BindingMismatch
    );
    repo.commit("last", &[], &c.founder);
    let root = repo.root();
    let over = merge(
        tree_body(&[]),
        json!({"ref": "over", "parents": [root], "message": ""}),
    );
    assert_eq!(repo.try_add("commit", over, founder), Code::BindingMismatch);
    repo.commit("r5", &[], &c.founder);
}

#[test]
fn a_rejection_follows_its_key_into_and_out_of_a_hybrid() {
    for starts_hybrid in [false, true] {
        let c = cast();
        let scoped = json!({"approvalScopes": ["security"]});
        let forms = [Key::ed("sec", 3), Key::ed("sec", 3).hybrid(33)];
        let [before, after] = if starts_hybrid { [1, 0] } else { [0, 1] };
        let rules = |form: &Key| {
            let mut keys = c.keys();
            keys[2] = merge(form.entry(&["approver"]), scoped.clone());
            policy(
                &keys,
                json!({"approvalGates": [{"scope": "security", "k": 1}]}),
            )
        };
        let mut repo = Repo::new(rules(&forms[before]), &[("a", "1")], &[&c.founder]);
        let stage = repo.stage(&[("a", "2")], &c.author);
        let scope = Some("security");
        let early = repo.decide(&stage, "approved", scope, &forms[before]);
        let no = repo.decide(&stage, "rejected", scope, &forms[before]);
        repo.set_policy(rules(&forms[after]), &[&c.founder]);
        let ask = |repo: &Repo| {
            let input = json!({"stageDigest": stage, "asOfMs": repo.clock});
            repo.ask("gates", input)["gates"][0].clone()
        };
        assert_eq!(ask(&repo)["rejections"][0]["digest"], no);
        detail(repo.try_promote(&stage, &[&early], &[&c.founder]));
        // The other form of the key withdraws the rejection, and can reject in its turn.
        let yes = repo.decide(&stage, "approved", scope, &forms[after]);
        assert_eq!(ask(&repo)["rejections"], json!([]));
        repo.clone().promote(&stage, &[&yes], &[&c.founder]);
        repo.decide(&stage, "rejected", scope, &forms[after]);
        repo.set_policy(rules(&forms[before]), &[&c.founder]);
        let gate = ask(&repo);
        assert_eq!(gate["achieved"], 0);
        assert_eq!(gate["rejections"].as_array().unwrap().len(), 1);
    }
}

#[test]
fn a_revocation_reaches_everything_built_on_a_stage() {
    let c = cast();
    let bot = Key::ed("bot", 7);
    let files = [("a", "2")];
    for by_key in [true, false] {
        let mut repo = c.repo(json!({}));
        let pass = repo.delegate(&c.founder, &bot, json!({}));
        let leaf = if by_key {
            repo.stage(&files, &c.author)
        } else {
            let body = repo.stage_body(&files, json!({}));
            repo.push(sign_delegated(body, &bot, &pass))
        };
        let mut top = leaf;
        for _ in 0..2 {
            let body = repo.stage_body(&files, json!({"sourceStages": [top]}));
            top = repo.push(sign(body, &[&c.founder]));
        }
        repo.clone().promote(&top, &[], &[&c.founder]);
        let (target, code) = if by_key {
            (json!({"keyIds": ["author"]}), Code::KeyRevoked)
        } else {
            (json!({"delegations": [pass]}), Code::DelegationRevoked)
        };
        repo.add("revocation", target, &[&c.founder]);
        assert_eq!(repo.try_promote(&top, &[], &[&c.founder]).code, code);
        // The same content under a fresh stage carries nothing of the revoked signer.
        let fresh = repo.stage(&files, &c.founder);
        repo.promote(&fresh, &[], &[&c.founder]);
    }
}

#[test]
fn an_author_never_executes() {
    let c = cast();
    let rules = json!({
        "promotionQuorum": {"k": 1, "distinctFromAuthor": true},
        "approvalGates": [{"scope": "security", "k": 1}],
        "approvalGateExecutorRoles": ["contributor"],
    });
    let other = Key::ed("other", 8);
    let mut keys = c.keys();
    keys.push(other.entry(&["contributor"]));
    let mut repo = Repo::new(policy(&keys, rules), &[], &[&c.founder]);
    let leaf = repo.stage(&[("a", "2")], &c.author);
    let body = repo.stage_body(&[("a", "3")], json!({"sourceStages": [leaf]}));
    let top = repo.push(sign(body, &[&c.founder]));
    let yes = repo.decide(&top, "approved", Some("security"), &c.sec);
    // The author of a source stage holds the executor role, and the integrator the promoter role.
    for signers in [
        &[&c.author][..],
        &[&c.founder][..],
        &[&c.author, &c.founder][..],
    ] {
        let refused = detail(repo.try_promote(&top, &[&yes], signers));
        assert_eq!(refused["reason"], "distinct_from_author");
        assert_eq!(refused["achieved"], 0);
    }
    repo.promote(&top, &[&yes], &[&c.author, &other]);
}

#[test]
fn path_gates_apply_to_what_a_stage_touches() {
    let c = cast();
    let gate =
        |prefixes: Value, k: u64| json!({"scope": "security", "k": k, "pathPrefixes": prefixes});
    let gates = json!([
        gate(json!(["src"]), 1),
        gate(json!(["docs", "src/deep"]), 2)
    ]);
    let mut repo = c.repo(json!({"approvalGates": gates}));
    let scopes = |repo: &Repo, stage: &str| {
        let out = repo.ask("gates", json!({"stageDigest": stage, "asOfMs": repo.clock}));
        let prefixes = out["gates"].as_array().unwrap().iter();
        let prefixes: Vec<_> = prefixes.map(|g| g["pathPrefixes"].clone()).collect();
        (prefixes, out["missingScopes"].clone())
    };
    // A direct commit is refused whatever it touches.
    let members = json!({"ref": "main", "parents": [repo.root()], "message": ""});
    let free = merge(tree_body(&[("a", "2")]), members);
    assert_eq!(
        repo.try_add("commit", free, &[&c.founder]),
        Code::InsufficientRole
    );
    let free = repo.stage(&[("a", "1"), ("srcx", "x")], &c.author);
    assert_eq!(scopes(&repo, &free), (vec![], json!([])));
    repo.promote(&free, &[], &[&c.founder]);

    let both = repo.stage(&[("src/deep/x", "x")], &c.author);
    let (touched, missing) = scopes(&repo, &both);
    assert_eq!(touched, [json!(["src"]), json!(["docs", "src/deep"])]);
    assert_eq!(missing, json!(["security"]));
    let refused = detail(repo.try_promote(&both, &[], &[&c.founder]));
    assert_eq!(refused["unmetGates"].as_array().unwrap().len(), 2);
    assert_eq!(
        refused["nextActions"],
        json!([{"kind": "request_approval", "scope": "security"}])
    );
    let first = repo.decide(&both, "approved", Some("security"), &c.sec);
    let refused = detail(repo.try_promote(&both, &[&first], &[&c.founder]));
    assert_eq!(
        refused["unmetGates"],
        json!([{"scope": "security", "pathPrefixes": ["docs", "src/deep"], "required": 2,
                "achieved": 1, "distinctFromAuthor": false}])
    );
    let second = repo.decide(&both, "approved", Some("security"), &c.sec2);
    repo.promote(&both, &[&first, &second], &[&c.founder]);
    // Deleting a path touches it.
    let gone = repo.stage(&[], &c.author);
    assert_eq!(scopes(&repo, &gone).0.len(), 2);
}
