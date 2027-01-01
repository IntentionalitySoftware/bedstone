//! Policy changes, delegation, revocation, and records.

mod common;

use bedstone_verifier::crypto::KeyType;
use bedstone_verifier::{Code, Error, State};
use common::*;
use serde_json::{Value, json};

struct Cast {
    founder: Key,
    lead: Key,
    author: Key,
    watcher: Key,
    bot: Key,
}

fn cast() -> Cast {
    Cast {
        founder: Key::ed("founder", 1),
        lead: Key::ed("lead", 2),
        author: Key::ed("author", 3),
        watcher: Key::ed("watcher", 4),
        bot: Key::ed("bot", 5),
    }
}

impl Cast {
    fn keys(&self) -> Vec<Value> {
        vec![
            self.founder.entry(&["promoter"]),
            self.lead.entry(&["steward"]),
            self.author.entry(&["contributor"]),
            self.watcher.entry(&["observer"]),
        ]
    }

    fn policy(&self, extra: Value) -> Value {
        policy(&self.keys(), extra)
    }

    fn repo(&self, extra: Value) -> Repo {
        Repo::new(self.policy(extra), &[("a", "1")], &[&self.founder])
    }
}

fn d(c: char) -> String {
    c.to_string().repeat(64)
}

fn refused(repo: &mut Repo, kind: &str, members: Value, signers: &[&Key]) -> Error {
    let body = repo.body(kind, members);
    repo.offer(&sign(body, signers), None)
        .expect_err("the artifact was accepted")
}

fn assert_quorum(error: &Error, reason: &str) {
    assert_eq!(error.code, Code::QuorumNotMet, "{error}");
    assert_eq!(error.detail["reason"], reason);
}

#[test]
fn delegated_stages_stay_in_scope() {
    let c = cast();
    let mut repo = c.repo(json!({"refModes": {"events": "log"}}));
    let first = repo.stage(&[("a", "2")], &c.author);
    let root = repo.root();
    let cases = [
        (json!({}), json!({}), true),
        (json!({"allowedKinds": ["record"]}), json!({}), false),
        (json!({"allowedRefs": ["dev"]}), json!({}), false),
        (json!({"allowedRefs": ["main"]}), json!({}), true),
        (json!({"targetDigests": [d('a')]}), json!({}), false),
        (json!({"targetDigests": [root]}), json!({}), true),
        (
            json!({"targetDigests": [root]}),
            json!({"sourceStages": [first]}),
            false,
        ),
        (
            json!({"targetDigests": [root, first]}),
            json!({"sourceStages": [first]}),
            true,
        ),
        (json!({"allowedPathPrefixes": ["ops"]}), json!({}), false),
        (
            json!({"allowedPathPrefixes": ["ops", "a"]}),
            json!({}),
            true,
        ),
        (json!({"maxStageTtlMs": 1_000}), json!({}), false),
        (
            json!({"maxStageTtlMs": 1_000}),
            json!({"ttlMs": 1_001}),
            false,
        ),
        (
            json!({"maxStageTtlMs": 1_000}),
            json!({"ttlMs": 1_000}),
            true,
        ),
        // A bound that does not apply to stages restricts nothing.
        (json!({"allowedTopics": ["note"]}), json!({}), true),
    ];
    for (bounds, members, accepted) in cases {
        let mut repo = repo.clone();
        let delegation = repo.delegate(&c.lead, &c.bot, bounds.clone());
        let body = repo.stage_body(&[("a", "3")], members.clone());
        let value = sign_delegated(body, &c.bot, &delegation);
        let result = repo.offer(&value, None).err().map(|e| e.code);
        let expected = (!accepted).then_some(Code::DelegationScopeExceeded);
        assert_eq!(result, expected, "{bounds} {members}");
    }
    let members = json!({"targetRef": "events", "baseCommit": root, "summary": ""});
    for (bounds, accepted) in [
        (json!({}), true),
        (json!({"allowedPathPrefixes": ["a"]}), false),
    ] {
        let mut repo = repo.clone();
        let delegation = repo.delegate(&c.lead, &c.bot, bounds);
        let body = repo.body("stage", merge(log_body(&["x"]), members.clone()));
        let result = repo.offer(&sign_delegated(body, &c.bot, &delegation), None);
        assert_eq!(result.is_ok(), accepted);
    }
}

#[test]
fn delegated_records_stay_in_scope() {
    let c = cast();
    let mut repo = c.repo(json!({"topicRoles": {"ops": ["promoter"]}}));
    let open = repo.stage(&[("a", "2")], &c.author);
    let root = repo.root();
    let cases = [
        (&c.lead, json!({}), json!({}), true),
        (&c.lead, json!({"allowedTopics": ["tag"]}), json!({}), false),
        (&c.lead, json!({"allowedTopics": ["note"]}), json!({}), true),
        (&c.lead, json!({"targetDigests": [root]}), json!({}), false),
        (
            &c.lead,
            json!({"targetDigests": [root]}),
            json!({"targetDigests": [root]}),
            true,
        ),
        (
            &c.lead,
            json!({"targetDigests": [d('a')]}),
            json!({"targetDigests": [root]}),
            false,
        ),
        // The delegate has no more than its issuer: the lead may not write this topic.
        (&c.lead, json!({}), json!({"topic": "ops"}), false),
        (&c.founder, json!({}), json!({"topic": "ops"}), true),
        // A pin needs an issuer that may pin and a certificate that lists it.
        (
            &c.founder,
            json!({}),
            json!({"targetDigests": [open]}),
            false,
        ),
        (
            &c.founder,
            json!({"targetDigests": [open]}),
            json!({"targetDigests": [open]}),
            true,
        ),
        (
            &c.lead,
            json!({"targetDigests": [open]}),
            json!({"targetDigests": [open]}),
            false,
        ),
    ];
    for (issuer, bounds, members, accepted) in cases {
        let mut repo = repo.clone();
        let delegation = repo.delegate(issuer, &c.bot, bounds.clone());
        let body = repo.body(
            "record",
            json!({"topic": "note", "targetDigests": [], "payload": {}}),
        );
        let value = sign_delegated(merge(body, members.clone()), &c.bot, &delegation);
        let result = repo.offer(&value, None).err().map(|e| e.code);
        let expected = (!accepted).then_some(Code::DelegationScopeExceeded);
        assert_eq!(result, expected, "{bounds} {members}");
    }
}

#[test]
fn issuing_a_delegation() {
    let c = cast();
    let rules = json!({"maxDelegationTtlMs": 86_400_000, "allowedKeyTypes": ["ed25519"]});
    let mut repo = c.repo(rules);
    let mut code = |issuer: &Key, delegate: &Key, extra: Value| {
        let body = repo.delegation_body(issuer, delegate, extra);
        repo.offer(&sign(body, &[issuer]), None)
            .err()
            .map(|e| e.code)
    };
    assert_eq!(code(&c.lead, &c.bot, json!({})), None);
    let long = json!({"expiresAt": T0 + 86_400_001});
    assert_eq!(code(&c.lead, &c.bot, long), Some(Code::DelegationInvalid));
    assert_eq!(
        code(&c.lead, &Key::ed("author", 9), json!({})),
        Some(Code::DelegationInvalid)
    );
    assert_eq!(
        code(&c.lead, &Key::ed("new", 3), json!({})),
        Some(Code::DelegationInvalid)
    );
    let p256 = Key::new("new", KeyType::EcdsaP256, 3);
    assert_eq!(
        code(&c.lead, &p256, json!({})),
        Some(Code::KeyTypeNotAllowed)
    );
    assert_eq!(
        code(&c.author, &c.bot, json!({})),
        Some(Code::InsufficientRole)
    );
}

#[test]
fn using_a_delegation() {
    let c = cast();
    let bot = Key::new("bot", KeyType::EcdsaP384, 5).hybrid(6);
    let mut repo = c.repo(json!({}));
    let window = json!({"notBefore": T0 + 10_000, "expiresAt": T0 + 20_000, "claims": {"ci": "7"}});
    let one = repo.delegate(&c.lead, &bot, window);
    let two = repo.delegate(&c.founder, &bot, json!({}));
    let body = repo.stage_body(&[("a", "2")], json!({}));
    let at = |time: u64| {
        let body = merge(body.clone(), json!({"signedAt": T0 + time}));
        sign_delegated(body, &bot, &one)
    };
    assert_eq!(repo.refuse(&at(9_999)), Code::DelegationExpired);
    assert_eq!(repo.refuse(&at(20_000)), Code::DelegationExpired);
    let good = at(19_999);
    repo.offer(&good, Some(T0 + 19_999)).unwrap();
    let late = repo.offer(&good, Some(T0 + 20_000)).unwrap_err();
    assert_eq!(late.code, Code::DelegationExpired);

    let point = |signer: Value| merge(good.clone(), json!({"signers": [signer]}));
    let swapped = point(json!({"keyId": "bot", "delegation": two}));
    assert_eq!(repo.refuse(&swapped), Code::SignatureInvalid);
    let missing = point(json!({"keyId": "bot", "delegation": d('a')}));
    assert_eq!(repo.refuse(&missing), Code::ReferenceUnresolved);
    let root = repo.root();
    let other_kind = point(json!({"keyId": "bot", "delegation": root}));
    assert_eq!(repo.refuse(&other_kind), Code::BindingMismatch);
    let other_id = point(json!({"keyId": "someone", "delegation": one}));
    assert_eq!(repo.refuse(&other_id), Code::DelegationInvalid);
    let undelegated = point(json!({"keyId": "bot"}));
    assert_eq!(repo.refuse(&undelegated), Code::InsufficientRole);
    let mut halved = good.clone();
    halved["signatures"][0]
        .as_object_mut()
        .unwrap()
        .remove("companion");
    assert_eq!(repo.refuse(&halved), Code::BindingMismatch);

    let digest = repo.push(good);
    let blamed = repo.ask(
        "explain",
        json!({"subject": {"digest": digest}, "asOfMs": T0}),
    );
    assert_eq!(
        blamed["subject"]["delegation"],
        json!({
            "delegationDigest": one, "issuerKeyId": "lead", "delegateKeyId": "bot",
            "claims": {"ci": "7"},
        })
    );
}

/// Explains a delegation at a time and returns its status and `inactiveReason`.
fn standing(repo: &Repo, delegation: &str, as_of: u64) -> (Value, Value) {
    let input = json!({"subject": {"digest": delegation}, "asOfMs": as_of});
    let out = repo.ask("explain", input);
    (
        out["status"].clone(),
        out["details"]["inactiveReason"].clone(),
    )
}

#[test]
fn a_delegation_follows_its_issuer() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let delegation = repo.delegate(&c.lead, &c.bot, json!({"notBefore": T0 + 2_000}));
    let with_lead = |entry: Option<Value>, extra: Value| {
        let mut keys = c.keys();
        keys.splice(1..2, entry);
        policy(&keys, extra)
    };
    let lead = c.lead.entry(&["steward"]);
    let rotated = Key::ed("lead", 22).entry(&["steward"]);
    let demoted = c.lead.entry(&["contributor"]);
    let lapsed = merge(lead.clone(), json!({"notAfter": T0 + 3_000}));
    let typed = json!({"allowedKeyTypesByKind": {"delegation": ["ml-dsa-65"]}});
    let cases = [
        (
            with_lead(None, json!({})),
            Code::DelegationInvalid,
            "issuer_missing",
        ),
        (
            with_lead(Some(rotated), json!({})),
            Code::DelegationInvalid,
            "issuer_rotated",
        ),
        (
            with_lead(Some(demoted), json!({})),
            Code::DelegationInvalid,
            "delegation_role_removed",
        ),
        (
            with_lead(Some(lead.clone()), typed),
            Code::KeyTypeNotAllowed,
            "key_type_not_allowed",
        ),
        (
            with_lead(Some(lapsed), json!({})),
            Code::DelegationExpired,
            "issuer_outside_window",
        ),
    ];
    let now = T0 + 60_000;
    assert_eq!(
        standing(&repo, &delegation, now),
        (json!("active"), Value::Null)
    );
    assert_eq!(
        standing(&repo, &delegation, T0),
        (json!("inactive"), json!("not_yet_valid"))
    );
    let end = T0 + 86_400_000;
    assert_eq!(
        standing(&repo, &delegation, end),
        (json!("expired"), Value::Null)
    );
    for (rules, code, reason) in cases {
        let mut repo = repo.clone();
        repo.set_policy(rules, &[&c.founder]);
        repo.clock = T0 + 10_000;
        let body = repo.stage_body(&[("a", "2")], json!({}));
        assert_eq!(
            repo.refuse(&sign_delegated(body, &c.bot, &delegation)),
            code,
            "{reason}"
        );
        assert_eq!(
            standing(&repo, &delegation, now),
            (json!("inactive"), json!(reason))
        );
        // Nothing about the delegation changed, so restoring the issuer restores it.
        repo.set_policy(c.policy(json!({})), &[&c.founder]);
        let body = repo.stage_body(&[("a", "2")], json!({}));
        repo.push(sign_delegated(body, &c.bot, &delegation));
    }
}

#[test]
fn revoking_delegations() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let one = repo.delegate(&c.lead, &c.bot, json!({}));
    let two = repo.delegate(&c.lead, &c.bot, json!({}));
    let body = repo.stage_body(&[("a", "2")], json!({}));
    let stage = repo.push(sign_delegated(body, &c.bot, &one));
    let withdraw = |digest: &str| json!({"delegations": [digest]});
    // Only the issuer or a policy quorum may withdraw it.
    assert_eq!(
        repo.try_add("revocation", withdraw(&one), &[&c.author]),
        Code::InsufficientRole
    );
    repo.clone()
        .add("revocation", withdraw(&one), &[&c.founder]);
    let revocation = repo.add("revocation", withdraw(&one), &[&c.lead]);
    assert_eq!(
        repo.try_add("revocation", withdraw(&one), &[&c.lead]),
        Code::BindingMismatch
    );
    let body = repo.stage_body(&[("a", "3")], json!({}));
    assert_eq!(
        repo.refuse(&sign_delegated(body, &c.bot, &one)),
        Code::DelegationRevoked
    );
    assert_eq!(
        repo.try_promote(&stage, &[], &[&c.founder]).code,
        Code::DelegationRevoked
    );
    assert_eq!(standing(&repo, &one, T0), (json!("revoked"), Value::Null));

    let cascade = repo.add("revocation", json!({"keyIds": ["lead"]}), &[&c.founder]);
    assert_eq!(standing(&repo, &two, T0), (json!("revoked"), Value::Null));
    assert_eq!(
        repo.try_add("revocation", withdraw(&two), &[&c.founder]),
        Code::BindingMismatch
    );
    let details = |digest: &str| {
        let input = json!({"subject": {"digest": digest}, "asOfMs": T0});
        repo.ask("explain", input)["details"].clone()
    };
    assert_eq!(details(&one)["revokedBy"], revocation.as_str());
    assert_eq!(details(&two)["revokedBy"], cascade.as_str());
    assert_eq!(
        details(&cascade),
        json!({"keyIds": ["lead"], "delegations": [], "cascadedDelegations": [two]})
    );
    assert_eq!(
        details(&repo.root()),
        json!({
            "keyIds": ["author", "founder", "lead", "watcher"], "revokedKeyIds": ["lead"],
            "allowedKeyTypes": details(&repo.root())["allowedKeyTypes"],
            "allowedOrigins": [ORIGIN],
        })
    );
}

#[test]
fn who_may_revoke_a_key() {
    let c = cast();
    let emergency = json!({"emergencyRevocation": {"k": 1, "roles": ["observer"]}});
    let mut repo = c.repo(emergency);
    let keys = |ids: &[&str]| json!({"keyIds": ids});
    let stage = repo.stage(&[("a", "2")], &c.author);
    assert_eq!(
        repo.try_add("revocation", keys(&["author"]), &[&c.author]),
        Code::InsufficientRole
    );
    assert_eq!(
        repo.try_add("revocation", keys(&["ghost"]), &[&c.founder]),
        Code::BindingMismatch
    );
    assert_quorum(
        &refused(&mut repo, "revocation", keys(&["founder"]), &[&c.founder]),
        "lockout",
    );
    // With a spare promoter it is no lockout, and the emergency group still cannot reach a founder.
    let mut spared = c.keys();
    spared.push(Key::ed("spare", 8).entry(&["promoter"]));
    let rules = json!({"emergencyRevocation": {"k": 1, "roles": ["observer"]}});
    let mut spared = Repo::new(policy(&spared, rules), &[], &[&c.founder]);
    let by = |repo: &mut Repo, key: &Key| {
        let body = repo.body("revocation", keys(&["founder"]));
        repo.offer(&sign(body, &[key]), None).err().map(|e| e.code)
    };
    assert_eq!(by(&mut spared, &c.watcher), Some(Code::InsufficientRole));
    assert_eq!(by(&mut spared, &c.founder), None);
    let backdated = repo.stage_body(&[("a", "3")], json!({"signedAt": T0 + 1}));
    repo.add("revocation", keys(&["author"]), &[&c.watcher]);
    assert_eq!(
        repo.refuse(&sign(backdated, &[&c.author])),
        Code::KeyRevoked
    );
    assert_eq!(
        repo.try_add("revocation", keys(&["author"]), &[&c.founder]),
        Code::BindingMismatch
    );
    assert_eq!(
        repo.try_promote(&stage, &[], &[&c.founder]).code,
        Code::KeyRevoked
    );

    // The material stays revoked under any other ID.
    let mut list = c.keys();
    let renamed = Key::ed("renamed", 3);
    list.push(renamed.entry(&["contributor"]));
    list.remove(2);
    repo.set_policy(policy(&list, json!({})), &[&c.founder]);
    let body = repo.stage_body(&[("a", "3")], json!({}));
    assert_eq!(repo.refuse(&sign(body, &[&renamed])), Code::KeyRevoked);
    // A policy that only a revoked key could replace is a lockout.
    let only = policy(&[renamed.entry(&["promoter"])], json!({}));
    let error = refused(&mut repo, "policy", json!({"policy": only}), &[&c.founder]);
    assert_quorum(&error, "lockout");
}

#[test]
fn revocation_groups_are_never_added_together() {
    let c = cast();
    let second = Key::ed("second", 7);
    let mut keys = c.keys();
    keys.push(second.entry(&["promoter"]));
    keys.push(Key::ed("spare", 8).entry(&["promoter"]));
    keys.push(Key::ed("watcher2", 9).entry(&["observer"]));
    let rules = json!({
        "promotionQuorum": {"k": 2}, "emergencyRevocation": {"k": 2, "roles": ["observer"]},
    });
    let mut repo = Repo::new(policy(&keys, rules), &[], &[&c.founder, &second]);
    let target = || json!({"keyIds": ["author"]});
    let counts = |error: Error| {
        assert_quorum(&error, "insufficient_signatures");
        (
            error.detail["required"].clone(),
            error.detail["achieved"].clone(),
        )
    };
    let mixed = refused(&mut repo, "revocation", target(), &[&c.founder, &c.watcher]);
    assert_eq!(counts(mixed), (json!(2), json!(1)));
    let alone = refused(&mut repo, "revocation", target(), &[&c.watcher]);
    assert_eq!(counts(alone), (json!(2), json!(1)));
    repo.add("revocation", target(), &[&c.founder, &second]);
}

#[test]
fn a_half_revoked_hybrid_key_can_be_revoked_once_more() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    repo.add("revocation", json!({"keyIds": ["author"]}), &[&c.founder]);
    let pair = Key::ed("pair", 3).hybrid(33);
    let keys = [c.founder.entry(&["promoter"]), pair.entry(&["contributor"])];
    repo.set_policy(policy(&keys, json!({})), &[&c.founder]);
    let body = repo.stage_body(&[("a", "2")], json!({}));
    assert_eq!(repo.refuse(&sign(body, &[&pair])), Code::KeyRevoked);
    repo.add("revocation", json!({"keyIds": ["pair"]}), &[&c.founder]);
    let again = repo.try_add("revocation", json!({"keyIds": ["pair"]}), &[&c.founder]);
    assert_eq!(again, Code::BindingMismatch);
}

#[test]
fn policies_are_governed_by_the_policy_they_replace() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let mut promoted = c.keys();
    promoted[2] = c.author.entry(&["promoter"]);
    let next = policy(&promoted, json!({}));
    let body = repo.body("policy", json!({"policy": next}));
    assert_eq!(
        repo.refuse(&sign(body.clone(), &[&c.author])),
        Code::InsufficientRole
    );
    let rival = repo.body("policy", json!({"policy": c.policy(json!({}))}));
    let stage = repo.stage_body(&[("a", "2")], json!({}));
    repo.push(sign(body, &[&c.founder]));
    assert_eq!(
        repo.refuse(&sign(rival, &[&c.founder])),
        Code::PolicyRefStale
    );
    assert_eq!(
        repo.refuse(&sign(stage, &[&c.author])),
        Code::PolicyRefStale
    );
    repo.set_policy(c.policy(json!({})), &[&c.author]);

    // An artifact that was allowed when it was logged stays valid, and no new one is.
    let hybrid = Key::new("pq", KeyType::MlDsa65, 9);
    let keys = [
        hybrid.entry(&["promoter"]),
        c.author.entry(&["contributor"]),
    ];
    let strict = policy(&keys, json!({"allowedKeyTypes": ["ml-dsa-65"]}));
    repo.set_policy(strict, &[&c.founder]);
    let body = repo.stage_body(&[("a", "2")], json!({}));
    assert_eq!(
        repo.refuse(&sign(body, &[&c.author])),
        Code::KeyTypeNotAllowed
    );
    assert_eq!(repo.ask("verify", json!({}))["ok"], true);
}

#[test]
fn tightening_key_types_drops_old_approvals_and_keeps_rejections() {
    let c = cast();
    let sec = Key::ed("sec", 7);
    let pq = Key::new("pq", KeyType::MlDsa65, 8);
    let scoped = json!({"approvalScopes": ["security"]});
    let mut keys = c.keys();
    keys.push(merge(sec.entry(&["approver"]), scoped.clone()));
    keys.push(merge(pq.entry(&["approver"]), scoped));
    let gate = json!({"approvalGates": [{"scope": "security", "k": 1}]});
    let mut repo = Repo::new(policy(&keys, gate.clone()), &[], &[&c.founder]);
    let stage = repo.stage(&[("a", "2")], &c.author);
    let gates = |repo: &Repo| {
        let out = repo.ask("gates", json!({"stageDigest": stage, "asOfMs": repo.clock}));
        (out["ready"].clone(), out["rejected"].clone())
    };
    let narrowed = merge(
        gate,
        json!({"allowedKeyTypesByKind": {"approval": ["ml-dsa-65"]}}),
    );
    let mut vetoed = repo.clone();
    let yes = repo.decide(&stage, "approved", Some("security"), &sec);
    assert_eq!(gates(&repo), (json!(true), json!(false)));
    repo.set_policy(policy(&keys, narrowed.clone()), &[&c.founder]);
    assert_eq!(gates(&repo), (json!(false), json!(false)));
    assert_quorum(
        &repo.try_promote(&stage, &[&yes], &[&c.founder]),
        "unmet_gates",
    );

    vetoed.decide(&stage, "rejected", None, &sec);
    vetoed.set_policy(policy(&keys, narrowed), &[&c.founder]);
    assert_eq!(gates(&vetoed), (json!(false), json!(true)));
    vetoed.add("revocation", json!({"keyIds": ["sec"]}), &[&c.founder]);
    assert_eq!(gates(&vetoed), (json!(false), json!(false)));
}

#[test]
fn live_checks() {
    let c = cast();
    let sec = Key::ed("sec", 7);
    let mut keys = c.keys();
    keys[2] = merge(keys[2].clone(), json!({"notAfter": T0 + 10_000}));
    let windowed = json!({"approvalScopes": ["security"], "notAfter": T0 + 10_000});
    keys.push(merge(sec.entry(&["approver"]), windowed));
    let gate = json!({"approvalGates": [{"scope": "security", "k": 1}]});
    let mut repo = Repo::new(policy(&keys, gate), &[], &[&c.founder]);
    let code =
        |repo: &Repo, value: &Value, now: u64| repo.offer(value, Some(now)).err().map(|e| e.code);
    let body = repo.stage_body(&[("a", "2")], json!({}));
    let signed_at = body["signedAt"].as_u64().unwrap();
    let stage = sign(body, &[&c.author]);
    assert_eq!(code(&repo, &stage, signed_at - 300_000), None);
    assert_eq!(
        code(&repo, &stage, signed_at - 300_001),
        Some(Code::ClockSkew)
    );
    assert_eq!(code(&repo, &stage, T0 + 10_000), None);
    assert_eq!(code(&repo, &stage, T0 + 10_001), Some(Code::KeyExpired));
    let stage = repo.push(stage);

    let no = repo.decide(&stage, "rejected", Some("security"), &sec);
    let yes = repo.decide(&stage, "approved", Some("security"), &sec);
    let body = repo.promote_body(&stage, &[&yes]);
    let promote = sign(body, &[&c.founder]);
    assert_eq!(code(&repo, &promote, T0 + 10_000), None);
    // The approver's window ended by the host's clock. Offline the approval still counts.
    assert_eq!(code(&repo, &promote, T0 + 10_001), Some(Code::QuorumNotMet));
    repo.push(promote);
    // A promotion cannot cite a rejection.
    assert_ne!(no, yes);
    let mut other = Repo::new(policy(&c.keys(), json!({})), &[], &[&c.founder]);
    let stage = other.stage(&[("a", "2")], &c.author);
    let no = other.decide(&stage, "rejected", None, &c.founder);
    assert_eq!(
        other.try_promote(&stage, &[&no], &[&c.founder]).code,
        Code::BindingMismatch
    );
}

#[test]
fn lanes_never_fork() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let note = |topic: &str, series: &str, prev: Option<&str>| {
        let base = json!({"topic": topic, "series": series, "targetDigests": [], "payload": {}});
        merge(
            base,
            prev.map_or(json!({}), |p| json!({"prevRecordDigest": p})),
        )
    };
    let who = &[&c.watcher][..];
    let first = repo.add("record", note("note", "s", None), who);
    assert_eq!(
        repo.try_add("record", note("note", "s", None), who),
        Code::HeadMismatch
    );
    let second = repo.add("record", note("note", "s", Some(&first)), who);
    assert_eq!(
        repo.try_add("record", note("note", "s", Some(&first)), who),
        Code::HeadMismatch
    );
    assert_eq!(
        repo.try_add("record", note("note", "t", Some(&second)), who),
        Code::BindingMismatch
    );
    assert_eq!(
        repo.try_add("record", note("tag", "s", Some(&second)), who),
        Code::BindingMismatch
    );
    let root = repo.root();
    assert_eq!(
        repo.try_add("record", note("note", "s", Some(&root)), who),
        Code::BindingMismatch
    );
    repo.add("record", note("tag", "s", None), who);
    repo.add("record", note("note", "s", Some(&second)), who);
    let input = json!({"subject": {"digest": second}, "asOfMs": T0});
    let lane = repo.ask("explain", input)["details"]["lane"].clone();
    assert_eq!((&lane["length"], &lane["position"]), (&json!(3), &json!(2)));
}

#[test]
fn pins_are_privileged() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    let stages: Vec<String> = (0..33)
        .map(|i| repo.stage(&[("a", &i.to_string())], &c.author))
        .collect();
    let on = |targets: &[String]| json!({"topic": "note", "targetDigests": targets, "payload": {}});
    for key in [&c.author, &c.watcher] {
        assert_eq!(
            repo.try_add("record", on(&stages[..1]), &[key]),
            Code::InsufficientRole
        );
    }
    assert_eq!(
        repo.try_add("record", on(&stages), &[&c.founder]),
        Code::BindingMismatch
    );
    let vote = repo.decide(&stages[32], "rejected", None, &c.founder);
    let mut both = repo.clone();
    let record = both.add("record", on(std::slice::from_ref(&vote)), &[&c.founder]);
    assert!(both.state.is_durable(&stages[32]) && both.state.is_durable(&vote));
    let order = both.state.durable_order();
    assert_eq!(&order[1..], [stages[32].clone(), vote, record]);

    let pinned = repo.add("record", on(&stages[..32]), &[&c.founder]);
    let input = json!({"subject": {"digest": pinned}, "asOfMs": T0});
    assert_eq!(
        repo.ask("explain", input)["details"]["pinned"],
        json!(stages[..32])
    );
    // What is already durable is no pin, so 33 targets hold one pin, and then none.
    repo.add("record", on(&stages), &[&c.founder]);
    repo.add("record", on(&stages), &[&c.watcher]);

    let mut closed = c.repo(json!({"pinRoles": []}));
    let stage = closed.stage(&[("a", "2")], &c.author);
    assert_eq!(
        closed.try_add("record", on(&[stage]), &[&c.founder]),
        Code::InsufficientRole
    );
}

#[test]
fn attachments_are_checked_on_request() {
    let c = cast();
    let mut repo = c.repo(json!({}));
    repo.hold(["present"]);
    repo.record(
        "note",
        json!({"attachments": [blob("present")]}),
        &c.watcher,
    );
    let bundle = repo.export(None, &[]);
    let mut submit = |attachment: Value, verify: bool| {
        let members = json!({"topic": "note", "targetDigests": [], "payload": {}, "attachments": [attachment]});
        let candidate = sign(repo.body("record", members), &[&c.watcher]);
        let input = json!({"candidate": candidate, "nowMs": repo.clock, "verifyBlobs": verify});
        ask(&bundle, "accept", input)
    };
    assert_eq!(submit(blob("present"), true)["ok"], true);
    assert_eq!(submit(blob("absent"), false)["ok"], true);
    let missing = submit(blob("absent"), true);
    assert_eq!(missing["errorCode"], "BlobUnavailable");
    assert_eq!(missing["sha256"], blob("absent")["sha256"]);
    let resized = submit(merge(blob("present"), json!({"size": 1})), true);
    assert_eq!(resized, refusal("DigestMismatch"));
}

#[test]
fn a_policy_replaces_the_allowed_origins() {
    let c = cast();
    let device = Key::new("device", KeyType::WebauthnEs256, 21);
    let rules = |extra: Value| {
        let mut keys = c.keys();
        keys.push(device.entry(&["promoter", "steward"]));
        policy(&keys, extra)
    };
    let mut repo = Repo::new(rules(json!({})), &[], &[&c.founder]);
    let origins = |list: Value| json!({"policy": rules(json!({"allowedOrigins": list}))});
    for list in [
        json!(["https://elsewhere.net"]),
        json!([]),
        json!([ORIGIN, ORIGIN]),
    ] {
        let body = repo.body("policy", origins(list));
        let refused = repo.offer(&sign(body, &[&c.founder]), None).unwrap_err();
        assert_eq!(refused.code, Code::InvalidManifest);
    }
    // The change is itself signed from an origin that the policy before it allows.
    let moved = origins(json!(["https://app.example.com"]));
    let policy = repo.add("policy", moved, &[&device]);
    let note = json!({"topic": "note", "targetDigests": [], "payload": {}});
    assert_eq!(
        repo.try_add("record", note, &[&device]),
        Code::SignatureInvalid
    );
    let input = json!({"subject": {"digest": policy}, "asOfMs": T0});
    assert_eq!(
        repo.ask("explain", input)["details"]["allowedOrigins"],
        json!(["https://app.example.com"])
    );
}

#[test]
fn a_policy_is_compared_with_its_source() {
    let c = cast();
    let template = c.repo(json!({"pinRoles": ["steward"]}));
    let claim = json!({"repoId": template.id(), "artifactDigest": template.root()});
    let mut copy = c.repo(json!({"pinRoles": ["steward"], "policySource": claim}));
    let compare = |repo: &Repo, source: &Repo| {
        let input = json!({"sourceBundle": source.export(None, &[])});
        repo.ask("policy_source", input)
    };
    assert_eq!(
        compare(&copy, &template),
        json!({"ok": true, "matched": true, "differences": [],
               "sourcePolicyDigest": template.root()})
    );
    assert_eq!(compare(&template, &copy), refusal("NotFound"));
    assert_eq!(compare(&copy, &copy), refusal("BindingMismatch"));

    let changed = c.policy(json!({"deviceBoundOnly": false, "policySource": claim}));
    copy.set_policy(changed, &[&c.founder]);
    assert_eq!(
        compare(&copy, &template)["differences"],
        json!([
            {"pointer": "/deviceBoundOnly", "after": false},
            {"pointer": "/pinRoles", "before": ["steward"]},
        ])
    );
}

#[test]
fn other_repositories_are_named_and_never_resolved() {
    let c = cast();
    let elsewhere = format!("bedstone:{}", d('a'));
    let body = Repo::inception(c.policy(json!({})), &[], &[&c.founder]);
    let fork = json!({"repoId": elsewhere, "artifactDigest": d('b')});
    let forked = sign(merge(body, json!({"forkedFrom": fork})), &[&c.founder]);
    let mut repo = Repo {
        state: State::default(),
        clock: T0,
        blobs: Default::default(),
    };
    repo.push(forked);
    let named = json!([{"repoId": elsewhere, "digest": d('c')}]);
    let record = repo.record("note", json!({"externalTargets": named}), &c.founder);
    repo.record("note", json!({}), &c.founder);
    let details = |digest: &str| {
        let input = json!({"subject": {"digest": digest}, "asOfMs": T0});
        repo.ask("explain", input)["details"].clone()
    };
    assert_eq!(details(&repo.root())["forkedFrom"], fork);
    assert_eq!(details(&record)["externalTargets"], named);
    let find = |target: Value| {
        let found = repo.ask("timeline", json!({"externalTarget": target}));
        found["entries"].as_array().unwrap().len()
    };
    assert_eq!(find(json!({"repoId": elsewhere})), 1);
    assert_eq!(find(json!({"repoId": elsewhere, "digest": d('c')})), 1);
    assert_eq!(find(json!({"repoId": elsewhere, "digest": d('b')})), 0);
    assert_eq!(find(json!({"repoId": repo.id()})), 0);
}
