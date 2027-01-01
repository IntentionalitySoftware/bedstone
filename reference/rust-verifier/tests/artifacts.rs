//! Keys, signers, static rules, and the total check order, on signed artifacts.

mod common;

use bedstone_verifier::crypto::{KeyType, encode_b64u};
use bedstone_verifier::jcs::canonicalize;
use bedstone_verifier::manifest::signed_digest;
use bedstone_verifier::{Code, Manifest};
use common::*;
use serde_json::{Value, json};

const TYPES: [KeyType; 5] = KeyType::ALL;

fn parse(value: &Value) -> Result<Manifest, Code> {
    Manifest::parse(value.clone()).map_err(|e| e.code)
}

fn open_repo(founder: &Key) -> Repo {
    Repo::new(
        policy(&[founder.entry(&["promoter"])], json!({})),
        &[("a", "1")],
        &[founder],
    )
}

#[test]
fn every_profile_signs_every_way() {
    for key_type in TYPES {
        for hybrid in [false, true] {
            if hybrid && key_type == KeyType::MlDsa65 {
                continue;
            }
            let mut key = Key::new("founder", key_type, 9);
            if hybrid {
                key = key.hybrid(10);
            }
            let mut repo = open_repo(&key);
            repo.commit("main", &[("a", "2")], &key);
            let stage = repo.stage(&[("a", "3")], &key);
            repo.promote(&stage, &[], &[&key]);
            assert_eq!(repo.state.entries().len(), 4);
        }
    }
}

#[test]
fn hybrid_components_are_inseparable() {
    let key = Key::ed("founder", 1).hybrid(2);
    let mut repo = open_repo(&key);
    let body = repo.body(
        "record",
        json!({"topic": "note", "targetDigests": [], "payload": {}}),
    );
    let good = sign(body, &[&key]);
    let edit = |change: &dyn Fn(&mut Value)| {
        let mut bad = good.clone();
        change(&mut bad["signatures"][0]);
        repo.refuse(&bad)
    };
    let drop = |s: &mut Value| drop(s.as_object_mut().unwrap().remove("companion"));
    assert_eq!(edit(&drop), Code::BindingMismatch);
    let other = Key::ed("founder", 3).hybrid(4).sign(&signed_digest(&good));
    assert_eq!(
        edit(&|s| s["sig"] = other["sig"].clone()),
        Code::SignatureInvalid
    );
    assert_eq!(
        edit(&|s| s["companion"] = other["companion"].clone()),
        Code::SignatureInvalid
    );
    assert_eq!(
        edit(&|s| s["type"] = "ecdsa-p256".into()),
        Code::BindingMismatch
    );

    // A companion on a standalone key, and two policy keys behind one hybrid seat.
    let plain = Key::ed("founder", 1);
    let mut repo = open_repo(&plain);
    let code = repo.try_add(
        "record",
        json!({"topic": "note", "targetDigests": [], "payload": {}}),
        &[&key],
    );
    assert_eq!(code, Code::BindingMismatch);

    for bad in [
        merge(
            key.material(),
            json!({"companion": Key::ed("x", 5).material()}),
        ),
        merge(
            Key::new("x", KeyType::MlDsa65, 5).material(),
            json!({"companion": Key::new("x", KeyType::MlDsa65, 6).material()}),
        ),
    ] {
        let entry = merge(bad, json!({"id": "founder", "roles": ["promoter"]}));
        let value = Repo::inception(policy(&[entry], json!({})), &[], &[&key]);
        assert_eq!(parse(&value).unwrap_err(), Code::InvalidManifest);
    }
}

#[test]
fn signers_are_inside_the_digest() {
    let (a, b) = (Key::ed("a", 1), Key::ed("b", 2));
    let keys = [a.entry(&["promoter"]), b.entry(&["promoter"])];
    let mut repo = Repo::new(policy(&keys, json!({})), &[], &[&a]);
    let body = repo.body(
        "record",
        json!({"topic": "note", "targetDigests": [], "payload": {}}),
    );
    let both = sign(body.clone(), &[&a, &b]);
    let alone = sign(body, &[&b]);
    assert_ne!(signed_digest(&both), signed_digest(&alone));

    let signatures = both["signatures"].as_array().unwrap().clone();
    let with = |signers: &[&str], picked: &[usize]| {
        let signers: Vec<Value> = signers.iter().map(|id| json!({"keyId": id})).collect();
        let picked: Vec<Value> = picked.iter().map(|i| signatures[*i].clone()).collect();
        merge(
            both.clone(),
            json!({"signers": signers, "signatures": picked}),
        )
    };
    assert_eq!(repo.refuse(&with(&["b"], &[1])), Code::SignatureInvalid);
    assert_eq!(
        repo.refuse(&with(&["b", "a"], &[1, 0])),
        Code::SignatureInvalid
    );
    assert_eq!(repo.refuse(&with(&["a", "b"], &[0])), Code::InvalidManifest);
    assert_eq!(
        repo.refuse(&with(&["a", "a"], &[0, 0])),
        Code::InvalidManifest
    );
    assert_eq!(repo.refuse(&with(&[], &[])), Code::InvalidManifest);
    let mut identified = both.clone();
    identified["signatures"][0]["keyId"] = "a".into();
    assert_eq!(repo.refuse(&identified), Code::InvalidManifest);

    repo.push(both);
    repo.push(alone);
}

#[test]
fn a_resigned_copy_is_a_duplicate() {
    let key = Key::new("founder", KeyType::EcdsaP256, 1);
    let mut repo = open_repo(&key);
    let body = repo.body(
        "record",
        json!({"topic": "note", "targetDigests": [], "payload": {}}),
    );
    let value = sign(body, &[&key]);
    repo.push(value.clone());
    // The high-S twin of an ECDSA signature is as valid as the original.
    let encoded = value["signatures"][0]["sig"].as_str().unwrap();
    let bytes = bedstone_verifier::crypto::decode_b64u(encoded).unwrap();
    let signature = p256::ecdsa::Signature::from_slice(&bytes).unwrap();
    let (r, s) = signature.split_scalars();
    let twin = p256::ecdsa::Signature::from_scalars(*r, -*s).unwrap();
    let mut copy = value;
    copy["signatures"][0]["sig"] = encode_b64u(&twin.to_bytes()).into();
    assert_eq!(repo.refuse(&copy), Code::DuplicateArtifact);
    let fresh = open_repo(&key);
    fresh.offer(&copy, None).unwrap();
}

#[test]
fn checks_run_in_their_total_order() {
    let (a, b) = (Key::ed("a", 1), Key::ed("b", 2));
    let stranger = Key::ed("stranger", 3);
    let keys = [a.entry(&["promoter"]), b.entry(&["observer"])];
    let mut repo = Repo::new(policy(&keys, json!({})), &[], &[&a]);
    let missing = "f".repeat(64);
    let note = json!({"topic": "note", "targetDigests": [missing], "payload": {}});
    let body = repo.body("record", note);

    // Cheap checks on every signer precede any cryptography.
    let mut value = sign(body.clone(), &[&a, &stranger]);
    value["signatures"][0] = b.sign(&signed_digest(&value));
    assert_eq!(repo.refuse(&value), Code::InsufficientRole);
    // Signatures precede references, and references precede roles.
    let mut value = sign(body.clone(), &[&a]);
    value["signatures"][0] = b.sign(&signed_digest(&value));
    assert_eq!(repo.refuse(&value), Code::SignatureInvalid);
    let error = repo.offer(&sign(body.clone(), &[&a]), None).unwrap_err();
    assert_eq!(error.code, Code::ReferenceUnresolved);
    assert_eq!(error.detail["digest"], missing.as_str());
    // Placement precedes signers, and the schema precedes everything.
    let stale = merge(body.clone(), json!({"policyRef": missing}));
    assert_eq!(
        repo.refuse(&sign(stale.clone(), &[&stranger])),
        Code::PolicyRefStale
    );
    let elsewhere = merge(stale, json!({"repoId": format!("bedstone:{missing}")}));
    assert_eq!(
        repo.refuse(&sign(elsewhere.clone(), &[&stranger])),
        Code::BindingMismatch
    );
    let malformed = merge(elsewhere, json!({"extra": 1}));
    assert_eq!(
        repo.refuse(&sign(malformed, &[&stranger])),
        Code::InvalidManifest
    );
    // Embedded digests come after the schema and before placement.
    let mut wrong = repo.stage_body(&[("a", "1")], json!({"treeDigest": missing}));
    wrong["policyRef"] = missing.as_str().into();
    assert_eq!(
        repo.refuse(&sign(wrong, &[&stranger])),
        Code::DigestMismatch
    );
    // A signature over the bare digest lacks the domain separator.
    let value = sign(merge(body, json!({"targetDigests": []})), &[&a]);
    let bare = ed25519_dalek::Signer::sign(
        &ed25519_dalek::SigningKey::from_bytes(&[1; 32]),
        signed_digest(&value).as_bytes(),
    );
    let mut bad = value;
    bad["signatures"][0]["sig"] = encode_b64u(&bare.to_bytes()).into();
    assert_eq!(repo.refuse(&bad), Code::SignatureInvalid);
}

#[test]
fn text_must_be_canonical() {
    let key = Key::ed("founder", 1);
    let value = Repo::inception(policy(&[key.entry(&["promoter"])], json!({})), &[], &[&key]);
    let text = canonicalize(&value);
    assert_eq!(
        Manifest::decode(&text).unwrap().digest,
        signed_digest(&value)
    );
    let code = |text: &str| Manifest::decode(text).unwrap_err().code;
    assert_eq!(code(&text.replacen(':', ": ", 1)), Code::DigestMismatch);
    assert_eq!(
        code(&text.replacen("\"k\":1", "\"k\":1,\"k\":1", 1)),
        Code::InvalidManifest
    );
    assert_eq!(
        code(&text.replacen("\"k\":1", "\"k\":1,\"\\u006b\":1", 1)),
        Code::InvalidManifest
    );
    assert_eq!(
        code(&text.replacen("\"k\":1", "\"k\":1e999", 1)),
        Code::InvalidManifest
    );
    assert_eq!(
        code(&text.replacen("founder", "\\ud800", 1)),
        Code::InvalidManifest
    );
    assert_eq!(code(&text[..text.len() - 1]), Code::InvalidManifest);
}

#[test]
fn static_rules_of_each_kind() {
    let key = Key::ed("k", 1);
    let other = Key::ed("other", 2);
    let mut repo = open_repo(&key);
    let d = |c: char| c.to_string().repeat(64);
    let root = repo.root();
    let stage = repo.stage_body(&[("a", "2")], json!({}));
    let commit = repo.body(
        "commit",
        merge(
            tree_body(&[("a", "2")]),
            json!({"ref": "x", "parents": [root], "message": ""}),
        ),
    );
    let log = merge(
        log_body(&["e"]),
        json!({
            "targetRef": "l", "baseCommit": root, "summary": "",
        }),
    );
    let log = repo.body("stage", log);
    let approval = repo.body(
        "approval",
        json!({"targetDigest": root, "decision": "approved"}),
    );
    let promote = repo.body(
        "promote",
        json!({
            "ref": "main", "refMode": "tree", "parents": [root], "sourceStages": [d('a')],
            "treeDigest": d('b'),
        }),
    );
    let record = repo.body(
        "record",
        json!({"topic": "t", "targetDigests": [], "payload": {"n": null}}),
    );
    let delegation = repo.delegation_body(&key, &other, json!({}));
    let revocation = repo.body("revocation", json!({"keyIds": ["k"]}));
    let policy_artifact = repo.body(
        "policy",
        json!({
            "policy": policy(&[key.entry(&["promoter"])], json!({})),
        }),
    );
    for good in [
        &stage,
        &commit,
        &log,
        &approval,
        &promote,
        &record,
        &delegation,
        &revocation,
        &policy_artifact,
    ] {
        parse(&sign(good.clone(), &[&key])).unwrap();
    }
    let many = |n: usize| (0..n).map(|i| format!("{i:064x}")).collect::<Vec<_>>();
    let cases = [
        (&stage, json!({"version": "0.2"})),
        (&stage, json!({"kind": "note"})),
        (&stage, json!({"target_ref": "main"})),
        (&stage, json!({"ttlMs": null, "signedAt": null})),
        (&stage, json!({"signedAt": 1.5})),
        (&stage, json!({"signedAt": -1})),
        (&stage, json!({"targetRef": "policy"})),
        (&stage, json!({"ttlMs": 0})),
        (&stage, json!({"sourceStages": []})),
        (&stage, json!({"sourceStages": [d('a'), d('a')]})),
        (&stage, json!({"sourceStages": many(65)})),
        (&stage, json!({"summary": "x".repeat(16_385)})),
        (&stage, tree_body(&[("a", "1"), ("a/b", "2")])),
        (&stage, tree_body(&[("a/../b", "1")])),
        (&log, json!({"sourceStages": [d('a')]})),
        (&log, log_body(&[])),
        (&log, tree_body(&[])),
        (&commit, json!({"parents": []})),
        (&commit, json!({"parents": many(9)})),
        (&commit, json!({"refMode": "log"})),
        (&commit, json!({"logLength": 1})),
        (&approval, json!({"decision": "maybe"})),
        (&approval, json!({"scope": "Upper"})),
        (&promote, json!({"sourceStages": many(2)})),
        (&promote, json!({"parents": many(2)})),
        (&promote, json!({"tree": {}})),
        (&promote, json!({"approvalDigests": []})),
        (&record, json!({"payload": []})),
        (&record, json!({"payload": {"s": "x".repeat(65_536)}})),
        (&record, json!({"prevRecordDigest": d('a')})),
        (&record, json!({"attachments": []})),
        (&record, json!({"attachments": [blob("x"), blob("x")]})),
        (&record, json!({"targetDigests": many(257)})),
        (&delegation, json!({"allowedKinds": ["approval"]})),
        (&delegation, json!({"expiresAt": T0})),
        (&delegation, json!({"issuerKeyId": "other"})),
        (&delegation, json!({"allowedPathPrefixes": ["a/"]})),
        (
            &delegation,
            json!({"delegateKey": Key::new("w", KeyType::WebauthnEs256, 3).material()}),
        ),
        (&delegation, json!({"delegateKey": other.entry(&[])})),
        (&revocation, json!({"keyIds": []})),
        (&revocation, json!({"keyIds": null})),
        (&revocation, json!({"delegations": []})),
        (&policy_artifact, json!({"parents": [root]})),
    ];
    for (base, change) in cases {
        let value = sign(merge(base.clone(), change.clone()), &[&key]);
        assert_eq!(parse(&value).err(), Some(Code::InvalidManifest), "{change}");
    }
    let depth = |n: usize| (0..n).fold(json!(1), |inner, _| json!({"a": inner}));
    parse(&sign(
        merge(record.clone(), json!({"payload": depth(32)})),
        &[&key],
    ))
    .unwrap();
    let deep = sign(
        merge(record.clone(), json!({"payload": depth(33)})),
        &[&key],
    );
    assert_eq!(parse(&deep).err(), Some(Code::InvalidManifest));
    for kind in [&approval, &delegation] {
        let value = sign(kind.clone(), &[&key, &other]);
        assert_eq!(parse(&value).err(), Some(Code::InvalidManifest));
    }
    for kind in [
        &approval,
        &promote,
        &commit,
        &delegation,
        &revocation,
        &policy_artifact,
    ] {
        let value = sign_delegated(kind.clone(), &key, &d('a'));
        assert_eq!(parse(&value).err(), Some(Code::InvalidManifest));
    }
    let wrong = sign(merge(log, json!({"entriesDigest": d('a')})), &[&key]);
    assert_eq!(parse(&wrong).err(), Some(Code::DigestMismatch));
}

#[test]
fn static_policy_validity() {
    let key = Key::ed("k", 1);
    let passkey = Key::new("w", KeyType::WebauthnEs256, 2);
    let code = |keys: &[Value], extra: Value| {
        let value = Repo::inception(policy(keys, extra), &[], &[&key]);
        parse(&value).err()
    };
    let k = || key.entry(&["promoter"]);
    let scoped = || merge(k(), json!({"approvalScopes": ["security"]}));
    let gate = |extra: Value| json!([merge(json!({"scope": "security", "k": 1}), extra)]);
    let gates = |extra: Value| json!({"approvalGates": gate(extra)});
    assert_eq!(code(&[scoped()], gates(json!({}))), None);
    assert_eq!(
        code(
            &[k()],
            json!({
                "kindRoles": {"stage": [], "approval": ["observer"], "record": [], "delegation": []},
                "refModes": {"events": "log", "main": "tree"},
                "allowedKeyTypes": ["ed25519", "ml-dsa-65"],
                "allowedKeyTypesByKind": {"stage": ["ml-dsa-65"], "checkpoint": ["ed25519"]},
                "checkpointPolicy": {"keyIds": ["k"]}, "pinRoles": [],
                "emergencyRevocation": {"k": 1, "roles": ["promoter"]},
            })
        ),
        None
    );
    let bad = Some(Code::InvalidManifest);
    for extra in [
        json!({"promotionQuorum": {"k": 2}}),
        json!({"promotionQuorum": {"k": 65}}),
        json!({"promotionQuorum": {"k": 1, "roles": []}}),
        json!({"promotionQuorum": {"k": 1, "roles": ["promoter", "promoter"]}}),
        json!({"policyQuorum": {"k": 1, "roles": ["steward"]}}),
        json!({"kindRoles": {"inception": []}}),
        json!({"kindRoles": {"policy": []}}),
        json!({"kindRoles": {"promote": []}}),
        json!({"kindRoles": {"commit": []}}),
        json!({"kindRoles": {"revocation": []}}),
        json!({"kindRoles": {"note": []}}),
        json!({"allowedKeyTypes": ["ml-dsa-65"]}),
        json!({"allowedKeyTypes": []}),
        json!({"allowedKeyTypesByKind": {"policy": ["ml-dsa-65"]}}),
        json!({"allowedKeyTypesByKind": {"revocation": ["ml-dsa-65"]}}),
        json!({"allowedKeyTypesByKind": {"stage": []}}),
        json!({"allowedKeyTypesByKind": {"note": ["ed25519"]}}),
        json!({"allowedKeyTypes": ["ed25519"], "allowedKeyTypesByKind": {"stage": ["ml-dsa-65"]}}),
        json!({"checkpointPolicy": {"keyIds": ["k"], "k": 2}}),
        json!({"checkpointPolicy": {"keyIds": ["k"], "k": 65}}),
        json!({"checkpointPolicy": {"keyIds": ["ghost"]}}),
        json!({"emergencyRevocation": {"k": 2, "roles": ["promoter"]}}),
        json!({"refModes": {"main": "log"}}),
        json!({"refModes": {"policy": "log"}}),
        json!({"pathRules": vec![json!({"prefix": "a", "allowedRoles": []}); 257]}),
        json!({"pathRules": [{"prefix": "a/", "allowedRoles": []}]}),
        gates(json!({})),
    ] {
        assert_eq!(code(&[k()], extra.clone()), bad, "{extra}");
    }
    assert_eq!(
        code(&[scoped()], gates(json!({"requireWebAuthn": true}))),
        bad
    );
    assert_eq!(
        code(&[scoped()], gates(json!({"deviceBoundOnly": true}))),
        bad
    );
    let person = merge(
        passkey.entry(&["approver"]),
        json!({"approvalScopes": ["security"]}),
    );
    assert_eq!(
        code(&[k(), person], gates(json!({"deviceBoundOnly": true}))),
        None
    );
    let twice = |a: Value, b: Value| {
        let list = [gate(a)[0].clone(), gate(b)[0].clone()];
        code(
            &[scoped()],
            json!({"approvalGates": list, "protectedRefs": ["prod"]}),
        )
    };
    assert_eq!(twice(json!({}), json!({})), bad);
    assert_eq!(twice(json!({}), json!({"refs": ["prod"]})), bad);
    assert_eq!(
        twice(json!({"refs": ["a", "b"]}), json!({"refs": ["b"]})),
        bad
    );
    assert_eq!(twice(json!({}), json!({"refs": ["dev"]})), None);
    // One material under two IDs, and a key that is outside its window when the policy is signed.
    assert_eq!(code(&[k(), Key::ed("k2", 1).entry(&[])], json!({})), bad);
    assert_eq!(
        code(&[merge(k(), json!({"notAfter": T0 - 1}))], json!({})),
        bad
    );
}

#[test]
fn webauthn_assertions() {
    let signing = p256::ecdsa::SigningKey::from_slice(&[9; 32]).unwrap();
    let key = Key::new("w", KeyType::WebauthnEs256, 9);
    let digest = "ab".repeat(32);
    let challenge = encode_b64u(&[0xab; 32]);
    let client = |extra: Value| {
        let base = json!({"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN});
        merge(base, extra).to_string()
    };
    let ask = |entry: Value, extra: Value| {
        let input = json!({
            "keyType": "webauthn-es256", "publicKey": key.material()["publicKey"],
            "signature": entry["sig"], "authenticatorData": entry["authenticatorData"],
            "clientDataJson": entry["clientDataJson"], "digest": digest, "rpId": RP_ID,
            "allowedOrigins": [ORIGIN],
        });
        let out = ask("", "crypto", merge(input, extra));
        out["errorCode"].as_str().unwrap_or("valid").to_owned()
    };
    let with = |text: &str| ask(assertion(&signing, UP_UV, text.as_bytes()), json!({}));
    for good in [
        client(json!({})),
        client(json!({"crossOrigin": false, "extra": {"a": null, "A_b": [1]}})),
        format!("\u{feff}{}", client(json!({}))),
    ] {
        assert_eq!(with(&good), "valid", "{good}");
    }
    for bad in [
        client(json!({"type": "webauthn.create"})),
        client(json!({"challenge": "AAAA"})),
        client(json!({"origin": "https://evil.com"})),
        client(json!({"crossOrigin": true})),
    ] {
        assert_eq!(with(&bad), "SignatureInvalid", "{bad}");
    }
    let base = client(json!({}));
    let insert = |member: &str| base.replacen('{', &format!("{{{member},"), 1);
    let nested = |n: usize| format!("\"x\":{}1{}", "[".repeat(n), "]".repeat(n));
    assert_eq!(with(&insert(&nested(31))), "valid");
    for bad in [
        insert("\"challenge\":\"x\""),
        insert("\"x\":{\"a\":1,\"a\":2}"),
        insert("\"x\":1e999"),
        insert("\"x\":\"\\ud800\""),
        insert(&nested(32)),
        insert(&format!("\"x\":\"{}\"", "a".repeat(4096))),
        "[]".to_owned(),
        client(json!({"type": 1})),
        client(json!({"origin": null})),
        client(json!({"crossOrigin": "no"})),
    ] {
        assert_eq!(with(&bad), "InvalidManifest", "{bad}");
    }
    let flags = |flags: u8, extra: Value| ask(assertion(&signing, flags, base.as_bytes()), extra);
    assert_eq!(flags(0x01, json!({})), "UserVerificationRequired");
    assert_eq!(flags(0x04, json!({})), "UserVerificationRequired");
    assert_eq!(flags(UP_UV | 0x10, json!({})), "InvalidManifest");
    assert_eq!(flags(UP_UV | BACKUP_ELIGIBLE, json!({})), "valid");
    let bound = json!({"deviceBoundOnly": true});
    assert_eq!(
        flags(UP_UV | BACKUP_ELIGIBLE, bound.clone()),
        "DeviceBoundKeyRequired"
    );
    assert_eq!(flags(UP_UV, bound), "valid");
    let entry = || assertion(&signing, UP_UV, base.as_bytes());
    assert_eq!(
        ask(entry(), json!({"rpId": "www.example.com"})),
        "SignatureInvalid"
    );
    assert_eq!(
        ask(entry(), json!({"digest": "cd".repeat(32)})),
        "SignatureInvalid"
    );
    assert_eq!(
        ask(entry(), json!({"signature": encode_b64u(&[1; 64])})),
        "InvalidManifest"
    );
    assert_eq!(
        ask(entry(), json!({"authenticatorData": encode_b64u(&[1; 36])})),
        "InvalidManifest"
    );
    let other = assertion(&signing, UP_UV | BACKUP_ELIGIBLE, base.as_bytes());
    assert_eq!(
        ask(entry(), json!({"signature": other["sig"]})),
        "SignatureInvalid"
    );
}
