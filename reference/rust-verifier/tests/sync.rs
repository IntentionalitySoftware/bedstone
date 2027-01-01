//! Durable order, fingerprints, checkpoints, bundles, and delta sync.

mod common;

use bedstone_verifier::bundle::{Bundle, ExportOptions, Replica, apply_delta, collect, export};
use bedstone_verifier::jcs::{canonicalize, sha256_hex};
use bedstone_verifier::manifest::signed_digest;
use bedstone_verifier::verify::{Options, verify_repository};
use bedstone_verifier::{Code, State};
use common::*;
use serde_json::{Value, json};

struct Cast {
    founder: Key,
    author: Key,
    notary: Key,
}

fn cast() -> Cast {
    Cast {
        founder: Key::ed("founder", 1),
        author: Key::ed("author", 2),
        notary: Key::ed("notary", 3).hybrid(4),
    }
}

impl Cast {
    fn repo(&self) -> Repo {
        let keys = [
            self.founder.entry(&["promoter", "steward"]),
            self.author.entry(&["contributor"]),
            self.notary.entry(&[]),
        ];
        let rules = json!({"checkpointPolicy": {"keyIds": ["notary", "founder"]}});
        Repo::new(policy(&keys, rules), &[("a", "1")], &[&self.founder])
    }
}

fn run(kind: &str, repo_id: &str, digests: &[String]) -> String {
    let seed = canonicalize(&json!({"type": kind, "version": "0.3", "repoId": repo_id}));
    let mut run = format!("sha256:{}", sha256_hex(seed.as_bytes()));
    for digest in digests {
        let link = format!("[\"{run}\",\"{digest}\"]");
        assert_eq!(link.len(), 142);
        run = format!("sha256:{}", sha256_hex(link.as_bytes()));
    }
    run
}

fn head_of(state: &State) -> String {
    state.fingerprint().state_fingerprint
}

/// Edits the records of a bundle and repairs the counts of its end record.
fn rewrite(bundle: &str, edit: impl FnOnce(&mut Vec<Value>)) -> String {
    let mut records: Vec<Value> = bundle
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    edit(&mut records);
    let count = |kind: &str| records.iter().filter(|r| r["type"] == kind).count();
    let counts = [count("artifact"), count("blob"), count("checkpoint")];
    if let Some(end) = records.last_mut().filter(|r| r["type"] == "end") {
        for (name, n) in ["artifactCount", "blobCount", "checkpointCount"]
            .iter()
            .zip(counts)
        {
            end[*name] = n.into();
        }
    }
    records.iter().map(|r| canonicalize(r) + "\n").collect()
}

#[test]
fn the_fingerprint_is_the_formula_of_the_specification() {
    let c = cast();
    let mut repo = c.repo();
    let stage = repo.stage(&[("a", "2")], &c.author);
    let vote = repo.decide(&stage, "approved", None, &c.founder);
    let open = repo.stage(&[("a", "3")], &c.author);
    let record = repo.record("note", json!({}), &c.author);
    let delegation = repo.delegate(&c.founder, &Key::ed("bot", 9), json!({}));
    let rules = merge(
        repo.state.entries()[0].manifest.raw["policy"].clone(),
        json!({
            "refModes": {"events": "log"},
        }),
    );
    let policy = repo.set_policy(rules, &[&c.founder]);
    let promote = repo.promote(&stage, &[&vote], &[&c.founder]);
    let late = repo.decide(&stage, "rejected", None, &c.founder);
    let (id, root) = (repo.id(), repo.root());
    let durable = [
        root,
        record.clone(),
        delegation.clone(),
        policy.clone(),
        stage,
        vote,
        promote.clone(),
        late,
    ];
    let refs = canonicalize(&json!({
        "type": "bedstone.refs", "version": "0.3", "repoId": id, "refs": [
            {"ref": "events", "mode": "log"}, {"ref": "main", "mode": "tree", "head": promote},
        ],
    }));
    let parts = json!({
        "durableCount": 8,
        "durableOrderDigest": run("bedstone.durable-order", &id, &durable),
        "governanceDigest": run("bedstone.governance", &id, &[delegation, policy]),
        "recordsDigest": run("bedstone.records", &id, &[record]),
        "refsDigest": format!("sha256:{}", sha256_hex(refs.as_bytes())),
        "version": "0.3", "repoId": id,
    });
    let whole = canonicalize(&merge(parts.clone(), json!({"type": "bedstone.state"})));
    let whole = format!("sha256:{}", sha256_hex(whole.as_bytes()));
    let fingerprint = merge(parts, json!({"stateFingerprint": whole}));
    assert_eq!(
        repo.ask("durable", json!({})),
        json!({
            "ok": true, "durableCount": 8, "durableOrder": durable, "fingerprint": fingerprint,
        })
    );
    assert!(!repo.state.is_durable(&open));
    assert_eq!(
        repo.ask("fingerprint", json!({})),
        merge(fingerprint, json!({"ok": true}))
    );
}

#[test]
fn past_positions_ignore_what_became_durable_later() {
    let c = cast();
    let mut repo = c.repo();
    let stage = repo.stage(&[("a", "2")], &c.author);
    let note = repo.record("note", json!({}), &c.author);
    let before = head_of(&repo.state);
    let promote = repo.promote(&stage, &[], &[&c.founder]);
    let at = |seq: u64| repo.ask("durable", json!({"atSeq": seq}));
    let root = repo.root();
    assert_eq!(at(3)["durableOrder"], json!([root, note]));
    assert_eq!(at(3)["fingerprint"]["stateFingerprint"], before.as_str());
    assert_eq!(at(4)["durableOrder"], json!([root, note, stage, promote]));
    assert_eq!(at(1)["durableCount"], at(2)["durableCount"]);
}

/// A log with every kind, with stages that nothing ever landed.
fn busy(c: &Cast) -> (Repo, Vec<String>) {
    let mut repo = c.repo();
    let doomed = repo.stage(&[("a", "9")], &c.author);
    repo.decide(&doomed, "rejected", None, &c.founder);
    let body = repo.stage_body(&[("a", "8")], json!({"sourceStages": [doomed]}));
    let heir = repo.push(sign(body, &[&c.author]));
    let stage = repo.stage(&[("a", "2")], &c.author);
    let vote = repo.decide(&stage, "approved", None, &c.founder);
    repo.delegate(&c.founder, &Key::ed("bot", 9), json!({}));
    repo.promote(&stage, &[&vote], &[&c.founder]);
    repo.record("note", json!({"targetDigests": [stage]}), &c.author);
    repo.add("revocation", json!({"keyIds": ["author"]}), &[&c.founder]);
    repo.commit("main", &[("a", "4")], &c.founder);
    (repo, vec![doomed, heir])
}

#[test]
fn collection_changes_nothing_durable() {
    let c = cast();
    let (repo, doomed) = busy(&c);
    let state = &repo.state;
    let log = collect(state, &doomed[..1]).unwrap();
    // The stage, its rejection, and the stage built from it.
    assert_eq!(log.len(), state.entries().len() - 3);
    let kept = verify_repository(&log, Options::default()).unwrap();
    for seq in 1..=state.last_seq() {
        let (a, b) = (state.at_seq(seq), kept.at_seq(seq));
        assert_eq!(a.fingerprint(), b.fingerprint(), "at {seq}");
        assert_eq!(a.durable_order(), b.durable_order(), "at {seq}");
    }
    let small = Repo {
        state: kept,
        clock: repo.clock,
        blobs: repo.blobs.clone(),
    };
    for entry in small
        .state
        .entries()
        .iter()
        .filter(|e| small.state.is_durable(e.digest()))
    {
        let input = json!({"subject": {"digest": entry.digest()}, "asOfMs": repo.clock});
        assert_eq!(
            small.ask("explain", input.clone()),
            repo.ask("explain", input)
        );
    }
    let collected = repo.ask("durable", json!({"collect": [doomed[0]]}));
    assert_eq!(collected, repo.ask("durable", json!({})));
    let promoted = state.entries()[4].digest().to_owned();
    assert_eq!(
        collect(state, &[promoted]).unwrap_err().code,
        Code::InvalidManifest
    );

    // Nothing can refer to a stage that is gone.
    let mut small = small;
    let code = small.try_add(
        "approval",
        json!({"targetDigest": doomed[0], "decision": "approved"}),
        &[&c.founder],
    );
    assert_eq!(code, Code::ReferenceUnresolved);
}

#[test]
fn full_bundles_round_trip() {
    let c = cast();
    let (repo, _) = busy(&c);
    let bundle = repo.export(None, &[]);
    let out = ask(
        &bundle,
        "verify",
        json!({"expectedId": repo.id(), "verifyBlobs": true}),
    );
    let head = repo.head("main");
    assert_eq!(
        out,
        json!({
            "ok": true, "repoId": repo.id(), "logId": LOG_ID, "toSeq": 11, "artifactCount": 11,
            "blobCount": 5, "activePolicyDigest": repo.root(), "attestedThroughSeq": 0,
            "refs": [{"ref": "main", "mode": "tree", "head": head}],
            "fingerprint": repo.state.fingerprint().to_json(),
        })
    );
    let expected = json!({"expectedHeadFingerprint": head_of(&repo.state)});
    assert_eq!(ask(&bundle, "verify", expected)["attestedThroughSeq"], 11);
    let other = json!({"expectedHeadFingerprint": format!("sha256:{}", "0".repeat(64))});
    assert_eq!(ask(&bundle, "verify", other), refusal("DigestMismatch"));
    let stranger = json!({"expectedId": format!("bedstone:{}", "0".repeat(64))});
    assert_eq!(ask(&bundle, "verify", stranger), refusal("DigestMismatch"));
    assert_eq!(
        ask(&bundle, "verify", json!({"requireCheckpoint": true})),
        refusal("CheckpointRequired")
    );
}

#[test]
fn every_prefix_of_a_bundle_is_truncated() {
    let bundle = cast().repo().export(None, &[]);
    for end in 0..bundle.len() {
        let cut = Bundle::decode(&bundle.as_bytes()[..end]).unwrap_err();
        assert_eq!(cut.code, Code::BundleTruncated, "{end}");
    }
    Bundle::decode(bundle.as_bytes()).unwrap();
}

#[test]
fn malformed_bundles() {
    let c = cast();
    let (repo, _) = busy(&c);
    let bundle = repo.export(None, &[]);
    let code = |text: &str| Bundle::decode(text.as_bytes()).unwrap_err().code;
    let edited = |edit: &dyn Fn(&mut Vec<Value>)| code(&rewrite(&bundle, |records| edit(records)));
    assert_eq!(edited(&|r| r.swap(2, 3)), Code::InvalidManifest);
    assert_eq!(edited(&|r| r.swap(12, 13)), Code::InvalidManifest);
    assert_eq!(edited(&|r| r.swap(11, 12)), Code::InvalidManifest);
    assert_eq!(
        edited(&|r| r[0]["fromSeq"] = 1.into()),
        Code::InvalidManifest
    );
    assert_eq!(
        edited(&|r| r[0]["mode"] = "delta".into()),
        Code::InvalidManifest
    );
    assert_eq!(
        edited(&|r| r[0]["toSeq"] = 10.into()),
        Code::InvalidManifest
    );
    assert_eq!(edited(&|r| r[0]["extra"] = 1.into()), Code::InvalidManifest);
    assert_eq!(
        edited(&|r| r[0]["version"] = "0.2".into()),
        Code::InvalidManifest
    );
    assert_eq!(
        edited(&|r| r[2]["digest"] = "0".repeat(64).into()),
        Code::DigestMismatch
    );
    assert_eq!(
        edited(&|r| r[2]["manifest"]["summary"] = "x".into()),
        Code::DigestMismatch
    );
    assert_eq!(
        edited(&|r| r[12]["bytes"] = "AAAA".into()),
        Code::DigestMismatch
    );
    assert_eq!(
        edited(&|r| r[0]["blobs"] = "none".into()),
        Code::InvalidManifest
    );
    assert_eq!(edited(&|r| drop(r.remove(12))), Code::BlobUnavailable);
    assert_eq!(edited(&|r| drop(r.pop())), Code::BundleTruncated);
    assert_eq!(
        edited(&|r| r.last_mut().unwrap()["toSeq"] = 1.into()),
        Code::BundleTruncated
    );
    assert_eq!(
        code(&bundle.replacen('\n', "\n\n", 1)),
        Code::DigestMismatch
    );
    assert_eq!(code(&bundle.replacen("\n", " \n", 1)), Code::DigestMismatch);
    assert_eq!(
        code(&bundle.replacen("\n", "\r\n", 1)),
        Code::DigestMismatch
    );
    assert_eq!(code(&format!("{bundle}{{}}\n")), Code::InvalidManifest);
    let mut bytes = bundle.clone().into_bytes();
    bytes[3] = 0xff;
    assert_eq!(
        Bundle::decode(&bytes).unwrap_err().code,
        Code::InvalidManifest
    );
    let uncounted = bundle.replace("\"blobCount\":5", "\"blobCount\":4");
    assert_eq!(code(&uncounted), Code::BundleTruncated);
    // Signatures and the log itself are checked once the bundle has decoded.
    let forged = rewrite(&bundle, |r| {
        r[0]["headStateFingerprint"] = run("x", "y", &[]).into()
    });
    assert_eq!(ask(&forged, "verify", json!({})), refusal("DigestMismatch"));
}

#[test]
fn checkpoints_chain_to_a_pin() {
    let c = cast();
    let mut repo = c.repo();
    let mut issued = Vec::new();
    for i in 0..4 {
        repo.commit("main", &[("a", &format!("v{i}"))], &c.founder);
        let next = repo.checkpoint(issued.last().map(|(_, c)| c), &[&c.notary]);
        issued.push((repo.state.last_seq(), next));
    }
    let check = |offered: &[(u64, Value)], input: Value| {
        ask(&repo.export(None, offered), "checkpoint", input)
    };
    let first = check(&issued[..1], json!({}));
    assert_eq!(first["ok"], true, "{first}");
    assert_eq!(first["verifiedSigners"], json!(["notary"]));
    let pin = first["nextPin"].clone();
    assert_eq!(
        pin["checkpointDigest"],
        signed_digest(&issued[0].1).as_str()
    );
    assert_eq!(pin["durableCount"], 2);
    let with = |extra: Value| merge(json!({"pinnedCheckpoint": pin}), extra);

    assert_eq!(check(&issued[..1], with(json!({})))["ok"], true);
    assert_eq!(
        check(&issued[1..2], with(json!({})))["checkpointVersion"],
        2
    );
    assert_eq!(
        check(&issued[3..], with(json!({}))),
        refusal("CheckpointRequired")
    );
    // The records of a bundle link its last checkpoint to a pin. Alone, a checkpoint has only what
    // it is given.
    let whole = ask(&repo.export(None, &issued[1..]), "verify", with(json!({})));
    assert_eq!(whole["checkpoint"]["checkpointVersion"], 4);
    assert_eq!(
        check(&issued[1..], with(json!({}))),
        refusal("CheckpointRequired")
    );
    let given = json!({"intermediates": [issued[1].1, issued[2].1]});
    assert_eq!(check(&issued[3..], with(given))["checkpointVersion"], 4);
    let broken = merge(issued[1].1.clone(), json!({"signedAt": T0}));
    let broken = json!({"intermediates": [broken, issued[2].1]});
    assert_eq!(
        check(&issued[3..], with(broken)),
        refusal("BindingMismatch")
    );

    let later = check(&issued[1..2], json!({}))["nextPin"].clone();
    let behind = json!({"pinnedCheckpoint": later});
    assert_eq!(check(&issued[..1], behind), refusal("HeadMismatch"));
    // Another checkpoint with a pinned version is equivocation.
    let again = repo.checkpoint(None, &[&c.founder]);
    let last = repo.state.last_seq();
    assert_eq!(
        check(&[(last, again.clone())], with(json!({}))),
        refusal("BindingMismatch")
    );
    assert_eq!(check(&[(last, again.clone())], json!({}))["ok"], true);
    let orphan = merge(
        pin.clone(),
        json!({"durableOrderDigest": run("x", "y", &[])}),
    );
    let orphan = json!({"pinnedCheckpoint": orphan});
    assert_eq!(check(&issued[1..2], orphan), refusal("DigestMismatch"));

    // It describes one position, and says so with its fingerprint and refs.
    assert_eq!(
        check(&issued[..1], json!({"atSeq": last})),
        refusal("BindingMismatch")
    );
    let resigned = |change: Value, signers: &[&Key]| {
        let value = sign(merge(again.clone(), change), signers);
        check(&[(last, value)], json!({}))
    };
    let skewed = merge(again["fingerprint"].clone(), json!({"durableCount": 4}));
    assert_eq!(
        resigned(json!({"fingerprint": skewed}), &[&c.notary]),
        refusal("DigestMismatch")
    );
    assert_eq!(
        resigned(json!({"refs": {}}), &[&c.notary]),
        refusal("BindingMismatch")
    );
    assert_eq!(
        resigned(json!({"policyRef": "0".repeat(64)}), &[&c.notary]),
        refusal("BindingMismatch")
    );
    assert_eq!(
        resigned(json!({"signedAt": T0 - 1}), &[&c.notary]),
        refusal("BindingMismatch")
    );
    assert_eq!(
        resigned(json!({}), &[&c.author]),
        refusal("InsufficientRole")
    );
    assert_eq!(
        resigned(json!({}), &[&Key::ed("ghost", 8)]),
        refusal("InsufficientRole")
    );
    assert_eq!(
        resigned(json!({}), &[&Key::ed("founder", 8)]),
        refusal("SignatureInvalid")
    );
    assert_eq!(
        resigned(json!({"checkpointVersion": 2}), &[&c.notary]),
        refusal("InvalidManifest")
    );
}

fn replica(repo: &Repo, seq: u64) -> Replica {
    Replica {
        state: repo.state.at_seq(seq),
        log_id: LOG_ID.into(),
        seq,
        pin: None,
    }
}

fn apply(replica: &Replica, delta: &str) -> Result<(Replica, Value), Code> {
    let bundle = Bundle::decode(delta.as_bytes()).map_err(|e| e.code)?;
    apply_delta(replica, &bundle, None, false, None).map_err(|e| e.code)
}

#[test]
fn a_delta_from_every_cursor_reaches_the_same_state() {
    let c = cast();
    let (repo, _) = busy(&c);
    let last = repo.state.last_seq();
    for seq in 1..=last {
        let delta = repo.export(Some(seq), &[]);
        let whole = replica(&repo, seq);
        let (next, result) = apply(&whole, &delta).unwrap();
        assert_eq!(next.state.fingerprint(), repo.state.fingerprint());
        assert_eq!(next.seq, last);
        assert_eq!(result["appliedCount"], last - seq);
        // A replica that discarded every open stage gets what it needs back.
        let open: Vec<String> = whole
            .state
            .entries()
            .iter()
            .filter(|e| e.kind().name() == "stage" && !whole.state.is_durable(e.digest()))
            .map(|e| e.digest().to_owned())
            .collect();
        let log = collect(&whole.state, &open).unwrap();
        let state = verify_repository(&log, Options::default()).unwrap();
        let (next, _) = apply(&Replica { state, ..whole }, &delta).unwrap();
        assert_eq!(
            next.state.fingerprint(),
            repo.state.fingerprint(),
            "from {seq}"
        );
        for at in 1..=last {
            let (a, b) = (next.state.at_seq(at), repo.state.at_seq(at));
            assert_eq!(a.fingerprint(), b.fingerprint());
        }
    }
}

#[test]
fn an_export_ends_where_the_exporter_is_and_never_before_its_last_artifact() {
    let c = cast();
    let (repo, _) = busy(&c);
    let last = repo.state.last_seq();
    let cut = |to_seq: u64, since_seq: Option<u64>| {
        let options = ExportOptions {
            log_id: LOG_ID,
            to_seq: Some(to_seq),
            since_seq,
            blobs: Some(&repo.blobs),
            checkpoints: &[],
        };
        export(&repo.state, options).map_err(|e| e.code)
    };
    for since in [None, Some(2)] {
        assert_eq!(cut(last - 1, since), Err(Code::InvalidManifest));
    }
    // The positions after the last artifact were collected: the bundle says so, and a delta leads there.
    let end = last + 2;
    let whole = Bundle::decode(cut(end, None).unwrap().as_bytes()).unwrap();
    assert_eq!(whole.header.to_seq, end);
    let (next, result) = apply(&replica(&repo, 2), &cut(end, Some(2)).unwrap()).unwrap();
    assert_eq!(next.seq, end);
    assert_eq!(next.state.fingerprint(), repo.state.fingerprint());
    assert_eq!(result["cursor"]["seq"], end);
    let (still, result) = apply(&next, &cut(end, Some(end)).unwrap()).unwrap();
    assert_eq!((still.seq, &result["appliedCount"]), (end, &json!(0)));
    assert_eq!(cut(end, Some(end + 1)), Err(Code::CursorStale));
}

#[test]
fn deltas_that_do_not_continue_the_replica() {
    let c = cast();
    let (repo, _) = busy(&c);
    let base = repo.export(None, &[]);
    let delta = repo.export(Some(5), &[]);
    let at = replica(&repo, 5);
    let code = |text: &str| apply(&at, text).unwrap_err();
    assert_eq!(code(&base), Code::InvalidManifest);
    assert_eq!(ask(&delta, "verify", json!({})), refusal("InvalidManifest"));
    assert_eq!(code(&repo.export(Some(6), &[])), Code::CursorStale);
    let edited = |edit: &dyn Fn(&mut Vec<Value>)| code(&rewrite(&delta, |records| edit(records)));
    assert_eq!(
        edited(&|r| r[0]["logId"] = "0".repeat(32).into()),
        Code::CursorStale
    );
    let elsewhere = format!("bedstone:{}", "0".repeat(64));
    assert_eq!(
        edited(&|r| r[0]["repoId"] = elsewhere.as_str().into()),
        Code::BindingMismatch
    );
    let wrong = run("x", "y", &[]);
    assert_eq!(
        edited(&|r| r[0]["baseStateFingerprint"] = wrong.as_str().into()),
        Code::CursorStale
    );
    assert_eq!(
        edited(&|r| r[0]["headStateFingerprint"] = wrong.as_str().into()),
        Code::DigestMismatch
    );

    // The category reads the same operation through two fixtures.
    let short = Repo {
        state: at.state.clone(),
        clock: repo.clock,
        blobs: repo.blobs.clone(),
    };
    let input =
        json!({"baseBundle": short.export(None, &[]), "cursor": {"logId": LOG_ID, "seq": 5}});
    let out = ask(&delta, "sync", input.clone());
    assert_eq!(out["cursor"], json!({"logId": LOG_ID, "seq": 11}));
    assert_eq!(out["attestedThroughSeq"], 0);
    let strict = merge(input, json!({"requireCheckpoint": true}));
    assert_eq!(ask(&delta, "sync", strict), refusal("CheckpointRequired"));
}

#[test]
fn prerequisites() {
    let c = cast();
    let mut repo = c.repo();
    let stage = repo.stage(&[("a", "2")], &c.author);
    let note = repo.record("note", json!({}), &c.author);
    let cursor = repo.state.last_seq();
    let bare = collect(&repo.state, std::slice::from_ref(&stage)).unwrap();
    let bare = verify_repository(&bare, Options::default()).unwrap();
    let held = Replica {
        state: bare,
        log_id: LOG_ID.into(),
        seq: cursor,
        pin: None,
    };
    repo.decide(&stage, "approved", None, &c.founder);
    let delta = repo.export(Some(cursor), &[]);
    let (next, result) = apply(&held, &delta).unwrap();
    assert_eq!(result["appliedCount"], 2);
    assert!(next.state.get(&stage).is_some());
    let without = rewrite(&delta, |r| {
        r.retain(|r| r["digest"] != stage.as_str() && r["type"] != "blob");
        r[0]["blobs"] = "none".into();
    });
    assert_eq!(
        apply(&held, &without).unwrap_err(),
        Code::ReferenceUnresolved
    );
    // Only stages and approvals may precede the cursor.
    let record = serde_json::from_str::<Value>(
        repo.export(None, &[])
            .lines()
            .find(|l| l.contains(&format!("\"digest\":\"{note}\"")))
            .unwrap(),
    );
    let record = record.unwrap();
    let smuggled = rewrite(&delta, |r| r.insert(2, record));
    assert_eq!(apply(&held, &smuggled).unwrap_err(), Code::InvalidManifest);
}

#[test]
fn only_a_checkpoint_exposes_a_withheld_revocation() {
    let c = cast();
    let (repo, _) = busy(&c);
    let signed = [(repo.state.last_seq(), repo.checkpoint(None, &[&c.notary]))];
    let withhold = |checkpoints: &[(u64, Value)]| {
        let log: Vec<_> = repo
            .bundle()
            .artifacts
            .into_iter()
            .filter(|item| item.manifest.kind.name() != "revocation")
            .collect();
        let state = verify_repository(&log, Options::default()).unwrap();
        Repo {
            state,
            clock: repo.clock,
            blobs: repo.blobs.clone(),
        }
        .export(None, checkpoints)
    };
    let quiet = ask(&withhold(&[]), "verify", json!({}));
    assert_eq!(
        (&quiet["ok"], &quiet["attestedThroughSeq"]),
        (&json!(true), &json!(0))
    );
    assert_eq!(
        ask(&withhold(&signed), "verify", json!({})),
        refusal("DigestMismatch")
    );
    let expected = json!({"expectedHeadFingerprint": head_of(&repo.state)});
    assert_eq!(
        ask(&withhold(&[]), "verify", expected),
        refusal("DigestMismatch")
    );
    let honest = ask(
        &repo.export(None, &signed),
        "verify",
        json!({"requireCheckpoint": true}),
    );
    assert_eq!(honest["attestedThroughSeq"], 11);

    // A replica keeps the pin a delta brings, and a lagging checkpoint attests only its prefix.
    let early = Repo {
        state: repo.state.at_seq(8),
        clock: repo.clock,
        blobs: repo.blobs.clone(),
    };
    let early = [(8, early.checkpoint(None, &[&c.notary]))];
    let (next, result) = apply(&replica(&repo, 5), &repo.export(Some(5), &early)).unwrap();
    assert_eq!(result["attestedThroughSeq"], 8);
    assert_eq!(next.pin.unwrap().to_json(), result["checkpoint"]["nextPin"]);
}

#[test]
fn ephemeral_records_follow_their_stages() {
    let c = cast();
    let mut repo = c.repo();
    let one = repo.stage(&[("a", "2")], &c.author);
    let two = repo.stage(&[("a", "3")], &c.author);
    let passing = |targets: &[&String]| json!({"targetDigests": targets, "ephemeral": true});
    let before = repo.state.fingerprint();
    let both = repo.record("note", passing(&[&one, &two]), &c.author);
    let first = repo.record("note", passing(&[&one]), &c.author);
    assert_eq!(repo.state.fingerprint(), before);
    assert!(!repo.state.is_durable(&one));
    // Nothing permanent may point at a record that can still disappear.
    for (kind, members) in [
        (
            "record",
            json!({"topic": "note", "targetDigests": [first], "payload": {}}),
        ),
        (
            "approval",
            json!({"targetDigest": first, "decision": "approved"}),
        ),
    ] {
        assert_eq!(
            repo.try_add(kind, members, &[&c.founder]),
            Code::BindingMismatch
        );
    }
    let not_a_stage = merge(
        passing(&[&repo.root()]),
        json!({"topic": "note", "payload": {}}),
    );
    assert_eq!(
        repo.try_add("record", not_a_stage, &[&c.author]),
        Code::BindingMismatch
    );

    // Collecting one target takes the shared record and leaves the other.
    let log = collect(&repo.state, std::slice::from_ref(&two)).unwrap();
    let kept: Vec<_> = log
        .iter()
        .map(|item| item.manifest.digest.as_str())
        .collect();
    assert!(kept.contains(&first.as_str()) && !kept.contains(&both.as_str()));

    let cursor = repo.state.last_seq();
    let behind = repo.clone();
    let vote = repo.decide(&one, "approved", None, &c.founder);
    let landed = repo.promote(&one, &[&vote], &[&c.founder]);
    let order = repo.state.durable_order();
    assert_eq!(
        &order[order.len() - 4..],
        [&one, &vote, &landed, &first].map(String::clone)
    );
    assert!(!repo.state.is_durable(&both));
    let pin = repo.record("note", json!({"targetDigests": [two, first]}), &c.founder);
    let order = repo.state.durable_order();
    assert_eq!(
        &order[order.len() - 3..],
        [&two, &pin, &both].map(String::clone)
    );
    let records: Vec<String> = [&first, &pin, &both].map(String::clone).to_vec();
    assert_eq!(
        repo.state.fingerprint().records_digest,
        run("bedstone.records", &repo.id(), &records)
    );

    // A replica without the stages gets them, and their records, as prerequisites.
    let log = collect(&behind.state, &[one.clone(), two.clone()]).unwrap();
    let bare = Repo {
        state: verify_repository(&log, Options::default()).unwrap(),
        ..behind
    };
    let (next, _) = apply(&replica(&bare, cursor), &repo.export(Some(cursor), &[])).unwrap();
    assert_eq!(next.state.fingerprint(), repo.state.fingerprint());
}

#[test]
fn records_have_a_length_limit() {
    let code = |text: String, limit| {
        let refused = bedstone_verifier::bundle::Bundle::decode_within(text.as_bytes(), limit);
        refused.unwrap_err().code
    };
    let line = |start: &str, length: usize| start.to_owned() + &" ".repeat(length - start.len());
    let plain = 4_194_304 + 1_024;
    let default = bedstone_verifier::bundle::DEFAULT_MAX_RECORD_BYTES;
    assert_eq!(code(line("{", plain), default), Code::BundleTruncated);
    assert_eq!(code(line("{", plain + 1), default), Code::InvalidManifest);
    let blob = "{\"bytes\":";
    assert_eq!(code(line(blob, plain + 1), default), Code::BundleTruncated);
    assert_eq!(
        code(line(blob, 5_000_001), 5_000_000),
        Code::PayloadTooLarge
    );
    assert_eq!(code(line("{", 101), 100), Code::PayloadTooLarge);
}
