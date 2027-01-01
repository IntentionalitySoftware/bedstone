//! The built program, as a differential fuzzer runs it (§22.4).

mod common;

use std::io::Write;
use std::process::{Command, Output, Stdio};

use bedstone_verifier::jcs::canonicalize;
use common::*;
use serde_json::{Value, json};

fn run(args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bedstone-verifier"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// The output lines, each of which must be canonical JSON.
fn lines(output: &Output) -> Vec<Value> {
    let text = std::str::from_utf8(&output.stdout).unwrap();
    text.lines()
        .map(|line| {
            let value = serde_json::from_str(line).unwrap();
            assert_eq!(canonicalize(&value), line);
            value
        })
        .collect()
}

fn repo() -> (Repo, Key) {
    let key = Key::ed("founder", 1);
    let repo = Repo::new(
        policy(&[key.entry(&["promoter"])], json!({})),
        &[("a", "1")],
        &[&key],
    );
    (repo, key)
}

#[test]
fn eval_and_vectors() {
    let (mut repo, key) = repo();
    let base = repo.export(None, &[]);
    repo.commit("main", &[("a", "2")], &key);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("cli");
    std::fs::create_dir_all(&dir).unwrap();
    let save = |name: &str, text: &str| {
        std::fs::write(dir.join(name), text).unwrap();
        dir.join(name).to_str().unwrap().to_owned()
    };
    let full = save("full.ndjson", &repo.export(None, &[]));
    let base = save("base.ndjson", &base);
    let delta = save("delta.ndjson", &repo.export(Some(1), &[]));

    let out = run(&["eval", "verify", "--bundle", &full], "");
    assert!(out.status.success());
    assert_eq!(lines(&out)[0], repo.ask("verify", json!({})));
    let cursor = json!({"cursor": {"logId": LOG_ID, "seq": 1}}).to_string();
    let out = run(
        &[
            "eval", "sync", "--bundle", &delta, "--base", &base, "--input", "-",
        ],
        &cursor,
    );
    assert_eq!(lines(&out)[0]["appliedCount"], 1);
    // A protocol refusal is a result. A request that cannot be evaluated is not.
    let out = run(&["eval", "verify", "--bundle", &delta], "");
    assert!(out.status.success());
    assert_eq!(lines(&out), [refusal("InvalidManifest")]);
    for args in [
        &["eval", "verify"][..],
        &["eval", "nothing", "--bundle", &full],
        &["eval"],
        &[],
    ] {
        let out = run(args, "");
        assert_eq!(
            (out.status.code(), out.stdout.len()),
            (Some(2), 0),
            "{args:?}"
        );
    }

    let suite = save("vectors.json", &json!({"vectors": [
        {"id": "one", "category": "verify", "fixture": "full.ndjson", "input": {}},
        {"id": "two", "category": "fingerprint", "fixture": "full.ndjson", "input": {"atSeq": 1}},
    ]}).to_string());
    let all = lines(&run(&["vectors", &suite], ""));
    assert_eq!(
        all[0],
        json!({"id": "one", "actual": repo.ask("verify", json!({}))})
    );
    assert_eq!(lines(&run(&["vectors", &suite, "two"], "")), all[1..]);
    assert_eq!(
        run(&["vectors", &suite, "three"], "").status.code(),
        Some(2)
    );
}

#[test]
fn serve_replays_a_log_one_outcome_at_a_time() {
    let (mut repo, key) = repo();
    let root = repo.state.entries()[0].manifest.raw.clone();
    let stage = repo.stage(&[("a", "2")], &key);
    let after_stage = repo.state.fingerprint().state_fingerprint;
    repo.promote(&stage, &[], &[&key]);
    let log: Vec<Value> = repo
        .state
        .entries()
        .iter()
        .map(|e| e.manifest.raw.clone())
        .collect();
    let mut tampered = log[1].clone();
    tampered["summary"] = "x".into();
    let replay = json!({"id": 1, "category": "replay", "input": {
        "artifacts": [log[0], tampered, log[1], log[1], "{ }", canonicalize(&log[2])],
    }});
    let onto = json!({"id": "b", "category": "replay", "bundle": repo.export(None, &[]), "input": {
        "artifacts": [root],
    }});
    let input = format!(
        "{replay}\n{{\n{onto}\n{}\n",
        json!({"id": 3, "category": "what"})
    );
    let out = run(&["serve"], &input);
    assert_eq!(out.status.code(), Some(2));
    let out = lines(&out);
    assert_eq!(out.len(), 4);
    let actual = &out[0]["actual"];
    let results = actual["results"].as_array().unwrap();
    let code = |i: usize| results[i]["errorCode"].as_str();
    assert_eq!(results[0]["digest"], repo.root());
    assert_eq!(code(1), Some("SignatureInvalid"));
    assert_eq!(results[2]["stateFingerprint"], after_stage);
    assert_eq!(
        (code(3), code(4)),
        (Some("DuplicateArtifact"), Some("DigestMismatch"))
    );
    assert_eq!(actual["fingerprint"], repo.state.fingerprint().to_json());
    assert!(out[1]["harnessError"].is_string() && out[1].get("id").is_none());
    assert_eq!(out[2]["id"], "b");
    assert_eq!(
        out[2]["actual"]["results"],
        json!([refusal("DuplicateArtifact")])
    );
    assert!(out[3]["harnessError"].is_string());
}
