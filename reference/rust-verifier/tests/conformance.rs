//! Runs `conformance/v0.3` and compares complete results.

use std::collections::BTreeMap;
use std::path::Path;

use bedstone_verifier::jcs::canonicalize;
use bedstone_verifier::json::parse_strict;
use bedstone_verifier::vector::evaluate;
use serde_json::Value;

/// Details that say which evidence was missing. They are compared only when a vector states them.
const EVIDENCE_DETAIL: [&str; 2] = ["digest", "sha256"];

/// Replaces the free text of evidence gaps (§19.4). Anything but a non-empty string stays, and then
/// differs from an expected value.
fn without_free_text(mut result: Value) -> Value {
    let gaps = result.get_mut("evidenceGaps").and_then(Value::as_array_mut);
    for gap in gaps.into_iter().flatten() {
        if gap["message"].as_str().is_some_and(|text| !text.is_empty()) {
            gap["message"] = Value::Bool(true);
        }
    }
    let reads = result.get_mut("reads").and_then(Value::as_array_mut);
    for read in reads.into_iter().flatten() {
        *read = without_free_text(read.take());
    }
    result
}

#[test]
fn all_vectors_pass() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/v0.3");
    let text = std::fs::read_to_string(root.join("vectors.json")).unwrap();
    let suite = parse_strict(&text, 512).unwrap();
    assert_eq!(suite["schemaVersion"], 2);
    assert_eq!(suite["protocolVersion"], "0.3");

    let vectors = suite["vectors"].as_array().unwrap();
    let mut by_category = BTreeMap::<&str, usize>::new();
    let mut failures = Vec::new();
    for vector in vectors {
        *by_category
            .entry(vector["category"].as_str().unwrap())
            .or_default() += 1;
        let expected = &vector["expected"];
        let actual = match evaluate(&root, vector) {
            Ok(mut actual) => {
                if actual["ok"] == false {
                    let members = actual.as_object_mut().unwrap();
                    members.retain(|name, _| {
                        !EVIDENCE_DETAIL.contains(&name.as_str()) || expected.get(name).is_some()
                    });
                }
                canonicalize(&without_free_text(actual))
            }
            Err(error) => error.0,
        };
        let expected = canonicalize(&without_free_text(expected.clone()));
        if actual != expected {
            failures.push(format!(
                "{}\n  expected {expected}\n  actual   {actual}",
                vector["id"]
            ));
        }
    }
    println!(
        "{} / {} vectors passed {by_category:?}",
        vectors.len() - failures.len(),
        vectors.len()
    );
    assert!(
        failures.is_empty(),
        "{} vectors failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
