//! Runs `conformance/v0.3` and compares complete results. The suite is generated on another branch,
//! so its absence is reported and is not a failure.

use std::collections::BTreeMap;
use std::path::Path;

use bedstone_verifier::jcs::canonicalize;
use bedstone_verifier::json::parse_strict;
use bedstone_verifier::vector::evaluate;

/// Details that say which evidence was missing. They are compared only when a vector states them.
const EVIDENCE_DETAIL: [&str; 2] = ["digest", "sha256"];

#[test]
fn all_vectors_pass() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance/v0.3");
    let Ok(text) = std::fs::read_to_string(root.join("vectors.json")) else {
        println!("skipped: conformance/v0.3/vectors.json is not in this checkout");
        return;
    };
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
                canonicalize(&actual)
            }
            Err(error) => error.0,
        };
        let expected = canonicalize(expected);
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
