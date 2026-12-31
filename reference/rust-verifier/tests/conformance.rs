//! Runs every `conformance/v0.2` vector and compares complete results.

use std::collections::BTreeMap;
use std::path::PathBuf;

use bedstone_verifier::jcs::canonicalize;
use bedstone_verifier::vector::evaluate;
use serde_json::Value;

const EXPECTED_VECTORS: usize = 60;

#[test]
fn all_vectors_pass() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../conformance/v0.2");
    let suite: Value =
        serde_json::from_slice(&std::fs::read(root.join("vectors.json")).unwrap()).unwrap();
    assert_eq!(suite["schemaVersion"], 1);
    assert_eq!(suite["protocolVersion"], "0.2");

    let vectors = suite["vectors"].as_array().unwrap();
    let mut by_category = BTreeMap::<&str, usize>::new();
    let mut failures = Vec::new();
    for vector in vectors {
        *by_category
            .entry(vector["category"].as_str().unwrap())
            .or_default() += 1;
        let mut expected = vector["expected"].clone();
        // Terminal snippets describe the TypeScript CLI's rendering, not a protocol conclusion.
        expected
            .as_object_mut()
            .unwrap()
            .remove("terminalMustContain");
        let actual = evaluate(&root, vector);
        if canonicalize(&actual) != canonicalize(&expected) {
            failures.push(format!(
                "{}\n  expected {expected}\n  actual   {actual}",
                vector["id"]
            ));
        }
    }
    let passed = vectors.len() - failures.len();
    println!(
        "{passed} / {} vectors passed {by_category:?}",
        vectors.len()
    );
    assert!(
        failures.is_empty(),
        "{} vectors failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_eq!(vectors.len(), EXPECTED_VECTORS);
}
