//! The BEDS-61 cross-runtime seed vectors, judged by the specification and not by what each
//! library answered (§22.1). The probe signed free-form messages, so cases use the `message` form.

use std::path::Path;

use bedstone_verifier::crypto::{KeyType, ecdsa_der_to_p1363, ecdsa_p1363_to_der, encode_b64u};
use bedstone_verifier::vector::evaluate;
use serde_json::{Value, json};

const INTEROP: &str = include_str!("seeds/interop-vectors.json");
const EDGE: &str = include_str!("seeds/edge-cases.json");
const CRAFTED: &str = include_str!("seeds/ed25519-crafted.json");

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn crypto(key_type: &str, key: &[u8], signature: &[u8], message: &[u8]) -> Value {
    let request = json!({"category": "crypto", "input": {
        "keyType": key_type,
        "publicKey": encode_b64u(key),
        "signature": encode_b64u(signature),
        "message": encode_b64u(message),
    }});
    evaluate(Path::new("."), &request).unwrap()
}

fn valid(value: bool) -> Value {
    json!({"ok": true, "valid": value})
}

fn invalid_manifest() -> Value {
    json!({"ok": false, "errorCode": "InvalidManifest"})
}

#[test]
fn every_signer_interoperates() {
    let sets: Value = serde_json::from_str(INTEROP).unwrap();
    let mut checked = 0;
    for set in sets.as_array().unwrap() {
        let message = bytes(&set["msg"]);
        for (key_type, item) in set["keys"].as_object().unwrap() {
            let name = format!("interop-{}-{key_type}", set["runtime"]);
            let key = bytes(&item["raw"]);
            let check = |member: &str| crypto(key_type, &key, &bytes(&item[member]), &message);
            assert_eq!(check("sig"), valid(true), "{name}");
            assert_eq!(
                crypto(
                    key_type,
                    &bytes(&item["spki"]),
                    &bytes(&item["sig"]),
                    &message
                ),
                invalid_manifest(),
                "{name} spki"
            );
            if key_type == "ml-dsa-65" {
                assert_eq!(check("sigEmptyCtx"), valid(true), "{name} empty context");
                assert_eq!(check("sigCtx"), valid(false), "{name} context");
            }
            if let Some(der) = item.get("der") {
                let (der, sig) = (bytes(der), bytes(&item["sig"]));
                let key_type = KeyType::parse(key_type).unwrap();
                assert_eq!(
                    ecdsa_der_to_p1363(&der, key_type),
                    Some(sig.clone()),
                    "{name}"
                );
                assert_eq!(ecdsa_p1363_to_der(&sig).unwrap(), der, "{name}");
            }
            checked += 1;
        }
    }
    assert_eq!(checked, 16);
}

/// The result the specification gives an edge case.
fn edge_expectation(id: &str) -> Value {
    let (_, name) = id.split_once(" | ").unwrap();
    match name {
        // "raw bytes as spki" and "ctx 256 bytes" differ from the control only in how the probe
        // called a library. Their key, signature, and message bytes are the control's.
        "control" | "low-S form" | "high-S form" | "raw bytes as spki" | "ctx 256 bytes" => {
            valid(true)
        }
        "pubkey 1952 all-zero" | "1-bit flip pubkey rho" | "1-bit flip pubkey t1" => valid(false),
        "ctx sig, right ctx" | "ctx sig, no ctx" => valid(false),
        "r=0" | "s=0" | "s=n" | "non-canonical S (S+L)" => valid(false),
        name if name.starts_with("1-bit flip sig") => valid(false),
        name if name.starts_with("sig ")
            || name.starts_with("spki ")
            || name.starts_with("pubkey ")
            || name.ends_with(" pubkey")
            || name.starts_with("small-order A")
            || name.starts_with("non-canonical identity A")
            || name.starts_with("order-4 A")
            || name == "infinity pubkey 00"
            || name == "DER passed as sig" =>
        {
            invalid_manifest()
        }
        other => panic!("no expectation for {other}"),
    }
}

#[test]
fn every_edge_case_has_the_specified_result() {
    let cases: Value = serde_json::from_str(EDGE).unwrap();
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 65);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let actual = crypto(
            case["alg"].as_str().unwrap(),
            &bytes(&case["key"]),
            &bytes(&case["sig"]),
            &bytes(&case["msg"]),
        );
        assert_eq!(actual, edge_expectation(id), "{id}");
    }
}

/// The two valid cases were computed from the equation of §3.5 by an implementation that shares no
/// code with this crate or its dependencies.
#[test]
fn every_crafted_ed25519_case_has_the_specified_result() {
    let cases: Value = serde_json::from_str(CRAFTED).unwrap();
    let cases = cases.as_array().unwrap();
    assert_eq!(cases.len(), 30);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let expected = id == "honest control" || id.ends_with("honest R, msg 19");
        let message = bytes(&case["msg"]);
        let actual = crypto(
            "ed25519",
            &bytes(&case["key"]),
            &bytes(&case["sig"]),
            &message,
        );
        assert_eq!(actual, valid(expected), "{id}");
    }
}

/// Small-order `R` in each canonical encoding, and the non-canonical ones of §22.3.
#[test]
fn small_order_r_never_verifies() {
    let cases: Value = serde_json::from_str(CRAFTED).unwrap();
    let key = bytes(&cases[0]["key"]);
    let order_8 = [
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    ];
    let mut encodings: Vec<Vec<u8>> = order_8.iter().map(|r| hex::decode(r).unwrap()).collect();
    for (first, middle, last) in [
        (1, 0, 0),
        (0, 0, 0),
        (0xec, 0xff, 0x7f),
        (1, 0, 0x80),
        (0xed, 0xff, 0x7f),
        (0xee, 0xff, 0x7f),
        (0, 0, 0x80),
    ] {
        encodings.push([vec![first], vec![middle; 30], vec![last]].concat());
    }
    for r in encodings {
        let signature = [r.clone(), vec![0; 32]].concat();
        assert_eq!(
            crypto("ed25519", &key, &signature, b"x"),
            valid(false),
            "{}",
            hex::encode(r)
        );
    }
}
