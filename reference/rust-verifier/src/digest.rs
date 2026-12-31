//! SHA-256 content addressing.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::jcs::canonicalize;

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256(bytes))
}

/// `SHA-256(JCS(value))` as lowercase hex. Bedstone applies no domain-separation prefix.
pub fn json_digest(value: &Value) -> String {
    sha256_hex(canonicalize(value).as_bytes())
}

/// Digest of a signed object with its top-level signature member removed.
pub fn unsigned_digest(signed: &Value, signature_member: &str) -> String {
    let mut unsigned = signed.clone();
    if let Some(map) = unsigned.as_object_mut() {
        map.remove(signature_member);
    }
    json_digest(&unsigned)
}
