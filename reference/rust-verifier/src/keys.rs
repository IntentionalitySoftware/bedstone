//! Strict public-key parsing. Every accepted encoding reduces to one canonical byte form.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::VerifyingKey as Ed25519Key;
use p256::ecdsa::VerifyingKey as P256Key;
use serde_json::Value;

use crate::error::{Code, Result, err};

/// `SEQUENCE { SEQUENCE { OID 1.3.101.112 } BIT STRING (32 bytes) }`
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// `SEQUENCE { SEQUENCE { OID ecPublicKey, OID prime256v1 } BIT STRING (65-byte point) }`
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

pub fn decode_b64u(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

pub fn encode_b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

#[derive(Clone, Debug, PartialEq)]
pub enum PublicKey {
    Ed25519(Ed25519Key),
    P256(P256Key),
}

impl PublicKey {
    /// Parses `value` (JWK, raw base64url, or canonical DER SPKI) for a signer `algorithm`.
    pub fn parse(algorithm: &str, value: &Value) -> Result<Self> {
        match algorithm {
            "ed25519" => parse_ed25519(value),
            "webauthn-es256" => parse_p256(value),
            other => err(
                Code::InvalidManifest,
                format!("unsupported key algorithm {other:?}"),
            ),
        }
    }

    /// Canonical identity: two encodings of the same key share one fingerprint.
    pub fn fingerprint(&self) -> Vec<u8> {
        match self {
            Self::Ed25519(key) => [b"e".as_slice(), key.as_bytes()].concat(),
            Self::P256(key) => [b"p".as_slice(), key.to_encoded_point(false).as_bytes()].concat(),
        }
    }
}

fn member(value: &Value, name: &str) -> Option<Vec<u8>> {
    decode_b64u(value.get(name)?.as_str()?)
}

fn parse_ed25519(value: &Value) -> Result<PublicKey> {
    let raw = match value {
        Value::String(text) => decode_b64u(text).and_then(|bytes| match bytes.len() {
            32 => Some(bytes),
            44 => bytes.strip_prefix(&ED25519_SPKI_PREFIX).map(<[u8]>::to_vec),
            _ => None,
        }),
        Value::Object(jwk) => {
            (jwk.len() == 3 && value["kty"] == "OKP" && value["crv"] == "Ed25519")
                .then(|| member(value, "x"))
                .flatten()
        }
        _ => None,
    };
    let Some(raw) = raw.and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()) else {
        return err(
            Code::InvalidManifest,
            "unrecognized Ed25519 public key encoding",
        );
    };
    match Ed25519Key::from_bytes(&raw) {
        Ok(key) if key.is_weak() => err(Code::InvalidManifest, "small-order Ed25519 public key"),
        Ok(key) if key.to_edwards().compress().to_bytes() != raw => {
            err(Code::InvalidManifest, "non-canonical Ed25519 public key")
        }
        Ok(key) => Ok(PublicKey::Ed25519(key)),
        Err(_) => err(
            Code::InvalidManifest,
            "Ed25519 public key is not a curve point",
        ),
    }
}

fn parse_p256(value: &Value) -> Result<PublicKey> {
    let point = match value {
        Value::String(text) => decode_b64u(text).and_then(|bytes| match bytes.len() {
            65 => Some(bytes),
            91 => bytes.strip_prefix(&P256_SPKI_PREFIX).map(<[u8]>::to_vec),
            _ => None,
        }),
        Value::Object(jwk) if jwk.len() == 4 && value["kty"] == "EC" && value["crv"] == "P-256" => {
            match (member(value, "x"), member(value, "y")) {
                (Some(x), Some(y)) if x.len() == 32 && y.len() == 32 => {
                    Some([&[4u8], &x[..], &y[..]].concat())
                }
                _ => None,
            }
        }
        _ => None,
    };
    point
        .filter(|bytes| bytes[0] == 4)
        .and_then(|bytes| P256Key::from_sec1_bytes(&bytes).ok())
        .map(PublicKey::P256)
        .map_or_else(
            || err(Code::InvalidManifest, "invalid P-256 public key"),
            Ok,
        )
}
