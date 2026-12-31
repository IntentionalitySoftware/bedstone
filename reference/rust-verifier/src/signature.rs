//! Signature primitives.
//!
//! The two algorithms bind the same digest through different bytes: Ed25519 signs the 64 ASCII characters of
//! the lowercase hex digest, while a WebAuthn challenge is the 32 raw digest bytes.

use ed25519_dalek::{Signature as EdSignature, Verifier};
use p256::ecdsa::Signature as EcSignature;
use serde_json::Value;

use crate::digest::sha256;
use crate::error::{Code, Result, ensure, err};
use crate::keys::{PublicKey, decode_b64u, encode_b64u};
use crate::manifest::Signature;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;

/// Relying-party values fixed by the inception artifact.
#[derive(Clone, Debug)]
pub struct RelyingParty {
    pub rp_id: String,
    pub allowed_origins: Vec<String>,
}

/// Verifies `signature` over `digest_hex`. Returns whether the signing key is device-bound (`BE = 0`).
///
/// `require_device_bound` rejects backup-eligible WebAuthn credentials. It does not restrict Ed25519 signers.
pub fn verify(
    key: &PublicKey,
    signature: &Signature,
    digest_hex: &str,
    rp: &RelyingParty,
    require_device_bound: bool,
) -> Result<bool> {
    let bytes = decode(&signature.signature)?;
    match key {
        PublicKey::Ed25519(key) => {
            let valid = EdSignature::from_slice(&bytes)
                .is_ok_and(|s| key.verify(digest_hex.as_bytes(), &s).is_ok());
            ensure(
                valid,
                Code::BindingMismatch,
                format!("invalid Ed25519 signature by {}", signature.signer_id),
            )?;
            Ok(false)
        }
        PublicKey::P256(key) => {
            let auth_data = decode(signature.authenticator_data.as_deref().unwrap_or_default())?;
            let client_data = decode(signature.client_data_json.as_deref().unwrap_or_default())?;
            check_client_data(&client_data, digest_hex, rp)?;
            ensure(
                auth_data.len() >= 37,
                Code::InvalidManifest,
                "authenticator data is truncated",
            )?;
            ensure(
                auth_data[..32] == sha256(rp.rp_id.as_bytes()),
                Code::BindingMismatch,
                "rpIdHash does not match rp_id",
            )?;
            let flags = auth_data[32];
            ensure(
                flags & (FLAG_UP | FLAG_UV) == FLAG_UP | FLAG_UV,
                Code::UserVerificationRequired,
                "WebAuthn assertion requires UP = 1 and UV = 1",
            )?;
            let device_bound = flags & FLAG_BE == 0;
            ensure(
                device_bound || !require_device_bound,
                Code::DeviceBoundKeyRequired,
                "policy requires a device-bound key",
            )?;

            let Ok(parsed) = EcSignature::from_der(&bytes) else {
                return err(
                    Code::InvalidManifest,
                    "WebAuthn signature is not strict ASN.1 DER",
                );
            };
            let signed = [auth_data.as_slice(), &sha256(&client_data)].concat();
            let valid = key.verify(&signed, &parsed).is_ok();
            ensure(
                valid,
                Code::BindingMismatch,
                format!("invalid WebAuthn assertion by {}", signature.signer_id),
            )?;
            Ok(device_bound)
        }
    }
}

fn decode(member: &str) -> Result<Vec<u8>> {
    decode_b64u(member).map_or_else(
        || err(Code::InvalidManifest, "signature member is not base64url"),
        Ok,
    )
}

fn check_client_data(bytes: &[u8], digest_hex: &str, rp: &RelyingParty) -> Result<()> {
    // The reference decoder drops one leading byte-order mark, as WHATWG UTF-8 decoding does.
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let Ok(client @ Value::Object(_)) = serde_json::from_slice::<Value>(bytes) else {
        return err(Code::InvalidManifest, "client data is not a JSON object");
    };
    ensure(
        client["type"] == "webauthn.get",
        Code::BindingMismatch,
        "client data is not an assertion",
    )?;
    ensure(
        client["challenge"]
            == encode_b64u(&hex::decode(digest_hex).expect("digests are hex")).as_str(),
        Code::BindingMismatch,
        "challenge does not bind the digest",
    )?;
    ensure(
        client["origin"]
            .as_str()
            .is_some_and(|o| rp.allowed_origins.iter().any(|allowed| allowed == o)),
        Code::BindingMismatch,
        "origin is not allowed",
    )
}
