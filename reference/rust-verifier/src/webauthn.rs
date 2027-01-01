//! WebAuthn assertions (§3.6) and the relying-party identifiers they are checked against (§5.2).

use serde_json::Value;

use crate::crypto::{KeyType, PublicKey, ecdsa_der_to_p1363};
use crate::error::{Code, Result, ensure, err, valid};
use crate::jcs::sha256;
use crate::json::parse_strict;
use crate::policy::Policy;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const MAX_CLIENT_DATA_DEPTH: usize = 32;

/// Relying-party values fixed by the inception artifact.
#[derive(Clone, Debug, Default)]
pub struct RelyingParty {
    pub rp_id: String,
    pub allowed_origins: Vec<String>,
}

impl RelyingParty {
    /// The relying party as `policy` restricts or extends its origins (§3.6).
    pub fn under(&self, policy: &Policy) -> Self {
        let origins = policy.allowed_origins.as_ref();
        Self {
            rp_id: self.rp_id.clone(),
            allowed_origins: origins.unwrap_or(&self.allowed_origins).clone(),
        }
    }
}

/// An assertion that passed the static checks.
#[derive(Clone, Debug)]
pub struct Assertion {
    authenticator_data: Vec<u8>,
    client_data_json: Vec<u8>,
    signature: Vec<u8>,
    ceremony: String,
    challenge: String,
    origin: String,
    cross_origin: bool,
}

impl Assertion {
    /// The static checks, which need only the signature entry.
    pub fn parse(
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
        der: &[u8],
    ) -> Result<Self> {
        valid(
            (37..=1024).contains(&authenticator_data.len()),
            "authenticatorData has an invalid length",
        )?;
        valid(
            (1..=4096).contains(&client_data_json.len()),
            "clientDataJson has an invalid length",
        )?;
        let Ok(text) = std::str::from_utf8(&client_data_json) else {
            return err(Code::InvalidManifest, "clientDataJson is not UTF-8");
        };
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let client = parse_strict(text, MAX_CLIENT_DATA_DEPTH)?;
        let string = |name: &str| match client.get(name) {
            Some(Value::String(text)) => Ok(text.clone()),
            _ => err(
                Code::InvalidManifest,
                format!("clientDataJson has no string member {name}"),
            ),
        };
        let (ceremony, challenge, origin) =
            (string("type")?, string("challenge")?, string("origin")?);
        let cross_origin = match client.get("crossOrigin") {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return err(Code::InvalidManifest, "crossOrigin is not a boolean"),
        };
        let Some(signature) = ecdsa_der_to_p1363(der, KeyType::WebauthnEs256) else {
            return err(
                Code::InvalidManifest,
                "WebAuthn signature is not strict DER",
            );
        };
        let flags = authenticator_data[32];
        valid(
            flags & FLAG_BE != 0 || flags & FLAG_BS == 0,
            "authenticatorData sets BS without BE",
        )?;
        Ok(Self {
            authenticator_data,
            client_data_json,
            signature,
            ceremony,
            challenge,
            origin,
            cross_origin,
        })
    }

    pub fn is_device_bound(&self) -> bool {
        self.authenticator_data[32] & FLAG_BE == 0
    }

    /// The verification steps, in their normative order.
    pub fn verify(
        &self,
        key: &PublicKey,
        challenge: &str,
        rp: &RelyingParty,
        device_bound_only: bool,
    ) -> Result<()> {
        ensure(
            self.ceremony == "webauthn.get"
                && self.challenge == challenge
                && is_origin_for(&self.origin, &rp.rp_id)
                && rp.allowed_origins.contains(&self.origin)
                && !self.cross_origin
                && self.authenticator_data[..32] == sha256(rp.rp_id.as_bytes()),
            Code::SignatureInvalid,
            "the assertion is not a signature of this digest for this repository",
        )?;
        ensure(
            self.authenticator_data[32] & (FLAG_UP | FLAG_UV) == FLAG_UP | FLAG_UV,
            Code::UserVerificationRequired,
            "the assertion lacks user presence or user verification",
        )?;
        ensure(
            !device_bound_only || self.is_device_bound(),
            Code::DeviceBoundKeyRequired,
            "the policy requires a device-bound key",
        )?;
        let signed = [
            self.authenticator_data.as_slice(),
            &sha256(&self.client_data_json),
        ]
        .concat();
        ensure(
            key.verify(&signed, &self.signature),
            Code::SignatureInvalid,
            "the assertion's signature does not verify",
        )
    }
}

fn is_label_sequence(name: &str) -> bool {
    name.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    })
}

fn has_numeric_last_label(name: &str) -> bool {
    name.rsplit('.')
        .next()
        .is_some_and(|label| label.bytes().all(|b| b.is_ascii_digit()))
}

/// Decimal digits without leading zeros, at most `max`.
fn is_decimal(text: &str, max: u32) -> bool {
    !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
        && text.parse::<u32>().is_ok_and(|n| n <= max)
}

fn is_ipv4(name: &str) -> bool {
    name.split('.').count() == 4 && name.split('.').all(|octet| is_decimal(octet, 255))
}

pub fn is_rp_id(name: &str) -> bool {
    name.len() <= 253 && is_label_sequence(name) && (!has_numeric_last_label(name) || is_ipv4(name))
}

/// Whether `origin` is a valid origin for `rp_id`.
pub fn is_origin_for(origin: &str, rp_id: &str) -> bool {
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let default_port = match scheme {
        "https" => "443",
        "http" if matches!(host, "localhost" | "127.0.0.1") => "80",
        _ => return false,
    };
    is_label_sequence(host)
        && (host == rp_id || host.strip_suffix(rp_id).is_some_and(|h| h.ends_with('.')))
        && (!has_numeric_last_label(host) || (is_ipv4(host) && host == rp_id))
        && port.is_none_or(|p| p != "0" && p != default_port && is_decimal(p, 65_535))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rp_ids() {
        for name in [
            "example.com",
            "localhost",
            "127.0.0.1",
            "a-b.c1",
            "1.example",
        ] {
            assert!(is_rp_id(name), "{name}");
        }
        for name in [
            "",
            ".",
            "a..b",
            ".a",
            "a.",
            "A.com",
            "123",
            "example.123",
            "256.0.0.1",
            "01.0.0.1",
            "1.2.3",
            "a_b",
        ] {
            assert!(!is_rp_id(name), "{name}");
        }
    }

    #[test]
    fn origins() {
        for (origin, rp_id) in [
            ("https://example.com", "example.com"),
            ("https://a.b.example.com:8443", "example.com"),
            ("http://localhost:443", "localhost"),
            ("http://127.0.0.1:3000", "127.0.0.1"),
            ("https://127.0.0.1", "127.0.0.1"),
        ] {
            assert!(is_origin_for(origin, rp_id), "{origin}");
        }
        for (origin, rp_id) in [
            ("https://example.com:443", "example.com"),
            ("http://localhost:80", "localhost"),
            ("http://example.com", "example.com"),
            ("https://example.com/", "example.com"),
            ("https://notexample.com", "example.com"),
            ("https://Example.com", "example.com"),
            ("https://example.com:", "example.com"),
            ("https://example.com:0", "example.com"),
            ("https://example.com:08443", "example.com"),
            ("https://example.com:65536", "example.com"),
            ("https://a.127.0.0.1", "127.0.0.1"),
            ("https://example.com?x", "example.com"),
            ("ftp://example.com", "example.com"),
        ] {
            assert!(!is_origin_for(origin, rp_id), "{origin}");
        }
    }
}
