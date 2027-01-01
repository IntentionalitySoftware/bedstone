//! Key types, strict encodings, and signature verification below the artifact layer (§2.4, §3).

use std::fmt;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier as _};
use p256::elliptic_curve::ff::PrimeField;

use crate::error::{Code, Result, ensure, err};
use crate::jcs::sha256;

pub fn encode_b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes canonical unpadded base64url. A string is accepted exactly when encoding its decoded
/// bytes reproduces it, which rules out padding, foreign characters, and non-zero spare bits.
pub fn decode_b64u(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (encode_b64u(&bytes) == text).then_some(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyType {
    MlDsa65,
    EcdsaP384,
    EcdsaP256,
    Ed25519,
    WebauthnEs256,
}

impl KeyType {
    pub const ALL: [Self; 5] = [
        Self::MlDsa65,
        Self::EcdsaP384,
        Self::EcdsaP256,
        Self::Ed25519,
        Self::WebauthnEs256,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ml-dsa-65",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::EcdsaP256 => "ecdsa-p256",
            Self::Ed25519 => "ed25519",
            Self::WebauthnEs256 => "webauthn-es256",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.name() == name)
    }

    pub fn is_classical(self) -> bool {
        self != Self::MlDsa65
    }

    /// Whether `length` is a permitted decoded signature length (§3.1).
    pub fn accepts_signature_length(self, length: usize) -> bool {
        match self {
            Self::MlDsa65 => length == ml_dsa_65::SIG_LEN,
            Self::EcdsaP384 => length == 96,
            Self::EcdsaP256 | Self::Ed25519 => length == 64,
            Self::WebauthnEs256 => (8..=72).contains(&length),
        }
    }
}

/// A key's type, and whether it is paired with an `ml-dsa-65` companion (§3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Profile {
    pub primary: KeyType,
    pub hybrid: bool,
}

impl Profile {
    /// All nine profiles: the five types, then the four hybrids.
    pub fn all() -> Vec<Self> {
        let of = |hybrid| {
            KeyType::ALL
                .into_iter()
                .map(move |primary| Self { primary, hybrid })
        };
        of(false)
            .chain(of(true).filter(|p| p.primary.is_classical()))
            .collect()
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::all().into_iter().find(|p| p.to_string() == name)
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.primary.name())?;
        f.write_str(if self.hybrid { "+ml-dsa-65" } else { "" })
    }
}

/// The eight encodings of the small-order points (§3.1).
const ED25519_SMALL_ORDER: [&str; 8] = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

const P256_B: &str = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
const P384_B: &str = "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef";
const P256_ORDER: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
const P384_ORDER: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";

fn is_small_order(encoding: &[u8]) -> bool {
    ED25519_SMALL_ORDER.contains(&hex::encode(encoding).as_str())
}

/// A big-endian coordinate, unless it is not below the field prime.
fn coordinate<F: PrimeField>(bytes: &[u8]) -> Option<F> {
    let mut repr = F::Repr::default();
    repr.as_mut().copy_from_slice(bytes);
    F::from_repr(repr).into()
}

/// `Y^2 = X^3 - 3X + b` for an uncompressed SEC1 point of exactly `length` bytes.
fn is_on_curve<F: PrimeField>(point: &[u8], length: usize, b: &str) -> bool {
    if point.len() != length || point[0] != 4 {
        return false;
    }
    let (x, y) = point[1..].split_at((length - 1) / 2);
    let b = hex::decode(b).expect("curve constants are hex");
    match (coordinate::<F>(x), coordinate::<F>(y), coordinate::<F>(&b)) {
        (Some(x), Some(y), Some(b)) => y.square() == x.square() * x - x.double() - x + b,
        _ => false,
    }
}

/// A public key whose bytes passed every check of §3.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    key_type: KeyType,
    bytes: Vec<u8>,
}

impl PublicKey {
    pub fn new(key_type: KeyType, bytes: Vec<u8>) -> Option<Self> {
        let valid = match key_type {
            KeyType::MlDsa65 => bytes.len() == ml_dsa_65::PK_LEN,
            KeyType::EcdsaP384 => is_on_curve::<p384::FieldElement>(&bytes, 97, P384_B),
            KeyType::EcdsaP256 | KeyType::WebauthnEs256 => {
                is_on_curve::<p256::FieldElement>(&bytes, 65, P256_B)
            }
            KeyType::Ed25519 => is_valid_ed25519(&bytes),
        };
        valid.then_some(Self { key_type, bytes })
    }

    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The key's identity whatever type it is registered under (§3.2).
    pub fn material(&self) -> String {
        hex::encode(sha256(&self.bytes))
    }

    /// Verifies `signature` over `message` (§3.5). For `webauthn-es256`, `signature` is the
    /// `r || s` form of the DER signature and `message` the bytes an authenticator signs.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self.key_type {
            KeyType::MlDsa65 => {
                let (Ok(key), Ok(signature)) =
                    (self.bytes.as_slice().try_into(), signature.try_into())
                else {
                    return false;
                };
                ml_dsa_65::PublicKey::try_from_bytes(key)
                    .is_ok_and(|key| key.verify(message, &signature, &[]))
            }
            KeyType::EcdsaP384 => {
                use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};
                let key = VerifyingKey::from_sec1_bytes(&self.bytes);
                let signature = Signature::from_slice(signature);
                matches!((key, signature), (Ok(k), Ok(s)) if k.verify(message, &s).is_ok())
            }
            KeyType::EcdsaP256 | KeyType::WebauthnEs256 => {
                use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
                let key = VerifyingKey::from_sec1_bytes(&self.bytes);
                let signature = Signature::from_slice(signature);
                matches!((key, signature), (Ok(k), Ok(s)) if k.verify(message, &s).is_ok())
            }
            KeyType::Ed25519 => {
                use ed25519_dalek::{Signature, VerifyingKey};
                let (Ok(key), Ok(signature)) = (
                    VerifyingKey::try_from(self.bytes.as_slice()),
                    Signature::from_slice(signature),
                ) else {
                    return false;
                };
                !is_small_order(signature.r_bytes())
                    && key.verify_strict(message, &signature).is_ok()
            }
        }
    }
}

fn is_valid_ed25519(bytes: &[u8]) -> bool {
    // Re-encoding the point catches a y at or above p and a sign bit on x = 0.
    !is_small_order(bytes)
        && ed25519_dalek::VerifyingKey::try_from(bytes)
            .is_ok_and(|key| !key.is_weak() && key.to_edwards().compress().as_bytes() == bytes)
}

fn group_order(key_type: KeyType) -> Vec<u8> {
    let order = match key_type {
        KeyType::EcdsaP384 => P384_ORDER,
        _ => P256_ORDER,
    };
    hex::decode(order).expect("group orders are hex")
}

/// Reads strict DER `SEQUENCE { INTEGER r, INTEGER s }` into fixed-length `r || s` (§3.6, §3.10).
pub fn ecdsa_der_to_p1363(der: &[u8], key_type: KeyType) -> Option<Vec<u8>> {
    let order = group_order(key_type);
    let &[0x30, length, ref body @ ..] = der else {
        return None;
    };
    if length >= 0x80 || usize::from(length) != body.len() {
        return None;
    }
    let (r, rest) = der_integer(body, &order)?;
    let (s, rest) = der_integer(rest, &order)?;
    rest.is_empty().then(|| [r, s].concat())
}

/// A positive, minimal, non-zero INTEGER below `order`, left-padded to its length.
fn der_integer<'a>(bytes: &'a [u8], order: &[u8]) -> Option<(Vec<u8>, &'a [u8])> {
    let &[0x02, length, ref rest @ ..] = bytes else {
        return None;
    };
    if length == 0 || length >= 0x80 || usize::from(length) > rest.len() {
        return None;
    }
    let (value, rest) = rest.split_at(usize::from(length));
    let magnitude = match value {
        [0] => return None,
        [0, next, ..] if *next < 0x80 => return None,
        [0, magnitude @ ..] => magnitude,
        [first, ..] if *first >= 0x80 => return None,
        _ => value,
    };
    let padding = order.len().checked_sub(magnitude.len())?;
    let padded = [vec![0; padding], magnitude.to_vec()].concat();
    (padded.as_slice() < order).then_some((padded, rest))
}

/// Writes a 64-byte or 96-byte `r || s` as DER (§3.10). Both scalars are from 1 up to the group order.
pub fn ecdsa_p1363_to_der(signature: &[u8]) -> Result<Vec<u8>> {
    let order = match signature.len() {
        64 => group_order(KeyType::EcdsaP256),
        96 => group_order(KeyType::EcdsaP384),
        _ => {
            return err(
                Code::InvalidManifest,
                "an r || s signature has 64 or 96 bytes",
            );
        }
    };
    let mut body = Vec::new();
    for half in signature.chunks(order.len()) {
        let start = half.iter().position(|b| *b != 0);
        ensure(
            start.is_some() && half < order.as_slice(),
            Code::InvalidManifest,
            "a scalar of the signature is zero or not below the group order",
        )?;
        let start = start.unwrap_or_default();
        let sign = half[start] >= 0x80;
        body.extend([0x02, (half.len() - start + usize::from(sign)) as u8]);
        body.extend(sign.then_some(0));
        body.extend(&half[start..]);
    }
    Ok([vec![0x30, body.len() as u8], body].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_has_one_spelling() {
        for length in [0, 1, 2, 3, 32, 64, 65, 97, 1952, 3309] {
            let bytes = vec![0xa7; length];
            let text = encode_b64u(&bytes);
            assert_eq!(text.len(), (4 * length).div_ceil(3));
            assert_eq!(decode_b64u(&text), Some(bytes));
        }
        // Padding, foreign characters, whitespace, remainder 1, and spare bits.
        for text in [
            "AA==", "AAA=", "+A", "/A", "A A", "AA\n", "A", "AAAAA", "AB", "AAB", "=", "é",
        ] {
            assert_eq!(decode_b64u(text), None, "{text:?}");
        }
    }

    #[test]
    fn profiles_are_the_nine_of_the_specification() {
        let names: Vec<String> = Profile::all().iter().map(Profile::to_string).collect();
        assert_eq!(
            names,
            [
                "ml-dsa-65",
                "ecdsa-p384",
                "ecdsa-p256",
                "ed25519",
                "webauthn-es256",
                "ecdsa-p384+ml-dsa-65",
                "ecdsa-p256+ml-dsa-65",
                "ed25519+ml-dsa-65",
                "webauthn-es256+ml-dsa-65"
            ]
        );
        assert_eq!(Profile::parse("ml-dsa-65+ml-dsa-65"), None);
    }

    #[test]
    fn der_is_strict() {
        let p1363 = [vec![0x80; 32], [vec![0; 31], vec![1]].concat()].concat();
        let der = ecdsa_p1363_to_der(&p1363).unwrap();
        assert_eq!(ecdsa_der_to_p1363(&der, KeyType::EcdsaP256), Some(p1363));
        let order = hex::decode(P256_ORDER).unwrap();
        let int = |bytes: &[u8]| [&[2, bytes.len() as u8], bytes].concat();
        let seq = |parts: &[Vec<u8>]| {
            let body = parts.concat();
            [vec![0x30, body.len() as u8], body].concat()
        };
        let one = int(&[1]);
        for (name, bad) in [
            ("trailing byte", [der.clone(), vec![0]].concat()),
            ("trailing inside", seq(&[one.clone(), one.clone(), vec![0]])),
            ("one integer", seq(std::slice::from_ref(&one))),
            ("negative", seq(&[int(&[0x80]), one.clone()])),
            ("non-minimal", seq(&[int(&[0, 1]), one.clone()])),
            ("zero", seq(&[one.clone(), int(&[0])])),
            ("empty integer", seq(&[int(&[]), one.clone()])),
            (
                "order",
                seq(&[int(&[vec![0], order].concat()), one.clone()]),
            ),
            (
                "long form",
                [vec![0x30, 0x81, 6], one.clone(), one.clone()].concat(),
            ),
            ("wrong tag", [vec![0x31, 6], one.clone(), one].concat()),
            ("empty", vec![]),
        ] {
            assert_eq!(ecdsa_der_to_p1363(&bad, KeyType::EcdsaP256), None, "{name}");
        }
    }

    #[test]
    fn p1363_to_der_refuses_what_is_not_a_signature() {
        for length in (0..=130).filter(|length| ![64, 96].contains(length)) {
            let refused = ecdsa_p1363_to_der(&vec![1; length]).unwrap_err();
            assert_eq!(refused.code, Code::InvalidManifest, "{length} bytes");
        }
        for key_type in [KeyType::EcdsaP256, KeyType::EcdsaP384] {
            let order = group_order(key_type);
            let zero = vec![0; order.len()];
            let mut one = zero.clone();
            *one.last_mut().unwrap() = 1;
            let mut largest = order.clone();
            *largest.last_mut().unwrap() -= 1;
            for (r, s) in [(&zero, &one), (&one, &zero), (&order, &one), (&one, &order)] {
                let refused = ecdsa_p1363_to_der(&[r.as_slice(), s].concat()).unwrap_err();
                assert_eq!(refused.code, Code::InvalidManifest);
            }
            for (r, s) in [(&one, &largest), (&largest, &one)] {
                let signature = [r.as_slice(), s].concat();
                let der = ecdsa_p1363_to_der(&signature).unwrap();
                assert_eq!(ecdsa_der_to_p1363(&der, key_type), Some(signature));
            }
        }
    }

    #[test]
    fn every_small_order_and_noncanonical_ed25519_key_is_rejected() {
        let noncanonical = ["ed", "ee", "f0"].map(|low| format!("{low}{}7f", "ff".repeat(30)));
        let signed_identity = format!("01{}80", "00".repeat(30));
        for key in ED25519_SMALL_ORDER
            .map(str::to_owned)
            .iter()
            .chain(&noncanonical)
            .chain([&signed_identity])
        {
            let bytes = hex::decode(key).unwrap();
            assert!(PublicKey::new(KeyType::Ed25519, bytes).is_none(), "{key}");
        }
    }
}
