//! Canonical NDJSON bundle decoding.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::digest::{sha256_hex, unsigned_digest};
use crate::error::{Code, Result, ensure, err};
use crate::jcs::{canonicalize, parse};
use crate::keys::decode_b64u;
use crate::manifest::{Checkpoint, Manifest, is_bedstone_id, is_sha256};

pub type Blobs = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Debug)]
pub struct Bundle {
    pub bedstone_id: String,
    /// Artifact manifests in log order. `seq` is the one-based index.
    pub artifacts: Vec<Value>,
    pub blobs: Blobs,
    pub checkpoint: Option<Value>,
}

/// Returns the member `name` of `record` as a string.
fn text<'a>(record: &'a Value, name: &str) -> Result<&'a str> {
    match record[name].as_str() {
        Some(text) => Ok(text),
        None => err(
            Code::InvalidManifest,
            format!("record is missing string member {name}"),
        ),
    }
}

fn exact_members(record: &Value, names: &[&str]) -> Result<()> {
    let exact = record
        .as_object()
        .is_some_and(|m| m.len() == names.len() && names.iter().all(|n| m.contains_key(*n)));
    ensure(
        exact,
        Code::InvalidManifest,
        format!("record members must be exactly {names:?}"),
    )
}

/// Checks a record's claimed digest against the digest of its signed payload.
fn check_digest(record: &Value, payload: &Value) -> Result<()> {
    let claimed = text(record, "digest")?;
    ensure(
        is_sha256(claimed),
        Code::InvalidManifest,
        "record digest is not a SHA-256",
    )?;
    let actual = unsigned_digest(payload, "signatures");
    ensure(
        claimed == actual,
        Code::DigestMismatch,
        format!("record claims {claimed} but hashes to {actual}"),
    )
}

impl Bundle {
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let Ok(source) = std::str::from_utf8(bytes) else {
            return err(Code::InvalidManifest, "bundle is not UTF-8");
        };
        ensure(!source.is_empty(), Code::InvalidManifest, "bundle is empty")?;
        let mut lines = source
            .strip_suffix('\n')
            .unwrap_or(source)
            .split('\n')
            .map(|line| {
                ensure(
                    !line.is_empty(),
                    Code::DigestMismatch,
                    "bundle has a blank line",
                )?;
                let record = parse(line)?;
                ensure(
                    canonicalize(&record) == line,
                    Code::DigestMismatch,
                    "record is not RFC 8785 canonical",
                )?;
                Ok(record)
            });

        let header = lines.next().expect("split yields at least one line")?;
        exact_members(&header, &["bedstone_id", "format", "type"])?;
        ensure(
            header["type"] == "bedstone_bundle" && header["format"] == 1,
            Code::InvalidManifest,
            "not a bundle",
        )?;
        let bedstone_id = text(&header, "bedstone_id")?.to_owned();
        ensure(
            is_bedstone_id(&bedstone_id),
            Code::InvalidManifest,
            "invalid bedstone_id",
        )?;

        let mut bundle = Self {
            bedstone_id,
            artifacts: Vec::new(),
            blobs: Blobs::new(),
            checkpoint: None,
        };
        for record in lines {
            let record = record?;
            ensure(
                bundle.checkpoint.is_none(),
                Code::InvalidManifest,
                "checkpoint must be the final record",
            )?;
            match text(&record, "type")? {
                "artifact" => {
                    exact_members(&record, &["type", "digest", "manifest"])?;
                    Manifest::parse(&record["manifest"])?;
                    check_digest(&record, &record["manifest"])?;
                    bundle.artifacts.push(record["manifest"].clone());
                }
                "blob" => {
                    exact_members(&record, &["type", "sha256", "size", "bytes_b64u"])?;
                    let sha256 = text(&record, "sha256")?;
                    let Some(bytes) = decode_b64u(text(&record, "bytes_b64u")?) else {
                        return err(Code::InvalidManifest, "blob is not base64url");
                    };
                    ensure(
                        record["size"] == bytes.len() && sha256 == sha256_hex(&bytes),
                        Code::DigestMismatch,
                        format!("blob {sha256} does not match its bytes"),
                    )?;
                    bundle.blobs.insert(sha256.to_owned(), bytes);
                }
                "checkpoint" => {
                    exact_members(&record, &["type", "digest", "checkpoint"])?;
                    Checkpoint::parse(&record["checkpoint"])?;
                    check_digest(&record, &record["checkpoint"])?;
                    bundle.checkpoint = Some(record["checkpoint"].clone());
                }
                other => {
                    return err(
                        Code::InvalidManifest,
                        format!("unknown record type {other:?}"),
                    );
                }
            }
        }
        Ok(bundle)
    }
}
