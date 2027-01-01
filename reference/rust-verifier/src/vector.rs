//! Evaluates conformance vectors, and arbitrary requests in the same form (§22.2).

use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::bundle::{
    self, Bundle, ExportOptions, Replica, VerifyOptions, apply_delta, export, verify_bundle,
};
use crate::changes::{changes, policy_matches_source};
use crate::checkpoint::{CheckpointOptions, Pin, verify_checkpoint};
use crate::crypto::{KeyType, PublicKey, decode_b64u};
use crate::error::{Code, Result, ensure, err, valid};
use crate::explain::{CheckpointStatus, ExplainInput, explain};
use crate::fields::{Fields, is_digest, is_fingerprint, is_log_id};
use crate::gates::evaluate_stage_gates;
use crate::history::{blame, diff};
use crate::json::MAX_SAFE_INTEGER;
use crate::manifest::Manifest;
use crate::state::State;
use crate::timeline::timeline;
use crate::verify::{Blobs, Options, append, challenge, verify_repository};
use crate::webauthn::{Assertion, RelyingParty};

/// A request this program cannot evaluate. It says nothing about the protocol.
#[derive(Debug)]
pub struct HarnessError(pub String);

type Evaluated = std::result::Result<Value, HarnessError>;

/// Evaluates `{ category, fixture? | bundle?, input }` and returns the shape of `expected`:
/// `{ ok: true, … }`, or `{ ok: false, errorCode, … }`. `fixture` is a path under `root`, and
/// `bundle` is the text of a bundle.
pub fn evaluate(root: &Path, request: &Value) -> Evaluated {
    let Some(category) = request["category"].as_str() else {
        return Err(HarnessError("the request has no category".into()));
    };
    let empty = json!({});
    let input = request.get("input").unwrap_or(&empty);
    let fixture = |path: &str| {
        std::fs::read(root.join(path)).map_err(|e| HarnessError(format!("{path}: {e}")))
    };
    let bytes = match (&request["bundle"], &request["fixture"]) {
        (Value::String(text), _) => Some(text.clone().into_bytes()),
        (_, Value::String(path)) => Some(fixture(path)?),
        _ => None,
    };
    let base = match (&input["baseBundle"], &input["baseFixture"]) {
        (Value::String(text), _) => Some(text.clone().into_bytes()),
        (_, Value::String(path)) => Some(fixture(path)?),
        _ => None,
    };
    let source = match (&input["sourceBundle"], &input["sourceFixture"]) {
        (Value::String(text), _) => Some(text.clone().into_bytes()),
        (_, Value::String(path)) => Some(fixture(path)?),
        _ => None,
    };
    let outcome = match (category, bytes) {
        ("crypto", _) => crypto(input),
        ("replay", bytes) => replay(bytes.as_deref(), input),
        (_, None) => {
            return Err(HarnessError(format!(
                "category {category:?} needs a bundle"
            )));
        }
        ("sync", Some(bytes)) => match base {
            Some(base) => sync(&base, &bytes, input)?,
            None => return Err(HarnessError("sync needs a base bundle".into())),
        },
        ("policy_source", Some(bytes)) => match source {
            Some(source) => policy_source(&bytes, &source),
            None => return Err(HarnessError("policy_source needs a source bundle".into())),
        },
        ("verify", Some(bytes)) => verify(&bytes, input),
        ("checkpoint", Some(bytes)) => checkpoint(&bytes, input),
        ("export", Some(bytes)) => export_delta(&bytes, input),
        (_, Some(bytes)) => read(category, reader(category)?, &bytes, input),
    };
    Ok(shape(outcome))
}

fn shape(outcome: Result<Value>) -> Value {
    outcome.map_or_else(
        |error| error.to_json(),
        |mut value| {
            value["ok"] = true.into();
            value
        },
    )
}

/// For an argument that only has to match something. Text of another form then matches nothing.
fn any(_: &str) -> bool {
    true
}

fn text<'a>(input: &'a Value, name: &str, check: fn(&str) -> bool) -> Result<&'a str> {
    match input[name].as_str().filter(|text| check(text)) {
        Some(text) => Ok(text),
        None => err(Code::InvalidManifest, format!("input.{name} is malformed")),
    }
}

fn opt_text<'a>(input: &'a Value, name: &str, check: fn(&str) -> bool) -> Result<Option<&'a str>> {
    if input.get(name).is_none() {
        return Ok(None);
    }
    text(input, name, check).map(Some)
}

fn opt_integer(input: &Value, name: &str) -> Result<Option<u64>> {
    match input.get(name) {
        None => Ok(None),
        Some(value) => match value.as_u64().filter(|n| *n <= MAX_SAFE_INTEGER) {
            Some(n) => Ok(Some(n)),
            None => err(Code::InvalidManifest, format!("input.{name} is malformed")),
        },
    }
}

fn integer(input: &Value, name: &str) -> Result<u64> {
    match opt_integer(input, name)? {
        Some(n) => Ok(n),
        None => err(Code::InvalidManifest, format!("input.{name} is missing")),
    }
}

fn digests(input: &Value, name: &str) -> Result<Vec<String>> {
    let items = input[name].as_array().into_iter().flatten();
    items
        .map(|item| match item.as_str().filter(|d| is_digest(d)) {
            Some(digest) => Ok(digest.to_owned()),
            None => err(Code::InvalidManifest, format!("input.{name} is malformed")),
        })
        .collect()
}

fn pin(input: &Value) -> Result<Option<Pin>> {
    input.get("pinnedCheckpoint").map(Pin::parse).transpose()
}

/// An artifact given as text, which must be canonical, or as a value.
fn manifest(value: &Value) -> Result<Arc<Manifest>> {
    Ok(Arc::new(match value {
        Value::String(text) => Manifest::decode(text)?,
        value => Manifest::parse(value.clone())?,
    }))
}

/// One signature below the artifact layer.
fn crypto(input: &Value) -> Result<Value> {
    let Some(key_type) = input["keyType"].as_str().and_then(KeyType::parse) else {
        return err(Code::InvalidManifest, "unknown keyType");
    };
    let binary = |name: &str| match input[name].as_str().and_then(decode_b64u) {
        Some(bytes) => Ok(bytes),
        None => err(Code::InvalidManifest, format!("{name} is not base64url")),
    };
    let Some(key) = PublicKey::new(key_type, binary("publicKey")?) else {
        return err(Code::InvalidManifest, "publicKey fails its static checks");
    };
    let signature = binary("signature")?;
    valid(
        key_type.accepts_signature_length(signature.len()),
        "the signature has the wrong length",
    )?;
    let digest = opt_text(input, "digest", is_digest)?;
    if key_type == KeyType::WebauthnEs256 {
        let assertion = Assertion::parse(
            binary("authenticatorData")?,
            binary("clientDataJson")?,
            &signature,
        )?;
        let origins = input["allowedOrigins"].as_array().into_iter().flatten();
        let rp = RelyingParty {
            rp_id: text(input, "rpId", |_| true)?.to_owned(),
            allowed_origins: origins
                .filter_map(|o| o.as_str().map(str::to_owned))
                .collect(),
        };
        let challenge = match digest {
            Some(digest) => challenge(digest),
            None => text(input, "message", |_| true)?.to_owned(),
        };
        let device_bound_only = input["deviceBoundOnly"] == true;
        assertion.verify(&key, &challenge, &rp, device_bound_only)?;
        return Ok(json!({"valid": true}));
    }
    let message = match digest {
        Some(digest) => format!("bedstone:0.3:{digest}").into_bytes(),
        None => binary("message")?,
    };
    Ok(json!({"valid": key.verify(&message, &signature)}))
}

fn verify(bytes: &[u8], input: &Value) -> Result<Value> {
    let pin = pin(input)?;
    let options = VerifyOptions {
        expected_id: opt_text(input, "expectedId", any)?,
        verify_blobs: input["verifyBlobs"] == true,
        require_checkpoint: input["requireCheckpoint"] == true,
        pin: pin.as_ref(),
        expected_head_fingerprint: opt_text(input, "expectedHeadFingerprint", is_fingerprint)?,
    };
    Ok(verify_bundle(&Bundle::decode(bytes)?, options)?.result)
}

/// Applies a delta, and then answers `input.reads` from the state of the replica (§22.2).
fn sync(
    base: &[u8],
    bytes: &[u8],
    input: &Value,
) -> std::result::Result<Result<Value>, HarnessError> {
    let (replica, mut result) = match apply(base, bytes, input) {
        Ok(applied) => applied,
        Err(error) => return Ok(Err(error)),
    };
    if let Some(reads) = input["reads"].as_array() {
        let answers = reads.iter().map(|read| {
            let category = read["category"].as_str().unwrap_or_default();
            Ok(shape(reader(category)?(
                None,
                &replica.state,
                &read["input"],
            )))
        });
        result["reads"] = answers
            .collect::<std::result::Result<Vec<_>, HarnessError>>()?
            .into();
    }
    Ok(Ok(result))
}

fn apply(base: &[u8], bytes: &[u8], input: &Value) -> Result<(Replica, Value)> {
    let held = Bundle::decode(base)?;
    let base = verify_bundle(&held, VerifyOptions::default())?;
    let cursor = input.get("cursor").unwrap_or(&Value::Null);
    let mut fields = Fields::new(cursor, "cursor")?;
    let replica = Replica {
        state: base.state,
        log_id: fields.text("logId", is_log_id)?,
        seq: fields.timestamp("seq")?,
        pin: pin(input)?,
    };
    fields.finish()?;
    apply_delta(
        &replica,
        &Bundle::decode(bytes)?,
        (input["verifyBlobs"] == true).then_some(&held.blobs),
        input["requireCheckpoint"] == true,
        opt_text(input, "expectedHeadFingerprint", is_fingerprint)?,
    )
}

/// The delta an exporter cuts after `input.sinceSeq`, without blobs and checkpoints (§22.2).
fn export_delta(bytes: &[u8], input: &Value) -> Result<Value> {
    let bundle = Bundle::decode(bytes)?;
    let state = verify_repository(&bundle.artifacts, Options::default())?;
    let options = ExportOptions {
        log_id: &bundle.header.log_id,
        // The fixture says where its log ends, which is after its last artifact when that end was collected.
        to_seq: Some(bundle.header.to_seq),
        since_seq: Some(integer(input, "sinceSeq")?),
        blobs: None,
        checkpoints: &[],
    };
    Ok(json!({"bundle": export(&state, options)?}))
}

fn policy_source(bytes: &[u8], source: &[u8]) -> Result<Value> {
    let state = |bytes| verify_repository(&Bundle::decode(bytes)?.artifacts, Options::default());
    policy_matches_source(&state(bytes)?, &state(source)?)
}

fn checkpoint(bytes: &[u8], input: &Value) -> Result<Value> {
    let bundle = Bundle::decode(bytes)?;
    let state = verify_repository(&bundle.artifacts, Options::default())?;
    let Some(record) = bundle.checkpoints.last() else {
        return err(Code::CheckpointRequired, "the bundle has no checkpoint");
    };
    let at_seq = opt_integer(input, "atSeq")?;
    let state = state.at_seq(at_seq.unwrap_or(record.at_seq));
    ensure(
        !state.is_empty(),
        Code::BindingMismatch,
        "atSeq precedes the repository",
    )?;
    let given = input["intermediates"].as_array();
    let intermediates = given.cloned().unwrap_or_default();
    let pin = pin(input)?;
    let options = CheckpointOptions {
        pin: pin.as_ref(),
        intermediates: &intermediates,
        timestamp_hook: None,
    };
    Ok(verify_checkpoint(&state, &record.checkpoint, options)?.to_json())
}

/// Answers a question about a verified state. The blobs are those of its bundle, if it carried any.
type Reader = fn(Option<&Blobs>, &State, &Value) -> Result<Value>;

/// The categories that read a log which verifies offline.
fn reader(category: &str) -> std::result::Result<Reader, HarnessError> {
    Ok(match category {
        "accept" | "promote_error" => |blobs, state, input| {
            let candidate = manifest(input.get("candidate").unwrap_or(&Value::Null))?;
            let digest = candidate.digest.clone();
            let none = Blobs::new();
            let options = Options {
                blobs: (input["verifyBlobs"] == true).then_some(blobs.unwrap_or(&none)),
                expected_id: None,
            };
            append(state, candidate, opt_integer(input, "nowMs")?, options)?;
            Ok(json!({"digest": digest}))
        },
        "gates" => |_, state, input| {
            let digest = text(input, "stageDigest", any)?;
            evaluate_stage_gates(state, digest, integer(input, "asOfMs")?)
        },
        "durable" => |_, state, input| {
            let collected = digests(input, "collect")?;
            let log = bundle::collect(state, &collected)?;
            let state = verify_repository(&log, Options::default())?;
            let state = at_position(&state, input)?;
            Ok(json!({
                "durableCount": state.durable_order().len(),
                "durableOrder": state.durable_order(),
                "fingerprint": state.fingerprint().to_json(),
            }))
        },
        "fingerprint" => |_, state, input| Ok(at_position(state, input)?.fingerprint().to_json()),
        "timeline" => |_, state, input| timeline(state, input),
        "diff" => |_, state, input| {
            let (from, to) = (text(input, "from", any)?, text(input, "to", any)?);
            diff(state, from, to, input.get("bounds"))
        },
        "changes" => |blobs, state, input| {
            let (from, to) = (text(input, "from", any)?, text(input, "to", any)?);
            changes(state, from, to, input.get("bounds"), blobs)
        },
        "blame" => |_, state, input| {
            blame(
                state,
                &input["subject"],
                &input["pathOrRange"],
                input.get("bounds"),
            )
        },
        "explain" => explain_request,
        "log_entries" => |_, state, input| {
            let name = text(input, "ref", |_| true)?;
            let (start, end) = (integer(input, "start")?, integer(input, "end")?);
            Ok(json!({"entries": state.log_entries(name, start, end)?}))
        },
        _ => return Err(HarnessError(format!("unknown category {category:?}"))),
    })
}

fn read(category: &str, evaluate: Reader, bytes: &[u8], input: &Value) -> Result<Value> {
    let bundle = Bundle::decode(bytes)?;
    let options = Options {
        blobs: None,
        expected_id: opt_text(input, "expectedId", any)?
            .filter(|_| !matches!(category, "explain" | "timeline")),
    };
    let state = verify_repository(&bundle.artifacts, options)?;
    let blobs = bundle.header.has_blobs.then_some(&bundle.blobs);
    evaluate(blobs, &state, input)
}

fn at_position(state: &State, input: &Value) -> Result<State> {
    let Some(seq) = opt_integer(input, "atSeq")? else {
        return Ok(state.clone());
    };
    valid(seq >= 1, "atSeq is at least 1")?;
    let state = state.at_seq(seq);
    ensure(
        !state.is_empty(),
        Code::CursorStale,
        "atSeq precedes the repository",
    )?;
    Ok(state)
}

fn explain_request(blobs: Option<&Blobs>, state: &State, input: &Value) -> Result<Value> {
    explain(
        state,
        &ExplainInput {
            subject: &input["subject"],
            as_of_ms: integer(input, "asOfMs")?,
            source: opt_text(input, "source", |s| {
                matches!(s, "local" | "bundle" | "remote")
            })?
            .unwrap_or("bundle"),
            expected_id: opt_text(input, "expectedId", any)?,
            checkpoint: input
                .get("checkpoint")
                .map(CheckpointStatus::parse)
                .transpose()?,
            bounds: input.get("bounds"),
            // `metadataOnly` is an extension of this program. Vectors leave blobs out of the bundle.
            blobs: blobs.filter(|_| input["metadataOnly"] != true),
        },
    )
}

/// Submits artifacts one by one and reports each outcome, for differential fuzzing (§22.4).
/// A rejected artifact leaves the state unchanged and the run continues.
///
/// `input.artifacts` holds artifacts as values or as raw text. They follow those of the bundle, when
/// one is given. `input.nowMs`, when present, makes every submission live.
fn replay(bytes: Option<&[u8]>, input: &Value) -> Result<Value> {
    let (mut state, blobs) = match bytes {
        Some(bytes) => {
            let bundle = Bundle::decode(bytes)?;
            let state = verify_repository(&bundle.artifacts, Options::default())?;
            (state, bundle.blobs)
        }
        None => (State::default(), Blobs::new()),
    };
    let now = opt_integer(input, "nowMs")?;
    let options = Options {
        blobs: (input["verifyBlobs"] == true).then_some(&blobs),
        expected_id: opt_text(input, "expectedId", any)?,
    };
    let mut results = Vec::new();
    for artifact in input["artifacts"].as_array().into_iter().flatten() {
        let outcome = manifest(artifact).and_then(|candidate| {
            let digest = candidate.digest.clone();
            Ok((digest, append(&state, candidate, now, options)?))
        });
        results.push(match outcome {
            Ok((digest, next)) => {
                state = next;
                json!({
                    "ok": true,
                    "digest": digest,
                    "stateFingerprint": state.fingerprint().state_fingerprint,
                })
            }
            Err(error) => error.to_json(),
        });
    }
    let mut out = json!({"results": results});
    if !state.is_empty() {
        out["fingerprint"] = state.fingerprint().to_json();
    }
    Ok(out)
}
