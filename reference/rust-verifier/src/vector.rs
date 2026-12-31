//! Evaluation of `conformance/v0.2` vectors.

use std::path::Path;

use serde_json::{Value, json};

use crate::bundle::Bundle;
use crate::checkpoint::{VerifiedCheckpoint, verify_checkpoint};
use crate::diff::Bounds;
use crate::error::{Code, Error, Result, err};
use crate::explain::{ExplainInput, explain};
use crate::gates::evaluate_stage_gates;
use crate::manifest::{MAX_SAFE_INTEGER, Pin};
use crate::state::{Mode, State, verify_repository};

/// Evaluates `vector` against fixtures under `root`, producing the shape of its `expected` member.
pub fn evaluate(root: &Path, vector: &Value) -> Value {
    run(root, vector).unwrap_or_else(|error| error_json(&error))
}

fn error_json(error: &Error) -> Value {
    let mut out = json!({"ok": false, "errorCode": error.code.to_string()});
    if let Some(block) = &error.promotion {
        out["stageDigest"] = json!(block.stage_digest);
        out["evaluatedPolicy"] = json!(block.evaluated_policy);
        out["unmetGates"] = block
            .unmet_gates
            .iter()
            .map(|gate| {
                json!({
                    "scope": gate.scope,
                    "required": gate.required,
                    "achieved": gate.achieved,
                    "distinctFromAuthor": gate.distinct_from_author,
                })
            })
            .collect();
        out["nextActions"] = json!(block.next_actions);
    }
    out
}

fn member<'a>(input: &'a Value, name: &str) -> Result<&'a str> {
    input[name].as_str().map_or_else(
        || err(Code::InvalidManifest, format!("vector input lacks {name}")),
        Ok,
    )
}

fn time(input: &Value) -> Result<u64> {
    input["asOfMs"].as_u64().map_or_else(
        || err(Code::InvalidManifest, "vector input lacks asOfMs"),
        Ok,
    )
}

fn run(root: &Path, vector: &Value) -> Result<Value> {
    let input = &vector["input"];
    let path = root.join(member(vector, "fixture")?);
    let bytes = std::fs::read(&path).or_else(|e| {
        err(
            Code::InvalidManifest,
            format!("cannot read {}: {e}", path.display()),
        )
    })?;
    let mode = match input["mode"].as_str() {
        Some("live") => Mode::Live {
            now_ms: time(input)?,
        },
        _ => Mode::Offline,
    };
    let bundle = Bundle::decode(&bytes)?;
    let category = member(vector, "category")?;
    let expected_id = input["expectedId"].as_str();
    // The bundle header pins inception when the caller supplies no trust anchor.
    let anchor = if category == "explain" {
        None
    } else {
        expected_id
    };
    let state = verify_repository(
        &bundle.artifacts,
        Some(anchor.unwrap_or(&bundle.bedstone_id)),
        mode,
        Some(&bundle.blobs),
    )?;
    let pin = match &input["pinnedCheckpoint"] {
        Value::Null => None,
        pin => Some(Pin::parse(pin)?),
    };

    match category {
        "verify" => {
            let mut out = json!({
                "ok": true,
                "bedstoneId": state.bedstone_id,
                "artifactCount": state.entries().len(),
                "blobCount": bundle.blobs.len(),
                "activePolicyDigest": state.active_policy_digest,
                "refs": state.refs,
            });
            if input["requireCheckpoint"] == true {
                let checkpoint = required_checkpoint(&bundle, &state, pin.as_ref(), mode)?;
                out["checkpointDigest"] = json!(checkpoint.digest);
                out["checkpointVersion"] = json!(checkpoint.version);
            }
            Ok(out)
        }
        "gates" => {
            let evaluation = evaluate_stage_gates(
                &state,
                member(input, "subject")?,
                member(input, "targetRef")?,
                time(input)?,
            )?;
            Ok(json!({
                "ok": true,
                "ready": evaluation.ready(),
                "rejected": evaluation.rejected(),
                "missingScopes": evaluation.missing_scopes(),
                "gates": evaluation.gates.iter().map(|gate| gate.to_json()).collect::<Vec<_>>(),
                "ungatedRejectionDigests": evaluation.ungated_rejection_digests(),
            }))
        }
        "checkpoint" => {
            let checkpoint = required_checkpoint(&bundle, &state, pin.as_ref(), mode)?;
            Ok(json!({
                "ok": true,
                "checkpointDigest": checkpoint.digest,
                "checkpointVersion": checkpoint.version,
                "verifiedSigners": checkpoint.verified_signers,
                "nextPin": checkpoint.next_pin.to_json(),
            }))
        }
        "explain" => {
            let checkpoint = match &bundle.checkpoint {
                None if input["requireCheckpoint"] != true => None,
                _ => Some(required_checkpoint(&bundle, &state, pin.as_ref(), mode)?),
            };
            let defaults = Bounds::default();
            let bound = |name: &str, default: u64| match &input["bounds"][name] {
                Value::Null => Ok(default),
                value => match value
                    .as_u64()
                    .filter(|n| (1..=MAX_SAFE_INTEGER).contains(n))
                {
                    Some(n) => Ok(n),
                    None => err(
                        Code::InvalidManifest,
                        format!("bounds.{name} must be a positive safe integer"),
                    ),
                },
            };
            let result = explain(
                &state,
                &ExplainInput {
                    subject: member(input, "subject")?,
                    as_of_ms: time(input)?,
                    source: input["source"].as_str().unwrap_or("bundle"),
                    expected_id,
                    checkpoint: checkpoint.as_ref(),
                    pinned: pin.is_some(),
                    blobs: (input["metadataOnly"] != true).then_some(&bundle.blobs),
                    bounds: Bounds {
                        max_changes: usize::try_from(bound(
                            "maxChanges",
                            defaults.max_changes as u64,
                        )?)
                        .unwrap_or(usize::MAX),
                        max_json_bytes: bound("maxJsonBytes", defaults.max_json_bytes)?,
                        max_text_patch_bytes: bound(
                            "maxTextPatchBytes",
                            defaults.max_text_patch_bytes,
                        )?,
                    },
                },
            )?;
            Ok(json!({"ok": true, "explain": result}))
        }
        "promote_error" => {
            let candidate = &input["candidateArtifact"];
            state
                .verify_artifact(candidate, mode, Some(&bundle.blobs))
                .map(|_| json!({"ok": true}))
        }
        other => err(
            Code::InvalidManifest,
            format!("unknown vector category {other:?}"),
        ),
    }
}

fn required_checkpoint(
    bundle: &Bundle,
    state: &State,
    pin: Option<&Pin>,
    mode: Mode,
) -> Result<VerifiedCheckpoint> {
    match &bundle.checkpoint {
        Some(checkpoint) => verify_checkpoint(state, checkpoint, pin, mode),
        None => err(Code::InvalidManifest, "bundle has no checkpoint record"),
    }
}
