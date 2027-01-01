//! The timeline (§17).

use std::sync::Arc;

use serde_json::{Value, json};

use crate::error::Result;
use crate::fields::{Fields, is_digest, is_key_id, is_opaque, is_ref_name, is_repo_id, is_symbol};
use crate::json::MAX_SAFE_INTEGER;
use crate::manifest::{Body, Kind};
use crate::state::{Entry, State};

const MAX_LIMIT: u64 = 1_000;
const DEFAULT_LIMIT: u64 = 100;

/// The digests an artifact points at, in the order of §17.1 and without duplicates.
pub fn links(entry: &Entry) -> Vec<&str> {
    let mut all: Vec<&String> = entry.manifest.parents().iter().collect();
    match &entry.manifest.body {
        Body::Stage(stage) => {
            all.push(&stage.base_commit);
            all.extend(stage.source_stages.iter().flatten());
        }
        Body::Approval { target_digest, .. } => all.push(target_digest),
        Body::Promote(promote) => {
            all.extend(&promote.source_stages);
            all.extend(&promote.approval_digests);
        }
        Body::Record(record) => {
            all.extend(&record.target_digests);
            all.extend(&record.prev_record_digest);
        }
        Body::Revocation { delegations, .. } => all.extend(delegations),
        _ => {}
    }
    let mut out: Vec<&str> = Vec::new();
    for digest in all {
        if !out.contains(&digest.as_str()) {
            out.push(digest);
        }
    }
    out
}

fn entry_json(state: &State, entry: &Entry) -> Value {
    let manifest = &entry.manifest;
    let mut out = json!({
        "seq": entry.seq,
        "digest": entry.digest(),
        "kind": manifest.kind.name(),
        "signedAt": manifest.signed_at,
        "durable": state.is_durable(entry.digest()),
        "authorKeyIds": manifest.author_key_ids(),
        "links": links(entry),
    });
    let mut set = |name: &str, value: Option<Value>| {
        if let Some(value) = value {
            out[name] = value;
        }
    };
    set("delegation", state.attribution(entry, false));
    if let Some((name, mode)) = manifest.target() {
        set("ref", Some(name.into()));
        set("refMode", Some(mode.name().into()));
    }
    match &manifest.body {
        Body::Record(record) => {
            set("topic", Some(record.topic.as_str().into()));
            set("series", record.series.as_deref().map(Value::from));
        }
        Body::Approval {
            approved, scope, ..
        } => {
            let decision = if *approved { "approved" } else { "rejected" };
            set("decision", Some(decision.into()));
            set("scope", scope.as_deref().map(Value::from));
        }
        _ => {}
    }
    out
}

/// A repository, and optionally one artifact of it.
fn external_target(value: &Value) -> Result<(String, Option<String>)> {
    let mut fields = Fields::new(value, "externalTarget")?;
    let target = (
        fields.text("repoId", is_repo_id)?,
        fields.opt_text("digest", is_digest)?,
    );
    fields.finish()?;
    Ok(target)
}

/// `timeline(state, filter)`.
pub fn timeline(state: &State, filter: &Value) -> Result<Value> {
    let mut fields = Fields::new(filter, "filter")?;
    let equal = [
        ("ref", fields.opt_text("ref", is_ref_name)?),
        (
            "kind",
            fields.opt_text("kind", |k| Kind::parse(k).is_some())?,
        ),
        ("topic", fields.opt_text("topic", is_symbol)?),
        ("series", fields.opt_text("series", is_opaque)?),
    ];
    let contained = [
        ("authorKeyIds", fields.opt_text("authorKeyId", is_key_id)?),
        ("links", fields.opt_text("targetDigest", is_digest)?),
    ];
    let external = fields
        .get("externalTarget")
        .map(external_target)
        .transpose()?;
    let since = fields.opt_integer("sinceSeq", 0, MAX_SAFE_INTEGER)?;
    let before = fields.opt_integer("beforeSeq", 0, MAX_SAFE_INTEGER)?;
    let order = fields.opt_text("order", |order| matches!(order, "asc" | "desc"))?;
    let limit = fields
        .opt_integer("limit", 1, MAX_LIMIT)?
        .unwrap_or(DEFAULT_LIMIT);
    fields.finish()?;

    let matches = |entry: &Value| {
        equal
            .iter()
            .all(|(name, value)| value.as_ref().is_none_or(|v| entry[*name] == v.as_str()))
            && contained.iter().all(|(name, value)| {
                value.as_ref().is_none_or(|v| {
                    let items = entry[*name].as_array();
                    items.is_some_and(|items| items.iter().any(|item| item == v.as_str()))
                })
            })
    };
    let names_external = |entry: &Entry| {
        external.as_ref().is_none_or(|(repo_id, digest)| {
            let record = entry.manifest.as_record();
            let mut targets = record.iter().flat_map(|r| &r.external_targets).flatten();
            targets.any(|target| {
                target["repoId"] == repo_id.as_str()
                    && digest
                        .as_ref()
                        .is_none_or(|d| target["digest"] == d.as_str())
            })
        })
    };
    let descending = order.as_deref() == Some("desc");
    let log = state.entries();
    let ordered: Box<dyn Iterator<Item = &Arc<Entry>>> = if descending {
        Box::new(log.iter().rev())
    } else {
        Box::new(log.iter())
    };
    let mut entries: Vec<Value> = ordered
        .filter(|entry| {
            since.is_none_or(|since| entry.seq > since)
                && before.is_none_or(|before| entry.seq < before)
                && names_external(entry)
        })
        .map(|entry| entry_json(state, entry))
        .filter(matches)
        .take(limit as usize + 1)
        .collect();
    let more = entries.len() as u64 > limit;
    entries.truncate(limit as usize);
    let mut out = json!({"repoId": state.repo_id()});
    if more && let Some(last) = entries.last() {
        let cursor = if descending {
            "nextBeforeSeq"
        } else {
            "nextSinceSeq"
        };
        out[cursor] = last["seq"].clone();
    }
    out["entries"] = entries.into();
    Ok(out)
}
