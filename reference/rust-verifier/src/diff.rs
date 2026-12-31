//! Bounded, deterministic tree diffs for `explain`.

use std::cmp::Ordering;

use serde_json::{Map, Value, json};

use crate::bundle::Blobs;
use crate::digest::sha256_hex;
use crate::error::{Code, Result, ensure};
use crate::jcs::{canonicalize, sorted_keys, utf16_cmp};
use crate::json_inspect::inspect_json;
use crate::manifest::{FileEntry, Tree};
use crate::state::changed_paths;

const MAX_JSON_DEPTH: usize = 32;
/// Arrays longer than this are reported as one change instead of index by index.
const MAX_INDEXED_ARRAY: usize = 64;
const CONTEXT_LINES: usize = 3;
/// An absent side counts as this mode, so only other modes on added or removed files are reported.
const REGULAR_FILE_MODE: &str = "100644";

#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    pub max_changes: usize,
    pub max_json_bytes: u64,
    pub max_text_patch_bytes: u64,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            max_changes: 256,
            max_json_bytes: 65_536,
            max_text_patch_bytes: 16_384,
        }
    }
}

/// How one file's content may be shown.
pub enum Content {
    /// A parsed JSON file and its source text.
    Json(Value, String),
    Text(String),
    Omitted(&'static str),
}

/// Loads, verifies, and classifies the blob behind `entry`.
pub fn load(
    path: &str,
    entry: &FileEntry,
    blobs: Option<&Blobs>,
    bounds: &Bounds,
) -> Result<Content> {
    let Some(bytes) = blobs.and_then(|b| b.get(&entry.sha256)) else {
        return Ok(Content::Omitted("blob_unavailable"));
    };
    ensure(
        bytes.len() as u64 == entry.size && sha256_hex(bytes) == entry.sha256,
        Code::DigestMismatch,
        format!("blob for {path:?} does not match its tree entry"),
    )?;
    let text = match std::str::from_utf8(bytes) {
        // The reference decoder drops one leading byte-order mark, as WHATWG UTF-8 decoding does.
        Ok(text) if !bytes.contains(&0) => text.strip_prefix('\u{feff}').unwrap_or(text),
        _ => return Ok(Content::Omitted("binary")),
    };
    if path.to_lowercase().ends_with(".json") {
        if entry.size > bounds.max_json_bytes {
            return Ok(Content::Omitted("oversized"));
        }
        if let Some(inspection) = inspect_json(text) {
            if inspection.depth > MAX_JSON_DEPTH {
                return Ok(Content::Omitted("oversized"));
            }
            if inspection.lossless {
                let value = serde_json::from_str(text).expect("lossless JSON parses");
                return Ok(Content::Json(normalize(value), text.to_owned()));
            }
        }
    }
    Ok(Content::Text(text.to_owned()))
}

/// Reduces every number to its canonical double, so `1.0` and `1` compare equal.
fn normalize(value: Value) -> Value {
    match value {
        Value::Array(items) => items.into_iter().map(normalize).collect(),
        Value::Object(map) => {
            Value::Object(map.into_iter().map(|(k, v)| (k, normalize(v))).collect())
        }
        Value::Number(_) => {
            serde_json::from_str(&canonicalize(&value)).expect("canonical numbers parse")
        }
        other => other,
    }
}

#[derive(Debug, Default)]
pub struct Diff {
    pub changes: Vec<Value>,
    pub evidence_gaps: Vec<Value>,
    pub truncated: bool,
}

/// Diffs two trees in RFC 8785 path order.
pub fn diff_trees(
    before: Option<&Tree>,
    after: Option<&Tree>,
    blobs: Option<&Blobs>,
    bounds: &Bounds,
) -> Result<Diff> {
    let mut paths: Vec<&str> = changed_paths(before, after).into_iter().collect();
    paths.sort_by(|a, b| utf16_cmp(a, b));

    let mut diff = Diff::default();
    for path in paths {
        if diff.changes.len() >= bounds.max_changes {
            diff.truncated = true;
            break;
        }
        let old = before.and_then(|t| t.get(path));
        let new = after.and_then(|t| t.get(path));
        let mut base = Map::from_iter([("path".to_owned(), json!(path))]);
        if let Some(entry) = old {
            base.insert("beforeSha256".to_owned(), json!(entry.sha256));
        }
        if let Some(entry) = new {
            base.insert("afterSha256".to_owned(), json!(entry.sha256));
        }
        let mode = |entry: Option<&FileEntry>| {
            entry.map_or(REGULAR_FILE_MODE.to_owned(), |e| e.mode.clone())
        };
        if mode(old) != mode(new) {
            for (name, entry) in [("beforeMode", old), ("afterMode", new)] {
                if let Some(entry) = entry {
                    base.insert(name.to_owned(), json!(entry.mode));
                }
            }
        }
        if let (Some(old), Some(new)) = (old, new)
            && (&old.sha256, old.size) == (&new.sha256, new.size)
        {
            diff.changes.push(Value::Object(base));
            continue;
        }
        let old_content = old.map(|e| load(path, e, blobs, bounds)).transpose()?;
        let new_content = new.map(|e| load(path, e, blobs, bounds)).transpose()?;

        let mut emit = |members: Vec<(&str, Value)>| {
            if diff.changes.len() >= bounds.max_changes {
                diff.truncated = true;
                return;
            }
            let mut change = base.clone();
            change.extend(members.into_iter().map(|(k, v)| (k.to_owned(), v)));
            diff.changes.push(Value::Object(change));
        };

        let sides = [&old_content, &new_content];
        let omitted = ["blob_unavailable", "binary", "oversized"]
            .into_iter()
            .find(|reason| {
                sides
                    .into_iter()
                    .flatten()
                    .any(|content| matches!(content, Content::Omitted(r) if r == reason))
            });
        if let Some(reason) = omitted {
            emit(vec![("omittedReason", json!(reason))]);
            diff.truncated |= reason == "oversized";
            if reason == "blob_unavailable" {
                let entry = new.or(old).expect("a changed path exists on one side");
                diff.evidence_gaps.push(json!({
                    "code": "blob_unavailable",
                    "path": path,
                    "sha256": entry.sha256,
                    "message": format!(
                        "Blob content for \"{path}\" was omitted in metadata-only view; only file hashes are reported."
                    ),
                }));
            }
            continue;
        }
        match (&old_content, &new_content) {
            (Some(Content::Json(old, _)), Some(Content::Json(new, _))) if old != new => {
                let mut pointers = Vec::new();
                diff_json(Some(old), Some(new), String::new(), &mut pointers);
                pointers.into_iter().for_each(emit);
            }
            (Some(Content::Json(old, a)), Some(Content::Json(new, b))) if a == b => emit(vec![
                ("pointer", json!("")),
                ("before", old.clone()),
                ("after", new.clone()),
            ]),
            (None, Some(Content::Json(new, _))) => {
                emit(vec![("pointer", json!("")), ("after", new.clone())])
            }
            (Some(Content::Json(old, _)), None) => {
                emit(vec![("pointer", json!("")), ("before", old.clone())])
            }
            // Text, and JSON files whose bytes differ while their values do not.
            _ => {
                let text = |content: &Option<Content>| match content {
                    Some(Content::Json(_, text) | Content::Text(text)) => text.clone(),
                    _ => String::new(),
                };
                let patch = text_patch(&text(&old_content), &text(&new_content));
                // JSON files with equal values are limited only by the patch and `max_json_bytes`.
                let both_json = matches!(
                    (&old_content, &new_content),
                    (Some(Content::Json(..)), Some(Content::Json(..)))
                );
                let largest = [old, new]
                    .into_iter()
                    .flatten()
                    .filter(|_| !both_json)
                    .map(|e| e.size)
                    .max()
                    .unwrap_or(0);
                if largest.max(patch.len() as u64) > bounds.max_text_patch_bytes {
                    emit(vec![("omittedReason", json!("oversized"))]);
                    diff.truncated = true;
                } else {
                    emit(vec![("patch", json!(patch))]);
                }
            }
        }
    }
    Ok(diff)
}

type Members = Vec<(&'static str, Value)>;

fn diff_json(
    before: Option<&Value>,
    after: Option<&Value>,
    pointer: String,
    out: &mut Vec<Members>,
) {
    if before == after {
        return;
    }
    match (before, after) {
        (Some(Value::Object(old)), Some(Value::Object(new))) => {
            let mut keys = sorted_keys(old);
            keys.extend(
                sorted_keys(new)
                    .into_iter()
                    .filter(|key| !old.contains_key(*key)),
            );
            keys.sort_by(|a, b| utf16_cmp(a, b));
            for key in keys {
                let token = key.replace('~', "~0").replace('/', "~1");
                diff_json(
                    old.get(key),
                    new.get(key),
                    format!("{pointer}/{token}"),
                    out,
                );
            }
        }
        (Some(Value::Array(old)), Some(Value::Array(new)))
            if old.len().max(new.len()) <= MAX_INDEXED_ARRAY =>
        {
            for i in 0..old.len().max(new.len()) {
                diff_json(old.get(i), new.get(i), format!("{pointer}/{i}"), out);
            }
        }
        _ => {
            let mut members = vec![("pointer", json!(pointer))];
            members.extend(before.map(|value| ("before", value.clone())));
            members.extend(after.map(|value| ("after", value.clone())));
            out.push(members);
        }
    }
}

fn split_lines(text: &str) -> Vec<&str> {
    match text.strip_suffix('\n').unwrap_or(text) {
        "" if text.is_empty() => Vec::new(),
        body => body.split('\n').collect(),
    }
}

/// One unified hunk spanning everything between the common prefix and suffix.
/// An empty side starts at line 1, unlike `diff -u`, which prints 0.
fn text_patch(before: &str, after: &str) -> String {
    let (old, new) = (split_lines(before), split_lines(after));
    let shortest = old.len().min(new.len());
    let prefix = (0..shortest).take_while(|&i| old[i] == new[i]).count();
    let suffix = (0..shortest - prefix)
        .take_while(|&i| old[old.len() - 1 - i] == new[new.len() - 1 - i])
        .count();
    let start = prefix.saturating_sub(CONTEXT_LINES);
    let trailing = suffix.min(CONTEXT_LINES);
    let (old_end, new_end) = (old.len() - suffix, new.len() - suffix);

    let range = |end: usize| format!("{},{}", start + 1, end + trailing - start);
    let mut lines = vec![format!("@@ -{} +{} @@", range(old_end), range(new_end))];
    lines.extend(old[start..prefix].iter().map(|line| format!(" {line}")));
    lines.extend(old[prefix..old_end].iter().map(|line| format!("-{line}")));
    lines.extend(new[prefix..new_end].iter().map(|line| format!("+{line}")));
    lines.extend(
        old[old_end..old_end + trailing]
            .iter()
            .map(|line| format!(" {line}")),
    );
    lines.join("\n")
}

/// Orders tree paths the way every `explain` list does.
pub fn path_order(a: &str, b: &str) -> Ordering {
    utf16_cmp(a, b)
}
