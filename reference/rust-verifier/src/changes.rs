//! What changed inside the files of two trees, with bounded contents (§18.4, §19.4), and the
//! comparison of a policy with the one it was copied from (§4.8).

use serde_json::{Map, Value, json};

use crate::error::{Code, Result, ensure, err};
use crate::fields::Fields;
use crate::jcs::{sorted_keys, utf16_cmp};
use crate::json::{MAX_SAFE_INTEGER, read};
use crate::manifest::{FileEntry, Tree, check_blob};
use crate::state::{Entry, State, changed_paths};
use crate::verify::Blobs;

const MAX_JSON_DEPTH: usize = 32;
/// Arrays longer than this are reported as one change instead of index by index.
const MAX_INDEXED_ARRAY: usize = 64;
const CONTEXT_LINES: usize = 3;
/// The mode an absent side counts as.
const REGULAR_FILE_MODE: &str = "100644";

#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    pub max_changes: u64,
    pub max_json_bytes: u64,
    pub max_text_patch_bytes: u64,
}

impl Bounds {
    pub fn parse(value: Option<&Value>) -> Result<Self> {
        let empty = Value::Object(Map::new());
        let mut fields = Fields::new(value.unwrap_or(&empty), "bounds")?;
        let mut bound = |name, default| {
            let bound = fields.opt_integer(name, 1, MAX_SAFE_INTEGER)?;
            Ok(bound.unwrap_or(default))
        };
        let bounds = Self {
            max_changes: bound("maxChanges", 256)?,
            max_json_bytes: bound("maxJsonBytes", 65_536)?,
            max_text_patch_bytes: bound("maxTextPatchBytes", 16_384)?,
        };
        fields.finish()?;
        Ok(bounds)
    }
}

/// `changes(store, from, to, { bounds?, blobs? })` (§18.4).
pub fn changes(
    state: &State,
    from: &str,
    to: &str,
    bounds: Option<&Value>,
    blobs: Option<&Blobs>,
) -> Result<Value> {
    let bounds = Bounds::parse(bounds)?;
    let sides = [from, to].map(|digest| state.resolve_tree(digest));
    // Every digest resolves before any kind is judged, and every kind before any mode.
    for code in [Code::NotFound, Code::InvalidManifest] {
        if let Some(Err(error)) = sides
            .iter()
            .find(|side| side.as_ref().is_err_and(|error| error.code == code))
        {
            return Err(error.clone());
        }
    }
    let [before, after] = sides;
    let out = describe(Some(before?), Some(after?), blobs, &bounds)?;
    Ok(json!({
        "from": from,
        "to": to,
        "changes": out.changes,
        "evidenceGaps": out.evidence_gaps,
        "truncated": out.truncated,
    }))
}

/// `policyMatchesSource(state, sourceState)` (§4.8).
pub fn policy_matches_source(state: &State, source: &State) -> Result<Value> {
    let Some(claim) = &state.active_policy().policy_source else {
        return err(Code::NotFound, "the active policy names no source");
    };
    ensure(
        claim["repoId"] == source.repo_id(),
        Code::BindingMismatch,
        "the active policy names a source in another repository",
    )?;
    let named = source.find(claim["artifactDigest"].as_str().unwrap_or_default())?;
    ensure(
        named.manifest.carried_policy().is_some(),
        Code::BindingMismatch,
        "the named source carries no policy",
    )?;
    let without_source = |entry: &Entry| {
        let mut policy = entry.manifest.raw["policy"].clone();
        if let Value::Object(members) = &mut policy {
            members.remove("policySource");
        }
        policy
    };
    let before = without_source(named);
    let after = without_source(state.logged(state.active_policy_digest()));
    let mut differences = Vec::new();
    diff_json(Some(&before), Some(&after), String::new(), &mut differences);
    let differences: Vec<Value> = differences.into_iter().map(Value::from_iter).collect();
    Ok(json!({
        "matched": differences.is_empty(),
        "sourcePolicyDigest": named.digest(),
        "differences": differences,
    }))
}

#[derive(Debug, Default)]
pub struct Changes {
    pub changes: Vec<Value>,
    pub evidence_gaps: Vec<Value>,
    pub truncated: bool,
}

/// One side of a change whose content can be shown.
enum Side {
    /// A JSON file and its source text.
    Json(Value, String),
    Text(String),
}

impl Side {
    fn text(&self) -> &str {
        match self {
            Self::Json(_, text) | Self::Text(text) => text,
        }
    }
}

fn is_json_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b".json")
}

/// Classifies the bytes of a file, or says why they are not shown.
fn classify(path: &str, bytes: &[u8]) -> std::result::Result<Side, &'static str> {
    let text = match std::str::from_utf8(bytes) {
        Ok(text) if !bytes.contains(&0) => text.strip_prefix('\u{feff}').unwrap_or(text),
        _ => return Err("binary"),
    };
    if is_json_path(path)
        && let Some(document) = read(text, MAX_JSON_DEPTH)
    {
        if document.depth > MAX_JSON_DEPTH {
            return Err("oversized");
        }
        if document.is_strict() && !document.inexact_number {
            return Ok(Side::Json(document.value, text.to_owned()));
        }
    }
    Ok(Side::Text(text.to_owned()))
}

/// Collects changes up to a cap.
struct Collector {
    max: u64,
    out: Changes,
}

impl Collector {
    fn is_full(&mut self) -> bool {
        let full = self.out.changes.len() as u64 >= self.max;
        self.out.truncated |= full;
        full
    }

    fn push(&mut self, base: &Map<String, Value>, members: Vec<(&str, Value)>) {
        if self.is_full() {
            return;
        }
        let mut change = base.clone();
        change.extend(members.into_iter().map(|(name, v)| (name.to_owned(), v)));
        self.out.changes.push(Value::Object(change));
    }

    fn omit(&mut self, base: &Map<String, Value>, reason: &str) {
        self.push(base, vec![("omittedReason", json!(reason))]);
        self.out.truncated |= reason == "oversized";
    }
}

pub fn describe(
    before: Option<&Tree>,
    after: Option<&Tree>,
    blobs: Option<&Blobs>,
    bounds: &Bounds,
) -> Result<Changes> {
    let mut collector = Collector {
        max: bounds.max_changes,
        out: Changes::default(),
    };
    for path in changed_paths(before, after) {
        if collector.is_full() {
            break;
        }
        let old = before.and_then(|t| t.get(path));
        let new = after.and_then(|t| t.get(path));
        describe_file(&mut collector, path, old, new, blobs, bounds)?;
    }
    Ok(collector.out)
}

fn describe_file(
    collector: &mut Collector,
    path: &str,
    old: Option<&FileEntry>,
    new: Option<&FileEntry>,
    blobs: Option<&Blobs>,
    bounds: &Bounds,
) -> Result<()> {
    let sides = || [old, new].into_iter().flatten();
    let mut base = Map::from_iter([("path".to_owned(), json!(path))]);
    let mode = |side: Option<&FileEntry>| {
        side.map_or(REGULAR_FILE_MODE.to_owned(), |file| file.mode.clone())
    };
    let mode_changed = mode(old) != mode(new);
    for (file, digest_name, mode_name) in [
        (old, "beforeSha256", "beforeMode"),
        (new, "afterSha256", "afterMode"),
    ] {
        if let Some(file) = file {
            base.insert(digest_name.to_owned(), json!(file.sha256));
            if mode_changed {
                base.insert(mode_name.to_owned(), json!(file.mode));
            }
        }
    }
    if let (Some(old), Some(new)) = (old, new)
        && (&old.sha256, old.size) == (&new.sha256, new.size)
    {
        collector.push(&base, Vec::new());
        return Ok(());
    }

    let limit = if is_json_path(path) {
        bounds.max_json_bytes
    } else {
        bounds.max_text_patch_bytes
    };
    if sides().any(|file| file.size > limit) {
        collector.omit(&base, "oversized");
        return Ok(());
    }

    let mut contents = Vec::new();
    let mut gaps = Vec::new();
    for file in sides() {
        match blobs.and_then(|blobs| blobs.get(&file.sha256)) {
            Some(bytes) => {
                check_blob(bytes, &file.sha256, file.size)?;
                contents.push(classify(path, bytes));
            }
            None => gaps.push(json!({
                "code": "blob_unavailable",
                "path": path,
                "sha256": file.sha256,
                "message": format!(
                    "Blob content for \"{path}\" is unavailable; only file hashes are reported."
                ),
            })),
        }
    }
    if !gaps.is_empty() {
        collector.omit(&base, "blob_unavailable");
        collector.out.evidence_gaps.extend(gaps);
        return Ok(());
    }
    for reason in ["binary", "oversized"] {
        if contents.iter().any(|c| matches!(c, Err(r) if *r == reason)) {
            collector.omit(&base, reason);
            return Ok(());
        }
    }
    let mut contents = contents.into_iter().flatten();
    let old_side = old.and_then(|_| contents.next());
    let new_side = new.and_then(|_| contents.next());

    let mut both_json = false;
    match (&old_side, &new_side) {
        (Some(Side::Json(a, _)), Some(Side::Json(b, _))) if a != b => {
            let mut differences = Vec::new();
            diff_json(Some(a), Some(b), String::new(), &mut differences);
            for members in differences {
                collector.push(&base, members);
            }
            return Ok(());
        }
        (Some(Side::Json(a, a_text)), Some(Side::Json(b, b_text))) => {
            if a_text == b_text {
                let (before, after) = (a.clone(), b.clone());
                collector.push(
                    &base,
                    vec![("pointer", json!("")), ("before", before), ("after", after)],
                );
                return Ok(());
            }
            both_json = true;
        }
        (None, Some(Side::Json(value, _))) => {
            collector.push(
                &base,
                vec![("pointer", json!("")), ("after", value.clone())],
            );
            return Ok(());
        }
        (Some(Side::Json(value, _)), None) => {
            collector.push(
                &base,
                vec![("pointer", json!("")), ("before", value.clone())],
            );
            return Ok(());
        }
        _ => {}
    }
    let text = |side: &Option<Side>| side.as_ref().map_or("", Side::text).to_owned();
    let patch = text_patch(&text(&old_side), &text(&new_side));
    let limit = bounds.max_text_patch_bytes;
    // JSON files with equal values are limited by the patch and not by the files.
    let files_fit = both_json || sides().all(|file| file.size <= limit);
    if files_fit && patch.len() as u64 <= limit {
        collector.push(&base, vec![("patch", json!(patch))]);
    } else {
        collector.omit(&base, "oversized");
    }
    Ok(())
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
                    .filter(|k| !old.contains_key(*k)),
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
    if text.is_empty() {
        return Vec::new();
    }
    text.strip_suffix('\n')
        .unwrap_or(text)
        .split('\n')
        .collect()
}

/// One unified hunk spanning everything between the common prefix and suffix.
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
    let context = &old[old_end..old_end + trailing];
    lines.extend(context.iter().map(|line| format!(" {line}")));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jcs::sha256_hex;

    /// The changes between two optional `(contents, mode)` versions of `path`.
    fn change(
        path: &str,
        old: Option<(&[u8], &str)>,
        new: Option<(&[u8], &str)>,
        bounds: Value,
    ) -> Changes {
        let mut blobs = Blobs::new();
        let mut tree = |side: Option<(&[u8], &str)>| {
            side.map(|(bytes, mode)| {
                let sha256 = sha256_hex(bytes);
                blobs.insert(sha256.clone(), bytes.to_vec());
                let size = bytes.len() as u64;
                let mode = mode.to_owned();
                Tree::from([(path.to_owned(), FileEntry { sha256, size, mode })])
            })
        };
        let (old, new) = (tree(old), tree(new));
        let bounds = Bounds::parse(Some(&bounds)).unwrap();
        describe(old.as_ref(), new.as_ref(), Some(&blobs), &bounds).unwrap()
    }

    fn strip(mut change: Value) -> Value {
        for name in ["beforeSha256", "afterSha256"] {
            change.as_object_mut().unwrap().remove(name);
        }
        change
    }

    fn modified(path: &str, old: &str, new: &str, bounds: Value) -> (Vec<Value>, bool) {
        let out = change(
            path,
            Some((old.as_bytes(), "100644")),
            Some((new.as_bytes(), "100644")),
            bounds,
        );
        (out.changes.into_iter().map(strip).collect(), out.truncated)
    }

    #[test]
    fn json_is_compared_by_value() {
        let (changes, truncated) = modified(
            "a.JSON",
            r#"{"a/b":1,"x~":[1,2],"same":0}"#,
            r#"{"a/b":2,"x~":[1],"same":0.0,"z":null}"#,
            json!({}),
        );
        assert!(!truncated);
        assert_eq!(
            changes,
            [
                json!({"path": "a.JSON", "pointer": "/a~1b", "before": 1, "after": 2}),
                json!({"path": "a.JSON", "pointer": "/x~0/1", "before": 2}),
                json!({"path": "a.JSON", "pointer": "/z", "after": null}),
            ]
        );
    }

    #[test]
    fn lossy_json_is_text_and_deep_json_is_oversized() {
        let (changes, _) = modified("a.json", r#"{"a":1,"a":2}"#, "{}", json!({}));
        assert_eq!(
            changes[0]["patch"],
            "@@ -1,1 +1,1 @@\n-{\"a\":1,\"a\":2}\n+{}"
        );
        // Depth is checked before losslessness, and only for text that is JSON.
        let deep = format!("{}1e999{}", "[".repeat(33), "]".repeat(33));
        let (changes, truncated) = modified("a.json", "{}", &deep, json!({}));
        assert_eq!(changes[0]["omittedReason"], "oversized");
        assert!(truncated);
        let (changes, truncated) = modified("a.json", "{}", &deep[..40], json!({}));
        assert!(changes[0]["patch"].is_string() && !truncated);
    }

    #[test]
    fn equal_json_shows_formatting_as_a_patch() {
        let (changes, _) = modified("a.json", "{\"a\":1}", "{ \"a\":1.0 }", json!({}));
        assert!(changes[0]["patch"].is_string());
        let (changes, _) = modified("a.json", "[1]", "\u{feff}[1]", json!({}));
        assert_eq!(
            changes,
            [json!({"path": "a.json", "pointer": "", "before": [1], "after": [1]})]
        );
    }

    #[test]
    fn size_comes_before_content() {
        let big = [0u8; 20];
        let out = change(
            "a",
            None,
            Some((&big, "100644")),
            json!({"maxTextPatchBytes": 19}),
        );
        assert_eq!(out.changes[0]["omittedReason"], "oversized");
        assert!(out.truncated);
        let out = change(
            "a",
            None,
            Some((&big, "100644")),
            json!({"maxTextPatchBytes": 20}),
        );
        assert_eq!(out.changes[0]["omittedReason"], "binary");
        assert!(!out.truncated);
    }

    #[test]
    fn modes() {
        let text: &[u8] = b"x\n";
        let out = change(
            "a",
            Some((text, "100644")),
            Some((text, "100755")),
            json!({}),
        );
        assert_eq!(
            strip(out.changes[0].clone()),
            json!({"path": "a", "beforeMode": "100644", "afterMode": "100755"})
        );
        let out = change("a", None, Some((text, "100755")), json!({}));
        assert_eq!(
            strip(out.changes[0].clone()),
            json!({"path": "a", "afterMode": "100755", "patch": "@@ -1,0 +1,1 @@\n+x"})
        );
        let out = change("a", None, Some((text, "100644")), json!({}));
        assert!(out.changes[0].get("afterMode").is_none());
    }

    #[test]
    fn patches_keep_three_lines_of_context_and_changes_are_capped() {
        let old = "1\n2\n3\n4\n5\n6\n7\n8\n9\n";
        let (changes, _) = modified("a", old, &old.replace('5', "five"), json!({}));
        assert_eq!(
            changes[0]["patch"],
            "@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8"
        );
        let (changes, truncated) =
            modified("a.json", "[1,2,3]", "[4,5,6]", json!({"maxChanges": 2}));
        assert_eq!((changes.len(), truncated), (2, true));
    }

    #[test]
    fn every_missing_blob_is_a_gap() {
        let tree = |sha: char| {
            let sha256 = sha.to_string().repeat(64);
            let mode = "100644".to_owned();
            Tree::from([(
                "a".to_owned(),
                FileEntry {
                    sha256,
                    size: 1,
                    mode,
                },
            )])
        };
        let bounds = Bounds::parse(None).unwrap();
        let out = describe(Some(&tree('a')), Some(&tree('b')), None, &bounds).unwrap();
        assert_eq!(out.changes[0]["omittedReason"], "blob_unavailable");
        assert_eq!(out.evidence_gaps.len(), 2);
        assert!(!out.truncated);
    }
}
