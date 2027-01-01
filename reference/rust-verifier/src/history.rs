//! Structural `diff` and `blame` (§18).

use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::error::{Code, Result, ensure, err, valid};
use crate::fields::{Fields, covers, is_digest, is_ref_name, is_tree_path};
use crate::json::MAX_SAFE_INTEGER;
use crate::manifest::{FileEntry, Kind, RefMode, Tree, sorted_paths};
use crate::state::{Entry, State, changed_paths};

const MAX_ENTRIES: u64 = 10_000;
const DEFAULT_ENTRIES: u64 = 1_000;
const MAX_STEPS: u64 = 1_000_000;
const DEFAULT_STEPS: u64 = 100_000;

/// Resolves a typed subject, `{ digest }` or `{ ref }`, to an artifact and the ref it was named by.
pub fn resolve<'a>(state: &'a State, subject: &Value) -> Result<(&'a Arc<Entry>, Option<String>)> {
    let mut fields = Fields::new(subject, "subject")?;
    let digest = fields.opt_text("digest", is_digest)?;
    let name = fields.opt_text("ref", is_ref_name)?;
    fields.finish()?;
    match (digest, name) {
        (Some(digest), None) => Ok((state.find(&digest)?, None)),
        (None, Some(name)) => match state.head(&name) {
            Some(head) => Ok((state.logged(head), Some(name))),
            None => err(Code::NotFound, format!("{name} is unknown or unborn")),
        },
        _ => err(
            Code::InvalidManifest,
            "a subject is exactly one of digest and ref",
        ),
    }
}

fn read_bounds(bounds: Option<&Value>, with_steps: bool) -> Result<(usize, u64)> {
    let empty = Value::Object(Map::new());
    let mut fields = Fields::new(bounds.unwrap_or(&empty), "bounds")?;
    let entries = fields
        .opt_integer("maxEntries", 1, MAX_ENTRIES)?
        .unwrap_or(DEFAULT_ENTRIES);
    let mut steps = DEFAULT_STEPS;
    if with_steps {
        steps = fields
            .opt_integer("maxSteps", 1, MAX_STEPS)?
            .unwrap_or(DEFAULT_STEPS);
    }
    fields.finish()?;
    Ok((entries as usize, steps))
}

fn mode_of(entry: &Entry) -> RefMode {
    entry
        .manifest
        .target()
        .map_or(RefMode::Tree, |(_, mode)| mode)
}

fn file_json(file: &FileEntry) -> Value {
    json!({"sha256": file.sha256, "size": file.size, "mode": file.mode})
}

fn with_path(path: &str, mut value: Value) -> Value {
    value["path"] = path.into();
    value
}

/// `diff(store, fromDigest, toDigest, bounds?)` (§18.1).
pub fn diff(state: &State, from: &str, to: &str, bounds: Option<&Value>) -> Result<Value> {
    let (max_entries, _) = read_bounds(bounds, false)?;
    let (from, to) = (state.find(from)?, state.find(to)?);
    valid(
        [from, to]
            .iter()
            .all(|e| e.kind().is_content() || e.kind() == Kind::Stage),
        "only content artifacts and stages can be compared",
    )?;
    ensure(
        mode_of(from) == mode_of(to),
        Code::RefModeMismatch,
        "a tree artifact cannot be compared with a log artifact",
    )?;
    match mode_of(from) {
        RefMode::Tree => Ok(diff_trees(from, to)),
        RefMode::Log => diff_logs(state, from, to, max_entries),
    }
}

fn diff_trees(from: &Entry, to: &Entry) -> Value {
    let (before, after) = (from.tree.as_deref(), to.tree.as_deref());
    let (mut added, mut modified, mut deleted) = (Vec::new(), Vec::new(), Vec::new());
    for path in changed_paths(before, after) {
        let of = |tree: Option<&Tree>| tree.and_then(|t| t.get(path)).map(file_json);
        match (of(before), of(after)) {
            (Some(before), Some(after)) => {
                modified.push(json!({"path": path, "before": before, "after": after}));
            }
            (Some(before), None) => deleted.push(with_path(path, before)),
            (None, after) => added.push(with_path(path, after.unwrap_or_default())),
        }
    }
    let total = before.map_or(0, Tree::len);
    json!({
        "mode": "tree",
        "from": from.digest(),
        "to": to.digest(),
        "stats": {
            "added": added.len(),
            "modified": modified.len(),
            "deleted": deleted.len(),
            "unchanged": total - modified.len() - deleted.len(),
        },
        "added": added,
        "modified": modified,
        "deleted": deleted,
    })
}

fn diff_logs(
    state: &State,
    from: &Arc<Entry>,
    to: &Arc<Entry>,
    max_entries: usize,
) -> Result<Value> {
    let name = |entry: &Entry| entry.manifest.target().map(|(name, _)| name.to_owned());
    let reference = name(from);
    ensure(
        from.kind().is_content() && name(to) == reference,
        Code::BindingMismatch,
        "a log diff starts at an artifact on the same ref",
    )?;
    let from_length = log_end(state, from);
    let mut appended = Vec::new();
    let mut to_length = from_length;
    let mut push = |entry: &Entry| {
        for item in state.appended(entry) {
            let mut line = item.to_json();
            line["index"] = to_length.into();
            line["appendedBy"] = entry.digest().into();
            to_length += 1;
            appended.push(line);
        }
    };
    if to.kind() == Kind::Stage {
        push(to);
    } else {
        let chain = state.log_chain(to);
        let at = chain.iter().position(|(e, _)| e.digest() == from.digest());
        let Some(at) = at else {
            return err(Code::BindingMismatch, "from is not an ancestor of to");
        };
        for (entry, _) in &chain[at + 1..] {
            push(entry);
        }
    }
    let truncated = appended.len() > max_entries;
    appended.truncate(max_entries);
    Ok(json!({
        "mode": "log",
        "ref": reference,
        "from": from.digest(),
        "to": to.digest(),
        "fromLength": from_length,
        "toLength": to_length,
        "truncated": truncated,
        "appended": appended,
    }))
}

/// The number of entries on a log ref after `entry`.
fn log_end(state: &State, entry: &Arc<Entry>) -> u64 {
    state.log_chain(entry).last().map_or(0, |(entry, first)| {
        first + state.appended(entry).len() as u64
    })
}

/// Counts moves through history against a budget shared by every line.
struct Steps(u64);

impl Steps {
    /// Takes `count` steps, or returns `None` when the budget cannot cover them.
    fn take(&mut self, count: u64) -> Option<()> {
        self.0 = self.0.checked_sub(count)?;
        Some(())
    }
}

/// `blame(store, subject, pathOrRange, bounds?)` (§18.2).
pub fn blame(
    state: &State,
    subject: &Value,
    path_or_range: &Value,
    bounds: Option<&Value>,
) -> Result<Value> {
    let (max_entries, max_steps) = read_bounds(bounds, true)?;
    let (entry, name) = resolve(state, subject)?;
    valid(entry.kind().is_content(), "blame needs a content artifact")?;
    let mut steps = Steps(max_steps);
    let (lines, truncated) = match mode_of(entry) {
        RefMode::Tree => blame_tree(state, entry, path_or_range, max_entries, &mut steps)?,
        RefMode::Log => blame_log(state, entry, path_or_range, max_entries, &mut steps)?,
    };
    let mut out = json!({
        "mode": mode_of(entry).name(),
        "subject": entry.digest(),
        "truncated": truncated,
        "lines": lines,
    });
    if let Some(name) = name {
        out["ref"] = name.into();
    }
    Ok(out)
}

type Lines = (Vec<Value>, bool);

fn blame_tree(
    state: &State,
    subject: &Arc<Entry>,
    path: &Value,
    max_entries: usize,
    steps: &mut Steps,
) -> Result<Lines> {
    let Some(path) = path.as_str().filter(|p| p.is_empty() || is_tree_path(p)) else {
        return err(Code::InvalidManifest, "not a path, a prefix, or \"\"");
    };
    let tree = subject.tree.as_deref();
    let tree = tree.expect("the subject is a tree artifact");
    let covered: Vec<&str> = sorted_paths(tree)
        .into_iter()
        .filter(|p| path.is_empty() || covers(path, p))
        .collect();
    let mut lines = Vec::new();
    for path in covered.iter().take(max_entries) {
        let file = &tree[*path];
        let Some((origin, stage)) = tree_origin(state, subject, path, file, steps) else {
            return Ok((lines, true));
        };
        let mut line = with_path(path, file_json(file));
        attribute(state, &mut line, origin, stage);
        lines.push(line);
    }
    Ok((lines, covered.len() > max_entries))
}

/// The artifact that put `file` at `path`, and the stage that introduced it.
fn tree_origin<'a>(
    state: &'a State,
    subject: &'a Arc<Entry>,
    path: &str,
    file: &FileEntry,
    steps: &mut Steps,
) -> Option<(&'a Arc<Entry>, Option<&'a Arc<Entry>>)> {
    let carries = |entry: &Entry| entry.tree.as_ref().and_then(|t| t.get(path)) == Some(file);
    let mut origin = subject;
    while let Some(parent) = origin.manifest.parents().first() {
        let parent = state.logged(parent);
        if !(parent.is_tree_artifact() && carries(parent)) {
            break;
        }
        steps.take(1)?;
        origin = parent;
    }
    let Some(promote) = origin.manifest.as_promote() else {
        return Some((origin, None));
    };
    let mut stage = state.logged(&promote.source_stages[0]);
    loop {
        let sources = stage.as_stage().source_stages.iter().flatten();
        let introduced = sources.map(|digest| state.logged(digest)).find(|source| {
            carries(source) && !carries(state.logged(&source.as_stage().base_commit))
        });
        let Some(source) = introduced else {
            return Some((origin, Some(stage)));
        };
        steps.take(1)?;
        stage = source;
    }
}

fn blame_log(
    state: &State,
    subject: &Arc<Entry>,
    range: &Value,
    max_entries: usize,
    steps: &mut Steps,
) -> Result<Lines> {
    let mut fields = Fields::new(range, "range")?;
    let start = fields.integer("start", 0, MAX_SAFE_INTEGER)?;
    let end = fields.integer("end", 0, MAX_SAFE_INTEGER)?;
    fields.finish()?;
    valid(
        start <= end && end <= log_end(state, subject),
        "the range is out of bounds",
    )?;
    let chain = state.log_chain(subject);
    let mut lines = Vec::new();
    for index in (start..end).take(max_entries) {
        let at = chain.partition_point(|(_, first)| *first <= index) - 1;
        if steps.take((chain.len() - 1 - at) as u64).is_none() {
            return Ok((lines, true));
        }
        let (origin, first) = chain[at];
        let mut offset = (index - first) as usize;
        let mut source = origin;
        let mut stage = None;
        if let Some(promote) = origin.manifest.as_promote() {
            for digest in &promote.source_stages {
                source = state.logged(digest);
                let count = state.appended(source).len();
                if offset < count {
                    break;
                }
                offset -= count;
            }
            stage = Some(source);
        }
        let mut line = state.appended(source)[offset].to_json();
        line["index"] = index.into();
        attribute(state, &mut line, origin, stage);
        lines.push(line);
    }
    Ok((lines, end - start > max_entries as u64))
}

/// Adds who is behind a line: its origin, and the stage that origin landed it from.
fn attribute(state: &State, line: &mut Value, origin: &Entry, stage: Option<&Arc<Entry>>) {
    let reference = origin.manifest.target().map_or("main", |(name, _)| name);
    line["origin"] = json!({
        "digest": origin.digest(),
        "kind": origin.kind().name(),
        "seq": origin.seq,
        "signedAt": origin.signed_at(),
        "ref": reference,
    });
    let promote = origin.manifest.as_promote();
    line["sourceStages"] = json!(promote.map_or(&[][..], |p| &p.source_stages));
    let source = stage.map_or(origin, Arc::as_ref);
    line["authorKeyIds"] = json!(source.manifest.author_key_ids());
    if let Some(delegation) = state.attribution(source, true) {
        line["delegation"] = delegation;
    }
    if let Some(stage) = stage {
        line["stage"] = json!({
            "digest": stage.digest(),
            "seq": stage.seq,
            "signedAt": stage.signed_at(),
        });
        line["promoterKeyIds"] = json!(origin.manifest.author_key_ids());
    }
}
