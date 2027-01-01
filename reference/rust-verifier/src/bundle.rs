//! Portable NDJSON bundles and delta sync (§16).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::checkpoint::{
    Checkpoint, CheckpointOptions, Pin, VerifiedCheckpoint, verify_checkpoint,
};
use crate::crypto::{decode_b64u, encode_b64u};
use crate::error::{Code, Error, Result, ensure, err, valid};
use crate::fields::{Fields, is_digest, is_fingerprint, is_log_id, is_repo_id};
use crate::jcs::canonicalize;
use crate::json::MAX_SAFE_INTEGER;
use crate::manifest::{
    Body, Kind, MAX_MANIFEST_BYTES, Manifest, VERSION, check_blob, decode_canonical,
};
use crate::state::State;
use crate::verify::{Blobs, Logged, Options, extend, verify_repository};

/// The longest record that is read unless the caller says otherwise, without its line feed (§16.3).
pub const DEFAULT_MAX_RECORD_BYTES: usize = 67_108_864;
/// No canonical record other than a blob record is longer: a manifest, and room for the record
/// around it.
const MAX_PLAIN_RECORD_BYTES: usize = MAX_MANIFEST_BYTES + 1_024;
/// How every canonical blob record begins, and no other record.
const BLOB_RECORD_START: &[u8] = b"{\"bytes\":";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Full,
    Delta,
}

#[derive(Clone, Debug)]
pub struct Header {
    /// A claim. Only an `expectedId` from a trusted source identifies a repository.
    pub repo_id: String,
    pub log_id: String,
    pub mode: Mode,
    pub from_seq: u64,
    pub to_seq: u64,
    pub has_blobs: bool,
    pub head_state_fingerprint: String,
    /// Present exactly on a delta.
    pub base_state_fingerprint: Option<String>,
}

impl Header {
    fn parse(fields: &mut Fields<'_>) -> Result<Self> {
        fields.literal("version", VERSION)?;
        let mode = match fields
            .text("mode", |m| matches!(m, "full" | "delta"))?
            .as_str()
        {
            "full" => Mode::Full,
            _ => Mode::Delta,
        };
        let header = Self {
            repo_id: fields.text("repoId", is_repo_id)?,
            log_id: fields.text("logId", is_log_id)?,
            mode,
            from_seq: fields.timestamp("fromSeq")?,
            to_seq: fields.timestamp("toSeq")?,
            has_blobs: fields.text("blobs", |b| matches!(b, "all" | "none"))? == "all",
            head_state_fingerprint: fields.text("headStateFingerprint", is_fingerprint)?,
            base_state_fingerprint: fields.opt_text("baseStateFingerprint", is_fingerprint)?,
        };
        let is_delta = mode == Mode::Delta;
        valid(
            (header.from_seq >= 1) == is_delta
                && header.base_state_fingerprint.is_some() == is_delta
                && header.from_seq <= header.to_seq,
            "the header's range does not fit its mode",
        )?;
        Ok(header)
    }
}

#[derive(Clone, Debug)]
pub struct CheckpointRecord {
    pub at_seq: u64,
    pub checkpoint: Checkpoint,
}

/// A decoded bundle: every record is valid in itself and consistent with the others.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub header: Header,
    pub artifacts: Vec<Logged>,
    pub blobs: Blobs,
    pub checkpoints: Vec<CheckpointRecord>,
}

/// Progress through the fixed record order of §16.2.
#[derive(Default)]
struct Decoder {
    header: Option<Header>,
    artifacts: Vec<Logged>,
    blobs: BTreeMap<String, Vec<u8>>,
    checkpoints: Vec<CheckpointRecord>,
    end: Option<(u64, u64, u64, u64)>,
}

impl Bundle {
    /// Decodes a bundle, reporting the first failure in stream order (§16.3).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Self::decode_within(bytes, DEFAULT_MAX_RECORD_BYTES)
    }

    /// Decodes a bundle none of whose records may be longer than `max_record_bytes`.
    pub fn decode_within(bytes: &[u8], max_record_bytes: usize) -> Result<Self> {
        let mut decoder = Decoder::default();
        let mut rest = bytes;
        while let Some(length) = rest.iter().position(|b| *b == b'\n') {
            check_record_length(&rest[..length], max_record_bytes)?;
            decoder.line(&rest[..length])?;
            rest = &rest[length + 1..];
        }
        check_record_length(rest, max_record_bytes)?;
        ensure(
            rest.is_empty() && !bytes.is_empty(),
            Code::BundleTruncated,
            "the stream does not end with a line feed",
        )?;
        decoder.finish()
    }
}

/// Step 1 of §16.3: whether a record, or the part of it that the stream holds, is too long to read.
fn check_record_length(line: &[u8], max_record_bytes: usize) -> Result<()> {
    if !line.starts_with(BLOB_RECORD_START) && MAX_PLAIN_RECORD_BYTES <= max_record_bytes {
        return valid(
            line.len() <= MAX_PLAIN_RECORD_BYTES,
            "a record other than a blob is longer than any manifest allows",
        );
    }
    ensure(
        line.len() <= max_record_bytes,
        Code::PayloadTooLarge,
        "a record is longer than this decoder reads",
    )
}

impl Decoder {
    fn line(&mut self, line: &[u8]) -> Result<()> {
        let Ok(text) = std::str::from_utf8(line) else {
            return err(Code::InvalidManifest, "a line is not UTF-8");
        };
        ensure(!text.is_empty(), Code::DigestMismatch, "a line is empty")?;
        let record = decode_canonical(text)?;
        let mut fields = Fields::new(&record, "record")?;
        let kind = fields.text("type", |_| true)?;
        let Some(header) = &self.header else {
            valid(kind == "bundle", "the first record is not a header")?;
            self.header = Some(Header::parse(&mut fields)?);
            return fields.finish();
        };
        valid(self.end.is_none(), "a record follows the end record")?;
        let (from_seq, to_seq) = (header.from_seq, header.to_seq);
        let is_delta = header.mode == Mode::Delta;
        match kind.as_str() {
            "artifact" => {
                let seq = fields.integer("seq", 1, to_seq)?;
                let digest = fields.text("digest", is_digest)?;
                let manifest = fields.need("manifest")?;
                fields.finish()?;
                valid(
                    self.blobs.is_empty()
                        && self.checkpoints.is_empty()
                        && self.artifacts.last().is_none_or(|last| last.seq < seq),
                    "an artifact record is out of order",
                )?;
                let manifest = Manifest::parse(manifest.clone())?;
                ensure(
                    manifest.digest == digest,
                    Code::DigestMismatch,
                    "an artifact does not match its digest",
                )?;
                valid(
                    !is_delta || seq > from_seq || manifest.can_lack_durability(),
                    "a prerequisite is not a stage, an approval, or an ephemeral record",
                )?;
                self.artifacts.push(Logged {
                    seq,
                    manifest: Arc::new(manifest),
                });
            }
            "blob" => {
                let sha256 = fields.text("sha256", is_digest)?;
                let size = fields.integer("size", 0, MAX_SAFE_INTEGER)?;
                let bytes = fields.text("bytes", |_| true)?;
                fields.finish()?;
                let Some(bytes) = decode_b64u(&bytes) else {
                    return err(Code::InvalidManifest, "blob bytes are not base64url");
                };
                valid(
                    self.checkpoints.is_empty()
                        && self.blobs.last_key_value().is_none_or(|(k, _)| *k < sha256),
                    "a blob record is out of order",
                )?;
                check_blob(&bytes, &sha256, size)?;
                self.blobs.insert(sha256, bytes);
            }
            "checkpoint" => {
                let at_seq = fields.integer("atSeq", 0, to_seq)?;
                let digest = fields.text("digest", is_digest)?;
                let checkpoint = Checkpoint::parse(fields.need("checkpoint")?.clone())?;
                fields.finish()?;
                let previous = self.checkpoints.last();
                valid(
                    previous.is_none_or(|p| p.checkpoint.version + 1 == checkpoint.version),
                    "checkpoint versions are not consecutive",
                )?;
                ensure(
                    checkpoint.digest == digest,
                    Code::DigestMismatch,
                    "a checkpoint does not match its digest",
                )?;
                self.checkpoints
                    .push(CheckpointRecord { at_seq, checkpoint });
            }
            "end" => {
                let mut count = |name| fields.integer(name, 0, MAX_SAFE_INTEGER);
                self.end = Some((
                    count("artifactCount")?,
                    count("blobCount")?,
                    count("checkpointCount")?,
                    count("toSeq")?,
                ));
                fields.finish()?;
                valid(
                    self.checkpoints
                        .last()
                        .is_none_or(|last| last.at_seq >= from_seq),
                    "the offered checkpoint precedes the bundle's range",
                )?;
            }
            _ => return err(Code::InvalidManifest, "unknown or misplaced record type"),
        }
        Ok(())
    }

    fn finish(self) -> Result<Bundle> {
        let counts = (
            self.artifacts.len() as u64,
            self.blobs.len() as u64,
            self.checkpoints.len() as u64,
        );
        let header = self
            .header
            .filter(|h| self.end == Some((counts.0, counts.1, counts.2, h.to_seq)));
        let Some(header) = header else {
            return err(
                Code::BundleTruncated,
                "the bundle has no consistent end record",
            );
        };
        let named: HashSet<&str> = self
            .artifacts
            .iter()
            .flat_map(|item| item.manifest.blobs())
            .map(|(sha256, _)| sha256)
            .collect();
        valid(
            self.blobs
                .keys()
                .all(|sha256| named.contains(sha256.as_str()))
                && (header.has_blobs || self.blobs.is_empty()),
            "a blob record is not named by any artifact",
        )?;
        if header.has_blobs
            && let Some(missing) = named.iter().filter(|s| !self.blobs.contains_key(**s)).min()
        {
            return Err(
                Error::new(Code::BlobUnavailable, "the bundle lacks a blob it promises")
                    .with("sha256", *missing),
            );
        }
        Ok(Bundle {
            header,
            artifacts: self.artifacts,
            blobs: self.blobs.into_iter().collect(),
            checkpoints: self.checkpoints,
        })
    }
}

/// What an exporter offers besides its log.
#[derive(Clone, Copy, Default)]
pub struct ExportOptions<'a> {
    pub log_id: &'a str,
    /// The exporter's `lastSeq` (§16.1). Absent, the `seq` of the last artifact it holds. It can be
    /// greater, because collection removes artifacts from the end of a log too, and never less.
    pub to_seq: Option<u64>,
    /// The cursor a delta starts after. Absent, or 0, for a full bundle (§16.6).
    pub since_seq: Option<u64>,
    /// Writes every blob the exported artifacts name.
    pub blobs: Option<&'a Blobs>,
    /// Checkpoints to include, as `(atSeq, checkpoint)` in version order.
    pub checkpoints: &'a [(u64, Value)],
}

/// Writes a full or delta bundle of `state` (§16.2).
pub fn export(state: &State, options: ExportOptions<'_>) -> Result<String> {
    let from_seq = options.since_seq.unwrap_or(0);
    let to_seq = options.to_seq.unwrap_or(state.last_seq());
    ensure(
        to_seq >= state.last_seq(),
        Code::InvalidManifest,
        "toSeq is before the last artifact of the log",
    )?;
    ensure(
        from_seq <= to_seq,
        Code::CursorStale,
        "the cursor is ahead of the log",
    )?;
    let base = (from_seq > 0).then(|| state.at_seq(from_seq));
    ensure(
        !base.as_ref().is_some_and(State::is_empty),
        Code::CursorStale,
        "the cursor precedes the repository",
    )?;
    let wanted = base.as_ref().map(|base| prerequisites(state, base));
    let artifacts: Vec<_> = state
        .entries()
        .iter()
        .filter(|entry| {
            entry.seq > from_seq || wanted.as_ref().is_some_and(|w| w.contains(entry.digest()))
        })
        .collect();

    let mut records = vec![json!({
        "type": "bundle",
        "version": VERSION,
        "repoId": state.repo_id(),
        "logId": options.log_id,
        "mode": if base.is_some() { "delta" } else { "full" },
        "fromSeq": from_seq,
        "toSeq": to_seq,
        "blobs": if options.blobs.is_some() { "all" } else { "none" },
        "headStateFingerprint": state.fingerprint().state_fingerprint,
    })];
    if let Some(base) = &base {
        records[0]["baseStateFingerprint"] = base.fingerprint().state_fingerprint.into();
    }
    let mut named = BTreeMap::new();
    for entry in &artifacts {
        named.extend(entry.manifest.blobs());
        records.push(json!({
            "type": "artifact",
            "seq": entry.seq,
            "digest": entry.digest(),
            "manifest": entry.manifest.raw,
        }));
    }
    let mut blob_count = 0;
    if let Some(blobs) = options.blobs {
        blob_count = named.len();
        for (sha256, size) in named {
            let Some(bytes) = blobs.get(sha256) else {
                return Err(
                    Error::new(Code::BlobUnavailable, "the exporter lacks a blob")
                        .with("sha256", sha256),
                );
            };
            records.push(json!({
                "type": "blob", "sha256": sha256, "size": size, "bytes": encode_b64u(bytes),
            }));
        }
    }
    for (at_seq, checkpoint) in options.checkpoints {
        records.push(json!({
            "type": "checkpoint",
            "atSeq": at_seq,
            "digest": crate::manifest::signed_digest(checkpoint),
            "checkpoint": checkpoint,
        }));
    }
    records.push(json!({
        "type": "end",
        "artifactCount": artifacts.len(),
        "blobCount": blob_count,
        "checkpointCount": options.checkpoints.len(),
        "toSeq": to_seq,
    }));
    Ok(records.iter().map(|r| canonicalize(r) + "\n").collect())
}

/// What a manifest points at that may not be durable, which a replica has to hold before it.
fn stages_named_by(manifest: &Manifest) -> &[String] {
    match &manifest.body {
        Body::Approval { target_digest, .. } => std::slice::from_ref(target_digest),
        Body::Record(record) => &record.target_digests,
        Body::Promote(promote) => &promote.source_stages,
        Body::Stage(stage) => stage.source_stages.as_deref().unwrap_or_default(),
        _ => &[],
    }
}

/// The stages, approvals, and ephemeral records logged by `base` that a replica at `base` may lack
/// and the range needs (§16.2).
fn prerequisites<'a>(state: &'a State, base: &State) -> HashSet<&'a str> {
    let (logged, range) = state.entries().split_at(base.entries().len());
    let open: HashMap<&str, &Manifest> = logged
        .iter()
        .filter(|entry| !base.is_durable(entry.digest()))
        .map(|entry| (entry.digest(), &*entry.manifest))
        .collect();
    let mut about: HashMap<&str, Vec<&str>> = HashMap::new();
    for (digest, manifest) in &open {
        if manifest.kind != Kind::Stage {
            for stage in stages_named_by(manifest) {
                about.entry(stage).or_default().push(digest);
            }
        }
    }
    let made_durable = open.keys().copied().filter(|d| state.is_durable(d));
    let named = range
        .iter()
        .flat_map(|entry| stages_named_by(&entry.manifest));
    let mut wanted: Vec<&str> = made_durable.chain(named.map(String::as_str)).collect();
    let mut needed = HashSet::new();
    while let Some(digest) = wanted.pop() {
        let Some(manifest) = open.get(digest) else {
            continue;
        };
        if needed.insert(digest) {
            wanted.extend(stages_named_by(manifest).iter().map(String::as_str));
            wanted.extend(about.get(digest).into_iter().flatten());
        }
    }
    needed
}

#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyOptions<'a> {
    pub expected_id: Option<&'a str>,
    pub verify_blobs: bool,
    pub require_checkpoint: bool,
    pub pin: Option<&'a Pin>,
    pub expected_head_fingerprint: Option<&'a str>,
}

/// A verified bundle: the state it holds and the result members that §16.4 and §16.5 share.
#[derive(Clone, Debug)]
pub struct Verified {
    pub state: State,
    pub checkpoint: Option<VerifiedCheckpoint>,
    pub result: Value,
}

/// Steps that a full bundle and a delta share once the artifacts have verified.
fn attest(
    bundle: &Bundle,
    state: &State,
    options: VerifyOptions<'_>,
) -> Result<(Option<VerifiedCheckpoint>, Value)> {
    let fingerprint = state.fingerprint();
    ensure(
        fingerprint.state_fingerprint == bundle.header.head_state_fingerprint,
        Code::DigestMismatch,
        "headStateFingerprint is not that of the verified state",
    )?;
    ensure(
        options
            .expected_head_fingerprint
            .is_none_or(|expected| expected == fingerprint.state_fingerprint),
        Code::DigestMismatch,
        "the state is not the expected one",
    )?;
    let offered = bundle.checkpoints.last();
    ensure(
        offered.is_some() || !options.require_checkpoint,
        Code::CheckpointRequired,
        "the bundle has no checkpoint",
    )?;
    let checkpoint = offered
        .map(|offered| {
            let earlier = &bundle.checkpoints[..bundle.checkpoints.len() - 1];
            let intermediates: Vec<Value> =
                earlier.iter().map(|c| c.checkpoint.raw.clone()).collect();
            let at = state.at_seq(offered.at_seq);
            ensure(
                !at.is_empty(),
                Code::BindingMismatch,
                "atSeq precedes the repository",
            )?;
            verify_checkpoint(
                &at,
                &offered.checkpoint,
                CheckpointOptions {
                    pin: options.pin,
                    intermediates: &intermediates,
                    timestamp_hook: None,
                },
            )
        })
        .transpose()?;
    let at_seq = offered.map_or(0, |offered| offered.at_seq);
    let attested = if options.expected_head_fingerprint.is_some() {
        bundle.header.to_seq
    } else {
        at_seq
    };
    let mut out = json!({
        "repoId": state.repo_id(),
        "fingerprint": fingerprint.to_json(),
        "attestedThroughSeq": attested,
    });
    if let Some(checkpoint) = &checkpoint {
        out["checkpoint"] = checkpoint.to_json();
        out["checkpoint"]["atSeq"] = at_seq.into();
    }
    Ok((checkpoint, out))
}

/// `verifyBundle` for a full bundle (§16.4).
pub fn verify_bundle(bundle: &Bundle, options: VerifyOptions<'_>) -> Result<Verified> {
    valid(bundle.header.mode == Mode::Full, "the bundle is a delta")?;
    let state = verify_repository(
        &bundle.artifacts,
        Options {
            blobs: options.verify_blobs.then_some(&bundle.blobs),
            expected_id: options.expected_id,
        },
    )?;
    ensure(
        bundle.header.repo_id == state.repo_id(),
        Code::BindingMismatch,
        "the header names another repository than the artifacts",
    )?;
    let (checkpoint, mut result) = attest(bundle, &state, options)?;
    let refs: Vec<Value> = state
        .refs()
        .iter()
        .map(|(name, r)| {
            let mut out = json!({"ref": name, "mode": r.mode.name()});
            if let Some(head) = &r.head {
                out["head"] = head.as_str().into();
            }
            out
        })
        .collect();
    result["logId"] = bundle.header.log_id.as_str().into();
    result["toSeq"] = bundle.header.to_seq.into();
    result["artifactCount"] = bundle.artifacts.len().into();
    result["blobCount"] = bundle.blobs.len().into();
    result["activePolicyDigest"] = state.active_policy_digest().into();
    result["refs"] = refs.into();
    Ok(Verified {
        state,
        checkpoint,
        result,
    })
}

/// A verified log that follows another by applying its deltas.
#[derive(Clone, Debug)]
pub struct Replica {
    pub state: State,
    pub log_id: String,
    pub seq: u64,
    pub pin: Option<Pin>,
}

/// `applyDelta` (§16.5). Returns the replica after the delta, and the result. The replica passed in
/// is never changed. With `blobs`, the replica's own, every artifact the delta adds has its blobs
/// checked.
pub fn apply_delta(
    replica: &Replica,
    bundle: &Bundle,
    blobs: Option<&Blobs>,
    require_checkpoint: bool,
    expected_head_fingerprint: Option<&str>,
) -> Result<(Replica, Value)> {
    let header = &bundle.header;
    valid(header.mode == Mode::Delta, "the bundle is not a delta")?;
    ensure(
        header.repo_id == replica.state.repo_id(),
        Code::BindingMismatch,
        "the delta is for another repository",
    )?;
    let base = replica.state.fingerprint().state_fingerprint;
    ensure(
        header.log_id == replica.log_id
            && header.from_seq == replica.seq
            && header.base_state_fingerprint.as_ref() == Some(&base),
        Code::CursorStale,
        "the delta does not continue from the replica",
    )?;

    let held = replica.state.entries();
    let mut incoming = Vec::new();
    for item in &bundle.artifacts {
        let digest = item.manifest.digest.as_str();
        let is_held = item.seq <= header.from_seq && replica.state.get(digest).is_some();
        let at = held.binary_search_by_key(&item.seq, |entry| entry.seq);
        let occupant = at.ok().map(|at| held[at].digest());
        ensure(
            occupant == is_held.then_some(digest),
            Code::DigestMismatch,
            "an artifact does not have the seq at which the replica holds it, or another one does",
        )?;
        if !is_held {
            incoming.push(item);
        }
    }
    let available = blobs.map(|held| {
        let mut all = held.clone();
        all.extend(bundle.blobs.clone());
        all
    });
    let options = Options {
        blobs: available.as_ref(),
        expected_id: None,
    };
    // What the replica holds was verified when it arrived, so only the incoming artifacts are.
    let mut state = State::default();
    let mut rest = held.iter().peekable();
    for item in &incoming {
        while let Some(entry) = rest.next_if(|entry| entry.seq < item.seq) {
            state.apply(Arc::clone(entry));
        }
        extend(&mut state, std::slice::from_ref(*item), options)?;
    }
    for entry in rest {
        state.apply(Arc::clone(entry));
    }
    ensure(
        state
            .at_seq(header.from_seq)
            .fingerprint()
            .state_fingerprint
            == base,
        Code::DigestMismatch,
        "a prerequisite was durable before the cursor",
    )?;

    let (checkpoint, mut result) = attest(
        bundle,
        &state,
        VerifyOptions {
            require_checkpoint,
            pin: replica.pin.as_ref(),
            expected_head_fingerprint,
            ..VerifyOptions::default()
        },
    )?;
    result["cursor"] = json!({"logId": header.log_id, "seq": header.to_seq});
    result["appliedCount"] = incoming.len().into();
    let next = Replica {
        state,
        log_id: header.log_id.clone(),
        seq: header.to_seq,
        pin: checkpoint
            .map(|checkpoint| checkpoint.next_pin)
            .or_else(|| replica.pin.clone()),
    };
    Ok((next, result))
}

/// Discards stages that are not durable, every stage built from one, and the approvals and
/// ephemeral records of either (§13.3).
pub fn collect(state: &State, digests: &[String]) -> Result<Vec<Logged>> {
    for digest in digests {
        valid(
            state.find(digest)?.kind() == Kind::Stage && !state.is_durable(digest),
            "only a stage that is not durable can be collected",
        )?;
    }
    let gone = |digest: &str| digests.iter().any(|d| d == digest);
    let collected = |digest: &str| {
        gone(digest)
            || state
                .get(digest)
                .is_some_and(|e| e.lineage.iter().any(|d| gone(d)))
    };
    Ok(state
        .entries()
        .iter()
        .filter(|entry| {
            let record = entry.manifest.as_record().filter(|r| r.is_ephemeral);
            !collected(entry.digest())
                && !entry.manifest.approval_target().is_some_and(collected)
                && !record.is_some_and(|r| r.target_digests.iter().any(|d| collected(d)))
        })
        .map(|entry| Logged {
            seq: entry.seq,
            manifest: Arc::clone(&entry.manifest),
        })
        .collect())
}
