//! Artifact schemas and every check that needs the artifact alone (§3.3, §5, §7.3).

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use serde_json::Value;

use crate::crypto::{KeyType, decode_b64u};
use crate::error::{Code, Error, Result, ensure, err, valid};
use crate::fields::{
    Fields, Object, is_ascending, is_digest, is_fingerprint, is_key_id, is_opaque, is_path_prefix,
    is_ref_name, is_repo_id, is_symbol, is_tree_path, units,
};
use crate::jcs::{canonicalize, digest, sha256_hex};
use crate::json::{MAX_DEPTH, MAX_SAFE_INTEGER, depth, parse_strict};
use crate::policy::{Key, MAX_TTL_MS, Policy, is_credential_id};
use crate::webauthn::{Assertion, is_origin_for, is_rp_id};

pub const VERSION: &str = "0.3";
pub const MAX_MANIFEST_BYTES: usize = 4_194_304;
const MAX_SIGNERS: usize = 64;
pub const MAX_ENTRIES: usize = 4_096;
const MAX_TEXT_UNITS: usize = 16_384;
const MAX_PAYLOAD_BYTES: usize = 65_536;
const MAX_PAYLOAD_DEPTH: usize = 32;
const MAX_EPHEMERAL_TARGETS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Inception,
    Policy,
    Commit,
    Stage,
    Approval,
    Promote,
    Delegation,
    Revocation,
    Record,
}

impl Kind {
    pub const ALL: [Self; 9] = [
        Self::Inception,
        Self::Policy,
        Self::Commit,
        Self::Stage,
        Self::Approval,
        Self::Promote,
        Self::Delegation,
        Self::Revocation,
        Self::Record,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Inception => "inception",
            Self::Policy => "policy",
            Self::Commit => "commit",
            Self::Stage => "stage",
            Self::Approval => "approval",
            Self::Promote => "promote",
            Self::Delegation => "delegation",
            Self::Revocation => "revocation",
            Self::Record => "record",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }

    /// Whether this kind is a content artifact (§6.3).
    pub fn is_content(self) -> bool {
        matches!(self, Self::Inception | Self::Commit | Self::Promote)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefMode {
    Tree,
    Log,
}

impl RefMode {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tree => "tree",
            Self::Log => "log",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        [Self::Tree, Self::Log]
            .into_iter()
            .find(|mode| mode.name() == name)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub sha256: String,
    pub size: u64,
    pub mode: String,
}

pub type Tree = BTreeMap<String, FileEntry>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    pub sha256: String,
    pub size: u64,
    pub label: Option<String>,
}

impl LogEntry {
    pub fn to_json(&self) -> Value {
        let mut out = serde_json::json!({"sha256": self.sha256, "size": self.size});
        if let Some(label) = &self.label {
            out["type"] = label.as_str().into();
        }
        out
    }
}

/// The difference between a tree and its base tree (§5.3).
#[derive(Clone, Debug)]
pub struct TreeDelta {
    pub set: Tree,
    pub remove: Vec<String>,
}

/// The two ways an artifact writes its tree.
#[derive(Clone, Debug)]
pub enum Files {
    Full(Arc<Tree>),
    Delta(TreeDelta),
}

/// What a `commit` or `stage` carries. `digest` is always that of the complete tree.
#[derive(Clone, Debug)]
pub enum Content {
    Tree { files: Files, digest: String },
    Log(Vec<LogEntry>),
}

impl Content {
    pub fn mode(&self) -> RefMode {
        match self {
            Self::Tree { .. } => RefMode::Tree,
            Self::Log(_) => RefMode::Log,
        }
    }
}

/// What a `promote` claims to land.
#[derive(Clone, Debug)]
pub enum Landing {
    Tree { digest: String },
    Log { digest: String, length: u64 },
}

#[derive(Clone, Debug)]
pub struct Signer {
    pub key_id: String,
    pub delegation: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Signature {
    pub key_type: KeyType,
    pub sig: Vec<u8>,
    pub assertion: Option<Assertion>,
    pub credential_id: Option<String>,
    pub companion: Option<Vec<u8>>,
}

impl Signature {
    fn parse(value: &Value) -> Result<Self> {
        let mut fields = Fields::new(value, "signature")?;
        let key_type = fields.text("type", |t| KeyType::parse(t).is_some())?;
        let key_type = KeyType::parse(&key_type).expect("checked by the grammar");
        let sig = binary(&mut fields, "sig")?;
        valid(
            key_type.accepts_signature_length(sig.len()),
            "a signature has the wrong length for its type",
        )?;
        let (mut assertion, mut credential_id) = (None, None);
        if key_type == KeyType::WebauthnEs256 {
            assertion = Some(Assertion::parse(
                binary(&mut fields, "authenticatorData")?,
                binary(&mut fields, "clientDataJson")?,
                &sig,
            )?);
            credential_id = fields.opt_text("credentialId", is_credential_id)?;
        }
        let mut companion = None;
        if key_type.is_classical()
            && let Some(value) = fields.get("companion")
        {
            let mut fields = Fields::new(value, "signature companion")?;
            fields.literal("type", KeyType::MlDsa65.name())?;
            let sig = binary(&mut fields, "sig")?;
            fields.finish()?;
            valid(
                KeyType::MlDsa65.accepts_signature_length(sig.len()),
                "a companion signature has the wrong length",
            )?;
            companion = Some(sig);
        }
        fields.finish()?;
        Ok(Self {
            key_type,
            sig,
            assertion,
            credential_id,
            companion,
        })
    }

    pub fn is_device_bound(&self) -> bool {
        self.assertion
            .as_ref()
            .is_some_and(Assertion::is_device_bound)
    }
}

fn binary(fields: &mut Fields<'_>, name: &'static str) -> Result<Vec<u8>> {
    let text = fields.text(name, |_| true)?;
    decode_b64u(&text).map_or_else(
        || {
            err(
                Code::InvalidManifest,
                format!("{name} is not canonical base64url"),
            )
        },
        Ok,
    )
}

/// Reads `signers` and `signatures`, whose lengths agree (§3.3).
pub fn read_signers(fields: &mut Fields<'_>) -> Result<(Vec<Signer>, Vec<Signature>)> {
    let signers = fields
        .array("signers", 1, MAX_SIGNERS)?
        .iter()
        .map(|value| {
            let mut fields = Fields::new(value, "signer")?;
            let signer = Signer {
                key_id: fields.text("keyId", is_key_id)?,
                delegation: fields.opt_text("delegation", is_digest)?,
            };
            fields.finish()?;
            Ok(signer)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut ids = HashSet::new();
    valid(
        signers.iter().all(|signer| ids.insert(&signer.key_id)),
        "signers repeats a keyId",
    )?;
    let signatures = fields
        .array("signatures", signers.len(), signers.len())?
        .iter()
        .map(Signature::parse)
        .collect::<Result<_>>()?;
    Ok((signers, signatures))
}

#[derive(Clone, Debug)]
pub struct Delegation {
    pub issuer_key_id: String,
    pub delegate_key_id: String,
    pub delegate_key: Key,
    pub allowed_kinds: Vec<Kind>,
    pub allowed_refs: Option<Vec<String>>,
    pub target_digests: Option<Vec<String>>,
    pub allowed_path_prefixes: Option<Vec<String>>,
    pub allowed_topics: Option<Vec<String>>,
    pub max_stage_ttl_ms: Option<u64>,
    pub not_before: u64,
    pub expires_at: u64,
    pub claims: Option<Object>,
}

#[derive(Clone, Debug)]
pub struct Stage {
    pub target_ref: String,
    pub base_commit: String,
    pub content: Content,
    pub source_stages: Option<Vec<String>>,
    pub stage_id: Option<String>,
    pub ttl_ms: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct Promote {
    pub reference: String,
    pub parents: Vec<String>,
    pub source_stages: Vec<String>,
    pub approval_digests: Vec<String>,
    pub landing: Landing,
    pub message: Option<String>,
}

impl Promote {
    pub fn mode(&self) -> RefMode {
        match self.landing {
            Landing::Tree { .. } => RefMode::Tree,
            Landing::Log { .. } => RefMode::Log,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Record {
    pub topic: String,
    pub schema: Option<String>,
    pub series: Option<String>,
    pub prev_record_digest: Option<String>,
    pub target_digests: Vec<String>,
    pub is_ephemeral: bool,
    /// The artifacts of other repositories it names, as written.
    pub external_targets: Option<Vec<Value>>,
    /// The attachments as written, and the blob each names.
    pub attachments: Vec<Value>,
    pub attachment_blobs: Vec<(String, u64)>,
}

#[derive(Clone, Debug)]
pub enum Body {
    Inception {
        rp_id: String,
        allowed_origins: Vec<String>,
        policy: Arc<Policy>,
        tree: Arc<Tree>,
        forked_from: Option<Value>,
    },
    Policy {
        policy: Arc<Policy>,
    },
    Commit {
        reference: String,
        parents: Vec<String>,
        content: Content,
        /// The claimed length of a log ref after this commit.
        log_length: u64,
    },
    Stage(Stage),
    Approval {
        target_digest: String,
        approved: bool,
        scope: Option<String>,
        comment: Option<String>,
    },
    Promote(Promote),
    Delegation(Box<Delegation>),
    Revocation {
        key_ids: Vec<String>,
        delegations: Vec<String>,
    },
    Record(Record),
}

/// An artifact that is valid in itself (§7.3).
#[derive(Clone, Debug)]
pub struct Manifest {
    pub digest: String,
    pub kind: Kind,
    /// Absent exactly on an inception artifact, as is `policy_ref`.
    pub repo_id: Option<String>,
    pub policy_ref: Option<String>,
    pub signed_at: u64,
    pub signers: Vec<Signer>,
    pub signatures: Vec<Signature>,
    pub body: Body,
    pub raw: Value,
}

/// The size limit of every manifest and checkpoint, on text that was not parsed (§7.3 step 0).
pub fn check_text_size(text: &str) -> Result<()> {
    valid(
        text.len() <= MAX_MANIFEST_BYTES,
        "larger than 4,194,304 bytes",
    )
}

/// Decodes text that must be in canonical form (§7.3 steps 1 and 2).
pub fn decode_canonical(text: &str) -> Result<Value> {
    let value = parse_strict(text, MAX_DEPTH)?;
    ensure(
        canonicalize(&value) == text,
        Code::DigestMismatch,
        "the text is not in canonical form",
    )?;
    Ok(value)
}

/// The size limit and depth limit every manifest and checkpoint shares.
pub fn check_size(value: &Value) -> Result<()> {
    valid(depth(value) <= MAX_DEPTH, "nested too deeply")?;
    valid(
        canonicalize(value).len() <= MAX_MANIFEST_BYTES,
        "larger than 4,194,304 bytes",
    )
}

/// SHA-256 of the canonical form without the `signatures` member (§2.3).
pub fn signed_digest(value: &Value) -> String {
    let mut body = value.clone();
    if let Value::Object(map) = &mut body {
        map.remove("signatures");
    }
    digest(&body)
}

fn text_limit(text: &str) -> bool {
    units(text) <= MAX_TEXT_UNITS
}

fn read_mode(fields: &mut Fields<'_>) -> Result<RefMode> {
    let mode = fields.text("refMode", |m| RefMode::parse(m).is_some())?;
    Ok(RefMode::parse(&mode).expect("checked by the grammar"))
}

fn read_parents(fields: &mut Fields<'_>, mode: RefMode, max: usize) -> Result<Vec<String>> {
    let (min, max) = match mode {
        RefMode::Tree => (1, max),
        RefMode::Log => (0, 1),
    };
    fields.set("parents", min, max, is_digest)
}

fn is_file_mode(mode: &str) -> bool {
    mode.len() == 6 && mode.bytes().all(|b| matches!(b, b'0'..=b'7'))
}

fn blob_fields(fields: &mut Fields<'_>) -> Result<(String, u64)> {
    Ok((
        fields.text("sha256", is_digest)?,
        fields.integer("size", 0, MAX_SAFE_INTEGER)?,
    ))
}

fn parse_tree(value: &Value) -> Result<Tree> {
    let Value::Object(map) = value else {
        return err(Code::InvalidManifest, "tree is not an object");
    };
    let tree = map
        .iter()
        .map(|(path, value)| {
            valid(is_tree_path(path), "tree has a malformed path")?;
            let mut fields = Fields::new(value, "tree entry")?;
            let (sha256, size) = blob_fields(&mut fields)?;
            let mode = fields.text("mode", is_file_mode)?;
            fields.finish()?;
            Ok((path.clone(), FileEntry { sha256, size, mode }))
        })
        .collect::<Result<Tree>>()?;
    valid(!nests_files(&tree), "a tree path is a prefix of another")?;
    Ok(tree)
}

/// Whether one path of `tree` lies inside another, as if a file were a directory.
pub fn nests_files(tree: &Tree) -> bool {
    tree.keys().any(|path| {
        path.match_indices('/')
            .any(|(end, _)| tree.contains_key(&path[..end]))
    })
}

/// `treeDigest` of a complete tree.
pub fn tree_digest(tree: &Tree) -> String {
    let entry = |file: &FileEntry| serde_json::json!({"sha256": file.sha256, "size": file.size, "mode": file.mode});
    let members = tree.iter().map(|(path, file)| (path.clone(), entry(file)));
    digest(&Value::Object(members.collect()))
}

fn parse_tree_delta(value: &Value) -> Result<TreeDelta> {
    let mut fields = Fields::new(value, "treeDelta")?;
    let set = fields.get("set").map(parse_tree).transpose()?;
    let remove = fields.opt_set("remove", 1, usize::MAX, is_tree_path)?;
    fields.finish()?;
    valid(
        set.is_some() || remove.is_some(),
        "a tree delta sets or removes at least one path",
    )?;
    valid(
        set.as_ref().is_none_or(|set| !set.is_empty()),
        "treeDelta.set is empty",
    )?;
    let (set, remove) = (set.unwrap_or_default(), remove.unwrap_or_default());
    valid(is_ascending(&remove), "treeDelta.remove is not in order")?;
    valid(
        !remove.iter().any(|path| set.contains_key(path)),
        "a path is both set and removed",
    )?;
    Ok(TreeDelta { set, remove })
}

/// Embedded digests are compared only after the whole schema holds (§7.3 step 4).
struct EmbeddedDigest {
    claimed: String,
    actual: String,
}

fn read_tree(
    fields: &mut Fields<'_>,
    embedded: &mut Option<EmbeddedDigest>,
) -> Result<(Arc<Tree>, String)> {
    let value = fields.need("tree")?;
    let claimed = fields.text("treeDigest", is_digest)?;
    let tree = parse_tree(value)?;
    *embedded = Some(EmbeddedDigest {
        claimed: claimed.clone(),
        actual: digest(value),
    });
    Ok((Arc::new(tree), claimed))
}

fn read_content(
    fields: &mut Fields<'_>,
    mode: RefMode,
    embedded: &mut Option<EmbeddedDigest>,
) -> Result<Content> {
    if mode == RefMode::Tree {
        if let Some(delta) = fields.get("treeDelta") {
            // `tree` stays unread here, so an artifact with both fails as having an unknown member.
            return Ok(Content::Tree {
                files: Files::Delta(parse_tree_delta(delta)?),
                digest: fields.text("treeDigest", is_digest)?,
            });
        }
        let (tree, digest) = read_tree(fields, embedded)?;
        let files = Files::Full(tree);
        return Ok(Content::Tree { files, digest });
    }
    let value = fields.need("entries")?;
    let entries = fields
        .array("entries", 1, MAX_ENTRIES)?
        .iter()
        .map(|value| {
            let mut fields = Fields::new(value, "log entry")?;
            let (sha256, size) = blob_fields(&mut fields)?;
            let label = fields.opt_text("type", is_opaque)?;
            fields.finish()?;
            Ok(LogEntry {
                sha256,
                size,
                label,
            })
        })
        .collect::<Result<_>>()?;
    *embedded = Some(EmbeddedDigest {
        claimed: fields.text("entriesDigest", is_digest)?,
        actual: digest(value),
    });
    Ok(Content::Log(entries))
}

impl Manifest {
    /// Decodes an artifact submitted as text (§7.3).
    pub fn decode(text: &str) -> Result<Self> {
        check_text_size(text)?;
        Self::parse(decode_canonical(text)?)
    }

    /// Checks every static rule of an artifact and computes its digest (§7.3 steps 3 to 5).
    pub fn parse(raw: Value) -> Result<Self> {
        check_size(&raw)?;
        let mut fields = Fields::new(&raw, "manifest")?;
        fields.literal("version", VERSION)?;
        let kind = fields.text("kind", |k| Kind::parse(k).is_some())?;
        let kind = Kind::parse(&kind).expect("checked by the grammar");
        let signed_at = fields.timestamp("signedAt")?;
        let (repo_id, policy_ref) = if kind == Kind::Inception {
            (None, None)
        } else {
            (
                Some(fields.text("repoId", is_repo_id)?),
                Some(fields.text("policyRef", is_digest)?),
            )
        };
        let (signers, signatures) = read_signers(&mut fields)?;
        let mut embedded = None;
        let body = match kind {
            Kind::Inception => {
                let rp_id = fields.text("rpId", is_rp_id)?;
                let allowed_origins = fields.set("allowedOrigins", 1, usize::MAX, |origin| {
                    is_origin_for(origin, &rp_id)
                })?;
                fields.opt_string_map("metadata")?;
                let policy = Policy::parse(fields.need("policy")?, signed_at)?;
                valid(
                    policy.origins_fit(&rp_id),
                    "policy.allowedOrigins has an origin that is not one of rpId",
                )?;
                Body::Inception {
                    rp_id,
                    allowed_origins,
                    policy: Arc::new(policy),
                    tree: read_tree(&mut fields, &mut embedded)?.0,
                    forked_from: read_forked_from(&mut fields)?,
                }
            }
            Kind::Policy => {
                fields.opt_text("reason", text_limit)?;
                Body::Policy {
                    policy: Arc::new(Policy::parse(fields.need("policy")?, signed_at)?),
                }
            }
            Kind::Commit => {
                let mode = read_mode(&mut fields)?;
                fields.text("message", text_limit)?;
                fields.opt_string_map("trailers")?;
                Body::Commit {
                    reference: fields.text("ref", is_ref_name)?,
                    parents: read_parents(&mut fields, mode, 8)?,
                    content: read_content(&mut fields, mode, &mut embedded)?,
                    log_length: match mode {
                        RefMode::Tree => 0,
                        RefMode::Log => fields.integer("logLength", 0, MAX_SAFE_INTEGER)?,
                    },
                }
            }
            Kind::Stage => {
                let mode = read_mode(&mut fields)?;
                fields.text("summary", text_limit)?;
                let source_stages = match mode {
                    RefMode::Tree => fields.opt_set("sourceStages", 1, 64, is_digest)?,
                    RefMode::Log => None,
                };
                Body::Stage(Stage {
                    target_ref: fields.text("targetRef", is_ref_name)?,
                    base_commit: fields.text("baseCommit", is_digest)?,
                    content: read_content(&mut fields, mode, &mut embedded)?,
                    source_stages,
                    stage_id: fields.opt_text("stageId", is_opaque)?,
                    ttl_ms: fields.opt_integer("ttlMs", 1, MAX_TTL_MS)?,
                })
            }
            Kind::Approval => Body::Approval {
                target_digest: fields.text("targetDigest", is_digest)?,
                approved: fields.text("decision", |d| matches!(d, "approved" | "rejected"))?
                    == "approved",
                scope: fields.opt_text("scope", is_symbol)?,
                comment: fields.opt_text("comment", text_limit)?,
            },
            Kind::Promote => {
                let mode = read_mode(&mut fields)?;
                let max_stages = if mode == RefMode::Tree { 1 } else { 64 };
                Body::Promote(Promote {
                    reference: fields.text("ref", is_ref_name)?,
                    parents: read_parents(&mut fields, mode, 1)?,
                    source_stages: fields.set("sourceStages", 1, max_stages, is_digest)?,
                    approval_digests: fields
                        .opt_set("approvalDigests", 1, 256, is_digest)?
                        .unwrap_or_default(),
                    landing: match mode {
                        RefMode::Tree => Landing::Tree {
                            digest: fields.text("treeDigest", is_digest)?,
                        },
                        RefMode::Log => Landing::Log {
                            digest: fields.text("entriesDigest", is_digest)?,
                            length: fields.integer("logLength", 0, MAX_SAFE_INTEGER)?,
                        },
                    },
                    message: fields.opt_text("message", text_limit)?,
                })
            }
            Kind::Delegation => Body::Delegation(Box::new(read_delegation(&mut fields)?)),
            Kind::Revocation => {
                fields.opt_text("reason", text_limit)?;
                let key_ids = fields.opt_set("keyIds", 1, 64, is_key_id)?;
                let delegations = fields.opt_set("delegations", 1, 64, is_digest)?;
                let (key_ids, delegations) =
                    (key_ids.unwrap_or_default(), delegations.unwrap_or_default());
                valid(
                    (1..=64).contains(&(key_ids.len() + delegations.len())),
                    "a revocation has 1 to 64 targets",
                )?;
                Body::Revocation {
                    key_ids,
                    delegations,
                }
            }
            Kind::Record => Body::Record(read_record(&mut fields)?),
        };
        fields.finish()?;

        valid(
            signers.iter().all(|s| s.delegation.is_none())
                || (signers.len() == 1 && matches!(kind, Kind::Stage | Kind::Record)),
            "only the one signer of a stage or a record may be delegated",
        )?;
        valid(
            signers.len() == 1 || !matches!(kind, Kind::Approval | Kind::Delegation),
            "approvals and delegations have exactly one signer",
        )?;
        if let Body::Delegation(delegation) = &body {
            valid(
                signers[0].key_id == delegation.issuer_key_id,
                "a delegation is signed by its issuer",
            )?;
        }
        if let Some(EmbeddedDigest { claimed, actual }) = embedded {
            ensure(
                claimed == actual,
                Code::DigestMismatch,
                "an embedded digest does not match its content",
            )?;
        }
        Ok(Self {
            digest: signed_digest(&raw),
            kind,
            repo_id,
            policy_ref,
            signed_at,
            signers,
            signatures,
            body,
            raw,
        })
    }

    /// The policy an `inception` or `policy` artifact carries.
    pub fn carried_policy(&self) -> Option<&Arc<Policy>> {
        match &self.body {
            Body::Inception { policy, .. } | Body::Policy { policy } => Some(policy),
            _ => None,
        }
    }

    pub fn as_stage(&self) -> Option<&Stage> {
        match &self.body {
            Body::Stage(stage) => Some(stage),
            _ => None,
        }
    }

    pub fn as_promote(&self) -> Option<&Promote> {
        match &self.body {
            Body::Promote(promote) => Some(promote),
            _ => None,
        }
    }

    pub fn as_record(&self) -> Option<&Record> {
        match &self.body {
            Body::Record(record) => Some(record),
            _ => None,
        }
    }

    pub fn as_delegation(&self) -> Option<&Delegation> {
        match &self.body {
            Body::Delegation(delegation) => Some(delegation),
            _ => None,
        }
    }

    /// Whether an artifact of this form can be in a log without being durable (§13.1).
    pub fn can_lack_durability(&self) -> bool {
        match &self.body {
            Body::Stage(_) | Body::Approval { .. } => true,
            Body::Record(record) => record.is_ephemeral,
            _ => false,
        }
    }

    /// The target of an approval.
    pub fn approval_target(&self) -> Option<&str> {
        match &self.body {
            Body::Approval { target_digest, .. } => Some(target_digest),
            _ => None,
        }
    }

    pub fn parents(&self) -> &[String] {
        match &self.body {
            Body::Commit { parents, .. } | Body::Promote(Promote { parents, .. }) => parents,
            _ => &[],
        }
    }

    /// The ref and mode of a `commit`, `promote`, or `stage`.
    pub fn target(&self) -> Option<(&str, RefMode)> {
        match &self.body {
            Body::Commit {
                reference, content, ..
            } => Some((reference, content.mode())),
            Body::Promote(promote) => Some((&promote.reference, promote.mode())),
            Body::Stage(stage) => Some((&stage.target_ref, stage.content.mode())),
            _ => None,
        }
    }

    pub fn author_key_ids(&self) -> Vec<&str> {
        self.signers.iter().map(|s| s.key_id.as_str()).collect()
    }

    /// Every blob the artifact itself names (§7.9), trees in path order.
    pub fn blobs(&self) -> Vec<(&str, u64)> {
        match &self.body {
            Body::Inception { tree, .. } => tree_blobs(tree),
            Body::Commit { content, .. } | Body::Stage(Stage { content, .. }) => match content {
                Content::Tree { files, .. } => tree_blobs(match files {
                    Files::Full(tree) => tree,
                    Files::Delta(delta) => &delta.set,
                }),
                Content::Log(entries) => entries
                    .iter()
                    .map(|e| (e.sha256.as_str(), e.size))
                    .collect(),
            },
            Body::Record(record) => record
                .attachment_blobs
                .iter()
                .map(|(sha256, size)| (sha256.as_str(), *size))
                .collect(),
            _ => Vec::new(),
        }
    }
}

fn tree_blobs(tree: &Tree) -> Vec<(&str, u64)> {
    sorted_paths(tree)
        .into_iter()
        .map(|path| (tree[path].sha256.as_str(), tree[path].size))
        .collect()
}

/// The paths of `tree` in UTF-16 code unit order.
pub fn sorted_paths(tree: &Tree) -> Vec<&str> {
    let mut paths: Vec<&str> = tree.keys().map(String::as_str).collect();
    paths.sort_by(|a, b| crate::jcs::utf16_cmp(a, b));
    paths
}

fn read_delegation(fields: &mut Fields<'_>) -> Result<Delegation> {
    let delegable = |kind: &str| matches!(kind, "stage" | "record");
    let delegation = Delegation {
        issuer_key_id: fields.text("issuerKeyId", is_key_id)?,
        delegate_key_id: fields.text("delegateKeyId", is_key_id)?,
        delegate_key: Key::parse_delegate(fields.need("delegateKey")?)?,
        allowed_kinds: fields
            .set("allowedKinds", 1, 2, delegable)?
            .iter()
            .filter_map(|kind| Kind::parse(kind))
            .collect(),
        allowed_refs: fields.opt_set("allowedRefs", 1, 256, is_ref_name)?,
        target_digests: fields.opt_set("targetDigests", 1, 256, is_digest)?,
        allowed_path_prefixes: fields.opt_set("allowedPathPrefixes", 1, 256, is_path_prefix)?,
        allowed_topics: fields.opt_set("allowedTopics", 1, 64, is_symbol)?,
        max_stage_ttl_ms: fields.opt_integer("maxStageTtlMs", 1, MAX_TTL_MS)?,
        not_before: fields.timestamp("notBefore")?,
        expires_at: fields.timestamp("expiresAt")?,
        claims: fields.opt_string_map("claims")?,
    };
    valid(
        delegation.expires_at > delegation.not_before
            && delegation.expires_at - delegation.not_before <= MAX_TTL_MS,
        "a delegation has an invalid lifetime",
    )?;
    Ok(delegation)
}

fn read_forked_from(fields: &mut Fields<'_>) -> Result<Option<Value>> {
    let Some(value) = fields.get("forkedFrom") else {
        return Ok(None);
    };
    let mut fields = Fields::new(value, "forkedFrom")?;
    fields.text("repoId", is_repo_id)?;
    fields.text("artifactDigest", is_digest)?;
    fields.opt_text("stateFingerprint", is_fingerprint)?;
    fields.finish()?;
    Ok(Some(value.clone()))
}

fn read_external_targets(fields: &mut Fields<'_>) -> Result<Option<Vec<Value>>> {
    let Some(targets) = fields.opt_array("externalTargets", 1, 256)? else {
        return Ok(None);
    };
    let mut distinct = HashSet::new();
    for target in targets {
        let mut fields = Fields::new(target, "external target")?;
        let pair = (
            fields.text("repoId", is_repo_id)?,
            fields.text("digest", is_digest)?,
        );
        fields.finish()?;
        valid(distinct.insert(pair), "externalTargets repeats a target")?;
    }
    Ok(Some(targets.to_vec()))
}

fn read_record(fields: &mut Fields<'_>) -> Result<Record> {
    let payload = fields.need("payload")?;
    valid(
        payload.is_object()
            && depth(payload) <= MAX_PAYLOAD_DEPTH
            && canonicalize(payload).len() <= MAX_PAYLOAD_BYTES,
        "payload is not an object within the limits",
    )?;
    let attachments = fields.opt_array("attachments", 1, 256)?.unwrap_or_default();
    let attachment_blobs = attachments
        .iter()
        .map(|value| {
            let mut fields = Fields::new(value, "attachment")?;
            let blob = blob_fields(&mut fields)?;
            fields.opt_text("name", is_opaque)?;
            fields.opt_text("type", is_opaque)?;
            fields.finish()?;
            Ok(blob)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut distinct = HashSet::new();
    valid(
        attachment_blobs
            .iter()
            .all(|(sha256, _)| distinct.insert(sha256)),
        "attachments repeats a sha256",
    )?;
    let record = Record {
        topic: fields.text("topic", is_symbol)?,
        schema: fields.opt_text("schema", is_opaque)?,
        series: fields.opt_text("series", is_opaque)?,
        prev_record_digest: fields.opt_text("prevRecordDigest", is_digest)?,
        target_digests: fields.set("targetDigests", 0, 256, is_digest)?,
        is_ephemeral: match fields.get("ephemeral") {
            None => false,
            Some(Value::Bool(true)) => true,
            Some(_) => return err(Code::InvalidManifest, "ephemeral is true or absent"),
        },
        external_targets: read_external_targets(fields)?,
        attachments: attachments.to_vec(),
        attachment_blobs,
    };
    valid(
        !record.is_ephemeral
            || (record.series.is_none()
                && (1..=MAX_EPHEMERAL_TARGETS).contains(&record.target_digests.len())),
        "an ephemeral record has 1 to 32 targets and no series",
    )?;
    valid(
        record.series.is_some() || record.prev_record_digest.is_none(),
        "prevRecordDigest needs a series",
    )?;
    Ok(record)
}

/// Checks blob bytes against the size and digest an artifact declares.
pub fn check_blob(bytes: &[u8], sha256: &str, size: u64) -> Result<()> {
    if bytes.len() as u64 == size && sha256_hex(bytes) == sha256 {
        return Ok(());
    }
    Err(Error::new(
        Code::DigestMismatch,
        format!("blob {sha256} does not match its declared size and digest"),
    ))
}
