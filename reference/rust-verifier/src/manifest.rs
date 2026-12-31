//! Strict manifest, policy, and certificate schemas (`tools.json` `$defs`).

use std::collections::{BTreeMap, HashSet};

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::error::{Code, Error, Result, ensure, err};
use crate::keys::{PublicKey, decode_b64u};
use crate::state::approval_roles;

pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const MAX_TTL_MS: u64 = 31_536_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Inception,
    Policy,
    Commit,
    Stage,
    Promote,
    TicketDelta,
    Note,
    Alert,
    Approval,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Inception => "inception",
            Self::Policy => "policy",
            Self::Commit => "commit",
            Self::Stage => "stage",
            Self::Promote => "promote",
            Self::TicketDelta => "ticket_delta",
            Self::Note => "note",
            Self::Alert => "alert",
            Self::Approval => "approval",
        }
    }

    /// Kinds that advance a committed ref.
    pub fn is_branch(self) -> bool {
        matches!(self, Self::Policy | Self::Commit | Self::Promote)
    }

    /// Kinds committed to by `permanent_non_branch_digest`.
    pub fn is_permanent_non_branch(self) -> bool {
        matches!(
            self,
            Self::TicketDelta | Self::Note | Self::Alert | Self::Approval
        )
    }

    pub fn is_delegatable(self) -> bool {
        matches!(
            self,
            Self::Stage | Self::TicketDelta | Self::Note | Self::Alert
        )
    }

    /// `(required, optional)` members beyond the ones every kind carries.
    fn members(self) -> (&'static [&'static str], &'static [&'static str]) {
        match self {
            Self::Inception => (
                &["rp_id", "allowed_origins", "policy"],
                &["initial_tree", "tree_digest", "metadata"],
            ),
            Self::Policy => (
                &["bedstone_id", "ref", "parents", "policy"],
                &["policy_ref", "reason"],
            ),
            Self::Commit => (
                &[
                    "bedstone_id",
                    "ref",
                    "parents",
                    "tree",
                    "tree_digest",
                    "message",
                ],
                &["policy_ref", "trailers"],
            ),
            Self::Stage => (
                &[
                    "bedstone_id",
                    "policy_ref",
                    "stage_id",
                    "base_commit",
                    "parents",
                    "tree",
                    "tree_digest",
                    "summary",
                ],
                &["ttl_ms", "target_ref"],
            ),
            Self::Promote => (
                &[
                    "bedstone_id",
                    "ref",
                    "parents",
                    "stage_digest",
                    "tree_digest",
                ],
                &["policy_ref", "tree", "message", "approval_digests"],
            ),
            Self::TicketDelta => (
                &["bedstone_id", "policy_ref", "parents", "ticket_id"],
                &[
                    "prev_ticket_delta",
                    "title",
                    "status",
                    "fields",
                    "linked_digests",
                    "comment",
                ],
            ),
            Self::Note => (
                &["bedstone_id", "policy_ref", "parents", "body"],
                &["title", "target_digests", "tags"],
            ),
            Self::Alert => (
                &[
                    "bedstone_id",
                    "policy_ref",
                    "parents",
                    "severity",
                    "code",
                    "message",
                    "target_digests",
                ],
                &["evidence_ref", "resolves_alert"],
            ),
            Self::Approval => (
                &[
                    "bedstone_id",
                    "policy_ref",
                    "parents",
                    "target_digest",
                    "decision",
                ],
                &["scope", "comment"],
            ),
        }
    }
}

pub type Tree = BTreeMap<String, FileEntry>;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub sha256: String,
    pub size: u64,
    pub mode: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub algorithm: String,
    pub signer_id: String,
    pub signature: String,
    pub credential_id: Option<String>,
    pub authenticator_data: Option<String>,
    pub client_data_json: Option<String>,
    pub delegation: Option<Value>,
}

/// Any artifact. Members that a kind does not define are rejected during parsing.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: u64,
    pub kind: Kind,
    pub signed_at: u64,
    pub signatures: Vec<Signature>,
    pub bedstone_id: Option<String>,
    #[serde(rename = "ref")]
    pub reference: Option<String>,
    #[serde(default)]
    pub parents: Vec<String>,
    pub policy_ref: Option<String>,
    pub rp_id: Option<String>,
    pub allowed_origins: Option<Vec<String>>,
    pub policy: Option<Policy>,
    pub initial_tree: Option<Tree>,
    pub tree: Option<Tree>,
    pub tree_digest: Option<String>,
    pub metadata: Option<BTreeMap<String, String>>,
    pub reason: Option<String>,
    pub message: Option<String>,
    pub trailers: Option<BTreeMap<String, String>>,
    pub stage_id: Option<String>,
    pub base_commit: Option<String>,
    pub summary: Option<String>,
    pub ttl_ms: Option<u64>,
    pub target_ref: Option<String>,
    pub stage_digest: Option<String>,
    pub approval_digests: Option<Vec<String>>,
    pub ticket_id: Option<String>,
    pub prev_ticket_delta: Option<String>,
    pub title: Option<String>,
    pub status: Option<String>,
    pub fields: Option<Map<String, Value>>,
    pub linked_digests: Option<Vec<String>>,
    pub comment: Option<String>,
    pub body: Option<String>,
    pub target_digests: Option<Vec<String>>,
    pub tags: Option<Vec<String>>,
    pub severity: Option<String>,
    pub code: Option<String>,
    pub evidence_ref: Option<String>,
    pub resolves_alert: Option<String>,
    pub target_digest: Option<String>,
    pub decision: Option<String>,
    pub scope: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub signers: BTreeMap<String, Signer>,
    #[serde(rename = "promotionQuorum")]
    pub promotion_quorum: Quorum,
    #[serde(rename = "policyQuorum")]
    pub policy_quorum: Option<Quorum>,
    #[serde(rename = "emergencyRevocation")]
    pub emergency_revocation: Option<EmergencyRevocation>,
    #[serde(rename = "protectedRefs")]
    pub protected_refs: Option<Vec<String>>,
    #[serde(rename = "commitRolesByRef")]
    pub commit_roles_by_ref: Option<BTreeMap<String, Vec<String>>>,
    #[serde(rename = "pathRules")]
    pub path_rules: Option<Vec<PathRule>>,
    #[serde(rename = "kindRoles")]
    pub kind_roles: Option<BTreeMap<String, Vec<String>>>,
    #[serde(rename = "deviceBoundOnly", default)]
    pub device_bound_only: bool,
    #[serde(rename = "approvalGates", default)]
    pub approval_gates: Vec<Gate>,
    #[serde(rename = "approvalGateExecutorRoles")]
    pub approval_gate_executor_roles: Option<Vec<String>>,
    #[serde(rename = "policySource")]
    pub policy_source: Option<PolicySource>,
    #[serde(rename = "checkpointPolicy")]
    pub checkpoint_policy: Option<CheckpointPolicy>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicySource {
    pub bedstone_id: String,
    pub artifact_digest: String,
    pub profile: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CheckpointPolicy {
    pub signer_ids: Vec<String>,
    pub k: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Quorum {
    pub k: u64,
    pub roles: Option<Vec<String>>,
    #[serde(default)]
    pub distinct_from_author: bool,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmergencyRevocation {
    pub k: u64,
    pub roles: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PathRule {
    pub prefix: String,
    pub allowed_roles: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Gate {
    pub scope: String,
    pub k: u64,
    pub roles: Option<Vec<String>>,
    pub refs: Option<Vec<String>>,
    #[serde(rename = "requireWebAuthn", default)]
    pub require_webauthn: bool,
    #[serde(default)]
    pub device_bound_only: bool,
    /// Defaults to the promotion quorum's setting.
    pub distinct_from_author: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    pub id: String,
    pub algorithm: String,
    pub public_key: Value,
    pub credential_id: Option<String>,
    pub roles: Vec<String>,
    #[serde(rename = "notBefore")]
    pub not_before: Option<u64>,
    #[serde(rename = "notAfter")]
    pub not_after: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(rename = "revokedAt")]
    pub revoked_at: Option<u64>,
    pub delegation: Option<DelegationAuthority>,
    #[serde(rename = "approvalScopes")]
    pub approval_scopes: Option<Vec<String>>,
}

/// Kinds whose signer roles `kindRoles` may set. Every other kind has its own policy fields.
const KIND_ROLES_KINDS: [&str; 5] = ["stage", "ticket_delta", "note", "alert", "approval"];

/// Roles that may satisfy a gate that names none.
pub fn default_gate_roles() -> [String; 2] {
    ["approver".to_owned(), "promoter".to_owned()]
}

impl Signer {
    pub fn has_role(&self, roles: &[String]) -> bool {
        self.roles.iter().any(|role| roles.contains(role))
    }

    /// Whether the key is revoked at `at`. `revokedAt` alone schedules a revocation.
    pub fn revoked_as_of(&self, at: u64) -> bool {
        self.revoked || self.revoked_at.is_some_and(|t| t <= at)
    }

    /// Whether `at` lies within the inclusive `[notBefore, notAfter]` window.
    pub fn in_window(&self, at: u64) -> bool {
        self.not_before.is_none_or(|t| at >= t) && self.not_after.is_none_or(|t| at <= t)
    }

    /// Whether the key is unrevoked and within its window at every one of `times`.
    pub fn active_at(&self, times: &[u64]) -> bool {
        times
            .iter()
            .all(|at| !self.revoked_as_of(*at) && self.in_window(*at))
    }

    /// Scoped approval authority is opt-in: a signer without `approvalScopes` may approve no scope.
    pub fn may_approve(&self, scope: &str) -> bool {
        self.approval_scopes.iter().flatten().any(|s| s == scope)
    }

    pub fn key(&self) -> Result<PublicKey> {
        PublicKey::parse(&self.algorithm, &self.public_key)
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DelegationAuthority {
    pub allowed_kinds: Vec<Kind>,
    pub max_ttl_ms: u64,
    pub allowed_path_prefixes: Option<Vec<String>>,
    pub allowed_target_refs: Option<Vec<String>>,
    pub allowed_base_commits: Option<Vec<String>>,
    pub max_stage_ttl_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub format: u64,
    #[serde(rename = "type")]
    pub type_: String,
    pub bedstone_id: String,
    pub issuer_id: String,
    pub policy_ref: String,
    pub delegate_id: String,
    pub delegate_algorithm: String,
    pub delegate_public_key: Value,
    pub allowed_kinds: Vec<Kind>,
    pub allowed_path_prefixes: Option<Vec<String>>,
    pub allowed_target_refs: Option<Vec<String>>,
    pub allowed_base_commits: Option<Vec<String>>,
    pub max_stage_ttl_ms: Option<u64>,
    pub issued_at: u64,
    pub not_before: u64,
    pub not_after: u64,
    pub claims: Option<BTreeMap<String, String>>,
    pub issuer_signature: Signature,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub format: u64,
    #[serde(rename = "type")]
    pub type_: String,
    pub bedstone_id: String,
    pub checkpoint_version: u64,
    pub prev_checkpoint_digest: Option<String>,
    pub signed_at: u64,
    pub policy_ref: String,
    pub active_policy_digest: String,
    pub refs: BTreeMap<String, String>,
    pub permanent_non_branch_digest: String,
    pub permanent_non_branch_count: u64,
    pub open_stages_digest: Option<String>,
    pub timestamp_proof: Option<TimestampProof>,
    pub signatures: Vec<Signature>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimestampProof {
    pub authority: String,
    pub token: String,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pin {
    pub bedstone_id: String,
    pub checkpoint_version: u64,
    pub checkpoint_digest: String,
    pub active_policy_digest: String,
    pub refs: BTreeMap<String, String>,
    pub permanent_non_branch_count: u64,
    pub permanent_non_branch_digest: String,
}

fn invalid<T>(message: impl Into<String>) -> Result<T> {
    err(Code::InvalidManifest, message)
}

fn check(condition: bool, message: impl Into<String>) -> Result<()> {
    ensure(condition, Code::InvalidManifest, message)
}

/// Decodes `value` into `T`. JSON `null` never stands in for an absent optional member.
fn decode<T: DeserializeOwned>(value: &Value, what: &str) -> Result<T> {
    check(
        !contains_null(value),
        format!("{what} contains a null member"),
    )?;
    T::deserialize(value).map_err(|e| Error {
        code: Code::InvalidManifest,
        message: format!("invalid {what}: {e}"),
        promotion: None,
    })
}

fn contains_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(contains_null),
        Value::Object(map) => map.values().any(contains_null),
        _ => false,
    }
}

pub fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_bedstone_id(text: &str) -> bool {
    text.strip_prefix("bedstone:").is_some_and(is_sha256)
}

pub fn is_ref_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(b))
}

fn is_scope(text: &str) -> bool {
    let bytes = text.as_bytes();
    let plain = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=64).contains(&bytes.len())
        && plain(&bytes[0])
        && bytes.iter().all(|b| plain(b) || b"._:+-".contains(b))
}

/// A dotted host name whose labels are non-empty.
fn is_domain(text: &str) -> bool {
    (1..=253).contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
        && text.split('.').all(|label| !label.is_empty())
}

/// Whether `origin` is a serialized HTTPS origin at or below `rp_id`. Plain HTTP is allowed only for localhost.
fn is_origin_of(origin: &str, rp_id: &str) -> bool {
    let (host, default_port) = match (
        origin.strip_prefix("https://"),
        origin.strip_prefix("http://"),
    ) {
        (Some(rest), _) => (rest, 443),
        (_, Some(rest)) if rest == "localhost" || rest.starts_with("localhost:") => (rest, 80),
        _ => return false,
    };
    let (host, port) = host
        .split_once(':')
        .map_or((host, None), |(host, port)| (host, Some(port)));
    let canonical_port = port.is_none_or(|text| {
        text.parse::<u16>()
            .is_ok_and(|port| port != default_port && port.to_string() == text)
    });
    let rp_id = rp_id.to_ascii_lowercase();
    let below = host
        .strip_suffix(rp_id.as_str())
        .is_some_and(|sub| sub.is_empty() || sub.ends_with('.'));
    let canonical_host = host.bytes().all(|b| {
        (b.is_ascii_graphic() && !b.is_ascii_uppercase()) && !b"\"#%/:<>?@[\\]^|".contains(&b)
    });
    canonical_port && below && canonical_host && is_canonical_ipv4_or_name(host)
}

/// URL parsers read a host whose last label is numeric as IPv4, so only a canonical dotted quad survives.
fn is_canonical_ipv4_or_name(host: &str) -> bool {
    let last = host.rsplit('.').next().unwrap_or(host);
    let hex = last
        .strip_prefix("0x")
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    let numeric = hex || (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()));
    !numeric || host.parse::<std::net::Ipv4Addr>().is_ok()
}

/// Whether a delegation prefix covers `path`. A trailing slash carries no meaning here.
pub fn delegation_covers(prefix: &str, path: &str) -> bool {
    prefix_covers(prefix.strip_suffix('/').unwrap_or(prefix), path)
}

/// Whether a `pathRules` prefix covers `path`, matching whole segments. `a/` does not cover a file named `a`.
pub fn prefix_covers(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix)
        .is_some_and(|rest| prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/'))
}

fn is_role(text: &str) -> bool {
    matches!(
        text,
        "promoter" | "steward" | "contributor" | "stage" | "observer" | "approver"
    )
}

fn check_set<T: std::hash::Hash + Eq>(
    items: &[T],
    min: usize,
    max: usize,
    what: &str,
) -> Result<()> {
    check(
        (min..=max).contains(&items.len()),
        format!("{what} has {} items", items.len()),
    )?;
    check(
        items.iter().collect::<HashSet<_>>().len() == items.len(),
        format!("{what} has duplicate items"),
    )
}

fn check_roles(roles: Option<&Vec<String>>, min: usize, what: &str) -> Result<()> {
    let Some(roles) = roles else { return Ok(()) };
    check_set(roles, min, usize::MAX, what)?;
    check(
        roles.iter().all(|r| is_role(r)),
        format!("{what} names an unknown role"),
    )
}

fn check_refs(refs: Option<&Vec<String>>, what: &str) -> Result<()> {
    let Some(refs) = refs else { return Ok(()) };
    check_set(refs, 1, 256, what)?;
    check(
        refs.iter().all(|r| is_ref_name(r)),
        format!("{what} has an invalid ref name"),
    )
}

fn check_digests(digests: Option<&Vec<String>>, min: usize, max: usize, what: &str) -> Result<()> {
    let Some(digests) = digests else {
        return Ok(());
    };
    check_set(digests, min, max, what)?;
    check(
        digests.iter().all(|d| is_sha256(d)),
        format!("{what} has an invalid digest"),
    )
}

fn check_prefixes(prefixes: Option<&Vec<String>>, what: &str) -> Result<()> {
    let Some(prefixes) = prefixes else {
        return Ok(());
    };
    check_set(prefixes, 1, 256, what)?;
    check(
        prefixes.iter().all(|p| {
            p.encode_utf16().count() <= 4096 && is_safe_path(p.strip_suffix('/').unwrap_or(p))
        }),
        format!("{what} has an invalid prefix"),
    )
}

fn check_ttl(ttl: Option<u64>, what: &str) -> Result<()> {
    check(
        ttl.is_none_or(|t| (1..=MAX_TTL_MS).contains(&t)),
        format!("{what} is out of range"),
    )
}

fn check_time(time: Option<u64>, what: &str) -> Result<()> {
    check(
        time.is_none_or(|t| t <= MAX_SAFE_INTEGER),
        format!("{what} is out of range"),
    )
}

/// Rejects empty, absolute, traversing, or ambiguous repository paths.
fn is_safe_path(path: &str) -> bool {
    !path.contains(['\\', '\0']) && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

pub fn check_tree(tree: &Tree) -> Result<()> {
    for (path, entry) in tree {
        check(is_safe_path(path), format!("unsafe path {path:?}"))?;
        check(
            is_sha256(&entry.sha256),
            format!("invalid sha256 for {path:?}"),
        )?;
        check(
            entry.size <= MAX_SAFE_INTEGER,
            format!("invalid size for {path:?}"),
        )?;
        check(
            entry.mode.len() == 6 && entry.mode.bytes().all(|b| matches!(b, b'0'..=b'7')),
            format!("invalid mode for {path:?}"),
        )?;
    }
    Ok(())
}

impl Signature {
    /// Validates the member set each signature algorithm permits.
    pub fn check(&self, allow_delegated: bool) -> Result<()> {
        check(
            !self.signer_id.is_empty() && !self.signature.is_empty(),
            "empty signature member",
        )?;
        let webauthn = self.authenticator_data.is_some() && self.client_data_json.is_some();
        let plain = self.authenticator_data.is_none()
            && self.client_data_json.is_none()
            && self.credential_id.is_none();
        let valid = match self.algorithm.as_str() {
            "ed25519" => plain && self.delegation.is_none(),
            "webauthn-es256" => webauthn && self.delegation.is_none(),
            "delegated-ed25519" => allow_delegated && plain && self.delegation.is_some(),
            _ => false,
        };
        check(valid, format!("malformed {:?} signature", self.algorithm))?;
        let encoded = [
            Some(&self.signature),
            self.authenticator_data.as_ref(),
            self.client_data_json.as_ref(),
        ];
        check(
            encoded
                .into_iter()
                .flatten()
                .all(|m| decode_b64u(m).is_some()),
            "signature member is not base64url",
        )
    }
}

impl Manifest {
    pub fn parse(value: &Value) -> Result<Self> {
        let Some(map) = value.as_object() else {
            return invalid("artifact is not an object");
        };
        // Ticket fields are the only place the schema admits null.
        let mut probe = value.clone();
        if map.get("kind").is_some_and(|k| k == "ticket_delta")
            && let Some(fields) = probe.get_mut("fields").and_then(Value::as_object_mut)
        {
            fields.retain(|_, v| !v.is_null());
        }
        check(!contains_null(&probe), "artifact contains a null member")?;
        let manifest = Self::deserialize(value).map_err(|e| Error {
            code: Code::InvalidManifest,
            message: format!("invalid artifact: {e}"),
            promotion: None,
        })?;

        let (required, optional) = manifest.kind.members();
        let common = ["format", "kind", "signed_at", "signatures"];
        for name in required {
            check(
                map.contains_key(*name),
                format!("{} is missing {name}", manifest.kind.name()),
            )?;
        }
        for name in map.keys().map(String::as_str) {
            check(
                common.contains(&name) || required.contains(&name) || optional.contains(&name),
                format!("{} has unexpected member {name}", manifest.kind.name()),
            )?;
        }
        manifest.check()?;
        Ok(manifest)
    }

    fn check(&self) -> Result<()> {
        check(self.format == 1, "unsupported format")?;
        check_time(Some(self.signed_at), "signed_at")?;
        check(!self.signatures.is_empty(), "artifact is unsigned")?;
        for signature in &self.signatures {
            signature.check(true)?;
            signature
                .delegation
                .as_ref()
                .map(Certificate::parse)
                .transpose()?;
        }
        check(
            self.bedstone_id.as_deref().is_none_or(is_bedstone_id),
            "invalid bedstone_id",
        )?;
        for reference in [&self.reference, &self.target_ref].into_iter().flatten() {
            check(
                is_ref_name(reference),
                format!("invalid ref name {reference:?}"),
            )?;
        }
        check(
            self.kind != Kind::Policy
                || matches!(self.reference.as_deref(), Some("main" | "policy")),
            "policy artifacts may only target main or policy",
        )?;
        if self.kind != Kind::Inception {
            check_digests(Some(&self.parents), 1, usize::MAX, "parents")?;
        }
        for digest in [
            &self.policy_ref,
            &self.tree_digest,
            &self.base_commit,
            &self.stage_digest,
            &self.prev_ticket_delta,
            &self.resolves_alert,
            &self.target_digest,
        ]
        .into_iter()
        .flatten()
        {
            check(is_sha256(digest), format!("invalid digest {digest:?}"))?;
        }
        check_digests(self.approval_digests.as_ref(), 1, 256, "approval_digests")?;
        check_digests(
            self.linked_digests.as_ref(),
            0,
            usize::MAX,
            "linked_digests",
        )?;
        let min_targets = usize::from(self.kind == Kind::Alert);
        check_digests(
            self.target_digests.as_ref(),
            min_targets,
            usize::MAX,
            "target_digests",
        )?;

        let non_empty = [
            &self.stage_id,
            &self.ticket_id,
            &self.body,
            &self.code,
            &self.evidence_ref,
        ];
        check(
            non_empty.into_iter().flatten().all(|s| !s.is_empty()),
            "empty required string",
        )?;
        check(
            self.kind != Kind::Alert || self.message.as_deref() != Some(""),
            "empty alert message",
        )?;
        let has_change = self.title.is_some()
            || self.status.is_some()
            || self.fields.is_some()
            || self.linked_digests.is_some()
            || self.comment.is_some();
        check(
            self.kind != Kind::TicketDelta || has_change,
            "ticket_delta changes nothing",
        )?;
        check(
            self.kind != Kind::TicketDelta || self.title.as_deref() != Some(""),
            "empty ticket title",
        )?;
        check(
            self.tags.iter().flatten().all(|t| !t.is_empty()),
            "empty tag",
        )?;
        check_ttl(self.ttl_ms, "ttl_ms")?;
        check(
            self.scope.as_deref().is_none_or(is_scope),
            "invalid approval scope",
        )?;
        check(
            self.decision
                .as_deref()
                .is_none_or(|d| matches!(d, "approved" | "rejected")),
            "invalid decision",
        )?;
        check(
            self.status.as_deref().is_none_or(|s| {
                matches!(
                    s,
                    "open" | "in_progress" | "blocked" | "resolved" | "closed"
                )
            }),
            "invalid ticket status",
        )?;
        check(
            self.severity
                .as_deref()
                .is_none_or(|s| matches!(s, "info" | "low" | "medium" | "high" | "critical")),
            "invalid alert severity",
        )?;
        check(
            self.fields
                .iter()
                .flat_map(Map::values)
                .all(|v| !v.is_array() && !v.is_object()),
            "ticket fields must be scalars",
        )?;
        if let Some(rp_id) = &self.rp_id {
            check(is_domain(rp_id), "invalid rp_id")?;
            let origins = self.allowed_origins.as_deref().unwrap_or_default();
            check_set(origins, 1, usize::MAX, "allowed_origins")?;
            check(
                origins.iter().all(|o| is_origin_of(o, rp_id)),
                format!("invalid allowed origin for {rp_id}"),
            )?;
        }
        for tree in [&self.initial_tree, &self.tree].into_iter().flatten() {
            check_tree(tree)?;
        }
        if let Some(policy) = &self.policy {
            policy.check(self.signed_at)?;
        }
        Ok(())
    }

    /// The file tree this artifact carries inline.
    pub fn own_tree(&self) -> Option<&Tree> {
        self.initial_tree.as_ref().or(self.tree.as_ref())
    }
}

impl Policy {
    /// Whether writes to `reference` always need promotion authority.
    pub fn is_protected(&self, reference: &str) -> bool {
        matches!(reference, "main" | "policy")
            || self.protected_refs.iter().flatten().any(|r| r == reference)
    }

    /// Gates that apply to `reference`, in policy order. A gate without `refs` covers every protected ref.
    pub fn gates_on(&self, reference: &str) -> impl Iterator<Item = &Gate> {
        let protected = self.is_protected(reference);
        self.approval_gates
            .iter()
            .filter(move |gate| match &gate.refs {
                Some(refs) => refs.iter().any(|r| r == reference),
                None => protected,
            })
    }

    /// The repository-wide `deviceBoundOnly` is a floor under every gate.
    pub fn gate_requires_device_bound(&self, gate: &Gate) -> bool {
        self.device_bound_only || gate.device_bound_only
    }

    /// Only WebAuthn can prove a device-bound key, so a device-bound gate implies WebAuthn.
    pub fn gate_requires_webauthn(&self, gate: &Gate) -> bool {
        gate.require_webauthn || self.gate_requires_device_bound(gate)
    }

    fn check(&self, signed_at: u64) -> Result<()> {
        check(!self.signers.is_empty(), "policy has no signers")?;
        for (id, signer) in &self.signers {
            check(
                !id.is_empty() && *id == signer.id,
                format!("signer key {id:?} does not match its id"),
            )?;
            check_roles(Some(&signer.roles), 1, "signer roles")?;
            signer.key()?;
            check(
                signer.credential_id.as_deref() != Some(""),
                "empty credential_id",
            )?;
            for time in [signer.not_before, signer.not_after, signer.revoked_at] {
                check_time(time, "signer timestamp")?;
            }
            if let (Some(from), Some(until)) = (signer.not_before, signer.not_after) {
                check(from <= until, "signer window is inverted")?;
            }
            if let Some(scopes) = &signer.approval_scopes {
                check_set(scopes, 1, 256, "approvalScopes")?;
                check(
                    scopes.iter().all(|s| is_scope(s)),
                    "invalid approvalScopes entry",
                )?;
            }
            if let Some(authority) = &signer.delegation {
                authority.check()?;
            }
        }
        for quorum in [Some(&self.promotion_quorum), self.policy_quorum.as_ref()]
            .into_iter()
            .flatten()
        {
            check(quorum.k >= 1, "quorum k must be positive")?;
            check_roles(quorum.roles.as_ref(), 1, "quorum roles")?;
        }
        if let Some(rule) = &self.emergency_revocation {
            check(rule.k >= 1, "emergencyRevocation k must be positive")?;
            check_roles(Some(&rule.roles), 1, "emergencyRevocation roles")?;
        }
        if let Some(refs) = &self.protected_refs {
            check(refs.iter().all(|r| is_ref_name(r)), "invalid protected ref")?;
            check(
                ["main", "policy"]
                    .iter()
                    .all(|name| refs.iter().any(|r| r == name)),
                "protectedRefs must include main and policy",
            )?;
        }
        for (reference, roles) in self.commit_roles_by_ref.iter().flatten() {
            check(is_ref_name(reference), "invalid commitRolesByRef ref")?;
            check(
                roles.iter().all(|r| is_role(r)),
                "invalid commitRolesByRef role",
            )?;
        }
        for rule in self.path_rules.iter().flatten() {
            check(!rule.prefix.is_empty(), "empty pathRules prefix")?;
            check(
                rule.allowed_roles.iter().all(|r| is_role(r)),
                "invalid pathRules role",
            )?;
        }
        for (kind, roles) in self.kind_roles.iter().flatten() {
            check(
                KIND_ROLES_KINDS.contains(&kind.as_str()),
                format!("kindRoles cannot set roles for {kind:?}"),
            )?;
            check(
                !roles.is_empty() && roles.iter().all(|r| is_role(r)),
                "invalid kindRoles role",
            )?;
        }
        check(self.approval_gates.len() <= 128, "too many approvalGates")?;
        for gate in &self.approval_gates {
            check(is_scope(&gate.scope), "invalid gate scope")?;
            check(gate.k >= 1, "gate k must be positive")?;
            check_roles(gate.roles.as_ref(), 1, "gate roles")?;
            check_refs(gate.refs.as_ref(), "gate refs")?;
        }
        check_roles(
            self.approval_gate_executor_roles.as_ref(),
            1,
            "approvalGateExecutorRoles",
        )?;
        if let Some(source) = &self.policy_source {
            check(
                is_bedstone_id(&source.bedstone_id) && is_sha256(&source.artifact_digest),
                "invalid policySource",
            )?;
            check(
                source
                    .profile
                    .as_ref()
                    .is_none_or(|p| (1..=512).contains(&p.encode_utf16().count())),
                "invalid policySource profile",
            )?;
        }
        if let Some(checkpoint) = &self.checkpoint_policy {
            check_set(&checkpoint.signer_ids, 1, 256, "checkpointPolicy.signerIds")?;
            check(
                checkpoint
                    .signer_ids
                    .iter()
                    .all(|id| (1..=512).contains(&id.encode_utf16().count())),
                "invalid checkpoint signer id",
            )?;
            check(
                checkpoint.k != Some(0),
                "checkpointPolicy k must be positive",
            )?;
        }
        self.check_reachable(signed_at)
    }

    /// Rejects policies whose keys are ambiguous or whose gates and checkpoints no active signers can satisfy.
    fn check_reachable(&self, signed_at: u64) -> Result<()> {
        let active = |signer: &Signer| signer.active_at(&[signed_at]);
        let mut keys = HashSet::new();
        for signer in self.signers.values().filter(|s| !s.revoked) {
            check(
                keys.insert(signer.key()?.fingerprint()),
                format!("{} shares another signer's key", signer.id),
            )?;
        }
        for (i, gate) in self.approval_gates.iter().enumerate() {
            let overlaps = |other: &Gate| match (&gate.refs, &other.refs) {
                (Some(a), Some(b)) => a.iter().any(|r| b.contains(r)),
                (Some(refs), None) | (None, Some(refs)) => {
                    refs.iter().any(|r| self.is_protected(r))
                }
                (None, None) => true,
            };
            check(
                !self.approval_gates[..i]
                    .iter()
                    .any(|other| other.scope == gate.scope && overlaps(other)),
                format!("gates for scope {} overlap", gate.scope),
            )?;
            let default_roles = default_gate_roles();
            let roles = gate.roles.as_deref().unwrap_or(&default_roles);
            let eligible = self.signers.values().filter(|s| {
                active(s)
                    && s.has_role(roles)
                    && s.has_role(&approval_roles(self))
                    && s.may_approve(&gate.scope)
                    && (!self.gate_requires_webauthn(gate) || s.algorithm == "webauthn-es256")
            });
            check(
                eligible.count() as u64 >= gate.k,
                format!("too few active signers can satisfy gate {}", gate.scope),
            )?;
        }
        if let Some(checkpoint) = &self.checkpoint_policy {
            let ids = &checkpoint.signer_ids;
            check(
                ids.iter().all(|id| self.signers.contains_key(id)),
                "unknown checkpoint signer",
            )?;
            let available = ids.iter().filter(|id| active(&self.signers[*id])).count() as u64;
            check(
                available >= checkpoint.k.unwrap_or(1),
                "too few active checkpoint signers",
            )?;
        }
        Ok(())
    }
}

impl DelegationAuthority {
    fn check(&self) -> Result<()> {
        check_set(&self.allowed_kinds, 1, usize::MAX, "allowedKinds")?;
        check(
            self.allowed_kinds.iter().all(|k| k.is_delegatable()),
            "allowedKinds has a non-delegatable kind",
        )?;
        check_ttl(Some(self.max_ttl_ms), "maxTtlMs")?;
        check_ttl(self.max_stage_ttl_ms, "maxStageTtlMs")?;
        check_prefixes(self.allowed_path_prefixes.as_ref(), "allowedPathPrefixes")?;
        check_refs(self.allowed_target_refs.as_ref(), "allowedTargetRefs")?;
        check_digests(
            self.allowed_base_commits.as_ref(),
            1,
            256,
            "allowedBaseCommits",
        )
    }
}

impl Certificate {
    pub fn parse(value: &Value) -> Result<Self> {
        let cert: Self = decode(value, "delegation certificate")?;
        check(
            cert.format == 1 && cert.type_ == "delegation_cert",
            "not a delegation certificate",
        )?;
        check(
            is_bedstone_id(&cert.bedstone_id) && is_sha256(&cert.policy_ref),
            "invalid certificate binding",
        )?;
        for id in [&cert.issuer_id, &cert.delegate_id] {
            check(
                (1..=512).contains(&id.encode_utf16().count()),
                "invalid certificate identity",
            )?;
        }
        check(
            cert.delegate_algorithm == "ed25519",
            "delegates must use ed25519",
        )?;
        check_set(&cert.allowed_kinds, 1, usize::MAX, "allowed_kinds")?;
        check(
            cert.allowed_kinds.iter().all(|k| k.is_delegatable()),
            "allowed_kinds has a non-delegatable kind",
        )?;
        check_prefixes(cert.allowed_path_prefixes.as_ref(), "allowed_path_prefixes")?;
        check_refs(cert.allowed_target_refs.as_ref(), "allowed_target_refs")?;
        check_digests(
            cert.allowed_base_commits.as_ref(),
            1,
            256,
            "allowed_base_commits",
        )?;
        check_ttl(cert.max_stage_ttl_ms, "max_stage_ttl_ms")?;
        for time in [cert.issued_at, cert.not_before, cert.not_after] {
            check_time(Some(time), "certificate timestamp")?;
        }
        check(
            cert.not_before <= cert.not_after,
            "certificate window is inverted",
        )?;
        check(
            cert.issued_at <= cert.not_after,
            "certificate was issued after it expires",
        )?;
        if let Some(claims) = &cert.claims {
            check(claims.len() <= 64, "too many claims")?;
            check(
                claims.values().all(|c| c.encode_utf16().count() <= 16384),
                "claim is too long",
            )?;
        }
        cert.issuer_signature.check(false)?;
        Ok(cert)
    }
}

impl Checkpoint {
    pub fn parse(value: &Value) -> Result<Self> {
        let checkpoint: Self = decode(value, "checkpoint")?;
        check(
            checkpoint.format == 1 && checkpoint.type_ == "checkpoint",
            "not a checkpoint",
        )?;
        check(
            is_bedstone_id(&checkpoint.bedstone_id),
            "invalid bedstone_id",
        )?;
        check(
            (1..=MAX_SAFE_INTEGER).contains(&checkpoint.checkpoint_version),
            "invalid checkpoint_version",
        )?;
        check(
            checkpoint.prev_checkpoint_digest.is_some() == (checkpoint.checkpoint_version > 1),
            "prev_checkpoint_digest is required exactly when checkpoint_version > 1",
        )?;
        check_time(Some(checkpoint.signed_at), "signed_at")?;
        check(
            checkpoint.permanent_non_branch_count <= MAX_SAFE_INTEGER,
            "invalid permanent_non_branch_count",
        )?;
        let digests = [
            Some(&checkpoint.policy_ref),
            Some(&checkpoint.active_policy_digest),
            Some(&checkpoint.permanent_non_branch_digest),
            checkpoint.prev_checkpoint_digest.as_ref(),
            checkpoint.open_stages_digest.as_ref(),
        ];
        check(
            digests
                .into_iter()
                .flatten()
                .chain(checkpoint.refs.values())
                .all(|d| is_sha256(d)),
            "invalid digest",
        )?;
        check(
            checkpoint.refs.keys().all(|r| is_ref_name(r)),
            "invalid ref name",
        )?;
        if let Some(proof) = &checkpoint.timestamp_proof {
            check(
                (1..=512).contains(&proof.authority.encode_utf16().count())
                    && (1..=16384).contains(&proof.token.encode_utf16().count()),
                "invalid timestamp_proof",
            )?;
        }
        check(!checkpoint.signatures.is_empty(), "checkpoint is unsigned")?;
        for signature in &checkpoint.signatures {
            signature.check(false)?;
        }
        Ok(checkpoint)
    }
}

impl Pin {
    pub fn parse(value: &Value) -> Result<Self> {
        let pin: Self = decode(value, "pinned checkpoint")?;
        check(
            is_bedstone_id(&pin.bedstone_id) && pin.checkpoint_version >= 1,
            "invalid pin identity",
        )?;
        let digests = [
            &pin.checkpoint_digest,
            &pin.active_policy_digest,
            &pin.permanent_non_branch_digest,
        ];
        check(
            digests
                .into_iter()
                .chain(pin.refs.values())
                .all(|d| is_sha256(d)),
            "invalid pin digest",
        )?;
        Ok(pin)
    }
}
