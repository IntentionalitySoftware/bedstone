//! The ordered verifier (§7 to §12). The first failing check decides the result.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{Value, json};

use crate::crypto::{PublicKey, encode_b64u};
use crate::error::{Code, Error, Result, ensure, err};
use crate::fields::covers;
use crate::gates::{Authors, Candidates, Context, Evaluation, Rule, gates_of, unmet_scopes};
use crate::jcs::digest;
use crate::manifest::{
    Body, Content, Delegation, Files, Kind, Landing, MAX_ENTRIES, Manifest, Promote, Record,
    RefMode, Signature, Signer, Stage, Tree, check_blob, nests_files, tree_digest,
};
use crate::policy::{Key, KeyEntry, Policy, Role};
use crate::state::{Entry, MAX_REFS, State, changed_paths};
use crate::webauthn::RelyingParty;

/// How far ahead of the host clock a candidate may be signed.
const MAX_CLOCK_SKEW_MS: u64 = 300_000;
const MAX_LINEAGE: usize = 256;
const MAX_PINS: usize = 32;
/// Limits on a tree that is written as a delta (§5.3).
const MAX_DELTA_TREE_FILES: usize = 10_000;
const MAX_DELTA_TREE_PATH_METADATA: usize = 2_097_152;
const FILE_METADATA: usize = 102;

/// Blob contents by SHA-256.
pub type Blobs = HashMap<String, Vec<u8>>;

/// Whether a reference may resolve to an artifact of a kind.
type Permitted = fn(Kind) -> bool;
type Reference<'a> = (&'a str, Permitted);

/// What the kind checks establish about an artifact, for authorization and for later artifacts.
#[derive(Default)]
struct Established {
    lineage: Vec<String>,
    pins: Vec<String>,
    tree: Option<Arc<Tree>>,
}

/// An artifact and its place in a numbering of the log.
#[derive(Clone, Debug)]
pub struct Logged {
    pub seq: u64,
    pub manifest: Arc<Manifest>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    /// Checks every blob each artifact names against these when present.
    pub blobs: Option<&'a Blobs>,
    pub expected_id: Option<&'a str>,
}

/// `verifyRepository`: replays an ordered log offline (§7.1).
pub fn verify_repository(log: &[Logged], options: Options<'_>) -> Result<State> {
    let mut state = State::default();
    extend(&mut state, log, options)?;
    ensure(
        !state.is_empty(),
        Code::InvalidManifest,
        "a repository begins with its inception artifact",
    )?;
    Ok(state)
}

/// Verifies `log` offline on top of `state`.
pub(crate) fn extend(state: &mut State, log: &[Logged], options: Options<'_>) -> Result<()> {
    for item in log {
        let entry = check(state, item, None, options)?;
        state.apply(Arc::new(entry));
    }
    Ok(())
}

/// `verifyCandidate`: the offline checks, plus the five live checks, for one new artifact.
/// Returns the state with the candidate appended.
pub fn verify_candidate(
    state: &State,
    candidate: Arc<Manifest>,
    now_ms: u64,
    options: Options<'_>,
) -> Result<State> {
    append(state, candidate, Some(now_ms), options)
}

/// Appends one artifact at the next `seq`, offline when `now` is absent.
pub fn append(
    state: &State,
    candidate: Arc<Manifest>,
    now: Option<u64>,
    options: Options<'_>,
) -> Result<State> {
    let item = Logged {
        seq: state.last_seq() + 1,
        manifest: candidate,
    };
    let entry = check(state, &item, now, options)?;
    let mut next = state.clone();
    next.apply(Arc::new(entry));
    Ok(next)
}

fn check(state: &State, item: &Logged, now: Option<u64>, options: Options<'_>) -> Result<Entry> {
    let manifest = &item.manifest;
    let (policy_digest, policy) = place(state, manifest, now, options.expected_id)?;
    let inception_rp = match &manifest.body {
        Body::Inception {
            rp_id,
            allowed_origins,
            ..
        } => Some(RelyingParty {
            rp_id: rp_id.clone(),
            allowed_origins: allowed_origins.clone(),
        }),
        _ => None,
    };
    let verifier = Verifier {
        state,
        manifest,
        policy: &policy,
        now,
    };
    let rp = inception_rp
        .as_ref()
        .unwrap_or_else(|| state.relying_party());
    let delegation = verifier.authenticate(&rp.under(&policy))?;
    verifier.references()?;
    let established = verifier.kind_checks()?;
    verifier.authorize(delegation, &established)?;
    if let Some(blobs) = options.blobs {
        for (sha256, size) in manifest.blobs() {
            match blobs.get(sha256) {
                Some(bytes) => check_blob(bytes, sha256, size)?,
                None => {
                    return Err(Error::new(
                        Code::BlobUnavailable,
                        format!("blob {sha256} is not available"),
                    )
                    .with("sha256", sha256));
                }
            }
        }
    }
    Ok(Entry {
        seq: item.seq,
        manifest: Arc::clone(manifest),
        policy_digest,
        policy,
        lineage: established.lineage,
        pins: established.pins,
        tree: established.tree,
    })
}

/// Placement and the governing policy (§7.4).
fn place(
    state: &State,
    manifest: &Manifest,
    now: Option<u64>,
    expected_id: Option<&str>,
) -> Result<(String, Arc<Policy>)> {
    ensure(
        state.get(&manifest.digest).is_none(),
        Code::DuplicateArtifact,
        "the digest is already in the log",
    )?;
    let is_inception = manifest.kind == Kind::Inception;
    if state.is_empty() {
        ensure(
            is_inception,
            Code::InvalidManifest,
            "the first artifact is not an inception",
        )?;
        ensure(
            expected_id.is_none_or(|id| id == format!("bedstone:{}", manifest.digest)),
            Code::DigestMismatch,
            "the repository is not the expected one",
        )?;
    } else {
        ensure(
            !is_inception,
            Code::BindingMismatch,
            "an inception cannot follow another artifact",
        )?;
        ensure(
            manifest.repo_id.as_deref() == Some(state.repo_id()),
            Code::BindingMismatch,
            "repoId names another repository",
        )?;
    }
    ensure(
        now.is_none_or(|now| manifest.signed_at <= now.saturating_add(MAX_CLOCK_SKEW_MS)),
        Code::ClockSkew,
        "signedAt is too far ahead of the host clock",
    )?;
    if let Body::Inception { policy, .. } = &manifest.body {
        return Ok((manifest.digest.clone(), Arc::clone(policy)));
    }
    ensure(
        manifest.policy_ref.as_deref() == Some(state.active_policy_digest()),
        Code::PolicyRefStale,
        "policyRef is not the active policy",
    )?;
    Ok((
        state.active_policy_digest().to_owned(),
        Arc::clone(state.active_policy()),
    ))
}

/// What the signers of an artifact or a checkpoint sign, and under what.
pub(crate) struct Signing<'a> {
    pub state: &'a State,
    pub policy: &'a Policy,
    pub rp: &'a RelyingParty,
    /// An artifact kind, or `checkpoint`.
    pub kind: &'a str,
    pub digest: &'a str,
    pub signed_at: u64,
    pub now: Option<u64>,
    /// The only key IDs that may sign a checkpoint.
    pub checkpoint_keys: Option<&'a [String]>,
}

impl Signing<'_> {
    /// Pass 1 for a policy key (§7.5).
    pub fn policy_key<'p>(
        &'p self,
        signer: &Signer,
        signature: &Signature,
    ) -> Result<&'p KeyEntry> {
        let Some(entry) = self.policy.keys.get(&signer.key_id) else {
            return err(
                Code::InsufficientRole,
                format!("{} is not registered", signer.key_id),
            );
        };
        ensure(
            !self.state.is_key_revoked(&entry.key),
            Code::KeyRevoked,
            "a signer's key is revoked",
        )?;
        ensure(
            entry.in_window(self.signed_at) && self.now.is_none_or(|now| entry.in_window(now)),
            Code::KeyExpired,
            "a signer is outside its validity window",
        )?;
        ensure(
            self.checkpoint_keys
                .is_none_or(|ids| ids.contains(&entry.id)),
            Code::InsufficientRole,
            "a signer is not a checkpoint key",
        )?;
        ensure(
            self.policy.allows(entry.key.profile, self.kind),
            Code::KeyTypeNotAllowed,
            "a signer's key profile is not allowed for this kind",
        )?;
        matches_key(&entry.key, signature)?;
        Ok(entry)
    }

    /// Pass 2: the primary component, then the companion.
    pub fn verify(&self, key: &Key, signature: &Signature) -> Result<()> {
        let message = format!("bedstone:0.3:{}", self.digest);
        let component = |key: &PublicKey, sig: &[u8]| {
            ensure(
                key.verify(message.as_bytes(), sig),
                Code::SignatureInvalid,
                "a signature does not verify",
            )
        };
        match &signature.assertion {
            Some(assertion) => assertion.verify(
                &key.public,
                &challenge(self.digest),
                self.rp,
                self.policy.device_bound_only,
            )?,
            None => component(&key.public, &signature.sig)?,
        }
        match (&key.companion, &signature.companion) {
            (Some(key), Some(sig)) => component(key, sig),
            _ => Ok(()),
        }
    }
}

/// The WebAuthn challenge that binds a digest (§3.4).
pub fn challenge(digest: &str) -> String {
    encode_b64u(&hex::decode(digest).unwrap_or_default())
}

/// Whether a signature entry has the shape of the key it names (§3.3 rules 1 to 3).
fn matches_key(key: &Key, signature: &Signature) -> Result<()> {
    let credentials_agree = match (&key.credential_id, &signature.credential_id) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    };
    ensure(
        key.public.key_type() == signature.key_type
            && key.companion.is_some() == signature.companion.is_some()
            && credentials_agree,
        Code::BindingMismatch,
        "a signature entry does not match its key",
    )
}

/// A delegation in use, and the issuer's current key entry.
#[derive(Clone, Copy)]
struct Delegated<'a> {
    delegation: &'a Delegation,
    issuer: &'a KeyEntry,
}

struct Verifier<'a> {
    state: &'a State,
    manifest: &'a Manifest,
    policy: &'a Policy,
    now: Option<u64>,
}

impl<'a> Verifier<'a> {
    fn quorum_not_met(reason: &str, required: u64, achieved: u64) -> Error {
        Error::new(Code::QuorumNotMet, format!("quorum not met: {reason}"))
            .with("reason", reason)
            .with("required", required)
            .with("achieved", achieved)
    }

    fn lockout<T>() -> Result<T> {
        Err(Error::new(
            Code::QuorumNotMet,
            "the repository would lose the keys a quorum or gate needs",
        )
        .with("reason", "lockout"))
    }

    /// §7.5: every inexpensive check on every signer, then every signature.
    fn authenticate(&self, rp: &RelyingParty) -> Result<Option<Delegated<'a>>> {
        let manifest = self.manifest;
        let signing = Signing {
            state: self.state,
            policy: self.policy,
            rp,
            kind: manifest.kind.name(),
            digest: &manifest.digest,
            signed_at: manifest.signed_at,
            now: self.now,
            checkpoint_keys: None,
        };
        let signed = || manifest.signers.iter().zip(&manifest.signatures);
        let mut delegated = None;
        let mut keys = Vec::new();
        for (signer, signature) in signed() {
            if let Some(digest) = &signer.delegation {
                let used = self.delegated(signer, digest, signature)?;
                keys.push(&used.delegation.delegate_key);
                delegated = Some(used);
            } else {
                keys.push(&signing.policy_key(signer, signature)?.key);
            }
        }
        for (key, (_, signature)) in keys.into_iter().zip(signed()) {
            signing.verify(key, signature)?;
        }
        Ok(delegated)
    }

    /// Steps 1 to 7 of §9.3.
    fn delegated(
        &self,
        signer: &Signer,
        digest: &str,
        signature: &Signature,
    ) -> Result<Delegated<'a>> {
        let Some(entry) = self.state.get(digest) else {
            return unresolved(digest);
        };
        let Some(delegation) = entry.manifest.as_delegation() else {
            return err(
                Code::BindingMismatch,
                "signers[0].delegation does not name a delegation",
            );
        };
        ensure(
            signer.key_id == delegation.delegate_key_id,
            Code::DelegationInvalid,
            "the signer is not the delegate",
        )?;
        ensure(
            !self.state.is_delegation_revoked(entry),
            Code::DelegationRevoked,
            "the delegation is revoked",
        )?;
        let at_issue = self.state.issuer_at_issue(entry);
        let roles = self.policy.operational_roles(Kind::Delegation);
        let issuer = self
            .policy
            .keys
            .get(&delegation.issuer_key_id)
            .filter(|k| k.key.fingerprint == at_issue.key.fingerprint && k.holds_any(roles));
        let Some(issuer) = issuer else {
            return err(
                Code::DelegationInvalid,
                "the issuer can no longer delegate under the active policy",
            );
        };
        let usable =
            |at| issuer.in_window(at) && delegation.not_before <= at && at < delegation.expires_at;
        ensure(
            usable(self.manifest.signed_at) && self.now.is_none_or(usable),
            Code::DelegationExpired,
            "the delegation or its issuer is outside its window",
        )?;
        ensure(
            self.policy
                .allows(issuer.key.profile, Kind::Delegation.name())
                && self
                    .policy
                    .allows(delegation.delegate_key.profile, self.manifest.kind.name()),
            Code::KeyTypeNotAllowed,
            "the issuer's or the delegate's key profile is not allowed",
        )?;
        matches_key(&delegation.delegate_key, signature)?;
        Ok(Delegated { delegation, issuer })
    }

    /// Every reference of §5.13, with the kinds it may resolve to.
    fn reference_list(&self) -> Vec<Reference<'a>> {
        let content: Permitted = Kind::is_content;
        let stage: Permitted = |k| k == Kind::Stage;
        let delegation: Permitted = |k| k == Kind::Delegation;
        let policy: Permitted = |k| matches!(k, Kind::Inception | Kind::Policy);
        let manifest = self.manifest;
        let mut out: Vec<Reference<'a>> = Vec::new();
        out.extend(manifest.policy_ref.iter().map(|d| (d.as_str(), policy)));
        let signer = manifest.signers[0].delegation.iter();
        out.extend(signer.map(|d| (d.as_str(), delegation)));
        let mut add = |digests: &'a [String], permitted| {
            out.extend(digests.iter().map(|d| (d.as_str(), permitted)));
        };
        match &manifest.body {
            Body::Inception { .. } | Body::Policy { .. } | Body::Delegation(_) => {}
            Body::Commit { parents, .. } => add(parents, content),
            Body::Stage(body) => {
                add(std::slice::from_ref(&body.base_commit), content);
                add(body.source_stages.as_deref().unwrap_or_default(), stage);
            }
            Body::Approval { target_digest, .. } => {
                add(std::slice::from_ref(target_digest), |k| k != Kind::Approval);
            }
            Body::Promote(promote) => {
                add(&promote.parents, content);
                add(&promote.source_stages, stage);
                add(&promote.approval_digests, |k| k == Kind::Approval);
            }
            Body::Record(record) => {
                let target: Permitted = if record.is_ephemeral { stage } else { |_| true };
                add(&record.target_digests, target);
                add(record.prev_record_digest.as_slice(), |k| k == Kind::Record);
            }
            Body::Revocation { delegations, .. } => add(delegations, delegation),
        }
        out
    }

    /// Resolution, then kinds, then causal order, each over every reference (§7.6).
    fn references(&self) -> Result<()> {
        let references = self.reference_list();
        let mut resolved = Vec::new();
        for (digest, permitted) in references {
            match self.state.get(digest) {
                Some(entry) => resolved.push((entry, permitted)),
                None => return unresolved(digest),
            }
        }
        ensure(
            resolved
                .iter()
                .all(|(entry, permitted)| permitted(entry.kind())),
            Code::BindingMismatch,
            "a reference names an artifact of the wrong kind",
        )?;
        // Only an ephemeral record can be a record that is not durable. It may still be collected.
        ensure(
            resolved.iter().all(|(entry, _)| {
                entry.kind() != Kind::Record || self.state.is_durable(entry.digest())
            }),
            Code::BindingMismatch,
            "an ephemeral record cannot be referenced before it is durable",
        )?;
        ensure(
            resolved
                .iter()
                .all(|(entry, _)| self.manifest.signed_at >= entry.signed_at()),
            Code::BindingMismatch,
            "the artifact is signed before something it references",
        )
    }

    /// The kind checks of §7.7.
    fn kind_checks(&self) -> Result<Established> {
        let mut out = Established::default();
        match &self.manifest.body {
            Body::Approval { .. } => {}
            Body::Inception { tree, .. } => out.tree = Some(Arc::clone(tree)),
            Body::Policy { policy } => self.check_policy(policy)?,
            Body::Commit {
                reference,
                parents,
                content,
                log_length,
            } => out.tree = self.check_commit(reference, parents, content, *log_length)?,
            Body::Stage(stage) => {
                out.lineage = self.check_stage(stage)?;
                out.tree = self.complete_tree(
                    &stage.content,
                    &stage.target_ref,
                    Some(&stage.base_commit),
                )?;
            }
            Body::Promote(promote) => {
                self.check_promote(promote)?;
                out.tree.clone_from(&self.stages(promote)[0].tree);
            }
            Body::Delegation(delegation) => self.check_delegation(delegation)?,
            Body::Revocation {
                key_ids,
                delegations,
            } => self.check_revocation(key_ids, delegations)?,
            Body::Record(record) => out.pins = self.check_record(record)?,
        }
        Ok(out)
    }

    /// The tree that `content` stands for. A delta is applied to the tree of `base` and held to
    /// the five checks of §5.3.
    fn complete_tree(
        &self,
        content: &Content,
        name: &str,
        base: Option<&String>,
    ) -> Result<Option<Arc<Tree>>> {
        let Content::Tree { files, digest } = content else {
            return Ok(None);
        };
        let delta = match files {
            Files::Full(tree) => return Ok(Some(Arc::clone(tree))),
            Files::Delta(delta) => delta,
        };
        let bind = |condition, message| ensure(condition, Code::BindingMismatch, message);
        bind(
            self.state.head(name).is_some(),
            "the first content of a ref is written in full",
        )?;
        let base = base.and_then(|base| self.state.logged(base).tree.as_deref());
        let mut tree = base.expect("the base is a tree artifact").clone();
        for path in &delta.remove {
            bind(
                tree.remove(path).is_some(),
                "a removed path is not in the base tree",
            )?;
        }
        tree.extend(delta.set.clone());
        bind(
            !nests_files(&tree),
            "a path of the reconstructed tree is a prefix of another",
        )?;
        let metadata: usize = tree.keys().map(|path| path.len() + FILE_METADATA).sum();
        bind(
            tree.len() <= MAX_DELTA_TREE_FILES && metadata <= MAX_DELTA_TREE_PATH_METADATA,
            "the reconstructed tree is too large to be written as a delta",
        )?;
        ensure(
            tree_digest(&tree) == *digest,
            Code::DigestMismatch,
            "treeDigest is not that of the reconstructed tree",
        )?;
        Ok(Some(Arc::new(tree)))
    }

    fn check_policy(&self, policy: &Policy) -> Result<()> {
        ensure(
            policy.origins_fit(&self.state.relying_party().rp_id),
            Code::InvalidManifest,
            "policy.allowedOrigins has an origin that is not one of the repository's rpId",
        )?;
        let refs = self.state.refs();
        ensure(
            policy
                .ref_modes
                .iter()
                .all(|(name, mode)| refs.get(name).is_none_or(|r| r.mode == *mode)),
            Code::RefModeMismatch,
            "refModes contradicts an established mode",
        )?;
        let fresh = policy.ref_modes.keys().filter(|n| !refs.contains_key(*n));
        ensure(
            refs.len() + fresh.count() <= MAX_REFS,
            Code::BindingMismatch,
            "too many refs",
        )?;
        let revoked = |entry: &KeyEntry| self.state.is_key_revoked(&entry.key);
        if policy
            .thresholds(self.manifest.signed_at, revoked)
            .iter()
            .any(|t| !t.is_met())
        {
            return Self::lockout();
        }
        Ok(())
    }

    fn check_mode(&self, name: &str, mode: RefMode) -> Result<()> {
        ensure(
            self.state.mode_of(name) == mode,
            Code::RefModeMismatch,
            "refMode is not the mode of the ref",
        )
    }

    /// The head compare-and-set that `commit` and `promote` share.
    fn check_head(&self, name: &str, mode: RefMode, parents: &[String]) -> Result<()> {
        if let Some(head) = self.state.head(name) {
            return ensure(
                parents.first().is_some_and(|parent| parent == head),
                Code::HeadMismatch,
                "parents[0] is not the head of the ref",
            );
        }
        let refs = self.state.refs();
        match mode {
            RefMode::Log => ensure(
                parents.is_empty(),
                Code::BindingMismatch,
                "the first artifact on a log ref has no parent",
            ),
            RefMode::Tree => ensure(
                refs.contains_key(name) || refs.len() < MAX_REFS,
                Code::BindingMismatch,
                "too many refs",
            ),
        }
    }

    fn check_tree_artifacts(&self, digests: &[String]) -> Result<()> {
        ensure(
            digests
                .iter()
                .all(|digest| self.state.logged(digest).is_tree_artifact()),
            Code::BindingMismatch,
            "a parent or base is not a tree artifact",
        )
    }

    fn check_commit(
        &self,
        name: &str,
        parents: &[String],
        content: &Content,
        log_length: u64,
    ) -> Result<Option<Arc<Tree>>> {
        let mode = content.mode();
        self.check_mode(name, mode)?;
        self.check_head(name, mode, parents)?;
        if mode == RefMode::Tree {
            self.check_tree_artifacts(parents)?;
        }
        ensure(
            self.policy.gates_for(name).is_empty()
                && !(self.policy.is_protected(name)
                    && self.policy.promotion_quorum.distinct_from_author),
            Code::InsufficientRole,
            "the ref does not take direct commits",
        )?;
        if let Content::Log(entries) = content {
            ensure(
                log_length == self.state.log_length(name) + entries.len() as u64,
                Code::BindingMismatch,
                "logLength is not the new length of the ref",
            )?;
        }
        self.complete_tree(content, name, parents.first())
    }

    fn check_stage(&self, stage: &Stage) -> Result<Vec<String>> {
        let mode = stage.content.mode();
        self.check_mode(&stage.target_ref, mode)?;
        if mode == RefMode::Tree {
            self.check_tree_artifacts(std::slice::from_ref(&stage.base_commit))?;
        }
        let mut lineage = HashSet::new();
        for digest in stage.source_stages.iter().flatten() {
            let source = self.state.logged(digest);
            ensure(
                source.as_stage().target_ref == stage.target_ref,
                Code::BindingMismatch,
                "a source stage targets another ref",
            )?;
            lineage.insert(digest.clone());
            lineage.extend(source.lineage.iter().cloned());
        }
        ensure(
            lineage.len() <= MAX_LINEAGE,
            Code::BindingMismatch,
            "the lineage has more than 256 stages",
        )?;
        let mut lineage: Vec<String> = lineage.into_iter().collect();
        lineage.sort_by_key(|digest| self.state.logged(digest).seq);
        Ok(lineage)
    }

    /// §8.2.
    fn check_promote(&self, promote: &Promote) -> Result<()> {
        let (state, mode, signed_at) = (self.state, promote.mode(), self.manifest.signed_at);
        let name = promote.reference.as_str();
        let stages = self.stages(promote);
        self.check_mode(name, mode)?;
        ensure(
            stages.iter().all(|s| s.as_stage().content.mode() == mode),
            Code::RefModeMismatch,
            "a source stage has another refMode",
        )?;
        ensure(
            stages.iter().all(|s| s.as_stage().target_ref == name),
            Code::BindingMismatch,
            "a source stage targets another ref",
        )?;
        self.check_head(name, mode, &promote.parents)?;
        if mode == RefMode::Tree {
            self.check_tree_artifacts(&promote.parents)?;
        }
        ensure(
            stages
                .iter()
                .all(|s| state.promoted_by(s.digest()).is_none()),
            Code::BindingMismatch,
            "a source stage has already been promoted",
        )?;
        self.check_stage_signers(&stages)?;
        let expired = |stage: &Entry, at: u64| {
            let ttl = stage.as_stage().ttl_ms;
            ttl.is_some_and(|ttl| at >= stage.signed_at() + ttl)
        };
        ensure(
            !stages
                .iter()
                .any(|s| expired(s, signed_at) || self.now.is_some_and(|now| expired(s, now))),
            Code::BindingMismatch,
            "a source stage has expired",
        )?;
        match &promote.landing {
            Landing::Tree { digest } => {
                let stage = stages[0].as_stage();
                ensure(
                    matches!(&stage.content, Content::Tree { digest: d, .. } if d == digest),
                    Code::BindingMismatch,
                    "treeDigest is not the stage's",
                )?;
                ensure(
                    stage.base_commit == promote.parents[0],
                    Code::HeadMismatch,
                    "the stage is not based on parents[0]",
                )?;
            }
            Landing::Log {
                digest: claimed,
                length,
            } => {
                let entries: Vec<Value> = stages
                    .iter()
                    .flat_map(|stage| state.appended(stage))
                    .map(crate::manifest::LogEntry::to_json)
                    .collect();
                let count = entries.len();
                ensure(
                    count <= MAX_ENTRIES
                        && *claimed == digest(&Value::Array(entries))
                        && *length == state.log_length(name) + count as u64,
                    Code::BindingMismatch,
                    "the promotion does not append exactly what its stages propose",
                )?;
            }
        }
        ensure(
            promote.approval_digests.iter().all(|digest| {
                matches!(
                    &state.logged(digest).manifest.body,
                    Body::Approval { target_digest, approved: true, .. }
                        if promote.source_stages.contains(target_digest)
                )
            }),
            Code::BindingMismatch,
            "a cited approval does not approve a source stage",
        )
    }

    fn stages(&self, promote: &Promote) -> Vec<&'a Arc<Entry>> {
        let stages = promote.source_stages.iter();
        stages.map(|digest| self.state.logged(digest)).collect()
    }

    /// No policy key, and then no delegation, that signed a source stage or a stage it was built
    /// from is revoked now (§8.2 step 5). A delegate key belongs to its delegation.
    fn check_stage_signers(&self, stages: &[&Arc<Entry>]) -> Result<()> {
        let state = self.state;
        let reached = || {
            stages.iter().flat_map(|stage| {
                let sources = stage.lineage.iter().map(|digest| state.logged(digest));
                std::iter::once(*stage).chain(sources)
            })
        };
        let by_revoked_key = |stage: &Entry| {
            (0..stage.manifest.signers.len())
                .filter_map(|i| stage.signer_key(i))
                .any(|entry| state.is_key_revoked(&entry.key))
        };
        ensure(
            !reached().any(|stage| by_revoked_key(stage)),
            Code::KeyRevoked,
            "a stage behind the promotion was signed by a key that is now revoked",
        )?;
        ensure(
            !reached()
                .filter_map(|stage| stage.delegation_digest())
                .any(|digest| state.is_delegation_revoked(state.logged(digest))),
            Code::DelegationRevoked,
            "a stage behind the promotion was signed through a delegation that is now revoked",
        )
    }

    /// §9.2.
    fn check_delegation(&self, delegation: &Delegation) -> Result<()> {
        ensure(
            !self.policy.keys.contains_key(&delegation.delegate_key_id),
            Code::DelegationInvalid,
            "delegateKeyId is a registered key ID",
        )?;
        let materials = &delegation.delegate_key.materials;
        let mut registered = self.policy.keys.values().flat_map(|e| &e.key.materials);
        ensure(
            !registered.any(|m| materials.contains(m))
                && !self.state.is_key_revoked(&delegation.delegate_key),
            Code::DelegationInvalid,
            "the delegate key is registered or revoked",
        )?;
        ensure(
            self.policy
                .allowed_key_types
                .contains(&delegation.delegate_key.profile),
            Code::KeyTypeNotAllowed,
            "the delegate key's profile is not allowed",
        )?;
        ensure(
            delegation.expires_at - delegation.not_before <= self.policy.max_delegation_ttl_ms,
            Code::DelegationInvalid,
            "the delegation outlives maxDelegationTtlMs",
        )
    }

    /// §10.1.
    fn check_revocation(&self, key_ids: &[String], delegations: &[String]) -> Result<()> {
        let (state, policy) = (self.state, self.policy);
        ensure(
            key_ids.iter().all(|id| policy.keys.contains_key(id)),
            Code::BindingMismatch,
            "keyIds names an unregistered key",
        )?;
        let adds = |id: &String| {
            let materials = &policy.keys[id].key.materials;
            materials.iter().any(|m| !state.is_material_revoked(m))
        };
        ensure(
            key_ids.iter().all(adds)
                && delegations
                    .iter()
                    .all(|digest| !state.is_delegation_revoked(state.logged(digest))),
            Code::BindingMismatch,
            "a target is already revoked",
        )?;
        let revoked = |entry: &KeyEntry| state.is_key_revoked(&entry.key);
        let at = self.manifest.signed_at;
        let before = policy.thresholds(at, revoked);
        let after = policy.thresholds(at, |e| revoked(e) || key_ids.contains(&e.id));
        if before
            .iter()
            .zip(&after)
            .any(|(b, a)| b.is_met() && !a.is_met())
        {
            return Self::lockout();
        }
        Ok(())
    }

    /// §11.3. Returns the record's pins.
    fn check_record(&self, record: &Record) -> Result<Vec<String>> {
        let state = self.state;
        if let Some(prev) = &record.prev_record_digest {
            let prev = state.logged(prev).manifest.as_record();
            ensure(
                prev.is_some_and(|p| p.topic == record.topic && p.series == record.series),
                Code::BindingMismatch,
                "prevRecordDigest names a record of another lane",
            )?;
        }
        if let Some(lane) = record
            .series
            .as_ref()
            .and_then(|series| state.lane(&record.topic, series))
        {
            ensure(
                record.prev_record_digest.as_ref() == Some(&lane.head),
                Code::HeadMismatch,
                "prevRecordDigest is not the head of the lane",
            )?;
        }
        if record.is_ephemeral {
            return Ok(Vec::new());
        }
        let pins: Vec<String> = record
            .target_digests
            .iter()
            .filter(|digest| {
                matches!(state.logged(digest).kind(), Kind::Stage | Kind::Approval)
                    && !state.is_durable(digest)
            })
            .cloned()
            .collect();
        ensure(
            pins.len() <= MAX_PINS,
            Code::BindingMismatch,
            "a record makes at most 32 pins",
        )?;
        Ok(pins)
    }

    /// The entries of the signers under `P`, which authentication has established.
    fn signers(&self) -> impl Iterator<Item = &'a KeyEntry> {
        let keys = &self.policy.keys;
        self.manifest.signers.iter().map(|s| &keys[&s.key_id])
    }

    fn require_roles(&self, roles: &[Role]) -> Result<()> {
        ensure(
            self.signers().all(|signer| signer.holds_any(roles)),
            Code::InsufficientRole,
            "a signer lacks a role this artifact needs",
        )
    }

    fn require_count(&self, required: u64) -> Result<()> {
        let achieved = self.manifest.signers.len() as u64;
        if achieved < required {
            return Err(Self::quorum_not_met(
                "insufficient_signatures",
                required,
                achieved,
            ));
        }
        Ok(())
    }

    /// §7.8: roles, then path rules, then enough signers.
    fn authorize(&self, delegated: Option<Delegated<'a>>, established: &Established) -> Result<()> {
        if let Some(delegated) = delegated {
            return ensure(
                self.in_scope(delegated, established),
                Code::DelegationScopeExceeded,
                "the artifact is outside what the delegation and its issuer allow",
            );
        }
        let policy = self.policy;
        match &self.manifest.body {
            Body::Inception { .. } | Body::Policy { .. } => {
                self.require_roles(&policy.policy_quorum.roles)?;
                self.require_count(policy.policy_quorum.k)
            }
            Body::Commit {
                reference,
                parents,
                content,
                ..
            } => {
                let (roles, required) = policy.commit_rule(reference);
                self.require_roles(roles)?;
                if let Content::Tree { .. } = content {
                    self.check_paths(&self.landed_paths(parents, established))?;
                }
                self.require_count(required)
            }
            Body::Stage(_) | Body::Approval { .. } | Body::Delegation(_) => {
                self.require_roles(policy.operational_roles(self.manifest.kind))
            }
            Body::Record(record) => {
                self.require_roles(policy.record_roles(&record.topic))?;
                if established.pins.is_empty() {
                    return Ok(());
                }
                self.require_roles(&policy.pin_roles)
            }
            Body::Promote(promote) => self.authorize_promote(promote, established),
            Body::Revocation {
                key_ids,
                delegations,
            } => self.authorize_revocation(key_ids, delegations),
        }
    }

    /// The paths a tree-mode artifact changes on its ref. When the ref has a head, `parents[0]`
    /// is that head.
    fn landed_paths<'t>(&'t self, parents: &[String], landed: &'t Established) -> Vec<&'t str> {
        let before = self.state.logged(&parents[0]);
        changed_paths(before.tree.as_deref(), landed.tree.as_deref())
    }

    fn check_paths(&self, changed: &[&str]) -> Result<()> {
        ensure(
            self.signers()
                .all(|s| self.policy.paths_allowed(s, changed)),
            Code::InsufficientRole,
            "a path rule does not allow a signer to change a path",
        )
    }

    /// Step 9 of §9.3.
    fn in_scope(&self, delegated: Delegated<'_>, established: &Established) -> bool {
        let Delegated { delegation, issuer } = delegated;
        let listed = |digest: &String| {
            let targets = delegation.target_digests.as_ref();
            targets.is_none_or(|targets| targets.contains(digest))
        };
        if !delegation.allowed_kinds.contains(&self.manifest.kind) {
            return false;
        }
        match &self.manifest.body {
            Body::Stage(stage) => {
                let paths_covered = delegation.allowed_path_prefixes.as_ref().is_none_or(|p| {
                    let Some(tree) = &established.tree else {
                        return false;
                    };
                    let base = self.state.logged(&stage.base_commit);
                    changed_paths(base.tree.as_deref(), Some(tree))
                        .iter()
                        .all(|path| p.iter().any(|prefix| covers(prefix, path)))
                });
                issuer.holds_any(self.policy.operational_roles(Kind::Stage))
                    && delegation
                        .allowed_refs
                        .as_ref()
                        .is_none_or(|refs| refs.contains(&stage.target_ref))
                    && listed(&stage.base_commit)
                    && stage.source_stages.iter().flatten().all(listed)
                    && paths_covered
                    && delegation
                        .max_stage_ttl_ms
                        .is_none_or(|max| stage.ttl_ms.is_some_and(|ttl| ttl <= max))
            }
            Body::Record(record) => {
                let bounded = delegation.target_digests.is_some();
                issuer.holds_any(self.policy.record_roles(&record.topic))
                    && (!bounded || !record.target_digests.is_empty())
                    && record.target_digests.iter().all(listed)
                    && delegation
                        .allowed_topics
                        .as_ref()
                        .is_none_or(|topics| topics.contains(&record.topic))
                    && (established.pins.is_empty()
                        || (bounded && issuer.holds_any(&self.policy.pin_roles)))
            }
            _ => false,
        }
    }

    /// §10.3.
    fn authorize_revocation(&self, key_ids: &[String], delegations: &[String]) -> Result<()> {
        let policy = self.policy;
        let signer = &self.manifest.signers[0];
        let issued_by_signer = |digest: &String| {
            let entry = self.state.logged(digest);
            let at_issue = self.state.issuer_at_issue(entry);
            at_issue.id == signer.key_id
                && at_issue.key.fingerprint == policy.keys[&signer.key_id].key.fingerprint
        };
        if key_ids.is_empty()
            && self.manifest.signers.len() == 1
            && delegations.iter().all(issued_by_signer)
        {
            return Ok(());
        }
        let governs = |id: &String| {
            policy.keys[id].holds_any(&policy.policy_quorum.roles)
                || policy.keys[id].holds_any(&policy.promotion_quorum.roles)
        };
        let emergency = policy
            .emergency_revocation
            .as_ref()
            .filter(|_| !key_ids.iter().any(governs));
        let quorum = &policy.policy_quorum;
        let emergency_roles = emergency.map_or(&[][..], |e| &e.roles);
        ensure(
            self.signers()
                .all(|s| s.holds_any(&quorum.roles) || s.holds_any(emergency_roles)),
            Code::InsufficientRole,
            "a signer may not revoke these targets",
        )?;
        let count = |roles: &[Role]| self.signers().filter(|s| s.holds_any(roles)).count() as u64;
        let (by_policy, by_emergency) = (count(&quorum.roles), count(emergency_roles));
        if by_policy >= quorum.k || emergency.is_some_and(|e| by_emergency >= e.k) {
            return Ok(());
        }
        let (required, achieved) = match emergency {
            Some(emergency) if by_policy == 0 && by_emergency > 0 => (emergency.k, by_emergency),
            _ => (quorum.k, by_policy),
        };
        Err(Self::quorum_not_met(
            "insufficient_signatures",
            required,
            achieved,
        ))
    }

    /// §8.3.
    fn authorize_promote(&self, promote: &Promote, landed: &Established) -> Result<()> {
        let policy = self.policy;
        let stages = self.stages(promote);
        // Several stages are all in log mode, where every gate on the ref applies to each.
        let gates = gates_of(self.state, policy, stages[0]);
        let executors = policy
            .approval_gate_executor_roles
            .as_deref()
            .filter(|_| !gates.is_empty())
            .unwrap_or_default();
        let quorum_roles = &policy.promotion_quorum.roles;
        self.require_roles(&[quorum_roles, executors].concat())?;
        let changed = match promote.mode() {
            RefMode::Tree => self.landed_paths(&promote.parents, landed),
            RefMode::Log => Vec::new(),
        };
        self.check_paths(&changed)?;
        for stage in stages {
            let context = Context {
                state: self.state,
                policy,
                stage,
                at: self.manifest.signed_at,
                now: self.now,
                candidates: Candidates::Cited(&promote.approval_digests),
            };
            let blocked = if gates.is_empty() {
                self.ungated(context, &changed)
            } else {
                let rules = gates.iter().map(|gate| Rule::gate(policy, gate));
                let evaluations = rules.map(|rule| Evaluation::new(rule, context)).collect();
                self.gated(context, evaluations, executors, &promote.reference)
            };
            if let Some(error) = blocked {
                if error.code != Code::QuorumNotMet {
                    return Err(error);
                }
                let policy_ref = self.manifest.policy_ref.as_deref();
                let mut error = error
                    .with("stageDigest", stage.digest())
                    .with("evaluatedPolicy", policy_ref.unwrap_or_default());
                for name in ["unmetGates", "nextActions"] {
                    error.detail.entry(name).or_insert_with(|| json!([]));
                }
                return Err(error);
            }
        }
        Ok(())
    }

    /// Why a promotion onto a gated ref is blocked for one stage.
    fn gated(
        &self,
        context: Context<'_>,
        evaluations: Vec<Evaluation<'_>>,
        executors: &[Role],
        reference: &str,
    ) -> Option<Error> {
        let unmet: Vec<_> = evaluations.iter().filter(|g| !g.is_satisfied()).collect();
        if let Some(first) = unmet.first() {
            if first.satisfied_without_device_bound() {
                return Some(Error::new(
                    Code::DeviceBoundKeyRequired,
                    "a gate needs approvals from device-bound keys",
                ));
            }
            let gate = |g: &&Evaluation<'_>| {
                let mut out = json!({
                    "scope": g.rule.scope,
                    "required": g.rule.k,
                    "achieved": g.achieved(),
                    "distinctFromAuthor": g.rule.distinct_from_author,
                });
                if let Some(prefixes) = g.rule.path_prefixes {
                    out["pathPrefixes"] = prefixes.into();
                }
                out
            };
            let request = |scope| json!({"kind": "request_approval", "scope": scope});
            let scopes = unmet_scopes(&evaluations);
            return Some(
                Self::quorum_not_met("unmet_gates", first.rule.k, first.achieved())
                    .with("unmetGates", unmet.iter().map(gate).collect::<Vec<_>>())
                    .with(
                        "nextActions",
                        scopes.into_iter().map(request).collect::<Vec<_>>(),
                    ),
            );
        }
        // An author neither executes nor fills a place in the quorum, whatever roles it holds.
        let quorum = &self.policy.promotion_quorum;
        let authors = Authors::of(self.state, context.stage, self.policy);
        let (excluded, standing): (Vec<_>, Vec<_>) = self
            .signers()
            .partition(|signer| quorum.distinct_from_author && authors.contains(signer));
        if standing.iter().any(|signer| signer.holds_any(executors)) {
            return None;
        }
        let promoters = standing.iter().filter(|s| s.holds_any(&quorum.roles));
        let achieved = promoters.count() as u64;
        (achieved < quorum.k).then(|| {
            let reason = if excluded.is_empty() {
                "insufficient_signatures"
            } else {
                "distinct_from_author"
            };
            Self::quorum_not_met(reason, quorum.k, achieved).with(
                "nextActions",
                json!([{"kind": "promote", "stageDigest": context.stage.digest(), "ref": reference}]),
            )
        })
    }

    /// Why a promotion onto an ungated ref is blocked for one stage.
    fn ungated(&self, context: Context<'_>, changed: &[&str]) -> Option<Error> {
        let policy = self.policy;
        let quorum = &policy.promotion_quorum;
        let every_decision = Context {
            candidates: Candidates::All,
            ..context
        };
        let standing = Evaluation::new(Rule::implicit(policy), every_decision);
        if standing.is_rejected() {
            return Some(Self::quorum_not_met(
                "active_rejection",
                quorum.k,
                standing.achieved(),
            ));
        }
        let cited = Evaluation::new(Rule::implicit(policy), context);
        let authors = Authors::of(self.state, context.stage, policy);
        let may_sit = |key: &KeyEntry| policy.paths_allowed(key, changed);
        let (excluded, seated): (Vec<_>, Vec<_>) = self
            .signers()
            .partition(|signer| quorum.distinct_from_author && authors.contains(signer));
        let mut seats: HashSet<&str> = seated.iter().map(|key| key.id.as_str()).collect();
        let approvers = cited.approvals.iter().map(|(_, key)| *key);
        seats.extend(approvers.filter(|k| may_sit(k)).map(|k| k.id.as_str()));
        let achieved = seats.len() as u64;
        if achieved >= quorum.k {
            return None;
        }
        let unbound = cited.not_device_bound.iter().filter(|k| may_sit(k));
        seats.extend(unbound.map(|key| key.id.as_str()));
        if policy.device_bound_only && seats.len() as u64 >= quorum.k {
            return Some(Error::new(
                Code::DeviceBoundKeyRequired,
                "the promotion needs approvals from device-bound keys",
            ));
        }
        let author_approved = cited.excluded_authors.iter().any(|key| may_sit(key));
        let reason = if excluded.is_empty() && !author_approved {
            "insufficient_signatures"
        } else {
            "distinct_from_author"
        };
        let roles: Vec<&str> = quorum.roles.iter().map(|role| role.name()).collect();
        Some(Self::quorum_not_met(reason, quorum.k, achieved).with(
            "nextActions",
            json!([{
                "kind": "collect_quorum_signatures",
                "required": quorum.k,
                "achieved": achieved,
                "roles": roles,
            }]),
        ))
    }
}

fn unresolved<T>(digest: &str) -> Result<T> {
    Err(Error::new(
        Code::ReferenceUnresolved,
        format!("{digest} is not in the log at an earlier position"),
    )
    .with("digest", digest))
}
