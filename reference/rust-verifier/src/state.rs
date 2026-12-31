//! Repository replay and the V0–V6 verification rules.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde_json::{Value, json};

use crate::bundle::Blobs;
use crate::digest::{json_digest, sha256_hex, unsigned_digest};
use crate::error::{Code, Error, PromotionBlock, Result, UnmetGate, ensure, err};
use crate::gates::{self, Authors, DecisionRule, Evidence};
use crate::keys::PublicKey;
use crate::manifest::{
    Certificate, DelegationAuthority, FileEntry, Kind, Manifest, Policy, Quorum, Signature, Signer,
    Tree, delegation_covers, prefix_covers,
};
use crate::signature::{self, RelyingParty};

/// How far ahead of the host clock a live artifact may be signed.
const MAX_FUTURE_SKEW_MS: u64 = 300_000;

/// Clock basis for key-window checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Evaluate only against `artifact.signed_at`.
    Offline,
    /// Additionally evaluate against the host clock and require current heads.
    Live { now_ms: u64 },
}

impl Mode {
    /// Every time at which a key must be valid to sign at `signed_at`.
    fn times(self, signed_at: u64) -> Vec<u64> {
        match self {
            Self::Offline => vec![signed_at],
            Self::Live { now_ms } => vec![signed_at, now_ms],
        }
    }
}

/// Verified 1-hop delegation provenance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribution {
    pub issuer_id: String,
    pub delegate_id: String,
    pub cert_digest: String,
    pub claims: Option<BTreeMap<String, String>>,
}

#[derive(Clone, Debug)]
pub struct VerifiedSignature {
    pub signer_id: String,
    pub fingerprint: Vec<u8>,
    pub algorithm: String,
    pub device_bound: bool,
    pub delegation: Option<Attribution>,
}

/// A verified artifact at log position `seq`.
#[derive(Clone, Debug)]
pub struct Entry {
    pub seq: u64,
    pub digest: String,
    pub manifest: Manifest,
    /// The policy member exactly as signed, or null.
    pub raw_policy: Value,
    pub signatures: Vec<VerifiedSignature>,
    /// Digest of the policy this artifact was authorized under.
    pub governing_policy: String,
    /// File tree this artifact establishes or proposes. Kinds without one inherit their first parent's.
    pub tree: Option<Tree>,
}

impl Entry {
    /// Whether `at` is at or past this stage's `signed_at + ttl_ms`.
    pub fn expired_at(&self, at: u64) -> bool {
        self.manifest
            .ttl_ms
            .is_some_and(|ttl| self.manifest.signed_at.saturating_add(ttl) <= at)
    }

    /// Whether this artifact is part of committed ref history.
    pub fn is_committed(&self) -> bool {
        self.manifest.kind == Kind::Inception || self.manifest.kind.is_branch()
    }
}

/// Verified projection of an artifact log.
#[derive(Clone, Debug)]
pub struct State {
    pub bedstone_id: String,
    pub relying_party: RelyingParty,
    pub refs: BTreeMap<String, String>,
    pub active_policy_digest: String,
    entries: Vec<Entry>,
    index: HashMap<String, usize>,
    policies: HashMap<String, Policy>,
    promotions: HashMap<String, String>,
}

fn default_roles(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

/// Replays `artifacts` from inception. `blobs`, when given, must contain every referenced blob.
pub fn verify_repository(
    artifacts: &[Value],
    expected_id: Option<&str>,
    mode: Mode,
    blobs: Option<&Blobs>,
) -> Result<State> {
    let Some((inception, rest)) = artifacts.split_first() else {
        return err(Code::InvalidManifest, "repository has no artifacts");
    };
    let mut state = State::from_inception(inception, expected_id, mode, blobs)?;
    for artifact in rest {
        state.append(artifact, mode, blobs)?;
    }
    Ok(state)
}

impl State {
    fn from_inception(
        value: &Value,
        expected_id: Option<&str>,
        mode: Mode,
        blobs: Option<&Blobs>,
    ) -> Result<Self> {
        let manifest = Manifest::parse(value)?;
        ensure(
            manifest.kind == Kind::Inception,
            Code::InvalidManifest,
            "first artifact must be an inception",
        )?;
        let digest = unsigned_digest(value, "signatures");
        let bedstone_id = format!("bedstone:{digest}");
        check_skew(&manifest, mode)?;
        ensure(
            expected_id.is_none_or(|id| id == bedstone_id),
            Code::DigestMismatch,
            "inception does not match the expected repository identity",
        )?;
        let policy = manifest.policy.clone().expect("schema requires policy");
        let mut state = Self {
            relying_party: RelyingParty {
                rp_id: manifest.rp_id.clone().expect("schema requires rp_id"),
                allowed_origins: manifest
                    .allowed_origins
                    .clone()
                    .expect("schema requires allowed_origins"),
            },
            refs: BTreeMap::from([("main".to_owned(), digest.clone())]),
            active_policy_digest: digest.clone(),
            entries: Vec::new(),
            index: HashMap::new(),
            policies: HashMap::from([(digest.clone(), policy)]),
            promotions: HashMap::new(),
            bedstone_id,
        };
        let policy = state.active_policy();
        let signatures = state.verify_signatures(&manifest, &digest, policy, None, mode)?;
        let quorum = policy_quorum(policy);
        require_quorum(policy, &signatures, &quorum.roles, quorum.k)?;
        check_tree_digest(&manifest)?;
        let tree = manifest.initial_tree.clone().unwrap_or_default();
        check_blobs(&tree, blobs)?;
        let governing_policy = digest.clone();
        let raw_policy = value["policy"].clone();
        state.push(Entry {
            seq: 1,
            digest,
            manifest,
            raw_policy,
            signatures,
            governing_policy,
            tree: Some(tree),
        });
        Ok(state)
    }

    /// Verifies `value` against this state and appends it.
    pub fn append(&mut self, value: &Value, mode: Mode, blobs: Option<&Blobs>) -> Result<()> {
        let entry = self.verify_artifact(value, mode, blobs)?;
        self.push(entry);
        Ok(())
    }

    fn push(&mut self, entry: Entry) {
        let digest = entry.digest.clone();
        if entry.manifest.kind == Kind::Policy {
            self.active_policy_digest.clone_from(&digest);
            self.policies.insert(
                digest.clone(),
                entry
                    .manifest
                    .policy
                    .clone()
                    .expect("schema requires policy"),
            );
        }
        if let (true, Some(reference)) =
            (entry.manifest.kind.is_branch(), &entry.manifest.reference)
        {
            self.refs.insert(reference.clone(), digest.clone());
        }
        if let (Kind::Promote, Some(stage)) = (entry.manifest.kind, &entry.manifest.stage_digest) {
            self.promotions.insert(stage.clone(), digest.clone());
        }
        self.index.insert(digest, self.entries.len());
        self.entries.push(entry);
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn get(&self, digest: &str) -> Option<&Entry> {
        self.index.get(digest).map(|i| &self.entries[*i])
    }

    pub fn active_policy(&self) -> &Policy {
        &self.policies[&self.active_policy_digest]
    }

    pub fn policy(&self, digest: &str) -> Option<&Policy> {
        self.policies.get(digest)
    }

    /// The promotion that landed `stage_digest`, if any.
    pub fn promotion_of(&self, stage_digest: &str) -> Option<&Entry> {
        self.promotions
            .get(stage_digest)
            .and_then(|digest| self.get(digest))
    }

    /// Verifies one artifact against this state without applying it.
    pub fn verify_artifact(
        &self,
        value: &Value,
        mode: Mode,
        blobs: Option<&Blobs>,
    ) -> Result<Entry> {
        let manifest = Manifest::parse(value)?;
        ensure(
            manifest.kind != Kind::Inception,
            Code::InvalidManifest,
            "only the first artifact may be an inception",
        )?;
        check_skew(&manifest, mode)?;
        let digest = unsigned_digest(value, "signatures");
        ensure(
            !self.index.contains_key(&digest),
            Code::BindingMismatch,
            "artifact is already in the log",
        )?;
        ensure(
            manifest.bedstone_id.as_deref() == Some(&self.bedstone_id),
            Code::BindingMismatch,
            "artifact names another repository",
        )?;
        for parent in &manifest.parents {
            let Some(entry) = self.get(parent) else {
                return err(Code::BindingMismatch, format!("unknown parent {parent}"));
            };
            ensure(
                manifest.signed_at >= entry.manifest.signed_at,
                Code::BindingMismatch,
                format!("signed_at predates parent {parent}"),
            )?;
        }
        check_tree_digest(&manifest)?;

        let governing_policy = self.governing_policy(&manifest, mode)?;
        let policy = &self.policies[&governing_policy];
        let base = manifest
            .parents
            .first()
            .and_then(|parent| self.get(parent))
            .and_then(|e| e.tree.as_ref());
        let signatures = self.verify_signatures(&manifest, &digest, policy, base, mode)?;
        self.check_heads(&manifest)?;

        let tree = match manifest.kind {
            Kind::Policy => {
                self.authorize_policy(&manifest, policy, &signatures)?;
                base.cloned()
            }
            Kind::Commit => {
                self.authorize_commit(&manifest, policy, &signatures, base)?;
                manifest.tree.clone()
            }
            Kind::Stage => {
                authorize_stage(&manifest, policy, &signatures)?;
                manifest.tree.clone()
            }
            Kind::Promote => Some(self.authorize_promote(&manifest, policy, &signatures, mode)?),
            _ => {
                self.authorize_record(&manifest, policy, &signatures, mode)?;
                base.cloned()
            }
        };
        if let Some(tree) = manifest.own_tree() {
            check_blobs(tree, blobs)?;
        }
        let (seq, raw_policy) = (self.entries.len() as u64 + 1, value["policy"].clone());
        Ok(Entry {
            seq,
            digest,
            manifest,
            raw_policy,
            signatures,
            governing_policy,
            tree,
        })
    }

    /// V1: branch writes and live writes bind the active policy; offline records may cite any known policy.
    fn governing_policy(&self, manifest: &Manifest, mode: Mode) -> Result<String> {
        let cited = manifest
            .policy_ref
            .as_deref()
            .unwrap_or(&self.active_policy_digest);
        ensure(
            self.policies.contains_key(cited),
            Code::BindingMismatch,
            format!("unknown policy_ref {cited}"),
        )?;
        let must_be_active = manifest.kind.is_branch() || mode != Mode::Offline;
        ensure(
            !must_be_active || cited == self.active_policy_digest,
            Code::BindingMismatch,
            "policy_ref is not the active policy",
        )?;
        Ok(cited.to_owned())
    }

    /// Branch writes compare-and-swap against the current ref head.
    fn check_heads(&self, manifest: &Manifest) -> Result<()> {
        if manifest.kind == Kind::Policy {
            let descends = manifest
                .parents
                .iter()
                .filter_map(|p| self.get(p))
                .any(|parent| {
                    parent.digest == self.active_policy_digest
                        || parent.governing_policy == self.active_policy_digest
                });
            ensure(
                descends,
                Code::HeadMismatch,
                "policy does not descend from the active policy",
            )?;
        }
        if manifest.kind == Kind::Promote {
            let committed = |digest: &String| self.get(digest).is_some_and(Entry::is_committed);
            ensure(
                manifest.parents.iter().all(committed),
                Code::BindingMismatch,
                "promotion parents must be committed artifacts",
            )?;
        }
        let Some(reference) = manifest
            .reference
            .as_ref()
            .filter(|_| manifest.kind.is_branch())
        else {
            return Ok(());
        };
        ensure(
            self.refs
                .get(reference)
                .is_none_or(|head| manifest.parents.first() == Some(head)),
            Code::HeadMismatch,
            format!("first parent is not the head of {reference}"),
        )
    }

    fn verify_signatures(
        &self,
        manifest: &Manifest,
        digest: &str,
        policy: &Policy,
        base: Option<&Tree>,
        mode: Mode,
    ) -> Result<Vec<VerifiedSignature>> {
        let context = SignatureContext {
            state: self,
            manifest,
            digest,
            policy,
            base,
            mode,
        };
        manifest
            .signatures
            .iter()
            .map(|signature| context.verify(signature))
            .collect()
    }

    fn authorize_policy(
        &self,
        manifest: &Manifest,
        parent: &Policy,
        signatures: &[VerifiedSignature],
    ) -> Result<()> {
        let next = manifest.policy.as_ref().expect("schema requires policy");
        let quorum = policy_quorum(parent);
        let Err(failure) = require_quorum(parent, signatures, &quorum.roles, quorum.k) else {
            return Ok(());
        };

        if let Some(rule) = &parent.emergency_revocation
            && revokes_only_unprotected(parent, next, manifest.signed_at)
        {
            let mut permitted = rule.roles.clone();
            permitted.extend(quorum.roles.iter().cloned());
            require_direct_role(parent, signatures, &permitted)?;
            let distinct = |roles: &[String]| {
                let held = |s: &&VerifiedSignature| {
                    parent
                        .signers
                        .get(&s.signer_id)
                        .is_some_and(|signer| signer.has_role(roles))
                };
                signatures
                    .iter()
                    .filter(held)
                    .map(|s| &s.fingerprint)
                    .collect::<BTreeSet<_>>()
                    .len() as u64
            };
            return ensure(
                distinct(&rule.roles) >= rule.k || distinct(&quorum.roles) >= quorum.k,
                Code::QuorumNotMet,
                "neither the emergency quorum nor the policy quorum is met",
            );
        }
        Err(failure)
    }

    fn authorize_commit(
        &self,
        manifest: &Manifest,
        policy: &Policy,
        signatures: &[VerifiedSignature],
        base: Option<&Tree>,
    ) -> Result<()> {
        let reference = manifest.reference.as_deref().expect("schema requires ref");
        ensure(
            policy.gates_on(reference).next().is_none(),
            Code::InsufficientRole,
            "direct commits cannot bypass approval gates",
        )?;
        let protected = policy.is_protected(reference);
        let by_ref = policy
            .commit_roles_by_ref
            .as_ref()
            .and_then(|by_ref| by_ref.get(reference))
            .cloned();
        let roles = by_ref.unwrap_or_else(|| {
            default_roles(if protected {
                &["promoter"]
            } else {
                &["contributor", "steward", "promoter"]
            })
        });
        let k = if protected {
            policy.promotion_quorum.k
        } else {
            1
        };
        require_quorum(policy, signatures, &roles, k)?;
        check_path_rules(
            policy,
            signatures,
            &changed_paths(base, manifest.tree.as_ref()),
        )
    }

    fn authorize_promote(
        &self,
        manifest: &Manifest,
        policy: &Policy,
        signatures: &[VerifiedSignature],
        mode: Mode,
    ) -> Result<Tree> {
        let binding = |ok, message: &str| ensure(ok, Code::BindingMismatch, message);
        let reference = manifest.reference.as_deref().expect("schema requires ref");
        let stage_digest = manifest
            .stage_digest
            .as_deref()
            .expect("schema requires stage_digest");
        let Some(stage) = self
            .get(stage_digest)
            .filter(|e| e.manifest.kind == Kind::Stage)
        else {
            return err(
                Code::BindingMismatch,
                "stage_digest is not a stage in verified history",
            );
        };
        let proposal = &stage.manifest;
        binding(
            proposal
                .target_ref
                .as_deref()
                .is_none_or(|target| target == reference),
            "stage targets another ref",
        )?;
        binding(
            manifest.signed_at >= proposal.signed_at,
            "promotion predates its stage",
        )?;
        binding(
            self.promotion_of(stage_digest).is_none(),
            "stage was already promoted",
        )?;
        binding(
            !stage.expired_at(manifest.signed_at),
            "promotion was signed at or after the stage expired",
        )?;

        let merge = manifest.parents.len() > 1;
        let gated = policy.gates_on(reference).next().is_some();
        binding(
            !merge || (!gated && manifest.approval_digests.is_none()),
            "gated or approval-backed promotions must fast-forward",
        )?;
        let stage_tree = stage.tree.as_ref().expect("stages carry a tree");
        let tree = if merge {
            ensure(
                proposal
                    .base_commit
                    .as_ref()
                    .is_some_and(|base| manifest.parents.contains(base)),
                Code::HeadMismatch,
                "stage base_commit is not a parent of the merge",
            )?;
            let Some(tree) = &manifest.tree else {
                return err(
                    Code::BindingMismatch,
                    "merge promotions must carry the merged tree",
                );
            };
            tree
        } else {
            ensure(
                manifest.parents.first() == proposal.base_commit.as_ref(),
                Code::HeadMismatch,
                "stage base_commit is not the ref head",
            )?;
            binding(
                manifest.tree_digest == proposal.tree_digest,
                "promotion changes the staged tree",
            )?;
            stage_tree
        };

        for digest in manifest.approval_digests.iter().flatten() {
            let Some(approval) = self
                .get(digest)
                .filter(|e| e.manifest.kind == Kind::Approval)
            else {
                return err(
                    Code::BindingMismatch,
                    format!("{digest} is not a logged approval"),
                );
            };
            let approval = &approval.manifest;
            binding(
                approval.target_digest.as_deref() == Some(stage_digest),
                "cited approval targets something else",
            )?;
            binding(
                approval.decision.as_deref() == Some("approved"),
                "cited approval is a rejection",
            )?;
            binding(
                (proposal.signed_at..=manifest.signed_at).contains(&approval.signed_at),
                "cited approval was signed outside the review window",
            )?;
        }

        let promoters = promoter_roles(policy);
        let base = manifest
            .parents
            .first()
            .and_then(|p| self.get(p))
            .and_then(|e| e.tree.as_ref());
        let changed = changed_paths(base, Some(tree));
        let mut executors = promoters.clone();
        if gated {
            executors.extend(
                policy
                    .approval_gate_executor_roles
                    .iter()
                    .flatten()
                    .cloned(),
            );
        }
        require_direct_role(policy, signatures, &executors)?;
        check_path_rules(policy, signatures, &changed)?;
        if merge && policy.promotion_quorum.distinct_from_author {
            self.check_merge_is_reviewed(manifest, stage, tree)?;
        }

        // Live hosts also refuse approvals whose signers have since expired or been revoked.
        let times = mode.times(manifest.signed_at);
        let evidence =
            Evidence::promotion(stage, &times, u64::MAX, manifest.approval_digests.as_ref());
        if gated {
            self.require_gates(policy, reference, &evidence)?;
        } else {
            self.refuse_rejected(policy, &evidence)?;
        }
        self.require_promotion_quorum(policy, reference, signatures, &evidence, &changed)?;
        Ok(tree.clone())
    }

    fn require_gates(
        &self,
        policy: &Policy,
        reference: &str,
        evidence: &Evidence<'_>,
    ) -> Result<()> {
        let evaluation = gates::evaluate(self, policy, reference, evidence);
        let unmet: Vec<_> = evaluation
            .gates
            .iter()
            .filter(|gate| !gate.satisfied())
            .collect();
        ensure(
            !unmet.first().is_some_and(|gate| gate.synced_key),
            Code::DeviceBoundKeyRequired,
            "gate approvals must come from device-bound keys",
        )?;
        if unmet.is_empty() {
            return Ok(());
        }
        let scopes = evaluation.missing_scopes();
        Err(Error {
            code: Code::QuorumNotMet,
            message: format!("unsatisfied approval gates: {}", scopes.join(", ")),
            promotion: Some(Box::new(PromotionBlock {
                stage_digest: evidence.stage.digest.clone(),
                evaluated_policy: self.active_policy_digest.clone(),
                unmet_gates: unmet
                    .iter()
                    .map(|gate| UnmetGate {
                        scope: gate.scope.clone(),
                        required: gate.required,
                        achieved: gate.achieved(),
                        distinct_from_author: gate.distinct_from_author,
                    })
                    .collect(),
                next_actions: scopes
                    .iter()
                    .map(|s| json!({"kind": "request_approval", "scope": s}))
                    .collect(),
            })),
        })
    }

    /// An active rejection blocks a stage that no gate applies to.
    fn refuse_rejected(&self, policy: &Policy, evidence: &Evidence<'_>) -> Result<()> {
        let status = gates::evaluate_ungated(self, policy, evidence);
        if !status.rejected() {
            return Ok(());
        }
        Err(Error {
            code: Code::QuorumNotMet,
            message: format!(
                "stage has an active rejection and {} of {} approvals that would override it",
                status.achieved, status.required
            ),
            promotion: Some(Box::new(PromotionBlock {
                stage_digest: evidence.stage.digest.clone(),
                evaluated_policy: self.active_policy_digest.clone(),
                unmet_gates: Vec::new(),
                next_actions: Vec::new(),
            })),
        })
    }

    /// Counts distinct promoters, plus cited unscoped approvals by promoters who satisfy `pathRules`.
    ///
    /// On a gated ref, one signer with an `approvalGateExecutorRoles` role is enough, and approvals
    /// count only toward the gates.
    fn require_promotion_quorum(
        &self,
        policy: &Policy,
        reference: &str,
        signatures: &[VerifiedSignature],
        evidence: &Evidence<'_>,
        changed: &BTreeSet<&str>,
    ) -> Result<()> {
        let quorum = &policy.promotion_quorum;
        let k = quorum.k;
        let gated = policy.gates_on(reference).next().is_some();
        let roles = promoter_roles(policy);
        let holds = |signature: &VerifiedSignature, roles: &[String]| {
            let signer = policy.signers.get(&signature.signer_id);
            signer.is_some_and(|signer| signer.has_role(roles))
        };
        let executors = policy
            .approval_gate_executor_roles
            .as_deref()
            .filter(|_| gated);
        if executors.is_some_and(|roles| signatures.iter().any(|s| holds(s, roles))) {
            return Ok(());
        }
        let authors = Authors::of(self, policy, evidence.stage);
        let mut counted: BTreeSet<&[u8]> = signatures
            .iter()
            .filter(|s| holds(s, &roles))
            .filter(|s| !(quorum.distinct_from_author && authors.include(s)))
            .map(|s| s.fingerprint.as_slice())
            .collect();
        let rule = DecisionRule {
            scope: None,
            roles: &roles,
            approval_roles: None,
            require_webauthn: policy.device_bound_only,
            device_bound_only: policy.device_bound_only,
            distinct_from_author: quorum.distinct_from_author,
        };
        let approvals = if gated {
            Vec::new()
        } else {
            gates::effective_decisions(self, policy, &rule, evidence).approvals
        };
        for approval in &approvals {
            let signed = self
                .get(&approval.digest)
                .into_iter()
                .flat_map(|entry| &entry.signatures);
            for signature in signed.filter(|s| s.signer_id == approval.signer_id) {
                if check_path_rules(policy, std::slice::from_ref(signature), changed).is_ok() {
                    counted.insert(&signature.fingerprint);
                }
            }
        }
        let achieved = counted.len() as u64;
        if achieved >= k {
            return Ok(());
        }
        Err(Error {
            code: Code::QuorumNotMet,
            message: format!("promotion has {achieved} of {k} required signers"),
            promotion: Some(Box::new(PromotionBlock {
                stage_digest: evidence.stage.digest.clone(),
                evaluated_policy: self.active_policy_digest.clone(),
                unmet_gates: Vec::new(),
                next_actions: vec![if gated {
                    json!({"kind": "promote", "stageDigest": evidence.stage.digest, "ref": reference})
                } else {
                    json!({"kind": "collect_quorum_signatures", "required": k, "achieved": achieved, "roles": roles})
                }],
            })),
        })
    }

    /// Under `distinctFromAuthor`, a merge may only combine file entries that already exist in reviewed trees.
    fn check_merge_is_reviewed(
        &self,
        manifest: &Manifest,
        stage: &Entry,
        merged: &Tree,
    ) -> Result<()> {
        let tree_of = |digest: &String| self.get(digest).and_then(|e| e.tree.as_ref());
        let staged = stage.tree.as_ref().expect("stages carry a tree");
        let parents = manifest.parents.iter().filter_map(tree_of);
        let sources: Vec<&Tree> = parents.chain([staged]).collect();
        let novel = merged
            .iter()
            .find(|(path, entry)| !sources.iter().any(|tree| tree.get(*path) == Some(*entry)));
        ensure(
            novel.is_none(),
            Code::BindingMismatch,
            "merge introduces an unreviewed file entry",
        )?;

        let base_commit = stage.manifest.base_commit.as_ref();
        let base = base_commit.and_then(tree_of);
        let others: Vec<&Tree> = manifest
            .parents
            .iter()
            .filter(|parent| Some(*parent) != base_commit)
            .filter_map(tree_of)
            .collect();
        let head = manifest.parents.first().and_then(tree_of);
        let dropped = head
            .into_iter()
            .chain([staged])
            .flat_map(BTreeMap::keys)
            .filter(|path| !merged.contains_key(*path))
            .find(|path| {
                let in_base = base.is_some_and(|tree| tree.contains_key(*path));
                let deleted = !staged.contains_key(*path)
                    || others.iter().any(|tree| !tree.contains_key(*path));
                !(in_base && deleted)
            });
        ensure(
            dropped.is_none(),
            Code::BindingMismatch,
            "merge deletes a file that neither the stage nor a merged parent deleted",
        )
    }

    fn authorize_record(
        &self,
        manifest: &Manifest,
        policy: &Policy,
        signatures: &[VerifiedSignature],
        mode: Mode,
    ) -> Result<()> {
        let roles = match manifest.kind {
            Kind::Approval => approval_roles(policy),
            kind => kind_roles(policy, kind).unwrap_or_else(|| {
                default_roles(if kind == Kind::Alert {
                    &["observer", "steward", "promoter"]
                } else {
                    &["contributor", "steward", "promoter"]
                })
            }),
        };
        require_direct_role(policy, signatures, &roles)?;
        match manifest.kind {
            Kind::Alert => {
                if let Some(resolved) = &manifest.resolves_alert {
                    ensure(
                        self.get(resolved)
                            .is_some_and(|e| e.manifest.kind == Kind::Alert),
                        Code::BindingMismatch,
                        "resolves_alert does not name a prior alert",
                    )?;
                }
            }
            Kind::TicketDelta => {
                if let Some(previous) = &manifest.prev_ticket_delta {
                    let previous = self
                        .get(previous)
                        .filter(|e| e.manifest.kind == Kind::TicketDelta);
                    ensure(
                        previous.is_some_and(|e| e.manifest.ticket_id == manifest.ticket_id),
                        Code::BindingMismatch,
                        "prev_ticket_delta does not name a prior delta of this ticket",
                    )?;
                    let head = self.entries.iter().rev().find(|e| {
                        e.manifest.kind == Kind::TicketDelta
                            && e.manifest.ticket_id == manifest.ticket_id
                    });
                    ensure(
                        mode == Mode::Offline
                            || head.map(|e| &e.digest) == manifest.prev_ticket_delta.as_ref(),
                        Code::HeadMismatch,
                        "prev_ticket_delta is not the ticket's latest delta",
                    )?;
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn check_skew(manifest: &Manifest, mode: Mode) -> Result<()> {
    let Mode::Live { now_ms } = mode else {
        return Ok(());
    };
    ensure(
        manifest.signed_at <= now_ms.saturating_add(MAX_FUTURE_SKEW_MS),
        Code::BindingMismatch,
        "signed_at is too far ahead of the host clock",
    )
}

fn authorize_stage(
    manifest: &Manifest,
    policy: &Policy,
    signatures: &[VerifiedSignature],
) -> Result<()> {
    ensure(
        manifest.parents.first() == manifest.base_commit.as_ref(),
        Code::BindingMismatch,
        "stage parents do not name base_commit",
    )?;
    let roles = kind_roles(policy, Kind::Stage)
        .unwrap_or_else(|| default_roles(&["stage", "contributor", "steward", "promoter"]));
    require_direct_role(policy, signatures, &roles)
}

struct SignatureContext<'a> {
    state: &'a State,
    manifest: &'a Manifest,
    digest: &'a str,
    policy: &'a Policy,
    base: Option<&'a Tree>,
    mode: Mode,
}

impl SignatureContext<'_> {
    fn verify(&self, signature: &Signature) -> Result<VerifiedSignature> {
        if let Some(certificate) = &signature.delegation {
            return self.verify_delegated(signature, certificate);
        }
        if self.manifest.kind == Kind::Policy {
            self.check_self_authorization(&signature.signer_id)?;
        }
        let Some(signer) = self.policy.signers.get(&signature.signer_id) else {
            let message = format!(
                "{} is not a signer in the governing policy",
                signature.signer_id
            );
            return err(Code::InsufficientRole, message);
        };
        let (key, device_bound) =
            self.verify_direct(signer, signature, self.digest, self.manifest.signed_at)?;
        Ok(VerifiedSignature {
            signer_id: signature.signer_id.clone(),
            fingerprint: key.fingerprint(),
            algorithm: signature.algorithm.clone(),
            device_bound,
            delegation: None,
        })
    }

    /// V2: a policy signer may not rely on authority that the policy itself grants or restores.
    fn check_self_authorization(&self, id: &str) -> Result<()> {
        let (parent, next) = (
            self.policy,
            self.manifest
                .policy
                .as_ref()
                .expect("schema requires policy"),
        );
        let times = self.mode.times(self.manifest.signed_at);
        let holds = |policy: &Policy, roles: &[String]| {
            policy
                .signers
                .get(id)
                .is_some_and(|s| s.active_at(&times) && s.has_role(roles))
        };
        let quorum = policy_quorum(parent).roles;
        if holds(parent, &quorum) {
            return Ok(());
        }
        let emergency = |policy: &Policy| {
            policy
                .emergency_revocation
                .as_ref()
                .is_some_and(|r| holds(policy, &r.roles))
        };
        let executor = |policy: &Policy| {
            policy
                .approval_gate_executor_roles
                .as_ref()
                .is_some_and(|r| holds(policy, r))
        };
        let witness = |policy: &Policy| {
            let listed = policy
                .checkpoint_policy
                .as_ref()
                .is_some_and(|c| c.signer_ids.iter().any(|s| s == id));
            listed && policy.signers.get(id).is_some_and(|s| s.active_at(&times))
        };
        let gains = (!parent.signers.contains_key(id) && next.signers.contains_key(id))
            || holds(next, &quorum)
            || (emergency(next) && !emergency(parent))
            || (executor(next) && !executor(parent))
            || (witness(next) && !witness(parent));
        ensure(
            !gains,
            Code::SelfAuthorization,
            format!("{id} relies on authority this policy grants"),
        )
    }

    fn verify_direct(
        &self,
        signer: &Signer,
        signature: &Signature,
        digest: &str,
        at: u64,
    ) -> Result<(PublicKey, bool)> {
        ensure(
            signer.algorithm == signature.algorithm,
            Code::BindingMismatch,
            "signature algorithm mismatch",
        )?;
        check_signer_active(signer, at, self.mode)?;
        let key = signer.key()?;
        ensure(
            signer.credential_id.is_none()
                || signature.credential_id.is_none()
                || signer.credential_id == signature.credential_id,
            Code::BindingMismatch,
            "credential_id mismatch",
        )?;
        let device_bound_only = self.policy.device_bound_only;
        let device_bound = signature::verify(
            &key,
            signature,
            digest,
            &self.state.relying_party,
            device_bound_only,
        )?;
        Ok((key, device_bound))
    }

    fn verify_delegated(&self, signature: &Signature, value: &Value) -> Result<VerifiedSignature> {
        let cert = Certificate::parse(value)?;
        let kind = self.manifest.kind;
        let role = |ok, message: &str| ensure(ok, Code::InsufficientRole, message);
        let binding = |ok, message: &str| ensure(ok, Code::BindingMismatch, message);

        role(
            kind.is_delegatable(),
            "delegates cannot sign this artifact kind",
        )?;
        binding(
            cert.bedstone_id == self.state.bedstone_id,
            "certificate names another repository",
        )?;
        binding(
            self.state.policies.contains_key(&cert.policy_ref),
            "certificate cites an unknown policy",
        )?;
        binding(
            signature.signer_id == cert.delegate_id,
            "signature is not by the certified delegate",
        )?;
        binding(
            !self.policy.signers.contains_key(&cert.delegate_id),
            "delegate impersonates a registered signer",
        )?;
        binding(
            cert.issuer_signature.signer_id == cert.issuer_id,
            "certificate is not signed by its issuer",
        )?;

        let Some(issuer) = self.policy.signers.get(&cert.issuer_id) else {
            return err(Code::InsufficientRole, "certificate issuer is not a signer");
        };
        let Some(authority) = &issuer.delegation else {
            return err(
                Code::InsufficientRole,
                "certificate issuer holds no delegation authority",
            );
        };
        let cert_digest = unsigned_digest(value, "issuer_signature");
        check_signer_active(issuer, self.manifest.signed_at, self.mode)?;
        self.check_window(&cert, issuer)?;
        check_attenuation(&cert, authority)?;
        self.check_scope(&cert, authority)?;
        if let Mode::Live { now_ms } = self.mode {
            let current = (cert.not_before..=cert.not_after).contains(&now_ms);
            ensure(current, Code::KeyExpired, "certificate is not valid now")?;
        }
        self.verify_direct(issuer, &cert.issuer_signature, &cert_digest, cert.issued_at)?;

        let key = PublicKey::parse("ed25519", &cert.delegate_public_key)?;
        signature::verify(
            &key,
            signature,
            self.digest,
            &self.state.relying_party,
            false,
        )?;
        Ok(VerifiedSignature {
            signer_id: cert.delegate_id.clone(),
            fingerprint: key.fingerprint(),
            algorithm: "ed25519".to_owned(),
            device_bound: false,
            delegation: Some(Attribution {
                issuer_id: cert.issuer_id,
                delegate_id: cert.delegate_id,
                cert_digest,
                claims: cert.claims,
            }),
        })
    }

    fn check_window(&self, cert: &Certificate, issuer: &Signer) -> Result<()> {
        let expired = |ok, message: &str| ensure(ok, Code::KeyExpired, message);
        let within = |at: u64| (cert.not_before..=cert.not_after).contains(&at);
        ensure(
            cert.issued_at <= self.manifest.signed_at,
            Code::BindingMismatch,
            "certificate was issued after the artifact was signed",
        )?;
        expired(
            within(self.manifest.signed_at),
            "certificate is not valid at signed_at",
        )?;
        expired(
            issuer.not_before.is_none_or(|t| cert.not_before >= t)
                && issuer.not_after.is_none_or(|t| cert.not_after <= t),
            "certificate widens its issuer's validity window",
        )
    }

    /// Checks the signed artifact against both the certificate and the issuer's bounds.
    fn check_scope(&self, cert: &Certificate, authority: &DelegationAuthority) -> Result<()> {
        let role = |ok, message: &str| ensure(ok, Code::InsufficientRole, message);
        let kind = self.manifest.kind;
        role(
            cert.allowed_kinds.contains(&kind),
            "certificate does not allow this artifact kind",
        )?;
        let resolved = self
            .manifest
            .resolves_alert
            .as_ref()
            .and_then(|d| self.state.get(d))
            .filter(|e| e.manifest.kind == Kind::Alert);
        role(
            resolved.is_none_or(|alert| {
                alert
                    .signatures
                    .iter()
                    .any(|s| s.signer_id == cert.delegate_id)
            }),
            "delegates may resolve only their own alerts",
        )?;
        if kind != Kind::Stage {
            return Ok(());
        }
        let permits = |allowed: [&Option<Vec<String>>; 2], value: Option<&String>| {
            allowed
                .into_iter()
                .flatten()
                .all(|list| value.is_some_and(|v| list.contains(v)))
        };
        role(
            permits(
                [&cert.allowed_target_refs, &authority.allowed_target_refs],
                self.manifest.target_ref.as_ref(),
            ),
            "stage targets a ref outside its delegation",
        )?;
        role(
            permits(
                [&cert.allowed_base_commits, &authority.allowed_base_commits],
                self.manifest.base_commit.as_ref(),
            ),
            "stage builds on a commit outside its delegation",
        )?;
        for limit in [cert.max_stage_ttl_ms, authority.max_stage_ttl_ms]
            .into_iter()
            .flatten()
        {
            role(
                self.manifest.ttl_ms.is_some_and(|ttl| ttl <= limit),
                "stage ttl_ms exceeds its delegation",
            )?;
        }
        for prefixes in [
            &cert.allowed_path_prefixes,
            &authority.allowed_path_prefixes,
        ]
        .into_iter()
        .flatten()
        {
            let escaped = changed_paths(self.base, self.manifest.tree.as_ref())
                .into_iter()
                .find(|path| {
                    !prefixes
                        .iter()
                        .any(|prefix| delegation_covers(prefix, path))
                });
            role(
                escaped.is_none(),
                "stage changes a path outside its delegation",
            )?;
        }
        Ok(())
    }
}

/// A certificate may only narrow its issuer's authority, and must restate every bound its issuer carries.
fn check_attenuation(cert: &Certificate, authority: &DelegationAuthority) -> Result<()> {
    let role = |ok, message: &str| ensure(ok, Code::InsufficientRole, message);
    role(
        cert.not_after - cert.not_before <= authority.max_ttl_ms,
        "certificate outlives maxTtlMs",
    )?;
    role(
        cert.allowed_kinds
            .iter()
            .all(|kind| authority.allowed_kinds.contains(kind)),
        "certificate allows a kind its issuer cannot delegate",
    )?;
    let subset = |narrow: &Option<Vec<String>>, wide: &Option<Vec<String>>| match (narrow, wide) {
        (Some(narrow), Some(wide)) => narrow.iter().all(|item| wide.contains(item)),
        (None, Some(_)) => false,
        (_, None) => true,
    };
    role(
        subset(&cert.allowed_target_refs, &authority.allowed_target_refs),
        "certificate widens target refs",
    )?;
    role(
        subset(&cert.allowed_base_commits, &authority.allowed_base_commits),
        "certificate widens base commits",
    )?;
    if let Some(wide) = &authority.allowed_path_prefixes {
        let within = |prefix: &String| wide.iter().any(|w| delegation_covers(w, prefix));
        role(
            cert.allowed_path_prefixes
                .as_ref()
                .is_some_and(|narrow| narrow.iter().all(within)),
            "certificate widens path prefixes",
        )?;
    }
    role(
        authority
            .max_stage_ttl_ms
            .is_none_or(|wide| cert.max_stage_ttl_ms.is_some_and(|narrow| narrow <= wide)),
        "certificate widens the stage TTL",
    )
}

/// V4: revocation and validity windows, against `signed_at` and, in live mode, the host clock.
pub(crate) fn check_signer_active(signer: &Signer, signed_at: u64, mode: Mode) -> Result<()> {
    for at in mode.times(signed_at) {
        ensure(
            !signer.revoked_as_of(at),
            Code::KeyRevoked,
            format!("{} is revoked", signer.id),
        )?;
        ensure(
            signer.in_window(at),
            Code::KeyExpired,
            format!("{} is outside its validity window", signer.id),
        )?;
    }
    Ok(())
}

struct ResolvedQuorum {
    k: u64,
    roles: Vec<String>,
}

pub(crate) fn promoter_roles(policy: &Policy) -> Vec<String> {
    policy
        .promotion_quorum
        .roles
        .clone()
        .unwrap_or_else(|| default_roles(&["promoter"]))
}

/// Roles that may sign approvals.
pub(crate) fn approval_roles(policy: &Policy) -> Vec<String> {
    kind_roles(policy, Kind::Approval).unwrap_or_else(|| default_roles(&["approver", "promoter"]))
}

fn policy_quorum(policy: &Policy) -> ResolvedQuorum {
    let quorum: &Quorum = policy
        .policy_quorum
        .as_ref()
        .unwrap_or(&policy.promotion_quorum);
    ResolvedQuorum {
        k: quorum.k,
        roles: quorum
            .roles
            .clone()
            .unwrap_or_else(|| default_roles(&["promoter"])),
    }
}

fn kind_roles(policy: &Policy, kind: Kind) -> Option<Vec<String>> {
    policy.kind_roles.as_ref()?.get(kind.name()).cloned()
}

/// V6: requires every signer to hold one of `roles`, across `k` distinct ids and key fingerprints.
fn require_quorum(
    policy: &Policy,
    signatures: &[VerifiedSignature],
    roles: &[String],
    k: u64,
) -> Result<()> {
    require_direct_role(policy, signatures, roles)?;
    let ids: HashSet<_> = signatures.iter().map(|s| &s.signer_id).collect();
    let keys: HashSet<_> = signatures.iter().map(|s| &s.fingerprint).collect();
    let achieved = ids.len().min(keys.len()) as u64;
    ensure(
        achieved >= k,
        Code::QuorumNotMet,
        format!("{achieved} of {k} required signers"),
    )
}

/// Requires every non-delegated signer to hold one of `roles`.
fn require_direct_role(
    policy: &Policy,
    signatures: &[VerifiedSignature],
    roles: &[String],
) -> Result<()> {
    for signature in signatures.iter().filter(|s| s.delegation.is_none()) {
        ensure(
            policy
                .signers
                .get(&signature.signer_id)
                .is_some_and(|s| s.has_role(roles)),
            Code::InsufficientRole,
            format!("{} holds none of {roles:?}", signature.signer_id),
        )?;
    }
    Ok(())
}

fn check_path_rules(
    policy: &Policy,
    signatures: &[VerifiedSignature],
    changed: &BTreeSet<&str>,
) -> Result<()> {
    for rule in policy.path_rules.iter().flatten() {
        if !changed.iter().any(|path| prefix_covers(&rule.prefix, path)) {
            continue;
        }
        for signature in signatures {
            let id = &signature.signer_id;
            ensure(
                policy
                    .signers
                    .get(id)
                    .is_some_and(|s| s.has_role(&rule.allowed_roles)),
                Code::InsufficientRole,
                format!("{id} may not change {}", rule.prefix),
            )?;
        }
    }
    Ok(())
}

/// Whether `next` differs from `parent` only by revoking signers outside the policy and promotion quorums.
///
/// Policy validation separately rejects revocations that would lock out a gate or the checkpoint signers.
fn revokes_only_unprotected(parent: &Policy, next: &Policy, signed_at: u64) -> bool {
    let mut protected = policy_quorum(parent).roles;
    protected.extend(promoter_roles(parent));
    let mut expected = parent.clone();
    let mut revoked = 0;
    for (id, signer) in &mut expected.signers {
        let Some(updated) = next
            .signers
            .get(id)
            .filter(|updated| updated.revoked && !signer.revoked)
        else {
            continue;
        };
        if signer.has_role(&protected) || updated.revoked_at.is_some_and(|at| at > signed_at) {
            return false;
        }
        signer.revoked = true;
        signer.revoked_at = updated.revoked_at;
        revoked += 1;
    }
    revoked > 0 && expected == *next
}

/// Paths added, removed, or modified between two trees.
pub(crate) fn changed_paths<'a>(
    before: Option<&'a Tree>,
    after: Option<&'a Tree>,
) -> BTreeSet<&'a str> {
    let lookup = |tree: Option<&'a Tree>, path: &str| -> Option<&'a FileEntry> {
        tree.and_then(|t| t.get(path))
    };
    let paths = before
        .into_iter()
        .chain(after)
        .flat_map(BTreeMap::keys)
        .map(String::as_str);
    paths
        .filter(|path| lookup(before, path) != lookup(after, path))
        .collect()
}

fn check_tree_digest(manifest: &Manifest) -> Result<()> {
    let Some(tree) = manifest.own_tree() else {
        return Ok(());
    };
    let entries: serde_json::Map<String, Value> = tree
        .iter()
        .map(|(path, e)| {
            (
                path.clone(),
                json!({"mode": e.mode, "sha256": e.sha256, "size": e.size}),
            )
        })
        .collect();
    let actual = json_digest(&Value::Object(entries));
    ensure(
        manifest
            .tree_digest
            .as_deref()
            .is_none_or(|claimed| claimed == actual),
        Code::BindingMismatch,
        "tree_digest does not match the tree",
    )
}

fn check_blobs(tree: &Tree, blobs: Option<&Blobs>) -> Result<()> {
    let Some(blobs) = blobs else { return Ok(()) };
    for (path, entry) in tree {
        let Some(bytes) = blobs.get(&entry.sha256) else {
            return err(
                Code::DigestMismatch,
                format!("blob for {path:?} is missing"),
            );
        };
        ensure(
            bytes.len() as u64 == entry.size && sha256_hex(bytes) == entry.sha256,
            Code::DigestMismatch,
            format!("blob for {path:?} does not match its tree entry"),
        )?;
    }
    Ok(())
}
