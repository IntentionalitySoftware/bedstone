//! Scoped approval gates under log-order, latest-decision-wins semantics.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::error::{Code, Result, ensure, err};
use crate::manifest::{Gate, Kind, Policy, Signer, default_gate_roles, is_ref_name};
use crate::state::{Entry, State, VerifiedSignature, approval_roles, promoter_roles};

/// One signer's approval counted toward a gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub digest: String,
    pub signer_id: String,
}

/// A signer's effective rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub digest: String,
    pub signer_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateStatus {
    pub scope: String,
    pub required: u64,
    pub require_webauthn: bool,
    pub device_bound_only: bool,
    pub distinct_from_author: bool,
    pub approvals: Vec<Approval>,
    pub rejections: Vec<Rejection>,
    /// Whether an otherwise valid approval was dropped only because its key is backup-eligible.
    pub synced_key: bool,
}

/// Drops repeats while keeping first-seen order.
pub(crate) fn unique<'a>(items: impl Iterator<Item = &'a String>) -> Vec<&'a str> {
    let mut seen: Vec<&str> = Vec::new();
    for item in items {
        if !seen.contains(&item.as_str()) {
            seen.push(item);
        }
    }
    seen
}

impl GateStatus {
    pub fn achieved(&self) -> u64 {
        self.approvals.len() as u64
    }

    pub fn satisfied(&self) -> bool {
        self.achieved() >= self.required
    }

    /// Signer ids whose latest matching decision is a rejection.
    pub fn rejected_by(&self) -> Vec<&str> {
        unique(self.rejections.iter().map(|r| &r.signer_id))
    }

    fn common(&self) -> Value {
        json!({
            "scope": self.scope,
            "required": self.required,
            "achieved": self.achieved(),
            "satisfied": self.satisfied(),
            "distinctFromAuthor": self.distinct_from_author,
            "requireWebAuthn": self.require_webauthn,
            "deviceBoundOnly": self.device_bound_only,
            "approvalDigests": self.approvals.iter().map(|a| &a.digest).collect::<Vec<_>>(),
        })
    }

    /// The shape used by `gates` vectors.
    pub fn to_json(&self) -> Value {
        let mut out = self.common();
        out["rejectedBy"] = json!(self.rejected_by());
        out
    }

    /// `$defs.ExplainGate`.
    pub fn to_explain_json(&self) -> Value {
        let mut out = self.common();
        out["approvalDigests"] = json!(unique(self.approvals.iter().map(|a| &a.digest)));
        out["rejectionDigests"] = json!(unique(self.rejections.iter().map(|r| &r.digest)));
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateEvaluation {
    pub gates: Vec<GateStatus>,
    /// Set only when no gate applies.
    pub ungated: Option<UngatedStatus>,
}

/// Decisions on a stage that no gate applies to, judged as one implicit unscoped gate.
///
/// Unlike a real gate it needs no approvals. It only blocks promotion while a rejection is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UngatedStatus {
    pub required: u64,
    pub achieved: u64,
    pub rejections: Vec<Rejection>,
}

impl UngatedStatus {
    pub fn rejected(&self) -> bool {
        self.achieved < self.required && !self.rejections.is_empty()
    }
}

impl GateEvaluation {
    /// Whether every gate is satisfied and the stage is not rejected.
    pub fn ready(&self) -> bool {
        self.gates.iter().all(GateStatus::satisfied) && !self.rejected()
    }

    /// Whether an unsatisfied gate, or a stage no gate applies to, has an active rejection.
    pub fn rejected(&self) -> bool {
        self.gates
            .iter()
            .any(|gate| !gate.satisfied() && !gate.rejections.is_empty())
            || self.ungated.as_ref().is_some_and(UngatedStatus::rejected)
    }

    pub fn ungated_rejection_digests(&self) -> Vec<&str> {
        let rejections = self.ungated.iter().flat_map(|status| &status.rejections);
        unique(rejections.map(|r| &r.digest))
    }

    /// Unsatisfied scopes in policy gate order.
    pub fn missing_scopes(&self) -> Vec<&str> {
        self.gates
            .iter()
            .filter(|g| !g.satisfied())
            .map(|g| g.scope.as_str())
            .collect()
    }
}

/// The eligibility rules a decision must meet to count.
pub(crate) struct DecisionRule<'a> {
    /// `None` counts unscoped decisions only. An unscoped rejection counts under every rule.
    pub scope: Option<&'a str>,
    pub roles: &'a [String],
    /// When set, a signer also needs one of these roles.
    pub approval_roles: Option<&'a [String]>,
    pub require_webauthn: bool,
    pub device_bound_only: bool,
    pub distinct_from_author: bool,
}

/// The evidence a decision is evaluated against.
#[derive(Clone, Copy)]
pub(crate) struct Evidence<'a> {
    pub stage: &'a Entry,
    /// Signers must be active at every one of these times.
    pub times: &'a [u64],
    /// When the evaluated policy was signed.
    pub policy_signed_at: u64,
    /// Decisions at or after this log position are ignored.
    pub before_seq: u64,
    /// When set, only these approvals count. Rejections always count.
    pub cited: Option<&'a [String]>,
}

impl<'a> Evidence<'a> {
    /// Everything logged so far about a stage, under the active policy.
    pub fn open(state: &State, stage: &'a Entry, times: &'a [u64]) -> Self {
        let policy = state
            .get(&state.active_policy_digest)
            .expect("the active policy is logged");
        Self {
            stage,
            times,
            policy_signed_at: policy.manifest.signed_at,
            before_seq: u64::MAX,
            cited: None,
        }
    }

    /// What the promotion at `before_seq` relied on. Its policy was signed no later than it was.
    pub fn promotion(
        stage: &'a Entry,
        times: &'a [u64],
        before_seq: u64,
        cited: Option<&'a Vec<String>>,
    ) -> Self {
        Self {
            stage,
            times,
            policy_signed_at: 0,
            before_seq,
            cited: Some(cited.map_or(&[], Vec::as_slice)),
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Decisions {
    pub approvals: Vec<Approval>,
    pub rejections: Vec<Rejection>,
    /// Whether an otherwise valid approval was dropped only because its key is backup-eligible.
    pub synced_key: bool,
}

/// The ref a stage proposes to advance.
pub fn target_ref(stage: &Entry) -> &str {
    stage.manifest.target_ref.as_deref().unwrap_or("main")
}

/// Evaluates the active policy's gates for a stage at `as_of_ms`.
pub fn evaluate_stage_gates(
    state: &State,
    stage_digest: &str,
    reference: &str,
    as_of_ms: u64,
) -> Result<GateEvaluation> {
    ensure(
        is_ref_name(reference),
        Code::InvalidManifest,
        "invalid target ref",
    )?;
    let Some(stage) = state
        .get(stage_digest)
        .filter(|e| e.manifest.kind == Kind::Stage)
    else {
        return err(
            Code::BindingMismatch,
            format!("{stage_digest} is not a stage in verified history"),
        );
    };
    ensure(
        stage
            .manifest
            .target_ref
            .as_deref()
            .is_none_or(|target| target == reference),
        Code::BindingMismatch,
        "stage targets another ref",
    )?;
    Ok(evaluate(
        state,
        state.active_policy(),
        reference,
        &Evidence::open(state, stage, &[as_of_ms]),
    ))
}

/// Evaluates `policy`'s gates on `reference` in policy order.
pub(crate) fn evaluate(
    state: &State,
    policy: &Policy,
    reference: &str,
    evidence: &Evidence<'_>,
) -> GateEvaluation {
    let gates: Vec<_> = policy
        .gates_on(reference)
        .map(|gate| evaluate_gate(state, policy, gate, evidence))
        .collect();
    let ungated = gates
        .is_empty()
        .then(|| evaluate_ungated(state, policy, evidence));
    GateEvaluation { gates, ungated }
}

/// Judges a stage that no gate applies to by `promotionQuorum`'s `k`, `roles`, and
/// `distinctFromAuthor`, and by every logged decision, cited or not.
pub(crate) fn evaluate_ungated(
    state: &State,
    policy: &Policy,
    evidence: &Evidence<'_>,
) -> UngatedStatus {
    let quorum = &policy.promotion_quorum;
    let rule = DecisionRule {
        scope: None,
        roles: &promoter_roles(policy),
        approval_roles: Some(&approval_roles(policy)),
        require_webauthn: policy.device_bound_only,
        device_bound_only: policy.device_bound_only,
        distinct_from_author: quorum.distinct_from_author,
    };
    let evidence = Evidence {
        cited: None,
        ..*evidence
    };
    let decisions = effective_decisions(state, policy, &rule, &evidence);
    UngatedStatus {
        required: quorum.k,
        achieved: decisions.approvals.len() as u64,
        rejections: decisions.rejections,
    }
}

fn evaluate_gate(
    state: &State,
    policy: &Policy,
    gate: &Gate,
    evidence: &Evidence<'_>,
) -> GateStatus {
    let default_roles = default_gate_roles();
    let rule = DecisionRule {
        scope: Some(&gate.scope),
        roles: gate.roles.as_deref().unwrap_or(&default_roles),
        approval_roles: Some(&approval_roles(policy)),
        require_webauthn: policy.gate_requires_webauthn(gate),
        device_bound_only: policy.gate_requires_device_bound(gate),
        distinct_from_author: gate
            .distinct_from_author
            .unwrap_or(policy.promotion_quorum.distinct_from_author),
    };
    let decisions = effective_decisions(state, policy, &rule, evidence);
    GateStatus {
        scope: gate.scope.clone(),
        required: gate.k,
        require_webauthn: rule.require_webauthn,
        device_bound_only: rule.device_bound_only,
        distinct_from_author: rule.distinct_from_author,
        approvals: decisions.approvals,
        rejections: decisions.rejections,
        synced_key: decisions.synced_key,
    }
}

/// Everyone who counts as an author of a stage: its signers, the issuers that delegated them, and
/// every key registered to one of those ids in the stage's policy or the evaluated one.
pub(crate) struct Authors<'a> {
    ids: BTreeSet<&'a str>,
    keys: BTreeSet<Vec<u8>>,
}

impl<'a> Authors<'a> {
    pub fn of(state: &State, policy: &Policy, stage: &'a Entry) -> Self {
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for author in &stage.signatures {
            ids.insert(author.signer_id.as_str());
            ids.extend(author.delegation.as_ref().map(|d| d.issuer_id.as_str()));
            keys.insert(author.fingerprint.clone());
        }
        for policy in state
            .policy(&stage.governing_policy)
            .into_iter()
            .chain([policy])
        {
            let registered = ids.iter().filter_map(|id| policy.signers.get(*id));
            keys.extend(registered.filter_map(|s| s.key().ok().map(|key| key.fingerprint())));
        }
        Self { ids, keys }
    }

    pub fn include(&self, signature: &VerifiedSignature) -> bool {
        self.ids.contains(signature.signer_id.as_str())
            || self.keys.contains(&signature.fingerprint)
    }
}

/// Replays decisions in log order. A key's later decision supersedes its earlier ones.
pub(crate) fn effective_decisions(
    state: &State,
    policy: &Policy,
    rule: &DecisionRule<'_>,
    evidence: &Evidence<'_>,
) -> Decisions {
    let Evidence {
        stage,
        times,
        policy_signed_at,
        before_seq,
        cited,
    } = *evidence;
    let authors = Authors::of(state, policy, stage);
    let excluded = |signature| rule.distinct_from_author && authors.include(signature);
    let permitted = |signer: &Signer| {
        signer.has_role(rule.roles)
            && rule
                .approval_roles
                .is_none_or(|roles| signer.has_role(roles))
            && rule.scope.is_none_or(|scope| signer.may_approve(scope))
            && signer.active_at(times)
            && (!rule.require_webauthn || signer.algorithm == "webauthn-es256")
    };
    let holds = |signer: &Signer, signature: &VerifiedSignature| {
        signer
            .key()
            .is_ok_and(|key| key.fingerprint() == signature.fingerprint)
    };

    let mut synced_key = false;
    let mut approvals: Vec<(&[u8], Approval)> = Vec::new();
    let mut rejections: Vec<(&[u8], Rejection)> = Vec::new();
    for entry in state.entries().iter().filter(|e| e.seq < before_seq) {
        let decision = &entry.manifest;
        if decision.kind != Kind::Approval
            || decision.target_digest.as_deref() != Some(&stage.digest)
        {
            continue;
        }
        let scope = decision.scope.as_deref();
        if decision.decision.as_deref() != Some("approved") {
            // An unscoped rejection vetoes every scope.
            if scope.is_some() && scope != rule.scope {
                continue;
            }
            for signature in &entry.signatures {
                let key = signature.fingerprint.as_slice();
                approvals.retain(|(other, _)| *other != key);
                let counts = policy
                    .signers
                    .values()
                    .any(|signer| permitted(signer) && holds(signer, signature));
                if counts && !excluded(signature) {
                    let (digest, signer_id) = (entry.digest.clone(), signature.signer_id.clone());
                    rejections.push((key, Rejection { digest, signer_id }));
                }
            }
            continue;
        }
        // An unscoped approval satisfies no scope, and no approval predates the stage it reviews.
        if scope != rule.scope
            || decision.signed_at < stage.manifest.signed_at
            || cited.is_some_and(|cited| !cited.contains(&entry.digest))
        {
            continue;
        }
        let revoked_by_policy = |signer: &Signer| {
            policy_signed_at >= decision.signed_at && signer.revoked_as_of(policy_signed_at)
        };
        for signature in &entry.signatures {
            let counts = policy.signers.get(&signature.signer_id).is_some_and(|s| {
                permitted(s)
                    && holds(s, signature)
                    && s.active_at(&[decision.signed_at])
                    && !revoked_by_policy(s)
            });
            if !counts || excluded(signature) {
                continue;
            }
            if rule.device_bound_only && !signature.device_bound {
                synced_key = true;
                continue;
            }
            let key = signature.fingerprint.as_slice();
            let (digest, signer_id) = (entry.digest.clone(), signature.signer_id.clone());
            rejections.retain(|(other, _)| *other != key);
            approvals.retain(|(other, _)| *other != key);
            approvals.push((key, Approval { digest, signer_id }));
        }
    }
    Decisions {
        approvals: approvals.into_iter().map(|(_, a)| a).collect(),
        rejections: rejections.into_iter().map(|(_, r)| r).collect(),
        synced_key,
    }
}
