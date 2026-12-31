//! Scoped approval gates under log-order, latest-decision-wins semantics.

use serde_json::{Value, json};

use crate::error::{Code, Result, ensure, err};
use crate::manifest::{Gate, Kind, Policy, default_gate_roles, is_ref_name};
use crate::state::{Entry, State, VerifiedSignature};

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
}

impl GateEvaluation {
    pub fn ready(&self) -> bool {
        self.gates.iter().all(GateStatus::satisfied)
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
    /// `None` counts unscoped approvals, and rejections of any scope.
    pub scope: Option<&'a str>,
    pub roles: &'a [String],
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
    /// Decisions at or after this log position are ignored.
    pub before_seq: u64,
    /// When set, only these approvals count. Rejections always count.
    pub cited: Option<&'a [String]>,
}

impl<'a> Evidence<'a> {
    /// Everything logged so far about an open stage.
    pub fn open(stage: &'a Entry, times: &'a [u64]) -> Self {
        Self {
            stage,
            times,
            before_seq: u64::MAX,
            cited: None,
        }
    }

    /// What a promotion of `stage` may rely on.
    pub fn promotion(
        stage: &'a Entry,
        times: &'a [u64],
        before_seq: u64,
        cited: Option<&'a Vec<String>>,
    ) -> Self {
        Self {
            stage,
            times,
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
        &Evidence::open(stage, &[as_of_ms]),
    ))
}

/// Evaluates `policy`'s gates on `reference` in policy order.
pub(crate) fn evaluate(
    state: &State,
    policy: &Policy,
    reference: &str,
    evidence: &Evidence<'_>,
) -> GateEvaluation {
    let gates = policy.gates_on(reference);
    GateEvaluation {
        gates: gates
            .map(|gate| evaluate_gate(state, policy, gate, evidence))
            .collect(),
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
        require_webauthn: policy.gate_requires_webauthn(gate),
        device_bound_only: policy.gate_requires_device_bound(gate),
        distinct_from_author: gate.distinct_from_author
            || policy.promotion_quorum.distinct_from_author,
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

/// Whether `signature` is by an author of `stage` or by the issuer that delegated one.
pub(crate) fn is_author(stage: &Entry, signature: &VerifiedSignature) -> bool {
    stage.signatures.iter().any(|author| {
        author.fingerprint == signature.fingerprint
            || author.signer_id == signature.signer_id
            || author
                .delegation
                .as_ref()
                .is_some_and(|d| d.issuer_id == signature.signer_id)
    })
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
        before_seq,
        cited,
    } = *evidence;
    let mut decisions = Decisions::default();
    let mut approvals: Vec<(&[u8], Approval)> = Vec::new();
    let mut rejections: Vec<(&[u8], Rejection)> = Vec::new();
    for entry in state.entries().iter().filter(|e| e.seq < before_seq) {
        let decision = &entry.manifest;
        if decision.kind != Kind::Approval
            || decision.target_digest.as_deref() != Some(&stage.digest)
        {
            continue;
        }
        let approved = decision.decision.as_deref() == Some("approved");
        let scope = decision.scope.as_deref();
        // An unscoped rejection vetoes every scope, but an unscoped approval satisfies none.
        let in_scope =
            scope == rule.scope || (!approved && (scope.is_none() || rule.scope.is_none()));
        if !in_scope {
            continue;
        }
        for signature in &entry.signatures {
            let Some(signer) = policy.signers.get(&signature.signer_id) else {
                continue;
            };
            let eligible = signer
                .key()
                .is_ok_and(|key| key.fingerprint() == signature.fingerprint)
                && signer.has_role(rule.roles)
                && rule.scope.is_none_or(|scope| signer.may_approve(scope))
                && signer.active_at(times)
                && (!rule.require_webauthn || signature.algorithm == "webauthn-es256")
                && !(rule.distinct_from_author && is_author(stage, signature));
            if !eligible {
                continue;
            }
            let key = signature.fingerprint.as_slice();
            let (digest, signer_id) = (entry.digest.clone(), signature.signer_id.clone());
            if !approved {
                approvals.retain(|(other, _)| *other != key);
                rejections.push((key, Rejection { digest, signer_id }));
                continue;
            }
            if rule.device_bound_only && !signature.device_bound {
                decisions.synced_key |= cited.is_none_or(|cited| cited.contains(&digest));
                continue;
            }
            rejections.retain(|(other, _)| *other != key);
            if cited.is_none_or(|cited| cited.contains(&digest)) {
                approvals.retain(|(other, _)| *other != key);
                approvals.push((key, Approval { digest, signer_id }));
            }
        }
    }
    decisions.approvals = approvals
        .into_iter()
        .map(|(_, approval)| approval)
        .collect();
    decisions.rejections = rejections
        .into_iter()
        .map(|(_, rejection)| rejection)
        .collect();
    decisions
}
