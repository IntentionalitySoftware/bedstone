//! Approval gates, the implicit gate, and stage authorship (§8.1, §8.4 to §8.8).

use std::collections::HashSet;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::crypto::KeyType;
use crate::error::{Code, Result, ensure, err};
use crate::manifest::{Body, Kind};
use crate::policy::{Gate, KeyEntry, Policy, Role};
use crate::state::{Entry, State};

/// A gate with every default resolved under one policy. The implicit gate has no scope.
#[derive(Clone, Debug)]
pub struct Rule<'a> {
    pub scope: Option<&'a str>,
    pub k: u64,
    roles: &'a [Role],
    require_webauthn: bool,
    device_bound_only: bool,
    pub distinct_from_author: bool,
}

impl<'a> Rule<'a> {
    pub fn gate(policy: &'a Policy, gate: &'a Gate) -> Self {
        let device_bound_only = gate.device_bound_only || policy.device_bound_only;
        Self {
            scope: Some(&gate.scope),
            k: gate.k,
            roles: &gate.roles,
            require_webauthn: gate.require_webauthn || device_bound_only,
            device_bound_only,
            distinct_from_author: gate
                .distinct_from_author
                .unwrap_or(policy.promotion_quorum.distinct_from_author),
        }
    }

    /// The gate of a stage whose ref has none (§8.6).
    pub fn implicit(policy: &'a Policy) -> Self {
        Self {
            scope: None,
            k: policy.promotion_quorum.k,
            roles: &policy.promotion_quorum.roles,
            require_webauthn: policy.device_bound_only,
            device_bound_only: policy.device_bound_only,
            distinct_from_author: policy.promotion_quorum.distinct_from_author,
        }
    }

    fn may_decide(&self, policy: &Policy, key: &KeyEntry) -> bool {
        key.holds_any(self.roles)
            && key.holds_any(policy.operational_roles(Kind::Approval))
            && self.scope.is_none_or(|scope| key.has_scope(scope))
    }
}

/// The approvals that are allowed to count (§8.4).
#[derive(Clone, Copy, Debug)]
pub enum Candidates<'a> {
    All,
    Cited(&'a [String]),
}

/// What a gate is evaluated against. The state's last artifact is the bound.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    pub state: &'a State,
    pub policy: &'a Policy,
    pub stage: &'a Entry,
    pub at: u64,
    /// The host clock, in live mode only.
    pub now: Option<u64>,
    pub candidates: Candidates<'a>,
}

/// An approval that passed rules 1 to 5, 7, and 8, and how it fares on the other two.
struct Approval<'a> {
    entry: &'a Arc<Entry>,
    key: &'a KeyEntry,
    by_author: bool,
    device_bound: bool,
}

#[derive(Debug)]
pub struct Evaluation<'a> {
    pub rule: Rule<'a>,
    /// The latest counting approval of each key, in decision order.
    pub approvals: Vec<(&'a Arc<Entry>, &'a KeyEntry)>,
    /// The latest active rejection of each key, in decision order.
    pub rejections: Vec<&'a Arc<Entry>>,
    /// Keys whose approval fails only the device-bound rule.
    pub not_device_bound: Vec<&'a KeyEntry>,
    /// Keys whose approval fails only because the key is an author.
    pub excluded_authors: Vec<&'a KeyEntry>,
}

/// The key IDs and materials behind a stage and its lineage (§8.5).
pub struct Authors {
    ids: HashSet<String>,
    materials: HashSet<String>,
}

impl Authors {
    pub fn of(state: &State, stage: &Entry, policy: &Policy) -> Self {
        let mut authors = Self {
            ids: HashSet::new(),
            materials: HashSet::new(),
        };
        authors.add(state, stage, policy);
        for source in &stage.lineage {
            authors.add(state, state.logged(source), policy);
        }
        authors
    }

    fn add(&mut self, state: &State, stage: &Entry, policy: &Policy) {
        for signer in &stage.manifest.signers {
            self.add_key(&signer.key_id, &[&stage.policy, policy]);
            let delegation = signer
                .delegation
                .as_ref()
                .and_then(|digest| state.logged(digest).manifest.as_delegation());
            if let Some(delegation) = delegation {
                self.add_key(&delegation.issuer_key_id, &[&stage.policy, policy]);
                let materials = delegation.delegate_key.materials.iter().cloned();
                self.materials.extend(materials);
            }
        }
    }

    fn add_key(&mut self, id: &str, policies: &[&Policy]) {
        self.ids.insert(id.to_owned());
        for entry in policies.iter().filter_map(|policy| policy.keys.get(id)) {
            self.materials.extend(entry.key.materials.iter().cloned());
        }
    }

    pub fn contains(&self, entry: &KeyEntry) -> bool {
        self.ids.contains(&entry.id)
            || entry
                .key
                .materials
                .iter()
                .any(|m| self.materials.contains(m))
    }
}

fn signer_fingerprint(decision: &Entry) -> &str {
    &decision
        .signer_key(0)
        .expect("a decision is signed by a policy key")
        .key
        .fingerprint
}

fn is_approved(decision: &Entry) -> bool {
    matches!(
        decision.manifest.body,
        Body::Approval { approved: true, .. }
    )
}

fn scope(decision: &Entry) -> Option<&str> {
    match &decision.manifest.body {
        Body::Approval { scope, .. } => scope.as_deref(),
        _ => None,
    }
}

impl<'a> Evaluation<'a> {
    /// Evaluates one gate for one stage (§8.4).
    pub fn new(rule: Rule<'a>, context: Context<'a>) -> Self {
        let Context { state, policy, .. } = context;
        let decisions = state.decisions(context.stage.digest());
        let authors = Authors::of(state, context.stage, policy);
        let is_rejection = |decision: &Entry| {
            !is_approved(decision) && (scope(decision) == rule.scope || scope(decision).is_none())
        };
        // The key behind a decision, when the evaluating policy still registers it unrevoked.
        let standing = |decision: &Entry| {
            policy
                .keys
                .get(&decision.manifest.signers[0].key_id)
                .filter(|entry| {
                    entry.key.fingerprint == signer_fingerprint(decision)
                        && !state.is_key_revoked(&entry.key)
                })
        };

        let mut approvals: Vec<Approval<'a>> = Vec::new();
        for (i, decision) in decisions.iter().enumerate() {
            let is_candidate = match context.candidates {
                Candidates::All => true,
                Candidates::Cited(cited) => cited.iter().any(|d| d == decision.digest()),
            };
            if !is_candidate || !is_approved(decision) || scope(decision) != rule.scope {
                continue;
            }
            let Some(key) = standing(decision) else {
                continue;
            };
            let signer = signer_fingerprint(decision);
            let superseded = decisions[i + 1..]
                .iter()
                .any(|later| is_rejection(later) && signer_fingerprint(later) == signer);
            let times = [Some(decision.signed_at()), Some(context.at), context.now];
            let webauthn = decision.manifest.signatures[0].key_type == KeyType::WebauthnEs256;
            if policy.allows(key.key.profile, Kind::Approval.name())
                && times.into_iter().flatten().all(|t| key.in_window(t))
                && rule.may_decide(policy, key)
                && !superseded
                && (!rule.require_webauthn || webauthn)
            {
                approvals.push(Approval {
                    entry: decision,
                    key,
                    by_author: rule.distinct_from_author && authors.contains(key),
                    device_bound: !rule.device_bound_only || decision.is_device_bound(),
                });
            }
        }
        let counting: Vec<_> = approvals
            .iter()
            .filter(|a| !a.by_author && a.device_bound)
            .collect();
        let same_key = |a: &KeyEntry, b: &KeyEntry| a.id == b.id;
        // Decisions are in decision order, so a key's last one is its latest.
        let reported: Vec<_> = counting
            .iter()
            .enumerate()
            .filter(|(i, a)| !counting[i + 1..].iter().any(|b| same_key(a.key, b.key)))
            .map(|(_, a)| (a.entry, a.key))
            .collect();

        let active: Vec<_> = decisions
            .iter()
            .enumerate()
            .filter(|(i, decision)| {
                is_rejection(decision)
                    && standing(decision).is_some_and(|key| {
                        rule.may_decide(policy, key)
                            && !(rule.distinct_from_author && authors.contains(key))
                            && !decisions[i + 1..].iter().any(|later| {
                                counting
                                    .iter()
                                    .any(|a| Arc::ptr_eq(a.entry, later) && same_key(a.key, key))
                            })
                    })
            })
            .map(|(_, decision)| decision)
            .collect();
        let rejections = active
            .iter()
            .enumerate()
            .filter(|(i, a)| {
                !active[i + 1..]
                    .iter()
                    .any(|b| signer_fingerprint(a) == signer_fingerprint(b))
            })
            .map(|(_, decision)| *decision)
            .collect();

        let mut not_device_bound: Vec<&KeyEntry> = Vec::new();
        for approval in approvals.iter().filter(|a| !a.by_author && !a.device_bound) {
            let seen = reported.iter().map(|(_, key)| *key);
            if !seen
                .chain(not_device_bound.iter().copied())
                .any(|key| same_key(key, approval.key))
            {
                not_device_bound.push(approval.key);
            }
        }
        Self {
            excluded_authors: approvals
                .iter()
                .filter(|a| a.by_author && a.device_bound)
                .map(|a| a.key)
                .collect(),
            approvals: reported,
            rejections,
            not_device_bound,
            rule,
        }
    }

    pub fn achieved(&self) -> u64 {
        self.approvals.len() as u64
    }

    pub fn is_satisfied(&self) -> bool {
        self.achieved() >= self.rule.k
    }

    pub fn satisfied_without_device_bound(&self) -> bool {
        self.achieved() + self.not_device_bound.len() as u64 >= self.rule.k
    }

    /// An unsatisfied gate with an active rejection.
    pub fn is_rejected(&self) -> bool {
        !self.is_satisfied() && !self.rejections.is_empty()
    }

    /// The `Gate` shape of §8.8.
    pub fn to_json(&self) -> Value {
        let approvals: Vec<Value> = self
            .approvals
            .iter()
            .map(|(entry, key)| {
                json!({
                    "digest": entry.digest(),
                    "keyId": key.id,
                    "profile": key.key.profile.to_string(),
                    "deviceBound": entry.is_device_bound(),
                    "signedAt": entry.signed_at(),
                })
            })
            .collect();
        let rejections: Vec<Value> = self
            .rejections
            .iter()
            .map(|entry| {
                json!({
                    "digest": entry.digest(),
                    "keyId": entry.manifest.signers[0].key_id,
                    "signedAt": entry.signed_at(),
                })
            })
            .collect();
        let mut out = json!({
            "required": self.rule.k,
            "achieved": self.achieved(),
            "satisfied": self.is_satisfied(),
            "requireWebAuthn": self.rule.require_webauthn,
            "deviceBoundOnly": self.rule.device_bound_only,
            "distinctFromAuthor": self.rule.distinct_from_author,
            "approvals": approvals,
            "rejections": rejections,
        });
        if let Some(scope) = self.rule.scope {
            out["scope"] = scope.into();
        }
        out
    }
}

/// Every gate that applies to a stage, or its implicit gate when none does.
#[derive(Debug)]
pub struct StageGates<'a> {
    pub gates: Vec<Evaluation<'a>>,
    pub implicit: Option<Evaluation<'a>>,
}

impl<'a> StageGates<'a> {
    pub fn new(context: Context<'a>) -> Self {
        let policy = context.policy;
        let gates: Vec<_> = policy
            .gates_for(&context.stage.as_stage().target_ref)
            .into_iter()
            .map(|gate| Evaluation::new(Rule::gate(policy, gate), context))
            .collect();
        let implicit = gates
            .is_empty()
            .then(|| Evaluation::new(Rule::implicit(policy), context));
        Self { gates, implicit }
    }

    pub fn missing_scopes(&self) -> Vec<&'a str> {
        self.gates
            .iter()
            .filter(|gate| !gate.is_satisfied())
            .filter_map(|gate| gate.rule.scope)
            .collect()
    }

    pub fn is_rejected(&self) -> bool {
        self.gates
            .iter()
            .chain(&self.implicit)
            .any(Evaluation::is_rejected)
    }

    pub fn is_ready(&self) -> bool {
        match &self.implicit {
            Some(implicit) => !implicit.is_rejected(),
            None => self.gates.iter().all(Evaluation::is_satisfied),
        }
    }

    pub fn gates_json(&self) -> Vec<Value> {
        self.gates.iter().map(Evaluation::to_json).collect()
    }
}

/// `evaluateStageGates` (§8.8).
pub fn evaluate_stage_gates(state: &State, stage_digest: &str, as_of_ms: u64) -> Result<Value> {
    let stage = state.find(stage_digest)?;
    if stage.kind() != Kind::Stage {
        return err(Code::InvalidManifest, "the digest does not name a stage");
    }
    ensure(
        state.promoted_by(stage_digest).is_none(),
        Code::BindingMismatch,
        "the stage has been promoted; explain reports the gates of its promotion",
    )?;
    let evaluation = StageGates::new(Context {
        state,
        policy: state.active_policy(),
        stage,
        at: as_of_ms,
        now: None,
        candidates: Candidates::All,
    });
    let mut out = json!({
        "repoId": state.repo_id(),
        "stageDigest": stage_digest,
        "targetRef": stage.as_stage().target_ref,
        "evaluatedPolicy": state.active_policy_digest(),
        "asOfMs": as_of_ms,
        "ready": evaluation.is_ready(),
        "rejected": evaluation.is_rejected(),
        "missingScopes": evaluation.missing_scopes(),
        "gates": evaluation.gates_json(),
    });
    if let Some(implicit) = &evaluation.implicit {
        out["implicitGate"] = implicit.to_json();
    }
    Ok(out)
}
