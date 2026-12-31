//! Deterministic `explain` (`schemaVersion: 1`).

use serde_json::{Map, Value, json};

use crate::bundle::Blobs;
use crate::checkpoint::VerifiedCheckpoint;
use crate::diff::{Bounds, Content, Diff, diff_trees, load, path_order};
use crate::error::{Code, Result, ensure, err};
use crate::gates::{self, DecisionRule, Evidence, GateEvaluation, target_ref, unique};
use crate::manifest::{Kind, Policy};
use crate::state::{Attribution, Entry, State, promoter_roles};

pub struct ExplainInput<'a> {
    pub subject: &'a str,
    pub as_of_ms: u64,
    pub source: &'a str,
    pub expected_id: Option<&'a str>,
    /// A checkpoint already verified against this state.
    pub checkpoint: Option<&'a VerifiedCheckpoint>,
    pub pinned: bool,
    /// `None` yields a metadata-only explanation.
    pub blobs: Option<&'a Blobs>,
    pub bounds: Bounds,
}

/// A JSON object that skips absent members.
#[derive(Default)]
struct Object(Map<String, Value>);

impl Object {
    fn set(&mut self, name: &str, value: impl Into<Value>) -> &mut Self {
        self.0.insert(name.to_owned(), value.into());
        self
    }

    fn maybe(&mut self, name: &str, value: Option<impl Into<Value>>) -> &mut Self {
        if let Some(value) = value {
            self.set(name, value);
        }
        self
    }
}

/// The parts of a result that vary by artifact kind.
#[derive(Default)]
struct Body {
    evaluation: &'static str,
    basis: Object,
    status: &'static str,
    gates: Vec<Value>,
    next_actions: Vec<Value>,
    diff: Diff,
    /// `promotion`, `decision`, and `details`.
    extra: Object,
}

pub fn explain(state: &State, input: &ExplainInput<'_>) -> Result<Value> {
    ensure(
        input.expected_id.is_none_or(|id| id == state.bedstone_id),
        Code::DigestMismatch,
        "repository does not match the expected identity",
    )?;
    let (entry, requested_ref) = resolve(state, input.subject)?;
    let explainer = Explainer { state, input };
    let mut body = match entry.manifest.kind {
        Kind::Stage => explainer.stage(entry)?,
        Kind::Promote => explainer.promotion(entry)?,
        Kind::Approval => explainer.decision(entry)?,
        Kind::Inception | Kind::Commit | Kind::Policy => explainer.branch(entry)?,
        Kind::TicketDelta | Kind::Note | Kind::Alert => explainer.record(entry),
    };

    let mut basis = Object::default();
    basis
        .set("source", input.source)
        .set("evaluation", body.evaluation)
        .set("asOfMs", input.as_of_ms)
        .set("bedstoneId", state.bedstone_id.as_str())
        .set("repositoryVerified", true)
        .set("expectedIdMatched", input.expected_id.map(|_| true))
        .set(
            "checkpoint",
            if input.checkpoint.is_some() {
                "verified"
            } else {
                "absent"
            },
        )
        .maybe(
            "checkpointDigest",
            input.checkpoint.map(|c| c.digest.as_str()),
        )
        .maybe("checkpointVersion", input.checkpoint.map(|c| c.version))
        .set(
            "freshness",
            match (input.checkpoint, input.pinned) {
                (None, _) => "unknown",
                (Some(_), true) => "pinned",
                (Some(_), false) => "unpinned",
            },
        );
    basis.0.append(&mut body.basis.0);

    let mut result = Object::default();
    result
        .set("schemaVersion", 1)
        .set("subject", subject(state, entry, requested_ref))
        .set("basis", basis.0)
        .set("changes", body.diff.changes)
        .set("status", body.status)
        .set("gates", body.gates)
        .set("nextActions", body.next_actions)
        .set("evidenceGaps", body.diff.evidence_gaps)
        .set("truncated", body.diff.truncated)
        .set("extensions", json!({}));
    result.0.append(&mut body.extra.0);
    Ok(Value::Object(result.0))
}

/// Resolves an exact digest, then an exact ref, then an unambiguous digest prefix.
/// A ref name that is also a prefix of another artifact's digest is ambiguous, and a full-length
/// digest never names a ref.
fn resolve<'a>(state: &'a State, subject: &'a str) -> Result<(&'a Entry, Option<&'a str>)> {
    ensure(
        !subject.trim().is_empty(),
        Code::InvalidManifest,
        "subject is empty",
    )?;
    if let Some(entry) = state.get(subject) {
        return Ok((entry, None));
    }
    let is_hex = subject
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut matches = state
        .entries()
        .iter()
        .filter(|e| is_hex && (4..=63).contains(&subject.len()) && e.digest.starts_with(subject));
    let reference = state
        .refs
        .get(subject)
        .filter(|_| !(is_hex && subject.len() == 64));
    if let Some(head) = reference {
        ensure(
            !matches.any(|e| e.digest != *head),
            Code::InvalidManifest,
            format!("{subject} is both a ref name and a prefix of another digest"),
        )?;
        return Ok((
            state.get(head).expect("refs name logged artifacts"),
            Some(subject),
        ));
    }
    match (matches.next(), matches.next()) {
        (Some(entry), None) => Ok((entry, None)),
        (Some(_), Some(_)) => err(
            Code::InvalidManifest,
            format!("digest prefix {subject} is ambiguous"),
        ),
        _ => err(
            Code::BindingMismatch,
            format!("{subject} is not in verified history"),
        ),
    }
}

fn author_ids(entry: &Entry) -> Vec<&str> {
    unique(entry.signatures.iter().map(|s| &s.signer_id))
}

fn delegation(entry: &Entry) -> Option<Value> {
    let Attribution {
        issuer_id,
        delegate_id,
        cert_digest,
        claims,
    } = entry
        .signatures
        .iter()
        .find_map(|s| s.delegation.as_ref())?;
    let mut out = Object::default();
    out.set("issuerId", issuer_id.as_str())
        .set("delegateId", delegate_id.as_str())
        .set("certDigest", cert_digest.as_str())
        .maybe("claims", claims.as_ref().map(|c| json!(c)));
    Some(Value::Object(out.0))
}

fn subject(state: &State, entry: &Entry, requested_ref: Option<&str>) -> Value {
    let manifest = &entry.manifest;
    let target = match manifest.kind {
        Kind::Stage => Some(target_ref(entry)),
        Kind::Approval => manifest
            .target_digest
            .as_deref()
            .and_then(|digest| state.get(digest))
            .filter(|target| target.manifest.kind == Kind::Stage)
            .map(target_ref),
        _ => None,
    };
    let reference = if manifest.kind == Kind::Inception {
        Some("main")
    } else {
        manifest.reference.as_deref()
    };
    let mut out = Object::default();
    out.set("kind", manifest.kind.name())
        .set("digest", entry.digest.as_str())
        .set("seq", entry.seq)
        .set("signedAt", manifest.signed_at)
        .maybe("requestedRef", requested_ref)
        .maybe("targetRef", target)
        .maybe("ref", reference)
        .maybe("stageId", manifest.stage_id.as_deref())
        .maybe("stageDigest", manifest.stage_digest.as_deref())
        .maybe("targetDigest", manifest.target_digest.as_deref())
        .set("authorIds", author_ids(entry))
        .maybe("delegation", delegation(entry));
    Value::Object(out.0)
}

struct Explainer<'a> {
    state: &'a State,
    input: &'a ExplainInput<'a>,
}

impl Explainer<'_> {
    fn set_policy(&self, basis: &mut Object, digest: &str) {
        let policy = self
            .state
            .get(digest)
            .expect("governing policies are logged");
        basis
            .set("evaluatedPolicy", digest)
            .set("policySignerIds", author_ids(policy));
    }

    fn diff_from(&self, base: Option<&str>, entry: &Entry) -> Result<Diff> {
        let before = base
            .and_then(|digest| self.state.get(digest))
            .and_then(|e| e.tree.as_ref());
        diff_trees(
            before,
            entry.tree.as_ref(),
            self.input.blobs,
            &self.input.bounds,
        )
    }

    fn stage(&self, stage: &Entry) -> Result<Body> {
        match self.state.promotion_of(&stage.digest) {
            Some(promote) => self.historical_promotion(stage, promote),
            None => self.open_stage(stage),
        }
    }

    fn open_stage(&self, stage: &Entry) -> Result<Body> {
        let (state, as_of) = (self.state, self.input.as_of_ms);
        let policy = state.active_policy();
        let reference = target_ref(stage);
        let base = stage
            .manifest
            .base_commit
            .as_deref()
            .expect("stages carry base_commit");
        let head = state.refs.get(reference).map(String::as_str);
        let evaluation =
            gates::evaluate(state, policy, reference, &Evidence::open(stage, &[as_of]));

        let expired = stage
            .manifest
            .ttl_ms
            .is_some_and(|ttl| stage.manifest.signed_at.saturating_add(ttl) <= as_of);
        let restage = || {
            head.map(|head| json!({"kind": "restage", "ref": reference, "head": head}))
                .into_iter()
                .collect()
        };
        let (status, next_actions) = if superseded(state, stage) {
            ("superseded", restage())
        } else if expired {
            ("expired", restage())
        } else if head.is_some_and(|head| head != base) {
            ("head_advanced", restage())
        } else if self.rejected(policy, stage, &evaluation) {
            ("rejected", Vec::new())
        } else if !evaluation.ready() {
            let request = |scope: &&str| json!({"kind": "request_approval", "scope": scope});
            (
                "awaiting_approval",
                evaluation.missing_scopes().iter().map(request).collect(),
            )
        } else {
            (
                "ready_to_promote",
                vec![json!({"kind": "promote", "stageDigest": stage.digest})],
            )
        };

        let mut basis = Object::default();
        basis
            .set("baseCommit", base)
            .set("headMatchesBase", head == Some(base))
            .set("stagePolicy", stage.governing_policy.as_str())
            .maybe("head", head);
        self.set_policy(&mut basis, &state.active_policy_digest);
        Ok(Body {
            evaluation: "open_stage",
            basis,
            status,
            gates: evaluation
                .gates
                .iter()
                .map(gates::GateStatus::to_explain_json)
                .collect(),
            next_actions,
            diff: self.diff_from(Some(base), stage)?,
            extra: Object::default(),
        })
    }

    fn rejected(&self, policy: &Policy, stage: &Entry, evaluation: &GateEvaluation) -> bool {
        if !evaluation.gates.is_empty() {
            return evaluation
                .gates
                .iter()
                .any(|gate| !gate.satisfied() && !gate.rejections.is_empty());
        }
        let quorum = &policy.promotion_quorum;
        let mut roles = promoter_roles(policy);
        roles.push("approver".to_owned());
        let rule = DecisionRule {
            scope: None,
            roles: &roles,
            require_webauthn: policy.device_bound_only,
            device_bound_only: policy.device_bound_only,
            distinct_from_author: quorum.distinct_from_author,
        };
        let times = [self.input.as_of_ms];
        let evidence = Evidence::open(stage, &times);
        let decisions = gates::effective_decisions(self.state, policy, &rule, &evidence);
        !decisions.rejections.is_empty() && (decisions.approvals.len() as u64) < quorum.k
    }

    fn promotion(&self, promote: &Entry) -> Result<Body> {
        let stage = promote
            .manifest
            .stage_digest
            .as_deref()
            .and_then(|digest| self.state.get(digest));
        self.historical_promotion(stage.expect("promotions name logged stages"), promote)
    }

    /// Explains a landed promotion purely from the evidence available when it landed.
    fn historical_promotion(&self, stage: &Entry, promote: &Entry) -> Result<Body> {
        let policy = self
            .state
            .policy(&promote.governing_policy)
            .expect("governing policies are logged");
        let reference = promote
            .manifest
            .reference
            .as_deref()
            .expect("promotions name a ref");
        let parent = promote.manifest.parents.first().map(String::as_str);
        let cited = promote.manifest.approval_digests.as_ref();
        let times = [promote.manifest.signed_at];
        let evidence = Evidence::promotion(stage, &times, promote.seq, cited);
        let evaluation = gates::evaluate(self.state, policy, reference, &evidence);

        let mut basis = Object::default();
        basis
            .maybe("baseCommit", parent)
            .set("stagePolicy", stage.governing_policy.as_str())
            .set("head", promote.digest.as_str());
        self.set_policy(&mut basis, &promote.governing_policy);

        let mut promotion = Object::default();
        promotion
            .set("promoteDigest", promote.digest.as_str())
            .set("seq", promote.seq)
            .set("signedAt", promote.manifest.signed_at)
            .set("resultingRef", reference)
            .set("stageDigest", stage.digest.as_str())
            .set("stageAuthorIds", author_ids(stage))
            .maybe("stageDelegation", delegation(stage))
            .set("executorIds", author_ids(promote))
            .set("governingPolicy", promote.governing_policy.as_str())
            .set(
                "approvalDigests",
                promote
                    .manifest
                    .approval_digests
                    .clone()
                    .unwrap_or_default(),
            )
            .maybe("message", promote.manifest.message.as_deref());
        let mut extra = Object::default();
        extra.set("promotion", promotion.0);
        Ok(Body {
            evaluation: "historical_promotion",
            basis,
            status: "promoted",
            gates: evaluation
                .gates
                .iter()
                .map(gates::GateStatus::to_explain_json)
                .collect(),
            next_actions: Vec::new(),
            diff: self.diff_from(parent, promote)?,
            extra,
        })
    }

    fn decision(&self, approval: &Entry) -> Result<Body> {
        let manifest = &approval.manifest;
        let verdict = manifest
            .decision
            .as_deref()
            .expect("approvals carry a decision");
        let target_digest = manifest
            .target_digest
            .as_deref()
            .expect("approvals carry a target");
        let target = self.state.get(target_digest);

        let stage = target.filter(|target| target.manifest.kind == Kind::Stage);

        let mut body = Body::default();
        if let Some(stage) = stage {
            body = self.stage(stage)?;
            body.extra = Object::default();
        } else {
            body.basis
                .maybe("head", self.state.refs.get("main").map(String::as_str));
            self.set_policy(&mut body.basis, &approval.governing_policy);
        }
        let target_status = stage.map(|_| body.status);
        body.status = match (target, verdict) {
            (None, _) => "target_unavailable",
            (_, "approved") => "approved",
            _ => "rejected",
        };
        if target.is_none() {
            body.diff.evidence_gaps.push(json!({
                "code": "target_unavailable",
                "subject": target_digest,
                "message": format!(
                    "Target artifact {target_digest} is not present in the verified repository history; proposed \
                     changes are unknown and the reason for its absence cannot be established from this evidence alone."
                ),
            }));
        }
        body.evaluation = "decision";

        let known_gaps = body.diff.evidence_gaps.len();
        let surviving = self.surviving_ref(stage.map_or("main", target_ref), &mut body.diff)?;
        if target.is_some() {
            // Gaps in surviving files are reported only when they are the sole evidence left.
            body.diff.evidence_gaps.truncate(known_gaps);
        }
        let signature = &approval.signatures[0];
        let mut decision = Object::default();
        decision
            .set("verdict", verdict)
            .maybe("scope", manifest.scope.as_deref())
            .set("targetDigest", target_digest)
            .set("targetPresent", target.is_some())
            .maybe("targetKind", target.map(|t| t.manifest.kind.name()))
            .maybe("targetStatus", target_status)
            .maybe("comment", manifest.comment.as_deref())
            .set("approverIds", author_ids(approval))
            .set("algorithm", signature.algorithm.as_str())
            .set("deviceBound", signature.device_bound)
            .maybe("survivingRef", surviving);
        body.extra.set("decision", decision.0);
        Ok(body)
    }

    /// Shows the files that remain at the head of `reference`, or of `main` if it does not exist,
    /// noting any gaps in `diff`.
    fn surviving_ref(&self, reference: &str, diff: &mut Diff) -> Result<Option<Value>> {
        let refs = &self.state.refs;
        let reference = if refs.contains_key(reference) {
            reference
        } else {
            "main"
        };
        let Some(head) = refs
            .get(reference)
            .and_then(|digest| self.state.get(digest))
        else {
            return Ok(None);
        };
        let bounds = &self.input.bounds;
        let mut files: Vec<_> = head.tree.iter().flatten().collect();
        files.sort_by(|a, b| path_order(a.0, b.0));
        diff.truncated |= files.len() > bounds.max_changes;
        let mut shown = Vec::new();
        for (path, entry) in files.into_iter().take(bounds.max_changes) {
            let mut content = load(path, entry, self.input.blobs, bounds)?;
            if matches!(content, Content::Text(_)) && entry.size > bounds.max_text_patch_bytes {
                content = Content::Omitted("oversized");
            }
            let mut file = Object::default();
            file.set("path", path.as_str())
                .set("sha256", entry.sha256.as_str())
                .set("size", entry.size);
            match content {
                Content::Json(value, _) => file.set("json", value),
                Content::Text(text) => file.set("text", text),
                Content::Omitted(reason) => {
                    diff.truncated |= reason == "oversized";
                    if reason == "blob_unavailable" {
                        diff.evidence_gaps.push(json!({
                            "code": reason,
                            "path": path,
                            "sha256": entry.sha256,
                            "message": format!(
                                "Surviving file \"{path}\" on ref \"{reference}\" was omitted in metadata-only view; only its hash is reported."
                            ),
                        }));
                    }
                    file.set("omittedReason", reason)
                }
            };
            shown.push(Value::Object(file.0));
        }
        Ok(Some(
            json!({"ref": reference, "head": head.digest, "files": shown}),
        ))
    }

    fn branch(&self, entry: &Entry) -> Result<Body> {
        let manifest = &entry.manifest;
        let parent = manifest.parents.first().map(String::as_str);
        let mut basis = Object::default();
        basis
            .maybe("baseCommit", parent)
            .set("head", entry.digest.as_str());
        self.set_policy(&mut basis, &entry.governing_policy);

        let mut body = Body {
            evaluation: "artifact",
            basis,
            status: "committed",
            ..Body::default()
        };
        let mut details = Object::default();
        match manifest.kind {
            Kind::Commit => {
                body.evaluation = "historical_commit";
                body.diff = self.diff_from(parent, entry)?;
                details
                    .set("parents", manifest.parents.clone())
                    .maybe("treeDigest", manifest.tree_digest.as_deref())
                    .maybe("message", manifest.message.as_deref())
                    .maybe("trailers", manifest.trailers.as_ref().map(|t| json!(t)));
            }
            Kind::Inception => {
                body.diff = self.diff_from(None, entry)?;
                details
                    .maybe("rpId", manifest.rp_id.as_deref())
                    .maybe("allowedOrigins", manifest.allowed_origins.clone())
                    .maybe("metadata", manifest.metadata.as_ref().map(|m| json!(m)));
                self.policy_details(entry, &mut details);
            }
            _ => {
                let active = entry.digest == self.state.active_policy_digest;
                body.status = if active { "active" } else { "historical" };
                let policy = manifest.policy.as_ref().expect("policies carry a policy");
                let revoked: Vec<&str> = policy
                    .signers
                    .values()
                    .filter(|s| s.revoked || s.revoked_at.is_some())
                    .map(|s| s.id.as_str())
                    .collect();
                details
                    .set("policyDigest", entry.digest.as_str())
                    .maybe("ref", manifest.reference.as_deref())
                    .maybe("reason", manifest.reason.as_deref())
                    .set("revokedSignerIds", revoked);
                self.policy_details(entry, &mut details);
                for name in ["approvalGateExecutorRoles", "checkpointPolicy"] {
                    details.maybe(name, entry.raw_policy.get(name).cloned());
                }
            }
        }
        body.extra.set("details", details.0);
        Ok(body)
    }

    fn policy_details(&self, entry: &Entry, details: &mut Object) {
        let policy = entry
            .manifest
            .policy
            .as_ref()
            .expect("caller passes a policy carrier");
        let raw = &entry.raw_policy;
        details
            .set(
                "signerIds",
                policy.signers.keys().cloned().collect::<Vec<_>>(),
            )
            .maybe("promotionQuorum", raw.get("promotionQuorum").cloned())
            .set(
                "approvalGates",
                raw.get("approvalGates")
                    .cloned()
                    .unwrap_or_else(|| json!([])),
            );
    }

    fn record(&self, entry: &Entry) -> Body {
        let manifest = &entry.manifest;
        let mut status = "recorded";
        let mut details = Object::default();
        details.maybe("title", manifest.title.as_deref());
        match manifest.kind {
            Kind::Note => details
                .maybe("body", manifest.body.as_deref())
                .set(
                    "targetDigests",
                    manifest.target_digests.clone().unwrap_or_default(),
                )
                .set("tags", manifest.tags.clone().unwrap_or_default()),
            Kind::Alert => {
                let resolves =
                    |e: &&Entry| e.manifest.resolves_alert.as_deref() == Some(&entry.digest);
                let resolution = self.state.entries().iter().rev().find(resolves);
                status = if resolution.is_some() {
                    "resolved"
                } else {
                    "active"
                };
                details
                    .set("resolved", resolution.is_some())
                    .maybe("resolvedByDigest", resolution.map(|e| e.digest.as_str()))
                    .maybe("severity", manifest.severity.as_deref())
                    .maybe("code", manifest.code.as_deref())
                    .maybe("message", manifest.message.as_deref())
                    .maybe("targetDigests", manifest.target_digests.clone())
                    .maybe("evidenceRef", manifest.evidence_ref.as_deref())
                    .maybe("resolvesAlert", manifest.resolves_alert.as_deref())
            }
            _ => details
                .maybe("ticketId", manifest.ticket_id.as_deref())
                .maybe("deltaStatus", manifest.status.as_deref())
                .set(
                    "currentTicketStatus",
                    self.ticket_status(manifest.ticket_id.as_deref()),
                )
                .maybe("fields", manifest.fields.clone())
                .maybe("comment", manifest.comment.as_deref())
                .maybe("linkedDigests", manifest.linked_digests.clone())
                .maybe("prevTicketDelta", manifest.prev_ticket_delta.as_deref()),
        };
        let mut body = Body {
            evaluation: "artifact",
            status,
            ..Body::default()
        };
        self.set_policy(&mut body.basis, &entry.governing_policy);
        body.extra.set("details", details.0);
        body
    }
}

impl Explainer<'_> {
    /// The ticket's latest logged status. Tickets start open.
    fn ticket_status(&self, ticket_id: Option<&str>) -> &str {
        let deltas = self
            .state
            .entries()
            .iter()
            .rev()
            .filter(|e| e.manifest.ticket_id.as_deref() == ticket_id);
        deltas
            .filter_map(|e| e.manifest.status.as_deref())
            .next()
            .unwrap_or("open")
    }
}

/// Whether a competing stage was promoted from the same base onto a ref this stage could land on.
fn superseded(state: &State, stage: &Entry) -> bool {
    let target = &stage.manifest.target_ref;
    state.entries().iter().any(|other| {
        other.seq > stage.seq
            && other.manifest.kind == Kind::Promote
            && other.manifest.parents.first() == stage.manifest.base_commit.as_ref()
            && (target.is_none() || *target == other.manifest.reference)
    })
}
