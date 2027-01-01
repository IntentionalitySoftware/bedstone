//! Deterministic `explain`, `schemaVersion: 2` (§19).

use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::changes::{Bounds, Changes, describe};
use crate::error::{Code, Result, ensure, err};
use crate::fields::{Fields, is_digest};
use crate::gates::{Candidates, Context, StageGates};
use crate::history::resolve;
use crate::json::MAX_SAFE_INTEGER;
use crate::manifest::{Body, Content, Delegation, Kind, Promote, RefMode};
use crate::policy::Policy;
use crate::state::{Entry, State};
use crate::verify::Blobs;

/// What the caller established about a checkpoint (§15).
#[derive(Clone, Debug)]
pub struct CheckpointStatus {
    /// `verified`, `absent`, or `present_unverified`.
    pub status: String,
    pub digest: Option<String>,
    pub version: Option<u64>,
    /// Whether it was verified against a pin, when the caller says.
    pub pinned: Option<bool>,
}

impl CheckpointStatus {
    /// Reads the `checkpoint` input of §19.1.
    pub fn parse(value: &Value) -> Result<Self> {
        let mut fields = Fields::new(value, "checkpoint")?;
        let status = fields.text("status", |status| {
            matches!(status, "verified" | "absent" | "present_unverified")
        })?;
        let digest = fields.opt_text("digest", is_digest)?;
        let version = match fields.get("version") {
            Some(_) => Some(fields.integer("version", 1, MAX_SAFE_INTEGER)?),
            None => None,
        };
        let pinned = match fields.get("pinned") {
            None => None,
            Some(Value::Bool(pinned)) => Some(*pinned),
            Some(_) => return err(Code::InvalidManifest, "checkpoint.pinned is not a boolean"),
        };
        fields.finish()?;
        Ok(Self {
            status,
            digest,
            version,
            pinned,
        })
    }
}

#[derive(Clone)]
pub struct ExplainInput<'a> {
    /// `{ digest }` or `{ ref }`.
    pub subject: &'a Value,
    pub as_of_ms: u64,
    /// `local`, `bundle`, or `remote`.
    pub source: &'a str,
    pub expected_id: Option<&'a str>,
    pub checkpoint: Option<CheckpointStatus>,
    pub bounds: Option<&'a Value>,
    pub blobs: Option<&'a Blobs>,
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

/// The parts of a result that vary by kind.
#[derive(Default)]
struct Explained {
    evaluation: &'static str,
    policy: String,
    basis: Object,
    status: &'static str,
    gates: Vec<Value>,
    implicit_gate: Option<Value>,
    next_actions: Vec<Value>,
    changes: Changes,
    entries: Vec<Value>,
    /// `promotion`, `decision`, or `details`.
    extra: Object,
}

/// `explainArtifact`.
pub fn explain(state: &State, input: &ExplainInput<'_>) -> Result<Value> {
    let bounds = Bounds::parse(input.bounds)?;
    ensure(
        input.expected_id.is_none_or(|id| id == state.repo_id()),
        Code::DigestMismatch,
        "the repository is not the expected one",
    )?;
    let (entry, requested_ref) = resolve(state, input.subject)?;
    let explainer = Explainer {
        state,
        as_of: input.as_of_ms,
        blobs: input.blobs,
        bounds,
    };
    let mut explained = explainer.explain(entry)?;

    let checkpoint = input.checkpoint.as_ref();
    let mut basis = Object::default();
    basis
        .set("source", input.source)
        .set("evaluation", explained.evaluation)
        .set("asOfMs", input.as_of_ms)
        .set("repoId", state.repo_id())
        .set("repositoryVerified", true)
        .set("expectedIdMatched", input.expected_id.map(|_| true))
        .set(
            "checkpoint",
            checkpoint.map_or("absent", |c| c.status.as_str()),
        )
        .maybe(
            "checkpointDigest",
            checkpoint.and_then(|c| c.digest.as_deref()),
        )
        .maybe("checkpointVersion", checkpoint.and_then(|c| c.version))
        .set(
            "freshness",
            match checkpoint.and_then(|c| c.pinned) {
                None => "unknown",
                Some(true) => "pinned",
                Some(false) => "unpinned",
            },
        )
        .set("stateFingerprint", state.fingerprint().state_fingerprint)
        .set("evaluatedPolicy", explained.policy.as_str())
        .set(
            "policySignerKeyIds",
            state.logged(&explained.policy).manifest.author_key_ids(),
        );
    basis.0.append(&mut explained.basis.0);

    let mut result = Object::default();
    result
        .set("schemaVersion", 2)
        .set("subject", subject(state, entry, requested_ref))
        .set("basis", basis.0)
        .set("status", explained.status)
        .set("durable", state.is_durable(entry.digest()))
        .set("changes", explained.changes.changes)
        .set("entries", explained.entries)
        .set("gates", explained.gates)
        .maybe("implicitGate", explained.implicit_gate)
        .set("nextActions", explained.next_actions)
        .set("evidenceGaps", explained.changes.evidence_gaps)
        .set("truncated", explained.changes.truncated)
        .set("extensions", json!({}));
    result.0.append(&mut explained.extra.0);
    Ok(Value::Object(result.0))
}

fn subject(state: &State, entry: &Entry, requested_ref: Option<String>) -> Value {
    let manifest = &entry.manifest;
    let mut out = Object::default();
    out.set("kind", manifest.kind.name())
        .set("digest", entry.digest())
        .set("seq", entry.seq)
        .set("signedAt", manifest.signed_at)
        .set("authorKeyIds", manifest.author_key_ids())
        .maybe("delegation", state.attribution(entry, true))
        .maybe("requestedRef", requested_ref);
    if let Some((name, mode)) = manifest.target() {
        out.set("ref", name).set("refMode", mode.name());
    }
    match &manifest.body {
        Body::Stage(stage) => {
            out.maybe("stageId", stage.stage_id.as_deref())
                .maybe("sourceStages", stage.source_stages.clone());
        }
        Body::Approval { target_digest, .. } => {
            out.set("targetDigest", target_digest.as_str());
        }
        Body::Record(record) => {
            out.set("topic", record.topic.as_str())
                .maybe("series", record.series.as_deref());
        }
        _ => {}
    }
    Value::Object(out.0)
}

struct Explainer<'a> {
    state: &'a State,
    as_of: u64,
    blobs: Option<&'a Blobs>,
    bounds: Bounds,
}

impl<'a> Explainer<'a> {
    fn explain(&self, entry: &'a Arc<Entry>) -> Result<Explained> {
        match &entry.manifest.body {
            Body::Stage(_) => match self.state.promoted_by(entry.digest()) {
                Some(promote) => {
                    let promote = self.state.logged(promote);
                    self.promotion(entry, entry, promote)
                }
                None => self.open_stage(entry),
            },
            Body::Promote(promote) => {
                let stage = self.state.logged(&promote.source_stages[0]);
                self.promotion(entry, stage, entry)
            }
            Body::Commit { .. } => self.commit(entry),
            Body::Approval { .. } => Ok(self.decision(entry)),
            Body::Inception { policy, .. } | Body::Policy { policy } => self.policy(entry, policy),
            Body::Record(_) => Ok(self.record(entry)),
            Body::Delegation(delegation) => Ok(self.delegation(entry, delegation)),
            Body::Revocation {
                key_ids,
                delegations,
            } => Ok(self.revocation(entry, key_ids, delegations)),
        }
    }

    /// The tree changes or appended entries of `entry` (§19.4).
    fn content(&self, entry: &Entry, base: Option<&str>, out: &mut Explained) -> Result<()> {
        if !matches!(entry.manifest.target(), Some((_, RefMode::Log))) {
            let before = base.and_then(|digest| self.state.logged(digest).tree.as_deref());
            let after = entry.tree.as_deref();
            out.changes = describe(before, after, self.blobs, &self.bounds)?;
            return Ok(());
        }
        let appended = self.state.appended(entry);
        let first = self.first_index(entry);
        out.changes.truncated = appended.len() as u64 > self.bounds.max_changes;
        let cap = usize::try_from(self.bounds.max_changes).unwrap_or(usize::MAX);
        out.entries = appended
            .iter()
            .take(cap)
            .enumerate()
            .map(|(i, item)| {
                let mut line = item.to_json();
                if let Some(first) = first {
                    line["index"] = (first + i as u64).into();
                }
                line
            })
            .collect();
        Ok(())
    }

    /// The index on its ref of a log artifact's first entry. Absent for an open stage.
    fn first_index(&self, entry: &Entry) -> Option<u64> {
        let state = self.state;
        let landed = match entry.kind() {
            Kind::Stage => state.logged(state.promoted_by(entry.digest())?),
            _ => state.logged(entry.digest()),
        };
        let (_, first) = state.log_chain(landed).pop()?;
        let before: usize = match landed.manifest.as_promote() {
            Some(promote) if entry.kind() == Kind::Stage => promote
                .source_stages
                .iter()
                .take_while(|digest| *digest != entry.digest())
                .map(|digest| state.appended(state.logged(digest)).len())
                .sum(),
            _ => 0,
        };
        Some(first + before as u64)
    }

    fn open_stage(&self, entry: &Entry) -> Result<Explained> {
        let state = self.state;
        let stage = entry.as_stage();
        let (name, base) = (stage.target_ref.as_str(), stage.base_commit.as_str());
        let is_tree = matches!(stage.content, Content::Tree { .. });
        let head = state.head(name);
        let gates = StageGates::new(Context {
            state,
            policy: state.active_policy(),
            stage: entry,
            at: self.as_of,
            now: None,
            candidates: Candidates::All,
        });
        let integrated_by = state.integrated_by(entry.digest());
        let superseded = is_tree
            && state.entries().iter().any(|other| {
                other.seq > entry.seq
                    && other.manifest.as_promote().is_some_and(|promote| {
                        promote.reference == name && promote.parents.iter().any(|p| p == base)
                    })
            });
        let expired = stage
            .ttl_ms
            .is_some_and(|ttl| entry.signed_at() + ttl <= self.as_of);

        let mut restage = json!({"kind": "restage", "ref": name});
        if let Some(head) = head {
            restage["head"] = head.into();
        }
        let missing = gates.missing_scopes();
        let (status, next_actions) = if integrated_by.is_some() {
            ("integrated", vec![])
        } else if superseded {
            ("superseded", vec![restage])
        } else if expired {
            ("expired", vec![restage])
        } else if is_tree && head.is_some_and(|head| head != base) {
            ("head_advanced", vec![restage])
        } else if gates.is_rejected() {
            ("rejected", vec![])
        } else if !missing.is_empty() {
            let request = |scope| json!({"kind": "request_approval", "scope": scope});
            ("awaiting_approval", missing.iter().map(request).collect())
        } else {
            let promote = json!({"kind": "promote", "stageDigest": entry.digest(), "ref": name});
            ("ready_to_promote", vec![promote])
        };

        let mut out = Explained {
            evaluation: "open_stage",
            policy: state.active_policy_digest().to_owned(),
            status,
            gates: gates.gates_json(),
            implicit_gate: gates.implicit.as_ref().map(|gate| gate.to_json()),
            next_actions,
            ..Explained::default()
        };
        out.basis
            .set("baseCommit", base)
            .maybe("head", head)
            .set("headMatchesBase", head == Some(base))
            .set("stagePolicy", entry.policy_digest.as_str())
            .maybe("integratedBy", integrated_by);
        self.content(entry, Some(base), &mut out)?;
        Ok(out)
    }

    /// Explains `entry`, a promotion or a stage it landed, as the promotion was decided.
    fn promotion(&self, entry: &Entry, stage: &Entry, landed: &Entry) -> Result<Explained> {
        let promote: &Promote = landed
            .manifest
            .as_promote()
            .expect("the caller passes a promotion");
        let then = self.state.at_seq(landed.seq);
        let gates = StageGates::new(Context {
            state: &then,
            policy: &landed.policy,
            stage,
            at: landed.signed_at(),
            now: None,
            candidates: Candidates::Cited(&promote.approval_digests),
        });
        // A log stage may be based on another ref, so a promotion names its own parent.
        let base = if entry.kind() == Kind::Promote {
            promote.parents.first()
        } else {
            Some(&stage.as_stage().base_commit)
        };
        let base = base.map(String::as_str);
        let mut out = Explained {
            evaluation: "historical_promotion",
            policy: landed.policy_digest.clone(),
            status: "promoted",
            gates: gates.gates_json(),
            implicit_gate: gates.implicit.as_ref().map(|gate| gate.to_json()),
            ..Explained::default()
        };
        out.basis
            .maybe("baseCommit", base)
            .set("head", landed.digest())
            .set("stagePolicy", stage.policy_digest.as_str());
        let lineage = (!stage.lineage.is_empty()).then(|| stage.lineage.clone());
        let mut promotion = Object::default();
        promotion
            .set("promoteDigest", landed.digest())
            .set("seq", landed.seq)
            .set("signedAt", landed.signed_at())
            .set("resultingRef", promote.reference.as_str())
            .set("refMode", promote.mode().name())
            .set("sourceStages", promote.source_stages.clone())
            .set("stageAuthorKeyIds", stage.manifest.author_key_ids())
            .maybe("stageDelegation", self.state.attribution(stage, true))
            .maybe("lineage", lineage)
            .set("executorKeyIds", landed.manifest.author_key_ids())
            .set("governingPolicy", landed.policy_digest.as_str())
            .set("approvalDigests", promote.approval_digests.clone())
            .maybe("message", promote.message.as_deref());
        out.extra.set("promotion", promotion.0);
        self.content(entry, base, &mut out)?;
        Ok(out)
    }

    fn commit(&self, entry: &Entry) -> Result<Explained> {
        let parent = entry.manifest.parents().first().map(String::as_str);
        let mut out = Explained {
            evaluation: "historical_commit",
            policy: entry.policy_digest.clone(),
            status: "committed",
            ..Explained::default()
        };
        out.basis
            .maybe("baseCommit", parent)
            .set("head", entry.digest());
        self.content(entry, parent, &mut out)?;
        Ok(out)
    }

    /// The common shape of artifacts that are explained by their own members.
    fn artifact(entry: &Entry, status: &'static str, details: Object) -> Explained {
        let mut extra = Object::default();
        extra.set("details", details.0);
        Explained {
            evaluation: "artifact",
            policy: entry.policy_digest.clone(),
            status,
            extra,
            ..Explained::default()
        }
    }

    fn policy(&self, entry: &Entry, policy: &Policy) -> Result<Explained> {
        let state = self.state;
        let active = entry.digest() == state.active_policy_digest();
        let revoked = policy
            .keys
            .values()
            .filter(|k| state.is_key_revoked(&k.key));
        let names = |list: &[crate::crypto::Profile]| -> Vec<String> {
            list.iter().map(ToString::to_string).collect()
        };
        let by_kind = policy.allowed_key_types_by_kind.as_ref().map(|map| {
            let members = map
                .iter()
                .map(|(kind, list)| (kind.clone(), json!(names(list))));
            Value::Object(members.collect())
        });
        let replacement = state
            .entries()
            .iter()
            .find(|other| other.kind() == Kind::Policy && other.policy_digest == entry.digest());
        let forked_from = match &entry.manifest.body {
            Body::Inception { forked_from, .. } => forked_from.as_ref(),
            _ => None,
        };
        let mut details = Object::default();
        details
            .set("keyIds", policy.keys.keys().cloned().collect::<Vec<_>>())
            .set(
                "revokedKeyIds",
                revoked.map(|k| k.id.clone()).collect::<Vec<_>>(),
            )
            .set("allowedKeyTypes", names(&policy.allowed_key_types))
            .maybe("allowedKeyTypesByKind", by_kind)
            .set(
                "allowedOrigins",
                state.relying_party().under(policy).allowed_origins,
            )
            .maybe("policySource", policy.policy_source.clone())
            .maybe("forkedFrom", forked_from.cloned())
            .maybe("replacedBy", replacement.map(|other| other.digest()));
        let status = if active { "active" } else { "historical" };
        let mut out = Self::artifact(entry, status, details);
        if entry.kind() == Kind::Inception {
            self.content(entry, None, &mut out)?;
        }
        Ok(out)
    }

    fn record(&self, entry: &Entry) -> Explained {
        let record = entry
            .manifest
            .as_record()
            .expect("the caller passes a record");
        let lane = record.series.as_ref().and_then(|series| {
            let lane = self.state.lane(&record.topic, series)?;
            let mut position = 1;
            let mut at = record;
            while let Some(prev) = &at.prev_record_digest {
                at = self.state.logged(prev).manifest.as_record()?;
                position += 1;
            }
            Some(json!({"head": lane.head, "length": lane.length, "position": position}))
        });
        let mut details = Object::default();
        details
            .maybe("schema", record.schema.as_deref())
            .set("targetDigests", record.target_digests.clone())
            .set("pinned", entry.pins.clone())
            .set("attachments", record.attachments.clone())
            .maybe("externalTargets", record.external_targets.clone())
            .maybe("ephemeral", record.is_ephemeral.then_some(true))
            .maybe("lane", lane);
        Self::artifact(entry, "recorded", details)
    }

    fn delegation(&self, entry: &Entry, delegation: &Delegation) -> Explained {
        let state = self.state;
        let inactive = self.inactive_reason(entry, delegation);
        let status = if state.is_delegation_revoked(entry) {
            "revoked"
        } else if self.as_of >= delegation.expires_at {
            "expired"
        } else if inactive.is_some() {
            "inactive"
        } else {
            "active"
        };
        // Whatever `is_delegation_revoked` reads, so the first revocation to touch any of it is the
        // one that revoked the delegation.
        let issuer = &state.issuer_at_issue(entry).key.materials;
        let delegate = &delegation.delegate_key.materials;
        let revoked_by = state
            .entries()
            .iter()
            .find(|other| match &other.manifest.body {
                Body::Revocation {
                    key_ids,
                    delegations,
                } => {
                    delegations.iter().any(|digest| digest == entry.digest())
                        || key_ids.iter().any(|id| {
                            let materials = &other.policy.keys[id].key.materials;
                            materials
                                .iter()
                                .any(|m| issuer.contains(m) || delegate.contains(m))
                        })
                }
                _ => false,
            });
        let kinds: Vec<&str> = delegation.allowed_kinds.iter().map(|k| k.name()).collect();
        let mut details = Object::default();
        details
            .set("issuerKeyId", delegation.issuer_key_id.as_str())
            .set("delegateKeyId", delegation.delegate_key_id.as_str())
            .set(
                "delegateProfile",
                delegation.delegate_key.profile.to_string(),
            )
            .set("allowedKinds", kinds)
            .set("notBefore", delegation.not_before)
            .set("expiresAt", delegation.expires_at)
            .maybe("claims", delegation.claims.clone())
            .maybe("revokedBy", revoked_by.map(|other| other.digest()))
            .maybe("inactiveReason", inactive.filter(|_| status == "inactive"));
        let mut out = Self::artifact(entry, status, details);
        state.active_policy_digest().clone_into(&mut out.policy);
        out
    }

    /// Why the delegation cannot be used under the active policy now (§19.3).
    fn inactive_reason(&self, entry: &Entry, delegation: &Delegation) -> Option<&'static str> {
        let policy = self.state.active_policy();
        let Some(issuer) = policy.keys.get(&delegation.issuer_key_id) else {
            return Some("issuer_missing");
        };
        let at_issue = self.state.issuer_at_issue(entry);
        let delegate = delegation.delegate_key.profile;
        if issuer.key.fingerprint != at_issue.key.fingerprint {
            Some("issuer_rotated")
        } else if !issuer.holds_any(policy.operational_roles(Kind::Delegation)) {
            Some("delegation_role_removed")
        } else if !policy.allows(issuer.key.profile, Kind::Delegation.name())
            || !delegation
                .allowed_kinds
                .iter()
                .any(|kind| policy.allows(delegate, kind.name()))
        {
            Some("key_type_not_allowed")
        } else if !issuer.in_window(self.as_of) {
            Some("issuer_outside_window")
        } else if self.as_of < delegation.not_before {
            Some("not_yet_valid")
        } else {
            None
        }
    }

    fn revocation(&self, entry: &Entry, key_ids: &[String], delegations: &[String]) -> Explained {
        let before = self.state.at_seq(entry.seq - 1);
        let after = self.state.at_seq(entry.seq);
        let mut cascaded: Vec<&str> = before
            .entries()
            .iter()
            .filter(|other| {
                other.kind() == Kind::Delegation
                    && !before.is_delegation_revoked(other)
                    && after.is_delegation_revoked(other)
                    && !delegations.iter().any(|digest| digest == other.digest())
            })
            .map(|other| other.digest())
            .collect();
        cascaded.sort_unstable();
        let mut details = Object::default();
        details
            .set("keyIds", key_ids.to_vec())
            .set("delegations", delegations.to_vec())
            .set("cascadedDelegations", cascaded);
        Self::artifact(entry, "recorded", details)
    }

    fn decision(&self, entry: &Entry) -> Explained {
        let Body::Approval {
            target_digest,
            approved,
            scope,
            comment,
        } = &entry.manifest.body
        else {
            unreachable!("the caller passes an approval");
        };
        let verdict = if *approved { "approved" } else { "rejected" };
        let target = self.state.logged(target_digest);
        let signer = entry
            .signer_key(0)
            .expect("an approval is signed by a policy key");
        let mut decision = Object::default();
        decision
            .set("verdict", verdict)
            .maybe("scope", scope.as_deref())
            .set("targetDigest", target_digest.as_str())
            .set("targetKind", target.kind().name())
            .maybe("targetStatus", self.stage_status(target))
            .maybe("comment", comment.as_deref())
            .set("approverKeyId", signer.id.as_str())
            .set("profile", signer.key.profile.to_string())
            .set("deviceBound", entry.is_device_bound());
        let mut extra = Object::default();
        extra.set("decision", decision.0);
        Explained {
            evaluation: "decision",
            policy: entry.policy_digest.clone(),
            status: verdict,
            extra,
            ..Explained::default()
        }
    }

    /// The status `explain` gives a stage, without reading any of its blobs.
    fn stage_status(&self, entry: &Entry) -> Option<&'static str> {
        if entry.kind() != Kind::Stage {
            return None;
        }
        if self.state.promoted_by(entry.digest()).is_some() {
            return Some("promoted");
        }
        let unread = Self {
            blobs: None,
            ..*self
        };
        unread.open_stage(entry).ok().map(|stage| stage.status)
    }
}
