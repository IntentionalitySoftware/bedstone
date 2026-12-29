import { canonicalizeJcs } from "./jcs.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import {
  formatBedstoneId,
  type AlertProjection,
  type ApprovalProjection,
  type FileTree,
  type NoteProjection,
  type Policy,
  type RepoProjection,
  type StageProjection,
  type TicketComment,
  type TicketFieldValue,
  type TicketProjection,
  type VerifiedArtifactEntry,
} from "./types.js";

export interface MutableProjection {
  bedstoneId: string;
  rpId: string;
  allowedOrigins: readonly string[];
  refs: Record<string, string>;
  trees: Record<string, FileTree>;
  activePolicy: Policy;
  activePolicyDigest: string;
  policyByRef: Record<string, Policy>;
  policyDigestByRef: Record<string, string>;
  policyAtArtifact: Record<string, Policy>;
  policyDigestAtArtifact: Record<string, string>;
  treeAtArtifact: Record<string, FileTree>;
  stages: Record<string, StageProjection>;
  tickets: Record<string, TicketProjection>;
  notes: NoteProjection[];
  alerts: Record<string, AlertProjection>;
  approvals: ApprovalProjection[];
}

const DEFAULT_PROTECTED_REFS = new Set(["main", "policy"]);

function isProtectedRef(ref: string, policy: Policy): boolean {
  if (policy.protectedRefs !== undefined) {
    return policy.protectedRefs.includes(ref);
  }
  return DEFAULT_PROTECTED_REFS.has(ref);
}

function getOwn<T>(
  record: Readonly<Record<string, T>> | undefined,
  key: string,
): T | undefined {
  return record !== undefined && Object.hasOwn(record, key)
    ? record[key]
    : undefined;
}

function setOwn<T>(record: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(record, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

export function freezeMutableProjection(state: MutableProjection): RepoProjection {
  return {
    bedstoneId: state.bedstoneId,
    rpId: state.rpId,
    allowedOrigins: [...state.allowedOrigins],
    refs: { ...state.refs },
    trees: { ...state.trees },
    activePolicy: state.activePolicy,
    activePolicyDigest: state.activePolicyDigest,
    policyByRef: { ...state.policyByRef },
    policyDigestByRef: { ...state.policyDigestByRef },
    policyAtArtifact: { ...state.policyAtArtifact },
    policyDigestAtArtifact: { ...state.policyDigestAtArtifact },
    stages: { ...state.stages },
    tickets: { ...state.tickets },
    notes: [...state.notes],
    alerts: { ...state.alerts },
    approvals: [...state.approvals],
  };
}

export function createMutableProjection(
  first: VerifiedArtifactEntry,
): Result<MutableProjection, BedstoneError> {
  if (first.artifact.kind !== "inception") {
    return err({
      code: "InvalidManifest",
      message: "First artifact in repository must be an inception artifact",
    });
  }
  const initialTree = first.artifact.initial_tree ?? {};
  const refs: Record<string, string> = {};
  setOwn(refs, "main", first.digest);
  const trees: Record<string, FileTree> = {};
  setOwn(trees, "main", initialTree);
  const policyByRef: Record<string, Policy> = {};
  setOwn(policyByRef, "main", first.artifact.policy);
  const policyDigestByRef: Record<string, string> = {};
  setOwn(policyDigestByRef, "main", first.digest);
  const policyAtArtifact: Record<string, Policy> = {};
  setOwn(policyAtArtifact, first.digest, first.artifact.policy);
  const policyDigestAtArtifact: Record<string, string> = {};
  setOwn(policyDigestAtArtifact, first.digest, first.digest);
  const treeAtArtifact: Record<string, FileTree> = {};
  setOwn(treeAtArtifact, first.digest, initialTree);

  return ok({
    bedstoneId: formatBedstoneId(first.digest),
    rpId: first.artifact.rp_id,
    allowedOrigins: [...first.artifact.allowed_origins],
    refs,
    trees,
    activePolicy: first.artifact.policy,
    activePolicyDigest: first.digest,
    policyByRef,
    policyDigestByRef,
    policyAtArtifact,
    policyDigestAtArtifact,
    treeAtArtifact,
    stages: {},
    tickets: {},
    notes: [],
    alerts: {},
    approvals: [],
  });
}

export function applyEntryToMutableProjection(
  state: MutableProjection,
  entry: VerifiedArtifactEntry,
): Result<void, BedstoneError> {
  const { artifact, digest, verifiedSigners } = entry;

  switch (artifact.kind) {
    case "inception":
      return err({
        code: "CorruptProjection",
        message: "Duplicate inception artifact encountered during reduction",
        field: "inception",
      });

    case "policy": {
      const parentDigest = artifact.parents[0]!;
      const parentTree =
        getOwn(state.treeAtArtifact, parentDigest) ??
        getOwn(state.trees, artifact.ref) ??
        {};
      setOwn(state.refs, artifact.ref, digest);
      setOwn(state.trees, artifact.ref, parentTree);
      setOwn(state.treeAtArtifact, digest, parentTree);
      setOwn(state.policyAtArtifact, digest, artifact.policy);
      setOwn(state.policyDigestAtArtifact, digest, digest);
      setOwn(state.policyByRef, artifact.ref, artifact.policy);
      setOwn(state.policyDigestByRef, artifact.ref, digest);
      if (artifact.ref === "main" || artifact.ref === "policy") {
        state.activePolicy = artifact.policy;
        state.activePolicyDigest = digest;
      }
      return ok(undefined);
    }

    case "commit": {
      const parentDigest = artifact.parents[0]!;
      const protectedRef = isProtectedRef(artifact.ref, state.activePolicy);
      const governingPolicy = protectedRef
        ? state.activePolicy
        : getOwn(state.policyAtArtifact, parentDigest);
      const governingPolicyDigest = protectedRef
        ? state.activePolicyDigest
        : getOwn(state.policyDigestAtArtifact, parentDigest);
      if (!governingPolicy || !governingPolicyDigest) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for commit parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      setOwn(state.refs, artifact.ref, digest);
      setOwn(state.trees, artifact.ref, artifact.tree);
      setOwn(state.treeAtArtifact, digest, artifact.tree);
      setOwn(state.policyAtArtifact, digest, governingPolicy);
      setOwn(state.policyDigestAtArtifact, digest, governingPolicyDigest);
      setOwn(state.policyByRef, artifact.ref, governingPolicy);
      setOwn(state.policyDigestByRef, artifact.ref, governingPolicyDigest);
      return ok(undefined);
    }

    case "stage": {
      const pinnedPolicy = getOwn(state.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for stage policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      setOwn(state.policyAtArtifact, digest, pinnedPolicy);
      setOwn(state.policyDigestAtArtifact, digest, artifact.policy_ref);
      setOwn(state.treeAtArtifact, digest, artifact.tree);
      setOwn(state.stages, digest, {
        digest,
        stageId: artifact.stage_id,
        baseCommit: artifact.base_commit,
        policyRef: artifact.policy_ref,
        tree: artifact.tree,
        treeDigest: artifact.tree_digest,
        summary: artifact.summary,
        authorIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
        ...(artifact.ttl_ms !== undefined ? { ttlMs: artifact.ttl_ms } : {}),
        ...(artifact.target_ref !== undefined ? { targetRef: artifact.target_ref } : {}),
        status: "open",
      });
      return ok(undefined);
    }

    case "promote": {
      const parentDigest = artifact.parents[0]!;
      const protectedRef = isProtectedRef(artifact.ref, state.activePolicy);
      const governingPolicy = protectedRef
        ? state.activePolicy
        : getOwn(state.policyAtArtifact, parentDigest);
      const governingPolicyDigest = protectedRef
        ? state.activePolicyDigest
        : getOwn(state.policyDigestAtArtifact, parentDigest);
      if (!governingPolicy || !governingPolicyDigest) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for promote parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      const promotedStage = getOwn(state.stages, artifact.stage_digest);
      if (!promotedStage) {
        return err({
          code: "CorruptProjection",
          message: `Promoted stage "${artifact.stage_digest}" missing during reduction`,
          field: "stages",
        });
      }
      const resultingTree = artifact.tree ?? promotedStage.tree;
      setOwn(state.refs, artifact.ref, digest);
      setOwn(state.trees, artifact.ref, resultingTree);
      setOwn(state.treeAtArtifact, digest, resultingTree);
      setOwn(state.policyAtArtifact, digest, governingPolicy);
      setOwn(state.policyDigestAtArtifact, digest, governingPolicyDigest);
      setOwn(state.policyByRef, artifact.ref, governingPolicy);
      setOwn(state.policyDigestByRef, artifact.ref, governingPolicyDigest);

      setOwn(state.stages, artifact.stage_digest, {
        ...promotedStage,
        status: "promoted",
        promotedByDigest: digest,
      });
      for (const [sDigest, s] of Object.entries(state.stages)) {
        if (
          sDigest !== artifact.stage_digest &&
          s.status === "open" &&
          s.baseCommit === parentDigest &&
          (s.targetRef === undefined || s.targetRef === artifact.ref)
        ) {
          setOwn(state.stages, sDigest, {
            ...s,
            status: "superseded",
          });
        }
      }
      return ok(undefined);
    }

    case "ticket_delta": {
      const pinnedPolicy = getOwn(state.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for ticket_delta policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      setOwn(state.policyAtArtifact, digest, pinnedPolicy);
      setOwn(state.policyDigestAtArtifact, digest, artifact.policy_ref);
      const existing = getOwn(state.tickets, artifact.ticket_id);
      const mergedFields: Record<string, TicketFieldValue> = existing
        ? { ...existing.fields }
        : {};
      if (artifact.fields) {
        for (const [k, v] of Object.entries(artifact.fields)) {
          setOwn(mergedFields, k, v);
        }
      }
      const linkedSet = new Set<string>(existing ? existing.linkedDigests : []);
      if (artifact.linked_digests) {
        for (const d of artifact.linked_digests) {
          linkedSet.add(d);
        }
      }
      const comments: TicketComment[] = existing ? [...existing.comments] : [];
      if (artifact.comment !== undefined) {
        comments.push({
          digest,
          authorIds: [...verifiedSigners],
          body: artifact.comment,
          signedAt: artifact.signed_at,
        });
      }
      setOwn(state.tickets, artifact.ticket_id, {
        ticketId: artifact.ticket_id,
        title: artifact.title ?? existing?.title ?? artifact.ticket_id,
        status: artifact.status ?? existing?.status ?? "open",
        fields: mergedFields,
        linkedDigests: Array.from(linkedSet),
        comments,
        deltas: [...(existing?.deltas ?? []), digest],
        createdAt: existing?.createdAt ?? artifact.signed_at,
        updatedAt: artifact.signed_at,
      });
      return ok(undefined);
    }

    case "note": {
      const pinnedPolicy = getOwn(state.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for note policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      setOwn(state.policyAtArtifact, digest, pinnedPolicy);
      setOwn(state.policyDigestAtArtifact, digest, artifact.policy_ref);
      state.notes.push({
        digest,
        policyRef: artifact.policy_ref,
        ...(artifact.title !== undefined ? { title: artifact.title } : {}),
        body: artifact.body,
        targetDigests: [...(artifact.target_digests ?? [])],
        tags: [...(artifact.tags ?? [])],
        authorIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
      });
      return ok(undefined);
    }

    case "alert": {
      const pinnedPolicy = getOwn(state.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for alert policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      setOwn(state.policyAtArtifact, digest, pinnedPolicy);
      setOwn(state.policyDigestAtArtifact, digest, artifact.policy_ref);
      setOwn(state.alerts, digest, {
        digest,
        policyRef: artifact.policy_ref,
        severity: artifact.severity,
        code: artifact.code,
        message: artifact.message,
        targetDigests: [...artifact.target_digests],
        ...(artifact.evidence_ref !== undefined
          ? { evidenceRef: artifact.evidence_ref }
          : {}),
        ...(artifact.resolves_alert !== undefined
          ? { resolvesAlert: artifact.resolves_alert }
          : {}),
        resolved: false,
        authorIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
      });
      if (artifact.resolves_alert !== undefined) {
        const targetAlert = getOwn(state.alerts, artifact.resolves_alert);
        if (targetAlert) {
          setOwn(state.alerts, artifact.resolves_alert, {
            ...targetAlert,
            resolved: true,
            resolvedByDigest: digest,
          });
        }
      }
      return ok(undefined);
    }

    case "approval": {
      const pinnedPolicy = getOwn(state.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for approval policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      setOwn(state.policyAtArtifact, digest, pinnedPolicy);
      setOwn(state.policyDigestAtArtifact, digest, artifact.policy_ref);
      state.approvals.push({
        digest,
        policyRef: artifact.policy_ref,
        targetDigest: artifact.target_digest,
        decision: artifact.decision,
        ...(artifact.scope !== undefined ? { scope: artifact.scope } : {}),
        ...(artifact.comment !== undefined ? { comment: artifact.comment } : {}),
        approverIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
      });
      return ok(undefined);
    }
  }
}

/**
 * Pure deterministic reducer that replays verified artifacts starting from inception
 * to produce exact ref heads, file trees, active policy, stages, tickets, notes, alerts, and approvals.
 */
/**
 * Pure incremental single-entry projection transition producing an immutable RepoProjection
 * in O(1) shallow copies instead of replaying from seq=1.
 */
export function applyVerifiedEntryToProjection(
  prev: RepoProjection,
  entry: VerifiedArtifactEntry,
  resolvedParentTree?: FileTree,
): Result<RepoProjection, BedstoneError> {
  const { artifact, digest, verifiedSigners } = entry;

  switch (artifact.kind) {
    case "inception":
      return err({
        code: "CorruptProjection",
        message: "Duplicate inception artifact encountered during reduction",
        field: "inception",
      });

    case "policy": {
      const parentTree =
        resolvedParentTree ?? getOwn(prev.trees, artifact.ref) ?? {};
      const refs = { ...prev.refs };
      setOwn(refs, artifact.ref, digest);
      const trees = { ...prev.trees };
      setOwn(trees, artifact.ref, parentTree);
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, artifact.policy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, digest);
      const policyByRef = { ...prev.policyByRef };
      setOwn(policyByRef, artifact.ref, artifact.policy);
      const policyDigestByRef = { ...prev.policyDigestByRef };
      setOwn(policyDigestByRef, artifact.ref, digest);
      const updateActive = artifact.ref === "main" || artifact.ref === "policy";
      return ok({
        ...prev,
        refs,
        trees,
        activePolicy: updateActive ? artifact.policy : prev.activePolicy,
        activePolicyDigest: updateActive ? digest : prev.activePolicyDigest,
        policyByRef,
        policyDigestByRef,
        policyAtArtifact,
        policyDigestAtArtifact,
      });
    }

    case "commit": {
      const parentDigest = artifact.parents[0]!;
      const protectedRef = isProtectedRef(artifact.ref, prev.activePolicy);
      const governingPolicy = protectedRef
        ? prev.activePolicy
        : getOwn(prev.policyAtArtifact, parentDigest);
      const governingPolicyDigest = protectedRef
        ? prev.activePolicyDigest
        : getOwn(prev.policyDigestAtArtifact, parentDigest);
      if (!governingPolicy || !governingPolicyDigest) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for commit parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      const refs = { ...prev.refs };
      setOwn(refs, artifact.ref, digest);
      const trees = { ...prev.trees };
      setOwn(trees, artifact.ref, artifact.tree);
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, governingPolicy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, governingPolicyDigest);
      const policyByRef = { ...prev.policyByRef };
      setOwn(policyByRef, artifact.ref, governingPolicy);
      const policyDigestByRef = { ...prev.policyDigestByRef };
      setOwn(policyDigestByRef, artifact.ref, governingPolicyDigest);
      return ok({
        ...prev,
        refs,
        trees,
        policyByRef,
        policyDigestByRef,
        policyAtArtifact,
        policyDigestAtArtifact,
      });
    }

    case "stage": {
      const pinnedPolicy = getOwn(prev.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for stage policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, pinnedPolicy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, artifact.policy_ref);
      const stages = { ...prev.stages };
      setOwn(stages, digest, {
        digest,
        stageId: artifact.stage_id,
        baseCommit: artifact.base_commit,
        policyRef: artifact.policy_ref,
        tree: artifact.tree,
        treeDigest: artifact.tree_digest,
        summary: artifact.summary,
        authorIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
        ...(artifact.ttl_ms !== undefined ? { ttlMs: artifact.ttl_ms } : {}),
        ...(artifact.target_ref !== undefined ? { targetRef: artifact.target_ref } : {}),
        status: "open",
      });
      return ok({
        ...prev,
        policyAtArtifact,
        policyDigestAtArtifact,
        stages,
      });
    }

    case "promote": {
      const parentDigest = artifact.parents[0]!;
      const protectedRef = isProtectedRef(artifact.ref, prev.activePolicy);
      const governingPolicy = protectedRef
        ? prev.activePolicy
        : getOwn(prev.policyAtArtifact, parentDigest);
      const governingPolicyDigest = protectedRef
        ? prev.activePolicyDigest
        : getOwn(prev.policyDigestAtArtifact, parentDigest);
      if (!governingPolicy || !governingPolicyDigest) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for promote parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      const promotedStage = getOwn(prev.stages, artifact.stage_digest);
      if (!promotedStage) {
        return err({
          code: "CorruptProjection",
          message: `Promoted stage "${artifact.stage_digest}" missing during reduction`,
          field: "stages",
        });
      }
      const resultingTree = artifact.tree ?? promotedStage.tree;
      const refs = { ...prev.refs };
      setOwn(refs, artifact.ref, digest);
      const trees = { ...prev.trees };
      setOwn(trees, artifact.ref, resultingTree);
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, governingPolicy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, governingPolicyDigest);
      const policyByRef = { ...prev.policyByRef };
      setOwn(policyByRef, artifact.ref, governingPolicy);
      const policyDigestByRef = { ...prev.policyDigestByRef };
      setOwn(policyDigestByRef, artifact.ref, governingPolicyDigest);
      const stages = { ...prev.stages };
      setOwn(stages, artifact.stage_digest, {
        ...promotedStage,
        status: "promoted",
        promotedByDigest: digest,
      });
      for (const [sDigest, s] of Object.entries(stages)) {
        if (
          sDigest !== artifact.stage_digest &&
          s.status === "open" &&
          s.baseCommit === parentDigest &&
          (s.targetRef === undefined || s.targetRef === artifact.ref)
        ) {
          setOwn(stages, sDigest, {
            ...s,
            status: "superseded",
          });
        }
      }
      return ok({
        ...prev,
        refs,
        trees,
        policyByRef,
        policyDigestByRef,
        policyAtArtifact,
        policyDigestAtArtifact,
        stages,
      });
    }

    case "ticket_delta": {
      const pinnedPolicy = getOwn(prev.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for ticket_delta policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, pinnedPolicy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, artifact.policy_ref);
      const existing = getOwn(prev.tickets, artifact.ticket_id);
      const mergedFields: Record<string, TicketFieldValue> = existing
        ? { ...existing.fields }
        : {};
      if (artifact.fields) {
        for (const [k, v] of Object.entries(artifact.fields)) {
          setOwn(mergedFields, k, v);
        }
      }
      const linkedSet = new Set<string>(existing ? existing.linkedDigests : []);
      if (artifact.linked_digests) {
        for (const d of artifact.linked_digests) {
          linkedSet.add(d);
        }
      }
      const comments: TicketComment[] = existing ? [...existing.comments] : [];
      if (artifact.comment !== undefined) {
        comments.push({
          digest,
          authorIds: [...verifiedSigners],
          body: artifact.comment,
          signedAt: artifact.signed_at,
        });
      }
      const tickets = { ...prev.tickets };
      setOwn(tickets, artifact.ticket_id, {
        ticketId: artifact.ticket_id,
        title: artifact.title ?? existing?.title ?? artifact.ticket_id,
        status: artifact.status ?? existing?.status ?? "open",
        fields: mergedFields,
        linkedDigests: Array.from(linkedSet),
        comments,
        deltas: [...(existing?.deltas ?? []), digest],
        createdAt: existing?.createdAt ?? artifact.signed_at,
        updatedAt: artifact.signed_at,
      });
      return ok({
        ...prev,
        policyAtArtifact,
        policyDigestAtArtifact,
        tickets,
      });
    }

    case "note": {
      const pinnedPolicy = getOwn(prev.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for note policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, pinnedPolicy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, artifact.policy_ref);
      return ok({
        ...prev,
        policyAtArtifact,
        policyDigestAtArtifact,
        notes: [
          ...prev.notes,
          {
            digest,
            policyRef: artifact.policy_ref,
            ...(artifact.title !== undefined ? { title: artifact.title } : {}),
            body: artifact.body,
            targetDigests: [...(artifact.target_digests ?? [])],
            tags: [...(artifact.tags ?? [])],
            authorIds: [...verifiedSigners],
            signedAt: artifact.signed_at,
          },
        ],
      });
    }

    case "alert": {
      const pinnedPolicy = getOwn(prev.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for alert policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, pinnedPolicy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, artifact.policy_ref);
      const alerts = { ...prev.alerts };
      setOwn(alerts, digest, {
        digest,
        policyRef: artifact.policy_ref,
        severity: artifact.severity,
        code: artifact.code,
        message: artifact.message,
        targetDigests: [...artifact.target_digests],
        ...(artifact.evidence_ref !== undefined
          ? { evidenceRef: artifact.evidence_ref }
          : {}),
        ...(artifact.resolves_alert !== undefined
          ? { resolvesAlert: artifact.resolves_alert }
          : {}),
        resolved: false,
        authorIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
      });
      if (artifact.resolves_alert !== undefined) {
        const targetAlert = getOwn(alerts, artifact.resolves_alert);
        if (targetAlert) {
          setOwn(alerts, artifact.resolves_alert, {
            ...targetAlert,
            resolved: true,
            resolvedByDigest: digest,
          });
        }
      }
      return ok({
        ...prev,
        policyAtArtifact,
        policyDigestAtArtifact,
        alerts,
      });
    }

    case "approval": {
      const pinnedPolicy = getOwn(prev.policyAtArtifact, artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing pinned policy for approval policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      const policyAtArtifact = { ...prev.policyAtArtifact };
      setOwn(policyAtArtifact, digest, pinnedPolicy);
      const policyDigestAtArtifact = { ...prev.policyDigestAtArtifact };
      setOwn(policyDigestAtArtifact, digest, artifact.policy_ref);
      return ok({
        ...prev,
        policyAtArtifact,
        policyDigestAtArtifact,
        approvals: [
          ...prev.approvals,
          {
            digest,
            policyRef: artifact.policy_ref,
            targetDigest: artifact.target_digest,
            decision: artifact.decision,
            ...(artifact.scope !== undefined ? { scope: artifact.scope } : {}),
            ...(artifact.comment !== undefined ? { comment: artifact.comment } : {}),
            approverIds: [...verifiedSigners],
            signedAt: artifact.signed_at,
          },
        ],
      });
    }
  }
}

export function reduceProjections(
  entries: readonly VerifiedArtifactEntry[],
): Result<RepoProjection, BedstoneError> {
  if (entries.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Cannot reduce projections from an empty artifact log",
    });
  }
  const stateRes = createMutableProjection(entries[0]!);
  if (!stateRes.ok) {
    return stateRes;
  }
  const state = stateRes.value;

  for (let i = 1; i < entries.length; i++) {
    const res = applyEntryToMutableProjection(state, entries[i]!);
    if (!res.ok) {
      return res;
    }
  }

  return ok(freezeMutableProjection(state));
}

const PROJECTION_FIELDS: readonly (keyof RepoProjection)[] = [
  "bedstoneId",
  "rpId",
  "allowedOrigins",
  "refs",
  "trees",
  "activePolicy",
  "activePolicyDigest",
  "policyByRef",
  "policyDigestByRef",
  "policyAtArtifact",
  "policyDigestAtArtifact",
  "stages",
  "tickets",
  "notes",
  "alerts",
  "approvals",
];

/**
 * V7 Projection Integrity check: compares a deterministically replayed projection
 * against a claimed (e.g., SQLite-cached) projection using canonical JCS equality.
 */
export function verifyProjectionIntegrity(
  computed: RepoProjection,
  claimed: Partial<RepoProjection>,
): Result<void, BedstoneError> {
  for (const field of PROJECTION_FIELDS) {
    if (claimed[field] === undefined) {
      continue;
    }
    const expectedJcs = canonicalizeJcs(computed[field]);
    if (!expectedJcs.ok) {
      return err({
        code: "CorruptProjection",
        message: `Failed to canonicalize computed projection field "${field}"`,
        field,
      });
    }
    const actualJcs = canonicalizeJcs(claimed[field]);
    if (!actualJcs.ok) {
      return err({
        code: "CorruptProjection",
        message: `Failed to canonicalize claimed projection field "${field}"`,
        field,
      });
    }
    if (expectedJcs.value !== actualJcs.value) {
      return err({
        code: "CorruptProjection",
        message: `Projection divergence detected in "${field}"`,
        field,
        expected: expectedJcs.value,
        actual: actualJcs.value,
      });
    }
  }
  return ok(undefined);
}
