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

interface MutableProjection {
  bedstoneId: string;
  rpId: string;
  refs: Record<string, string>;
  trees: Record<string, FileTree>;
  activePolicy: Policy;
  policyByRef: Record<string, Policy>;
  policyAtArtifact: Record<string, Policy>;
  treeAtArtifact: Record<string, FileTree>;
  stages: Record<string, StageProjection>;
  tickets: Record<string, TicketProjection>;
  notes: NoteProjection[];
  alerts: Record<string, AlertProjection>;
  approvals: ApprovalProjection[];
}

function freezeProjection(state: MutableProjection): RepoProjection {
  return {
    bedstoneId: state.bedstoneId,
    rpId: state.rpId,
    refs: { ...state.refs },
    trees: { ...state.trees },
    activePolicy: state.activePolicy,
    policyByRef: { ...state.policyByRef },
    policyAtArtifact: { ...state.policyAtArtifact },
    stages: { ...state.stages },
    tickets: { ...state.tickets },
    notes: [...state.notes],
    alerts: { ...state.alerts },
    approvals: [...state.approvals],
  };
}

function applyEntryMutable(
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
      const parentTree = state.treeAtArtifact[parentDigest] ?? state.trees[artifact.ref] ?? {};
      state.refs[artifact.ref] = digest;
      state.trees[artifact.ref] = parentTree;
      state.treeAtArtifact[digest] = parentTree;
      state.policyAtArtifact[digest] = artifact.policy;
      state.policyByRef[artifact.ref] = artifact.policy;
      if (artifact.ref === "main" || artifact.ref === "policy") {
        state.activePolicy = artifact.policy;
      }
      return ok(undefined);
    }

    case "commit": {
      const parentDigest = artifact.parents[0]!;
      const parentPolicy = state.policyAtArtifact[parentDigest];
      if (!parentPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for commit parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      state.refs[artifact.ref] = digest;
      state.trees[artifact.ref] = artifact.tree;
      state.treeAtArtifact[digest] = artifact.tree;
      state.policyAtArtifact[digest] = parentPolicy;
      state.policyByRef[artifact.ref] = parentPolicy;
      return ok(undefined);
    }

    case "stage": {
      const parentDigest = artifact.parents[0]!;
      const parentPolicy = state.policyAtArtifact[parentDigest];
      if (!parentPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for stage parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      state.policyAtArtifact[digest] = parentPolicy;
      state.treeAtArtifact[digest] = artifact.tree;
      state.stages[digest] = {
        digest,
        stageId: artifact.stage_id,
        baseCommit: artifact.base_commit,
        tree: artifact.tree,
        treeDigest: artifact.tree_digest,
        summary: artifact.summary,
        authorIds: [...verifiedSigners],
        createdAt: artifact.created_at,
        ...(artifact.ttl_ms !== undefined ? { ttlMs: artifact.ttl_ms } : {}),
        ...(artifact.target_ref !== undefined ? { targetRef: artifact.target_ref } : {}),
        status: "open",
      };
      return ok(undefined);
    }

    case "promote": {
      const parentDigest = artifact.parents[0]!;
      const parentPolicy = state.policyAtArtifact[parentDigest];
      if (!parentPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for promote parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      const promotedStage = state.stages[artifact.stage_digest];
      if (!promotedStage) {
        return err({
          code: "CorruptProjection",
          message: `Promoted stage "${artifact.stage_digest}" missing during reduction`,
          field: "stages",
        });
      }
      const resultingTree = artifact.tree ?? promotedStage.tree;
      state.refs[artifact.ref] = digest;
      state.trees[artifact.ref] = resultingTree;
      state.treeAtArtifact[digest] = resultingTree;
      state.policyAtArtifact[digest] = parentPolicy;
      state.policyByRef[artifact.ref] = parentPolicy;

      state.stages[artifact.stage_digest] = {
        ...promotedStage,
        status: "promoted",
        promotedByDigest: digest,
      };
      for (const [sDigest, s] of Object.entries(state.stages)) {
        if (
          sDigest !== artifact.stage_digest &&
          s.status === "open" &&
          s.baseCommit === parentDigest &&
          (s.targetRef === undefined || s.targetRef === artifact.ref)
        ) {
          state.stages[sDigest] = {
            ...s,
            status: "superseded",
          };
        }
      }
      return ok(undefined);
    }

    case "ticket_delta": {
      const parentDigest = artifact.parents[0]!;
      const parentPolicy = state.policyAtArtifact[parentDigest];
      if (!parentPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for ticket_delta parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      state.policyAtArtifact[digest] = parentPolicy;
      const existing = state.tickets[artifact.ticket_id];
      const mergedFields: Record<string, TicketFieldValue> = existing
        ? { ...existing.fields }
        : {};
      if (artifact.fields) {
        for (const [k, v] of Object.entries(artifact.fields)) {
          mergedFields[k] = v;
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
          createdAt: artifact.created_at,
        });
      }
      state.tickets[artifact.ticket_id] = {
        ticketId: artifact.ticket_id,
        title: artifact.title ?? existing?.title ?? artifact.ticket_id,
        status: artifact.status ?? existing?.status ?? "open",
        fields: mergedFields,
        linkedDigests: Array.from(linkedSet),
        comments,
        deltas: [...(existing?.deltas ?? []), digest],
        createdAt: existing?.createdAt ?? artifact.created_at,
        updatedAt: artifact.created_at,
      };
      return ok(undefined);
    }

    case "note": {
      const parentDigest = artifact.parents[0]!;
      const parentPolicy = state.policyAtArtifact[parentDigest];
      if (!parentPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for note parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      state.policyAtArtifact[digest] = parentPolicy;
      state.notes.push({
        digest,
        ...(artifact.title !== undefined ? { title: artifact.title } : {}),
        body: artifact.body,
        targetDigests: [...(artifact.target_digests ?? [])],
        tags: [...(artifact.tags ?? [])],
        authorIds: [...verifiedSigners],
        createdAt: artifact.created_at,
      });
      return ok(undefined);
    }

    case "alert": {
      const parentDigest = artifact.parents[0]!;
      const parentPolicy = state.policyAtArtifact[parentDigest];
      if (!parentPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for alert parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      state.policyAtArtifact[digest] = parentPolicy;
      state.alerts[digest] = {
        digest,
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
        createdAt: artifact.created_at,
      };
      if (artifact.resolves_alert !== undefined) {
        const targetAlert = state.alerts[artifact.resolves_alert];
        if (targetAlert) {
          state.alerts[artifact.resolves_alert] = {
            ...targetAlert,
            resolved: true,
            resolvedByDigest: digest,
          };
        }
      }
      return ok(undefined);
    }

    case "approval": {
      const parentDigest = artifact.parents[0]!;
      const parentPolicy = state.policyAtArtifact[parentDigest];
      if (!parentPolicy) {
        return err({
          code: "CorruptProjection",
          message: `Missing parent policy for approval parent "${parentDigest}"`,
          field: "policyAtArtifact",
        });
      }
      state.policyAtArtifact[digest] = parentPolicy;
      state.approvals.push({
        digest,
        targetDigest: artifact.target_digest,
        decision: artifact.decision,
        ...(artifact.scope !== undefined ? { scope: artifact.scope } : {}),
        ...(artifact.comment !== undefined ? { comment: artifact.comment } : {}),
        approverIds: [...verifiedSigners],
        createdAt: artifact.created_at,
      });
      return ok(undefined);
    }
  }
}

/**
 * Pure deterministic reducer that replays verified artifacts starting from inception
 * to produce exact ref heads, file trees, active policy, stages, tickets, notes, alerts, and approvals.
 */
export function reduceProjections(
  entries: readonly VerifiedArtifactEntry[],
): Result<RepoProjection, BedstoneError> {
  if (entries.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Cannot reduce projections from an empty artifact log",
    });
  }
  const first = entries[0]!;
  if (first.artifact.kind !== "inception") {
    return err({
      code: "InvalidManifest",
      message: "First artifact in repository must be an inception artifact",
    });
  }
  const initialTree = first.artifact.initial_tree ?? {};
  const state: MutableProjection = {
    bedstoneId: formatBedstoneId(first.digest),
    rpId: first.artifact.rp_id,
    refs: { main: first.digest },
    trees: { main: initialTree },
    activePolicy: first.artifact.policy,
    policyByRef: { main: first.artifact.policy },
    policyAtArtifact: { [first.digest]: first.artifact.policy },
    treeAtArtifact: { [first.digest]: initialTree },
    stages: {},
    tickets: {},
    notes: [],
    alerts: {},
    approvals: [],
  };

  for (let i = 1; i < entries.length; i++) {
    const res = applyEntryMutable(state, entries[i]!);
    if (!res.ok) {
      return res;
    }
  }

  return ok(freezeProjection(state));
}

const PROJECTION_FIELDS: readonly (keyof RepoProjection)[] = [
  "bedstoneId",
  "rpId",
  "refs",
  "trees",
  "activePolicy",
  "policyByRef",
  "policyAtArtifact",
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
