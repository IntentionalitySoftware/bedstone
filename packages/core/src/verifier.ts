import {
  computeDelegationCertDigest,
  extractWebAuthnAuthenticatorFlags,
  verifyEd25519,
  verifyWebAuthnAssertion,
} from "./crypto.js";
import { diffTrees } from "./diff.js";
import {
  canonicalizeJcs,
  compareUtf16CodeUnits,
  computeTreeDigest,
  digestManifest,
  sha256Hex,
} from "./jcs.js";
import { createDefaultPorts, type BedstonePorts } from "./ports.js";
import {
  applyEntryToMutableProjection,
  applyVerifiedEntryToProjection,
  createMutableProjection,
  freezeMutableProjection,
  verifyProjectionIntegrity,
  type MutableProjection,
} from "./reducer.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import {
  DELEGATABLE_ARTIFACT_KINDS,
  formatBedstoneId,
  type ApprovalArtifact,
  type ApprovalGate,
  type ArtifactKind,
  type DelegatableArtifactKind,
  type EcdsaP256PublicKeyJwk,
  type Ed25519PublicKeyJwk,
  type EmergencyRevocationRule,
  type FileTree,
  type Policy,
  type PolicyArtifact,
  type RepoProjection,
  type Role,
  type SignedArtifact,
  type SignerEntry,
  type StageGateApprovalDetail,
  type StageGateEvaluation,
  type StageGateStatus,
  type StageProjection,
  type UnmetGateDetail,
  type VerifiedArtifactEntry,
  type VerifiedDelegationAttribution,
  type VerifiedRepoState,
} from "./types.js";
import {
  canonicalPublicKeyFingerprint,
  getEligibleCheckpointSignerFingerprints,
  getEligibleGateSignerFingerprints,
  isPathPrefixWithin,
  isProtectedRef,
  matchesPathPrefix,
  parseStrictCanonicalJson,
  validateSignedArtifact,
} from "./validators.js";

export { isProtectedRef };

/** Default maximum allowed future skew for artifact.signed_at relative to live host clock (5 minutes). */
export const DEFAULT_MAX_FUTURE_SKEW_MS = 300_000;
const REF_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/;
const RESERVED_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const COMMITTED_PARENT_KINDS = new Set<ArtifactKind>([
  "inception",
  "policy",
  "commit",
  "promote",
]);
const DELEGATABLE_KIND_SET = new Set<string>(DELEGATABLE_ARTIFACT_KINDS);

/** Returns every configured ApprovalGate in policy that applies to ref. */
export function getApplicableApprovalGates(
  ref: string,
  policy: Policy,
): readonly ApprovalGate[] {
  if (!policy.approvalGates || policy.approvalGates.length === 0) {
    return [];
  }
  const isProtected = isProtectedRef(ref, policy);
  return policy.approvalGates.filter((gate) =>
    gate.refs !== undefined ? gate.refs.includes(ref) : isProtected,
  );
}

function getOwn<T>(
  record: Readonly<Record<string, T>> | undefined,
  key: string,
): T | undefined {
  return record !== undefined && Object.hasOwn(record, key)
    ? record[key]
    : undefined;
}

function matchesPathRulePrefix(filePath: string, prefix: string): boolean {
  if (prefix.endsWith("/")) {
    return filePath.startsWith(prefix);
  }
  return filePath === prefix || filePath.startsWith(prefix + "/");
}

function setOwn<T>(record: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(record, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

/**
 * Minimal indexed read-only context required by V0–V6 artifact verification.
 * Enables O(1) verification against SQLite-backed Durable Objects or mutable batch accumulators
 * without replaying the entire artifact log.
 */
export interface ArtifactVerificationContext {
  readonly bedstoneId: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly activePolicy?: Policy;
  readonly activePolicyDigest: string;
  readonly inceptionDigest: string;
  hasArtifact(digest: string): boolean;
  getArtifact(digest: string): VerifiedArtifactEntry | undefined;
  getRefHead(ref: string): string | undefined;
  getRefTree(ref: string): FileTree | undefined;
  getPolicyAtArtifact(digest: string): Policy | undefined;
  getPolicyDigestAtArtifact(digest: string): string | undefined;
  getStage(digest: string): StageProjection | undefined;
  getTreeAtArtifact?(digest: string): FileTree | undefined;
  getApprovalDigestsForTarget?(targetDigest: string): readonly string[];
  getTicketLastDelta?(ticketId: string): string | undefined;
}

function createContextFromVerifiedState(
  state: VerifiedRepoState,
): ArtifactVerificationContext {
  return {
    bedstoneId: state.bedstoneId,
    rpId: state.rpId,
    allowedOrigins: state.allowedOrigins,
    activePolicy: state.activePolicy,
    activePolicyDigest: state.activePolicyDigest,
    inceptionDigest: state.inceptionDigest,
    hasArtifact: (digest) => Object.hasOwn(state.artifactByDigest, digest),
    getArtifact: (digest) => getOwn(state.artifactByDigest, digest),
    getRefHead: (ref) => getOwn(state.refs, ref),
    getRefTree: (ref) => getOwn(state.trees, ref),
    getPolicyAtArtifact: (digest) => getOwn(state.policyAtArtifact, digest),
    getPolicyDigestAtArtifact: (digest) => getOwn(state.policyDigestAtArtifact, digest),
    getStage: (digest) => getOwn(state.stages, digest),
    getApprovalDigestsForTarget: (targetDigest) =>
      state.approvals
        .filter((a) => a.targetDigest === targetDigest)
        .map((a) => a.digest),
    getTicketLastDelta: (ticketId) => {
      const t = getOwn(state.tickets, ticketId);
      if (!t) return undefined;
      return t.lastDeltaDigest ?? t.deltas[t.deltas.length - 1];
    },
  };
}

function createContextFromMutableAccumulator(
  projection: MutableProjection,
  artifactByDigest: Readonly<Record<string, VerifiedArtifactEntry>>,
  inceptionDigest: string,
): ArtifactVerificationContext {
  return {
    get bedstoneId() {
      return projection.bedstoneId;
    },
    get rpId() {
      return projection.rpId;
    },
    get allowedOrigins() {
      return projection.allowedOrigins;
    },
    get activePolicy() {
      return projection.activePolicy;
    },
    get activePolicyDigest() {
      return projection.activePolicyDigest;
    },
    inceptionDigest,
    hasArtifact: (digest) => Object.hasOwn(artifactByDigest, digest),
    getArtifact: (digest) => getOwn(artifactByDigest, digest),
    getRefHead: (ref) => getOwn(projection.refs, ref),
    getRefTree: (ref) => getOwn(projection.trees, ref),
    getPolicyAtArtifact: (digest) => getOwn(projection.policyAtArtifact, digest),
    getPolicyDigestAtArtifact: (digest) =>
      getOwn(projection.policyDigestAtArtifact, digest),
    getStage: (digest) => getOwn(projection.stages, digest),
    getTreeAtArtifact: (digest) => getOwn(projection.treeAtArtifact, digest),
    getApprovalDigestsForTarget: (targetDigest) =>
      projection.approvals
        .filter((a) => a.targetDigest === targetDigest)
        .map((a) => a.digest),
    getTicketLastDelta: (ticketId) => {
      const t = getOwn(projection.tickets, ticketId);
      if (!t) return undefined;
      return t.lastDeltaDigest ?? t.deltas[t.deltas.length - 1];
    },
  };
}

function resolveTreeAtArtifactFromContext(
  ctx: ArtifactVerificationContext,
  digest: string,
  committedOnly = false,
): FileTree {
  if (!committedOnly) {
    const direct = ctx.getTreeAtArtifact?.(digest);
    if (direct !== undefined) {
      return direct;
    }
  }
  let current: string | undefined = digest;
  const visited = new Set<string>();
  while (current !== undefined && !visited.has(current)) {
    visited.add(current);
    const entry: VerifiedArtifactEntry | undefined = ctx.getArtifact(current);
    if (!entry) return {};
    const art: SignedArtifact = entry.artifact;
    if (committedOnly && !COMMITTED_PARENT_KINDS.has(art.kind)) {
      return {};
    }
    if (art.kind === "inception") return art.initial_tree ?? {};
    if (art.kind === "commit") return art.tree;
    if (art.kind === "stage") return committedOnly ? {} : art.tree;
    if (art.kind === "promote") {
      if (art.tree !== undefined) return art.tree;
      const st = ctx.getStage(art.stage_digest);
      return st ? st.tree : {};
    }
    if (art.kind === "policy") {
      current = art.parents[0];
      continue;
    }
    return {};
  }
  return {};
}

function defaultRolesForKind(
  kind: ArtifactKind,
  policy: Policy,
  ref?: string,
): readonly Role[] {
  switch (kind) {
    case "inception":
    case "policy": {
      const q = policy.policyQuorum ?? policy.promotionQuorum;
      return q.roles ?? ["promoter"];
    }
    case "promote":
      return policy.promotionQuorum.roles ?? ["promoter"];
    case "commit": {
      const refRoles =
        ref !== undefined ? getOwn(policy.commitRolesByRef, ref) : undefined;
      if (refRoles !== undefined) {
        return refRoles;
      }
      const isProtected = ref !== undefined && isProtectedRef(ref, policy);
      return isProtected
        ? ["promoter"]
        : ["promoter", "steward", "contributor"];
    }
    case "stage":
      return (
        getOwn(policy.kindRoles, "stage") ?? [
          "stage",
          "contributor",
          "steward",
          "promoter",
        ]
      );
    case "ticket_delta":
      return (
        getOwn(policy.kindRoles, "ticket_delta") ?? [
          "contributor",
          "steward",
          "promoter",
        ]
      );
    case "note":
      return (
        getOwn(policy.kindRoles, "note") ?? [
          "contributor",
          "steward",
          "promoter",
        ]
      );
    case "alert":
      return (
        getOwn(policy.kindRoles, "alert") ?? ["observer", "steward", "promoter"]
      );
    case "approval":
      return getOwn(policy.kindRoles, "approval") ?? ["approver", "promoter"];
  }
}

function hasAnyRole(
  signerRoles: readonly Role[],
  allowedRoles: readonly Role[],
): boolean {
  for (const role of signerRoles) {
    if (allowedRoles.includes(role)) {
      return true;
    }
  }
  return false;
}

function isRevokedInPolicy(signer: SignerEntry, timestamp: number): boolean {
  if (signer.revoked === true) {
    return true;
  }
  if (signer.revokedAt !== undefined && timestamp >= signer.revokedAt) {
    return true;
  }
  return false;
}

function isWithinValidityWindow(signer: SignerEntry, timestamp: number): boolean {
  if (signer.notBefore !== undefined && timestamp < signer.notBefore) {
    return false;
  }
  if (signer.notAfter !== undefined && timestamp > signer.notAfter) {
    return false;
  }
  return true;
}

/**
 * V2 — No Self-Authorization check for policy updates.
 * A key added, unrevoked, rotated, window-extended, or elevated in artifact N
 * has zero authority over artifact N.
 */
function checkPolicySelfAuthorization(
  artifact: PolicyArtifact,
  artifactDigest: string,
  parentPolicy: Policy,
  clockNow?: number,
): Result<void, BedstoneError> {
  const quorum = parentPolicy.policyQuorum ?? parentPolicy.promotionQuorum;
  const requiredRoles = quorum.roles ?? ["promoter"];
  const parentEmergencyRoles = parentPolicy.emergencyRevocation?.roles;
  const nextEmergencyRoles = artifact.policy.emergencyRevocation?.roles;
  const parentExecutorRoles = parentPolicy.approvalGateExecutorRoles;
  const nextExecutorRoles = artifact.policy.approvalGateExecutorRoles;
  const parentCheckpointSignerIds = parentPolicy.checkpointPolicy?.signerIds;
  const nextCheckpointSignerIds = artifact.policy.checkpointPolicy?.signerIds;

  const isActive = (signer: SignerEntry | undefined): boolean => {
    if (!signer) return false;
    if (
      isRevokedInPolicy(signer, artifact.signed_at) ||
      !isWithinValidityWindow(signer, artifact.signed_at)
    ) {
      return false;
    }
    if (
      clockNow !== undefined &&
      (isRevokedInPolicy(signer, clockNow) ||
        !isWithinValidityWindow(signer, clockNow))
    ) {
      return false;
    }
    return true;
  };

  for (const sig of artifact.signatures) {
    const prev = getOwn(parentPolicy.signers, sig.signer_id);
    const next = getOwn(artifact.policy.signers, sig.signer_id);

    const prevHasPolicyRole =
      prev !== undefined && hasAnyRole(prev.roles, requiredRoles);
    const prevActive = isActive(prev);
    const prevAuthorizedForPolicy = prevHasPolicyRole && prevActive;

    const nextHasPolicyRole =
      next !== undefined && hasAnyRole(next.roles, requiredRoles);
    const nextActive = isActive(next);

    // Signer was not authorized under parentPolicy, yet proposed policy grants/restores authority
    if (!prevAuthorizedForPolicy && nextHasPolicyRole && nextActive) {
      return err({
        code: "SelfAuthorization",
        message: `Signer "${sig.signer_id}" cannot authorize a policy artifact that adds, elevates, unrevokes, or extends its own authority`,
        artifactDigest,
        signerId: sig.signer_id,
      });
    }

    if (nextEmergencyRoles !== undefined) {
      const prevHasEmergencyRole =
        prev !== undefined &&
        parentEmergencyRoles !== undefined &&
        hasAnyRole(prev.roles, parentEmergencyRoles);
      const prevAuthorizedForEmergency =
        prevAuthorizedForPolicy || (prevHasEmergencyRole && prevActive);
      const nextHasEmergencyRole =
        next !== undefined && hasAnyRole(next.roles, nextEmergencyRoles);
      if (!prevAuthorizedForEmergency && nextHasEmergencyRole && nextActive) {
        return err({
          code: "SelfAuthorization",
          message: `Signer "${sig.signer_id}" cannot authorize a policy artifact that grants or restores its own emergency revocation authority`,
          artifactDigest,
          signerId: sig.signer_id,
        });
      }
    }

    if (nextExecutorRoles !== undefined) {
      const prevHasExecutorRole =
        prev !== undefined &&
        parentExecutorRoles !== undefined &&
        hasAnyRole(prev.roles, parentExecutorRoles);
      const prevAuthorizedForExecutor =
        prevAuthorizedForPolicy || (prevHasExecutorRole && prevActive);
      const nextHasExecutorRole =
        next !== undefined && hasAnyRole(next.roles, nextExecutorRoles);
      if (!prevAuthorizedForExecutor && nextHasExecutorRole && nextActive) {
        return err({
          code: "SelfAuthorization",
          message: `Signer "${sig.signer_id}" cannot authorize a policy artifact that grants or restores its own approvalGateExecutorRoles authority`,
          artifactDigest,
          signerId: sig.signer_id,
        });
      }
    }

    if (nextCheckpointSignerIds !== undefined) {
      const prevInCheckpoint =
        prev !== undefined &&
        parentCheckpointSignerIds !== undefined &&
        parentCheckpointSignerIds.includes(sig.signer_id);
      const prevAuthorizedForCheckpoint =
        prevAuthorizedForPolicy || (prevInCheckpoint && prevActive);
      const nextInCheckpoint =
        next !== undefined && nextCheckpointSignerIds.includes(sig.signer_id);
      if (!prevAuthorizedForCheckpoint && nextInCheckpoint && nextActive) {
        return err({
          code: "SelfAuthorization",
          message: `Signer "${sig.signer_id}" cannot authorize a policy artifact that grants or restores its own checkpointPolicy authority`,
          artifactDigest,
          signerId: sig.signer_id,
        });
      }
    }
  }

  return ok(undefined);
}

function omitKeys(
  obj: Record<string, unknown>,
  omitted: ReadonlySet<string>,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (!omitted.has(k)) {
      setOwn(out, k, v);
    }
  }
  return out;
}

const POLICY_SIGNERS_OMIT = new Set(["signers"]);
const SIGNER_REVOCATION_OMIT = new Set(["revoked", "revokedAt"]);

/**
 * Determines whether prevPolicy -> nextPolicy is a strictly monotonic emergency revocation:
 * - prevPolicy.emergencyRevocation is configured.
 * - Every non-signers field of nextPolicy is canonically JCS-identical to prevPolicy.
 * - Signer ID sets are identical (no additions, no deletions).
 * - At least one signer transitions from unrevoked (!prev.revoked) to revoked: true (with optional revokedAt <= signedAt).
 * - Every unchanged signer is JCS-identical; every changed signer has all non-revocation fields JCS-identical;
 *   no previously revoked signer is unrevoked or has revokedAt cleared or moved later.
 * - Anti-lockout guard: no newly-revoked signer holds any role in policyQuorum.roles or promotionQuorum.roles.
 *   (Phase 3 hook: when approvalGates are introduced, also ensure revoking a signer cannot reduce
 *    active eligible signers below gate.k for any approvalGate.)
 */
function isMonotonicEmergencyRevocation(
  prevPolicy: Policy,
  nextPolicy: Policy,
  signedAt: number,
): boolean {
  if (prevPolicy.emergencyRevocation === undefined) {
    return false;
  }

  const prevNonSigners = canonicalizeJcs(
    omitKeys(prevPolicy as unknown as Record<string, unknown>, POLICY_SIGNERS_OMIT),
  );
  const nextNonSigners = canonicalizeJcs(
    omitKeys(nextPolicy as unknown as Record<string, unknown>, POLICY_SIGNERS_OMIT),
  );
  if (!prevNonSigners.ok || !nextNonSigners.ok || prevNonSigners.value !== nextNonSigners.value) {
    return false;
  }

  const prevIds = Object.keys(prevPolicy.signers);
  const nextIds = Object.keys(nextPolicy.signers);
  if (prevIds.length !== nextIds.length) {
    return false;
  }
  for (const id of prevIds) {
    if (!Object.hasOwn(nextPolicy.signers, id)) {
      return false;
    }
  }

  const policyQuorumRoles =
    (prevPolicy.policyQuorum ?? prevPolicy.promotionQuorum).roles ?? ["promoter"];
  const promotionQuorumRoles =
    prevPolicy.promotionQuorum.roles ?? ["promoter"];
  const protectedRoles = new Set<Role>([
    ...policyQuorumRoles,
    ...promotionQuorumRoles,
  ]);

  let newlyRevokedCount = 0;

  for (const id of prevIds) {
    const prevSigner = prevPolicy.signers[id]!;
    const nextSigner = nextPolicy.signers[id]!;

    const prevFull = canonicalizeJcs(prevSigner);
    const nextFull = canonicalizeJcs(nextSigner);
    if (!prevFull.ok || !nextFull.ok) {
      return false;
    }
    if (prevFull.value === nextFull.value) {
      continue;
    }

    const prevBase = canonicalizeJcs(
      omitKeys(prevSigner as unknown as Record<string, unknown>, SIGNER_REVOCATION_OMIT),
    );
    const nextBase = canonicalizeJcs(
      omitKeys(nextSigner as unknown as Record<string, unknown>, SIGNER_REVOCATION_OMIT),
    );
    if (!prevBase.ok || !nextBase.ok || prevBase.value !== nextBase.value) {
      return false;
    }

    if (prevSigner.revoked === true) {
      if (nextSigner.revoked !== true) {
        return false;
      }
      if (prevSigner.revokedAt !== undefined) {
        if (
          nextSigner.revokedAt === undefined ||
          nextSigner.revokedAt > prevSigner.revokedAt
        ) {
          return false;
        }
      }
      if (nextSigner.revokedAt !== undefined && nextSigner.revokedAt > signedAt) {
        return false;
      }
    } else {
      if (nextSigner.revoked !== true) {
        return false;
      }
      if (nextSigner.revokedAt !== undefined && nextSigner.revokedAt > signedAt) {
        return false;
      }
      if (
        prevSigner.revokedAt !== undefined &&
        (nextSigner.revokedAt === undefined ||
          nextSigner.revokedAt > prevSigner.revokedAt)
      ) {
        return false;
      }
      // Anti-lockout guard: cannot emergency-revoke policyQuorum or promotionQuorum role holders.
      // Phase 3 hook: check approvalGates satisfiability here once approvalGates are added.
      if (prevSigner.roles.some((r) => protectedRoles.has(r))) {
        return false;
      }
      newlyRevokedCount++;
    }
  }

  if (newlyRevokedCount < 1) {
    return false;
  }

  if (prevPolicy.approvalGates !== undefined && prevPolicy.approvalGates.length > 0) {
    for (const gate of prevPolicy.approvalGates) {
      const activeEligibleFps = getEligibleGateSignerFingerprints(
        nextPolicy,
        gate,
        signedAt,
      );
      if (activeEligibleFps.size < gate.k) {
        return false;
      }
    }
  }

  if (prevPolicy.checkpointPolicy !== undefined) {
    const requiredCheckpointK = prevPolicy.checkpointPolicy.k ?? 1;
    const activeCheckpointFps = getEligibleCheckpointSignerFingerprints(
      nextPolicy,
      signedAt,
    );
    if (activeCheckpointFps.size < requiredCheckpointK) {
      return false;
    }
  }

  return true;
}

interface StageAuthorExclusions {
  readonly authorIds: Set<string>;
  readonly authorKeyFps: Set<string>;
}

function collectStageAuthorExclusions(
  stage: StageProjection,
  stageEntry: VerifiedArtifactEntry | undefined,
  stagePolicy: Policy | undefined,
  effectivePolicy: Policy,
): StageAuthorExclusions {
  const authorIds = new Set<string>();
  const authorKeyFps = new Set<string>();

  const addRegisteredSignerFingerprints = (signerId: string) => {
    const authorInStagePolicy = getOwn(stagePolicy?.signers, signerId);
    if (authorInStagePolicy) {
      const fp = canonicalPublicKeyFingerprint(
        authorInStagePolicy.algorithm,
        authorInStagePolicy.public_key,
      );
      if (fp.ok) authorKeyFps.add(fp.value);
    }
    const authorInEffectivePolicy = getOwn(effectivePolicy.signers, signerId);
    if (authorInEffectivePolicy) {
      const fp = canonicalPublicKeyFingerprint(
        authorInEffectivePolicy.algorithm,
        authorInEffectivePolicy.public_key,
      );
      if (fp.ok) authorKeyFps.add(fp.value);
    }
  };

  for (const authorId of stage.authorIds) {
    authorIds.add(authorId);
    addRegisteredSignerFingerprints(authorId);
  }

  if (stage.delegation !== undefined) {
    authorIds.add(stage.delegation.delegateId);
    authorIds.add(stage.delegation.issuerId);
    addRegisteredSignerFingerprints(stage.delegation.issuerId);
  }

  if (stageEntry !== undefined) {
    for (const s of stageEntry.artifact.signatures) {
      if (s.algorithm === "delegated-ed25519") {
        authorIds.add(s.delegation.delegate_id);
        authorIds.add(s.delegation.issuer_id);
        const delegateFp = canonicalPublicKeyFingerprint(
          "ed25519",
          s.delegation.delegate_public_key,
        );
        if (delegateFp.ok) {
          authorKeyFps.add(delegateFp.value);
        }
        addRegisteredSignerFingerprints(s.delegation.issuer_id);
      } else {
        authorIds.add(s.signer_id);
        addRegisteredSignerFingerprints(s.signer_id);
      }
    }
  }

  return { authorIds, authorKeyFps };
}

interface RecordedStageRejection {
  readonly seq: number;
  readonly digest: string;
  readonly keyFp: string;
  readonly signerId: string;
  readonly scope?: string;
  readonly signedAt: number;
}

function collectStageRejections(
  ctx: ArtifactVerificationContext,
  stageDigest: string,
  effectivePolicy: Policy,
  maxSeq?: number,
): readonly RecordedStageRejection[] {
  const digests = ctx.getApprovalDigestsForTarget?.(stageDigest) ?? [];
  const rejections: RecordedStageRejection[] = [];
  for (const d of digests) {
    const entry = ctx.getArtifact(d);
    if (!entry || entry.artifact.kind !== "approval") continue;
    if (maxSeq !== undefined && entry.seq > maxSeq) continue;
    const art = entry.artifact;
    if (art.decision !== "rejected") continue;
    const rejPolicy = ctx.getPolicyAtArtifact(art.policy_ref);
    for (const sig of art.signatures) {
      if (sig.algorithm === "delegated-ed25519") continue;
      const inRejPolicy = getOwn(rejPolicy?.signers, sig.signer_id);
      const signingSigner =
        inRejPolicy ?? getOwn(effectivePolicy.signers, sig.signer_id);
      if (!signingSigner) continue;
      const fp = canonicalPublicKeyFingerprint(
        signingSigner.algorithm,
        signingSigner.public_key,
      );
      if (!fp.ok) continue;
      rejections.push({
        seq: entry.seq,
        digest: d,
        keyFp: fp.value,
        signerId: sig.signer_id,
        ...(art.scope !== undefined ? { scope: art.scope } : {}),
        signedAt: art.signed_at,
      });
    }
  }
  return rejections;
}

function isInvalidatedByRejection(
  keyFp: string,
  approvalScope: string | undefined,
  approvalSeq: number,
  rejections: readonly RecordedStageRejection[],
): boolean {
  for (const rej of rejections) {
    if (rej.keyFp !== keyFp) continue;
    if (rej.seq <= approvalSeq) continue;
    if (rej.scope === undefined || rej.scope === approvalScope) {
      return true;
    }
  }
  return false;
}

function checkApprovalSignerInPolicy(
  ctx: ArtifactVerificationContext,
  appArt: ApprovalArtifact,
  sig: ApprovalArtifact["signatures"][number],
  effectivePolicy: Policy,
  evalTime: number | undefined,
  clockNow: number | undefined,
  activePolicySignedAt: number | undefined,
): { readonly signer: SignerEntry; readonly keyFp: string } | null {
  if (sig.algorithm === "delegated-ed25519") {
    return null;
  }
  const signer = getOwn(effectivePolicy.signers, sig.signer_id);
  if (!signer || signer.algorithm !== sig.algorithm) {
    return null;
  }
  const fpRes = canonicalPublicKeyFingerprint(signer.algorithm, signer.public_key);
  if (!fpRes.ok) {
    return null;
  }
  const keyFp = fpRes.value;

  // Ensure the key material that verified the approval under appArt.policy_ref has not been rotated out
  const appPolicy = ctx.getPolicyAtArtifact(appArt.policy_ref);
  if (appPolicy !== undefined) {
    const appSigner = getOwn(appPolicy.signers, sig.signer_id);
    if (appSigner !== undefined) {
      const appFpRes = canonicalPublicKeyFingerprint(
        appSigner.algorithm,
        appSigner.public_key,
      );
      if (!appFpRes.ok || appFpRes.value !== keyFp) {
        return null;
      }
    }
  }

  if (
    isRevokedInPolicy(signer, appArt.signed_at) ||
    (evalTime !== undefined && isRevokedInPolicy(signer, evalTime)) ||
    (clockNow !== undefined && isRevokedInPolicy(signer, clockNow)) ||
    (activePolicySignedAt !== undefined &&
      activePolicySignedAt >= appArt.signed_at &&
      isRevokedInPolicy(signer, activePolicySignedAt))
  ) {
    return null;
  }

  if (
    !isWithinValidityWindow(signer, appArt.signed_at) ||
    (evalTime !== undefined && !isWithinValidityWindow(signer, evalTime)) ||
    (clockNow !== undefined && !isWithinValidityWindow(signer, clockNow))
  ) {
    return null;
  }

  return { signer, keyFp };
}

/** An ApprovalGate, or the implicit unscoped gate of a ref that has none. */
type EvaluatedGateRule = Omit<ApprovalGate, "scope"> & { readonly scope?: string };

interface EvaluatedSingleGate {
  readonly status: Omit<StageGateStatus, "scope">;
  readonly approvalDigests: readonly string[];
  readonly rejectionDigests: readonly string[];
  readonly withoutDeviceBoundCount: number;
  readonly withoutWebAuthnCount: number;
  readonly uvFailed: boolean;
}

function evaluateSingleApprovalGate(
  ctx: ArtifactVerificationContext,
  gate: EvaluatedGateRule,
  candidateApprovedEntries: readonly {
    readonly seq: number;
    readonly digest: string;
    readonly artifact: ApprovalArtifact;
  }[],
  rejections: readonly RecordedStageRejection[],
  effectivePolicy: Policy,
  exclusions: StageAuthorExclusions,
  evalTime: number | undefined,
  clockNow: number | undefined,
  activePolicySignedAt: number | undefined,
): EvaluatedSingleGate {
  const gateRoles = gate.roles ?? ["approver", "promoter"];
  const approvalKindRoles = defaultRolesForKind("approval", effectivePolicy);
  const gateDistinct =
    gate.distinctFromAuthor ??
    effectivePolicy.promotionQuorum.distinctFromAuthor ??
    false;
  const gateDeviceBoundOnly =
    gate.deviceBoundOnly === true || effectivePolicy.deviceBoundOnly === true;
  const gateRequireWebAuthn =
    gate.requireWebAuthn === true || gateDeviceBoundOnly;

  const eligibleByKeyFp = new Map<
    string,
    { readonly detail: StageGateApprovalDetail; readonly seq: number }
  >();
  const withoutDeviceBoundKeyFps = new Set<string>();
  const withoutWebAuthnKeyFps = new Set<string>();
  let uvFailed = false;

  for (const appEntry of candidateApprovedEntries) {
    const appArt = appEntry.artifact;
    if (appArt.scope !== gate.scope) continue;
    for (const sig of appArt.signatures) {
      if (sig.algorithm === "delegated-ed25519") continue;
      const checked = checkApprovalSignerInPolicy(
        ctx,
        appArt,
        sig,
        effectivePolicy,
        evalTime,
        clockNow,
        activePolicySignedAt,
      );
      if (checked === null) continue;
      if (!hasAnyRole(checked.signer.roles, gateRoles)) continue;
      if (!hasAnyRole(checked.signer.roles, approvalKindRoles)) continue;
      if (
        gate.scope !== undefined &&
        !checked.signer.approvalScopes?.includes(gate.scope)
      ) {
        continue;
      }
      if (
        gateDistinct &&
        (exclusions.authorIds.has(sig.signer_id) ||
          exclusions.authorKeyFps.has(checked.keyFp))
      ) {
        continue;
      }
      if (
        isInvalidatedByRejection(
          checked.keyFp,
          appArt.scope,
          appEntry.seq,
          rejections,
        )
      ) {
        continue;
      }

      const isWebAuthn = sig.algorithm === "webauthn-es256";
      let deviceBound = false;
      if (isWebAuthn) {
        const flagsRes = extractWebAuthnAuthenticatorFlags(
          sig.authenticator_data,
        );
        if (!flagsRes.ok) continue;
        if (!flagsRes.value.up || !flagsRes.value.uv) {
          uvFailed = true;
          continue;
        }
        deviceBound = flagsRes.value.deviceBound;
      }

      withoutWebAuthnKeyFps.add(checked.keyFp);
      if (!gateRequireWebAuthn || isWebAuthn) {
        withoutDeviceBoundKeyFps.add(checked.keyFp);
        if (!gateDeviceBoundOnly || deviceBound) {
          const existing = eligibleByKeyFp.get(checked.keyFp);
          if (!existing || appEntry.seq > existing.seq) {
            eligibleByKeyFp.set(checked.keyFp, {
              seq: appEntry.seq,
              detail: {
                digest: appEntry.digest,
                signerId: sig.signer_id,
                algorithm: sig.algorithm,
                deviceBound,
                signedAt: appArt.signed_at,
              },
            });
          }
        }
      }
    }
  }

  const eligibleGateFpsAtEval = getEligibleGateSignerFingerprints(
    effectivePolicy,
    gate,
    evalTime,
  );
  const eligibleGateFpsAtClock =
    clockNow !== undefined && clockNow !== evalTime
      ? getEligibleGateSignerFingerprints(effectivePolicy, gate, clockNow)
      : eligibleGateFpsAtEval;

  const rejectedBySet = new Set<string>();
  const activeRejectionsByDigest = new Map<string, number>();
  for (const rej of rejections) {
    if (rej.scope !== gate.scope && rej.scope !== undefined) {
      continue;
    }
    const effectiveApproval = eligibleByKeyFp.get(rej.keyFp);
    if (effectiveApproval !== undefined && effectiveApproval.seq > rej.seq) {
      continue;
    }
    if (
      !eligibleGateFpsAtEval.has(rej.keyFp) ||
      !eligibleGateFpsAtClock.has(rej.keyFp)
    ) {
      continue;
    }
    if (
      gateDistinct &&
      (exclusions.authorIds.has(rej.signerId) ||
        exclusions.authorKeyFps.has(rej.keyFp))
    ) {
      continue;
    }
    rejectedBySet.add(rej.signerId);
    const prevSeq = activeRejectionsByDigest.get(rej.digest);
    if (prevSeq === undefined || rej.seq < prevSeq) {
      activeRejectionsByDigest.set(rej.digest, rej.seq);
    }
  }

  const sortedApprovals = Array.from(eligibleByKeyFp.values()).sort(
    (a, b) => a.seq - b.seq || compareUtf16CodeUnits(a.detail.digest, b.detail.digest),
  );
  const approvals = sortedApprovals.map((v) => v.detail);
  const approvalDigests: string[] = [];
  const seenApprovalDigests = new Set<string>();
  for (const item of sortedApprovals) {
    if (!seenApprovalDigests.has(item.detail.digest)) {
      seenApprovalDigests.add(item.detail.digest);
      approvalDigests.push(item.detail.digest);
    }
  }
  const rejectionDigests = Array.from(activeRejectionsByDigest.entries())
    .sort((a, b) => a[1] - b[1] || compareUtf16CodeUnits(a[0], b[0]))
    .map(([digest]) => digest);
  const achieved = eligibleByKeyFp.size;

  return {
    status: {
      required: gate.k,
      achieved,
      satisfied: achieved >= gate.k,
      requireWebAuthn: gateRequireWebAuthn,
      deviceBoundOnly: gateDeviceBoundOnly,
      distinctFromAuthor: gateDistinct,
      approvals,
      rejectedBy: Array.from(rejectedBySet),
    },
    approvalDigests,
    rejectionDigests,
    withoutDeviceBoundCount: withoutDeviceBoundKeyFps.size,
    withoutWebAuthnCount: withoutWebAuthnKeyFps.size,
    uvFailed,
  };
}

/** Whether `atMs` is at or past the stage's portable expiry, `signedAt + ttlMs`. */
export function isStageExpiredAt(
  stage: Pick<StageProjection, "signedAt" | "ttlMs">,
  atMs: number,
): boolean {
  return stage.ttlMs !== undefined && atMs - stage.signedAt >= stage.ttlMs;
}

function collectApprovedEntries(
  ctx: ArtifactVerificationContext,
  stage: StageProjection,
  maxSeq?: number,
): Array<{
  readonly seq: number;
  readonly digest: string;
  readonly artifact: ApprovalArtifact;
}> {
  const entries = [];
  for (const digest of ctx.getApprovalDigestsForTarget?.(stage.digest) ?? []) {
    const entry = ctx.getArtifact(digest);
    if (!entry || entry.artifact.kind !== "approval") continue;
    if (maxSeq !== undefined && entry.seq > maxSeq) continue;
    if (entry.artifact.decision !== "approved") continue;
    if (entry.artifact.signed_at < stage.signedAt) continue;
    entries.push({ seq: entry.seq, digest, artifact: entry.artifact });
  }
  return entries;
}

export interface EvaluateUngatedStageRejectionInput {
  readonly stage: StageProjection;
  /** Policy that governs promotion, and the `signed_at` of the artifact that set it. */
  readonly policy: Policy;
  readonly policySignedAt?: number;
  /** Signers must be active at each of these times that is given. */
  readonly evalTimeMs?: number;
  readonly clockNowMs?: number;
  /** Ignore decisions logged after this position. */
  readonly maxSeq?: number;
}

export interface UngatedStageRejection {
  /** The stage cannot be promoted until `required` eligible signers approve it. */
  readonly rejected: boolean;
  /** `promotionQuorum.k`. */
  readonly required: number;
  /** Eligible signers whose latest unscoped decision approves the stage. */
  readonly achieved: number;
  /** Rejections that are still their signer's latest unscoped decision, in log order. */
  readonly rejectionDigests: readonly string[];
}

/**
 * The only definition of "rejected" for a stage that no ApprovalGate applies to. Verification, gate
 * readiness, explain, and host GC all use it.
 *
 * Such a stage has one implicit unscoped gate with `promotionQuorum`'s `k`, `roles`, and
 * `distinctFromAuthor`. As with any gate, a signer also needs a role that may sign approvals, and the
 * latest decision in log order wins. Scoped decisions are ignored. Unlike a real gate, it needs no
 * approvals: it only blocks promotion while a rejection is active and it is unsatisfied.
 */
export function evaluateUngatedStageRejection(
  ctx: ArtifactVerificationContext,
  input: EvaluateUngatedStageRejectionInput,
): UngatedStageRejection {
  const { stage, policy, policySignedAt, evalTimeMs, clockNowMs, maxSeq } = input;
  const evaluated = evaluateSingleApprovalGate(
    ctx,
    { ...policy.promotionQuorum, roles: policy.promotionQuorum.roles ?? ["promoter"] },
    collectApprovedEntries(ctx, stage, maxSeq),
    collectStageRejections(ctx, stage.digest, policy, maxSeq),
    policy,
    collectStageAuthorExclusions(
      stage,
      ctx.getArtifact(stage.digest),
      ctx.getPolicyAtArtifact(stage.policyRef),
      policy,
    ),
    evalTimeMs,
    clockNowMs,
    policySignedAt,
  );
  return {
    rejected: !evaluated.status.satisfied && evaluated.rejectionDigests.length > 0,
    required: evaluated.status.required,
    achieved: evaluated.status.achieved,
    rejectionDigests: evaluated.rejectionDigests,
  };
}

async function verifyTreeBlobs(
  tree: FileTree,
  ports: BedstonePorts,
  requireAllBlobs: boolean,
  verifiedBlobs?: Map<string, number>,
): Promise<Result<void, BedstoneError>> {
  for (const [path, entry] of Object.entries(tree)) {
    const knownByteLength = verifiedBlobs?.get(entry.sha256);
    if (knownByteLength !== undefined) {
      if (knownByteLength !== entry.size) {
        return err({
          code: "DigestMismatch",
          message: `Blob size mismatch for path "${path}": expected ${entry.size}, got ${knownByteLength}`,
          expected: String(entry.size),
          actual: String(knownByteLength),
          target: `blob:${path}`,
        });
      }
      continue;
    }

    const bytes = await ports.blobs.get(entry.sha256);
    if (bytes === null) {
      if (requireAllBlobs) {
        return err({
          code: "DigestMismatch",
          message: `Missing blob for path "${path}" (expected sha256 ${entry.sha256})`,
          expected: entry.sha256,
          target: `blob:${path}`,
        });
      }
      continue;
    }
    if (bytes.byteLength !== entry.size) {
      return err({
        code: "DigestMismatch",
        message: `Blob size mismatch for path "${path}": expected ${entry.size}, got ${bytes.byteLength}`,
        expected: String(entry.size),
        actual: String(bytes.byteLength),
        target: `blob:${path}`,
      });
    }
    const actualSha = await sha256Hex(bytes, ports.crypto);
    if (actualSha !== entry.sha256) {
      return err({
        code: "DigestMismatch",
        message: `Blob SHA-256 digest mismatch for path "${path}"`,
        expected: entry.sha256,
        actual: actualSha,
        target: `blob:${path}`,
      });
    }
    verifiedBlobs?.set(entry.sha256, bytes.byteLength);
  }
  return ok(undefined);
}

export type VerificationMode = "offline" | "live";

export interface VerifyArtifactInput {
  readonly artifact?: unknown;
  /** Optional raw canonical JCS JSON string; if supplied, strict JCS canonicalization is verified (V-JCS / DigestMismatch). */
  readonly rawJson?: string;
  /** Optional expected artifact digest; mismatch returns DigestMismatch. */
  readonly expectedDigest?: string;
  /** Existing verified repo state; omit or pass null for inception. */
  readonly state?: VerifiedRepoState | null;
  /** Optional expected bedstone:<sha256> repo ID (enforced on inception and non-inception). */
  readonly expectedBedstoneId?: string;
  /** Optional expected policy_ref digest (V1/V3). */
  readonly expectedPolicyRef?: string;
  /** Optional expected ref binding (V3). */
  readonly expectedRef?: string;
  /** Optional expected parents binding (V3). */
  readonly expectedParents?: readonly string[];
  /** Optional expected target_digest binding for approvals (V3). */
  readonly expectedTargetDigest?: string;
}

export interface VerifyOptions {
  readonly ports?: Partial<BedstonePorts>;
  /** Verification mode: "offline" (default) evaluates V4 against artifact.signed_at (never Date.now()); "live" evaluates V4 against ports.clock.now() and enforces active policy head for non-branch artifacts. */
  readonly mode?: VerificationMode;
  /** When true, every blob referenced in a tree MUST exist in ports.blobs and match its sha256/size. */
  readonly verifyBlobs?: boolean;
  /** When true (or when mode === "live"), also enforce signer [notBefore, notAfter] and revocation against ports.clock.now(). */
  readonly enforceClockWindow?: boolean;
  /** When true (defaults to true when mode === "live"), requires non-branch artifacts' policy_ref to equal the current active policy head digest. */
  readonly requireActivePolicyHead?: boolean;
  /** Optional explicit expected policy_ref digest for live ingestion (V1/V3). */
  readonly expectedPolicyRef?: string;
  /** Optional expected WebAuthn clientDataJSON.origin for live host verification (further narrows repository allowed_origins). */
  readonly expectedOrigin?: string;
  /** Optional shared map (sha256 -> verified byteLength) to deduplicate blob SHA-256 verification across trees while still enforcing entry.size on every reference. */
  readonly verifiedBlobs?: Map<string, number>;
  /** Maximum allowed future skew (ms) for artifact.signed_at ahead of live host clock in mode: "live" (defaults to DEFAULT_MAX_FUTURE_SKEW_MS = 300_000). */
  readonly maxFutureSkewMs?: number;
}

export interface VerifyArtifactResult {
  readonly entry: VerifiedArtifactEntry;
  readonly state: VerifiedRepoState;
}

export interface VerifyArtifactIncrementalInput {
  readonly artifact?: unknown;
  readonly rawJson?: string;
  readonly expectedDigest?: string;
  /** Minimal indexed verification context; omit or pass null for inception. */
  readonly context?: ArtifactVerificationContext | null;
  readonly seq?: number;
  readonly expectedBedstoneId?: string;
  readonly expectedPolicyRef?: string;
  readonly expectedRef?: string;
  readonly expectedParents?: readonly string[];
  readonly expectedTargetDigest?: string;
}

export interface VerifyArtifactIncrementalResult {
  readonly entry: VerifiedArtifactEntry;
  readonly bedstoneId: string;
  /** Policy recorded at this newly verified artifact (for policy/inception: artifact.policy; otherwise governing policy). */
  readonly artifactPolicy: Policy;
  /** Policy digest recorded at this newly verified artifact. */
  readonly artifactPolicyDigest: string;
  /** Resulting materialized tree for commit/promote/inception/stage artifacts. */
  readonly resultingTree?: FileTree;
  /** Resulting canonical tree digest when applicable. */
  readonly resultingTreeDigest?: string;
}

async function verifyArtifactCore(
  input: VerifyArtifactIncrementalInput,
  ports: BedstonePorts,
  options?: VerifyOptions,
): Promise<Result<VerifyArtifactIncrementalResult, BedstoneError>> {
  const requireBlobs = options?.verifyBlobs === true;
  const verifiedBlobs = options?.verifiedBlobs;

  // 1. Parse rawJson strictly if provided (detects tampered JCS key order / whitespace)
  let rawCandidate: unknown = input.artifact;
  if (input.rawJson !== undefined) {
    const parsedRes = parseStrictCanonicalJson(input.rawJson);
    if (!parsedRes.ok) {
      return parsedRes;
    }
    rawCandidate = parsedRes.value;
  }

  // 2. Strict manifest validation
  const validatedRes = validateSignedArtifact(rawCandidate);
  if (!validatedRes.ok) {
    return validatedRes;
  }
  const artifact = validatedRes.value;

  // 3. Compute canonical artifact_digest
  const digestRes = await digestManifest(
    artifact as unknown as Record<string, unknown>,
    ports.crypto,
  );
  if (!digestRes.ok) {
    return digestRes;
  }
  const artifactDigest = digestRes.value;

  if (
    input.expectedDigest !== undefined &&
    input.expectedDigest !== artifactDigest
  ) {
    return err({
      code: "DigestMismatch",
      message: "Artifact digest does not match expected digest",
      expected: input.expectedDigest,
      actual: artifactDigest,
      target: "artifact",
    });
  }

  const ctx = input.context ?? null;
  const isLiveMode = options?.mode === "live";
  const useLiveClock = isLiveMode || options?.enforceClockWindow === true;
  const clockNow = useLiveClock ? ports.clock.now() : undefined;

  if (isLiveMode && clockNow !== undefined) {
    const maxFutureSkewMs =
      options?.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS;
    if (artifact.signed_at > clockNow + maxFutureSkewMs) {
      return err({
        code: "BindingMismatch",
        message: `Artifact signed_at (${artifact.signed_at}) exceeds live host clock (${clockNow}) by more than allowed future skew (${maxFutureSkewMs} ms)`,
        artifactDigest,
        field: "signed_at",
        expected: `<=${clockNow + maxFutureSkewMs}`,
        actual: String(artifact.signed_at),
      });
    }
  }

  // 4. V0 — Inception root of trust vs non-inception parent/pinned policy checks
  let bedstoneId: string;
  let effectivePolicy: Policy;
  let artifactPolicy: Policy;
  let artifactPolicyDigest: string;
  let rpId: string;
  let allowedOrigins: readonly string[];
  let requiredRoles: readonly Role[];
  let requiredQuorumK = 1;
  let emergencyRevocationRule: EmergencyRevocationRule | undefined;
  let gateExecutorRoles: readonly Role[] | undefined;
  let promoteApplicableGates: readonly ApprovalGate[] = [];
  let resolvedApprovalEntries: Array<{ readonly seq: number; readonly digest: string; readonly artifact: ApprovalArtifact }> = [];
  let resolvedAlertEntry: VerifiedArtifactEntry | undefined;
  let activePolicySignedAt: number | undefined;
  let distinctFromAuthor = false;
  let stageAuthorExclusions: StageAuthorExclusions = {
    authorIds: new Set<string>(),
    authorKeyFps: new Set<string>(),
  };
  let changedPathsForTreeMutation: readonly string[] = [];
  let stageChangedPaths: readonly string[] | undefined;
  let resultingTree: FileTree | undefined;
  let resultingTreeDigest: string | undefined;

  if (ctx !== null && ctx.hasArtifact(artifactDigest)) {
    return err({
      code: "BindingMismatch",
      message: `Duplicate artifact digest "${artifactDigest}" already exists in repository`,
      artifactDigest,
      field: "digest",
    });
  }

  if (artifact.kind === "inception") {
    if (ctx !== null) {
      return err({
        code: "BindingMismatch",
        message: "Cannot append an inception artifact to an already initialized repository",
        artifactDigest,
        field: "kind",
      });
    }
    const derivedBedstoneId = formatBedstoneId(artifactDigest);
    if (
      input.expectedBedstoneId !== undefined &&
      input.expectedBedstoneId !== derivedBedstoneId
    ) {
      return err({
        code: "DigestMismatch",
        message: "Inception digest does not match expected bedstone_id",
        expected: input.expectedBedstoneId,
        actual: derivedBedstoneId,
        target: "inception",
      });
    }
    if (artifact.initial_tree !== undefined) {
      const tdRes = await computeTreeDigest(artifact.initial_tree, ports.crypto);
      if (!tdRes.ok) return tdRes;
      if (
        artifact.tree_digest !== undefined &&
        artifact.tree_digest !== tdRes.value
      ) {
        return err({
          code: "BindingMismatch",
          message: "Inception tree_digest does not match initial_tree",
          artifactDigest,
          field: "tree_digest",
          expected: tdRes.value,
          actual: artifact.tree_digest,
        });
      }
      const blobCheck = await verifyTreeBlobs(
        artifact.initial_tree,
        ports,
        requireBlobs,
        verifiedBlobs,
      );
      if (!blobCheck.ok) return blobCheck;
      resultingTree = artifact.initial_tree;
      resultingTreeDigest = artifact.tree_digest ?? tdRes.value;
    } else {
      resultingTree = {};
      resultingTreeDigest = artifact.tree_digest ?? "";
    }

    bedstoneId = derivedBedstoneId;
    effectivePolicy = artifact.policy;
    artifactPolicy = artifact.policy;
    artifactPolicyDigest = artifactDigest;
    rpId = artifact.rp_id;
    allowedOrigins = artifact.allowed_origins;
    const quorum = effectivePolicy.policyQuorum ?? effectivePolicy.promotionQuorum;
    requiredRoles = quorum.roles ?? ["promoter"];
    requiredQuorumK = quorum.k;
  } else {
    if (ctx === null) {
      return err({
        code: "InvalidManifest",
        message: `First artifact in repository must be "inception", got "${artifact.kind}"`,
        artifactDigest,
      });
    }

    bedstoneId = ctx.bedstoneId;

    // V3 — Repository ID binding
    const targetRepoId = input.expectedBedstoneId ?? ctx.bedstoneId;
    if (artifact.bedstone_id !== targetRepoId || artifact.bedstone_id !== ctx.bedstoneId) {
      return err({
        code: "BindingMismatch",
        message: `Artifact bedstone_id "${artifact.bedstone_id}" does not match repository "${ctx.bedstoneId}"`,
        artifactDigest,
        field: "bedstone_id",
        expected: ctx.bedstoneId,
        actual: artifact.bedstone_id,
      });
    }

    // V3 — Explicit ref binding check
    if (input.expectedRef !== undefined) {
      const actualRef =
        "ref" in artifact
          ? artifact.ref
          : artifact.kind === "stage"
            ? artifact.target_ref
            : undefined;
      if (actualRef !== input.expectedRef) {
        return err({
          code: "BindingMismatch",
          message: `Artifact ref "${String(actualRef)}" does not match expected ref "${input.expectedRef}"`,
          artifactDigest,
          field: "ref",
          expected: input.expectedRef,
          actual: actualRef,
        });
      }
    }

    // V3 — Explicit parents binding check
    if (input.expectedParents !== undefined) {
      const sameLen = artifact.parents.length === input.expectedParents.length;
      const allMatch =
        sameLen &&
        artifact.parents.every((p, idx) => p === input.expectedParents![idx]);
      if (!allMatch) {
        return err({
          code: "BindingMismatch",
          message: "Artifact parents do not match expected parents",
          artifactDigest,
          field: "parents",
          expected: input.expectedParents.join(","),
          actual: artifact.parents.join(","),
        });
      }
    }

    // V3 — Explicit approval target digest check
    if (
      input.expectedTargetDigest !== undefined &&
      artifact.kind === "approval" &&
      artifact.target_digest !== input.expectedTargetDigest
    ) {
      return err({
        code: "BindingMismatch",
        message: "Approval target_digest does not match expected target digest",
        artifactDigest,
        field: "target_digest",
        expected: input.expectedTargetDigest,
        actual: artifact.target_digest,
      });
    }

    // V3 — All referenced parents must exist in this repository & V4 causal monotonicity
    for (const parentDigest of artifact.parents) {
      const parentEntry = ctx.getArtifact(parentDigest);
      if (!parentEntry) {
        return err({
          code: "BindingMismatch",
          message: `Parent artifact "${parentDigest}" does not exist in repository "${ctx.bedstoneId}"`,
          artifactDigest,
          field: "parents",
          actual: parentDigest,
        });
      }
      if (artifact.signed_at < parentEntry.artifact.signed_at) {
        return err({
          code: "BindingMismatch",
          message: `Causal monotonicity violated: artifact signed_at (${artifact.signed_at}) < parent "${parentDigest}" signed_at (${parentEntry.artifact.signed_at})`,
          artifactDigest,
          field: "signed_at",
          expected: `>=${parentEntry.artifact.signed_at}`,
          actual: String(artifact.signed_at),
        });
      }
    }

    // V1 — Resolve governing policy:
    // - Every policy artifact MUST descend from the single repository-wide active policy lineage
    //   and authorize against activePolicy (never a stale pre-update/pre-revocation branch policy).
    // - ALL committed branch artifacts (commit, promote on ANY ref) authorize against the
    //   repository-wide activePolicy so a revoked key can never bypass revocation on main or any side ref.
    // - Non-branch artifacts (stage, ticket_delta, note, alert, approval) verify against their mandatory pinned policy_ref.
    const activePolicy =
      ctx.activePolicy ?? ctx.getPolicyAtArtifact(ctx.activePolicyDigest);
    if (!activePolicy) {
      return err({
        code: "CorruptProjection",
        message: `No active policy recorded for activePolicyDigest "${ctx.activePolicyDigest}"`,
        field: "activePolicy",
      });
    }
    const activePolicyEntry = ctx.getArtifact(ctx.activePolicyDigest);
    activePolicySignedAt = activePolicyEntry?.artifact.signed_at;

    const firstParent = artifact.parents[0]!;
    const isBranchArtifact =
      artifact.kind === "policy" ||
      artifact.kind === "commit" ||
      artifact.kind === "promote";

    let resolvedPolicyRef: string;
    if (artifact.kind === "policy") {
      for (const parentDigest of artifact.parents) {
        const parentEntry = ctx.getArtifact(parentDigest);
        if (
          !parentEntry ||
          !COMMITTED_PARENT_KINDS.has(parentEntry.artifact.kind)
        ) {
          return err({
            code: "BindingMismatch",
            message: `Policy artifact parent "${parentDigest}" has unchained kind "${parentEntry?.artifact.kind ?? "unknown"}"; policy parents must be committed artifacts (inception, policy, commit, or promote)`,
            artifactDigest,
            field: "parents",
            expected: "inception|policy|commit|promote",
            actual: parentEntry?.artifact.kind ?? parentDigest,
          });
        }
      }
      const parentPolicyDigest = ctx.getPolicyDigestAtArtifact(firstParent);
      if (!parentPolicyDigest) {
        return err({
          code: "CorruptProjection",
          message: `No active policy recorded for parent "${firstParent}"`,
          field: "policyAtArtifact",
        });
      }
      if (parentPolicyDigest !== ctx.activePolicyDigest) {
        return err({
          code: "HeadMismatch",
          message: `Policy artifact parent "${firstParent}" is governed by stale policy "${parentPolicyDigest}", must descend from current active policy "${ctx.activePolicyDigest}"`,
          artifactDigest,
          ref: artifact.ref,
          expectedHead: ctx.activePolicyDigest,
          actualParent: firstParent,
        });
      }
      if (
        activePolicyEntry &&
        artifact.signed_at < activePolicyEntry.artifact.signed_at
      ) {
        return err({
          code: "BindingMismatch",
          message: `Causal monotonicity violated: policy signed_at (${artifact.signed_at}) < active policy "${ctx.activePolicyDigest}" signed_at (${activePolicyEntry.artifact.signed_at})`,
          artifactDigest,
          field: "signed_at",
          expected: `>=${activePolicyEntry.artifact.signed_at}`,
          actual: String(artifact.signed_at),
        });
      }
      if (artifact.policy_ref !== undefined) {
        const refEntry = ctx.getArtifact(artifact.policy_ref);
        if (
          !refEntry ||
          (refEntry.artifact.kind !== "inception" &&
            refEntry.artifact.kind !== "policy")
        ) {
          return err({
            code: "BindingMismatch",
            message: `policy_ref "${artifact.policy_ref}" must reference an existing committed inception or policy artifact`,
            artifactDigest,
            field: "policy_ref",
            actual: artifact.policy_ref,
          });
        }
        if (artifact.policy_ref !== ctx.activePolicyDigest) {
          return err({
            code: "BindingMismatch",
            message: `Policy artifact policy_ref "${artifact.policy_ref}" must equal current active policy ("${ctx.activePolicyDigest}")`,
            artifactDigest,
            field: "policy_ref",
            expected: ctx.activePolicyDigest,
            actual: artifact.policy_ref,
          });
        }
      }
      resolvedPolicyRef = ctx.activePolicyDigest;
      effectivePolicy = activePolicy;
    } else if (isBranchArtifact) {
      const governingPolicy = activePolicy;
      const governingPolicyDigest = ctx.activePolicyDigest;
      if (
        activePolicyEntry &&
        artifact.signed_at < activePolicyEntry.artifact.signed_at
      ) {
        return err({
          code: "BindingMismatch",
          message: `Causal monotonicity violated: committed artifact signed_at (${artifact.signed_at}) < active policy "${ctx.activePolicyDigest}" signed_at (${activePolicyEntry.artifact.signed_at})`,
          artifactDigest,
          field: "signed_at",
          expected: `>=${activePolicyEntry.artifact.signed_at}`,
          actual: String(artifact.signed_at),
        });
      }
      if (artifact.policy_ref !== undefined) {
        const refEntry = ctx.getArtifact(artifact.policy_ref);
        if (
          !refEntry ||
          (refEntry.artifact.kind !== "inception" &&
            refEntry.artifact.kind !== "policy")
        ) {
          return err({
            code: "BindingMismatch",
            message: `policy_ref "${artifact.policy_ref}" must reference an existing committed inception or policy artifact`,
            artifactDigest,
            field: "policy_ref",
            actual: artifact.policy_ref,
          });
        }
        if (artifact.policy_ref !== governingPolicyDigest) {
          return err({
            code: "BindingMismatch",
            message: `Committed artifact policy_ref "${artifact.policy_ref}" does not match current active policy ("${governingPolicyDigest}")`,
            artifactDigest,
            field: "policy_ref",
            expected: governingPolicyDigest,
            actual: artifact.policy_ref,
          });
        }
      }
      resolvedPolicyRef = governingPolicyDigest;
      effectivePolicy = governingPolicy;
    } else {
      const refEntry = ctx.getArtifact(artifact.policy_ref);
      if (!refEntry) {
        return err({
          code: "BindingMismatch",
          message: `policy_ref "${artifact.policy_ref}" does not exist in repository "${ctx.bedstoneId}"`,
          artifactDigest,
          field: "policy_ref",
          actual: artifact.policy_ref,
        });
      }
      if (
        refEntry.artifact.kind !== "inception" &&
        refEntry.artifact.kind !== "policy"
      ) {
        return err({
          code: "BindingMismatch",
          message: `policy_ref "${artifact.policy_ref}" references a "${refEntry.artifact.kind}" artifact, expected "inception" or "policy"`,
          artifactDigest,
          field: "policy_ref",
          expected: "inception|policy",
          actual: refEntry.artifact.kind,
        });
      }
      if (artifact.signed_at < refEntry.artifact.signed_at) {
        return err({
          code: "BindingMismatch",
          message: `Causal monotonicity violated: artifact signed_at (${artifact.signed_at}) < policy_ref "${artifact.policy_ref}" signed_at (${refEntry.artifact.signed_at})`,
          artifactDigest,
          field: "signed_at",
          expected: `>=${refEntry.artifact.signed_at}`,
          actual: String(artifact.signed_at),
        });
      }
      const pinnedPolicy = ctx.getPolicyAtArtifact(artifact.policy_ref);
      if (!pinnedPolicy) {
        return err({
          code: "CorruptProjection",
          message: `No policy recorded for policy_ref "${artifact.policy_ref}"`,
          field: "policyAtArtifact",
        });
      }
      resolvedPolicyRef = artifact.policy_ref;
      effectivePolicy = pinnedPolicy;
    }

    // Live ingestion policy head enforcement (V1 / V3)
    const expectedPolicyRef =
      input.expectedPolicyRef ?? options?.expectedPolicyRef;
    if (
      expectedPolicyRef !== undefined &&
      resolvedPolicyRef !== expectedPolicyRef
    ) {
      return err({
        code: "BindingMismatch",
        message: `Artifact policy_ref "${resolvedPolicyRef}" does not match expected policy_ref "${expectedPolicyRef}"`,
        artifactDigest,
        field: "policy_ref",
        expected: expectedPolicyRef,
        actual: resolvedPolicyRef,
      });
    }
    const enforceActivePolicyHead =
      options?.requireActivePolicyHead ?? isLiveMode;
    if (
      enforceActivePolicyHead &&
      !isBranchArtifact &&
      resolvedPolicyRef !== ctx.activePolicyDigest
    ) {
      return err({
        code: "BindingMismatch",
        message: `Live ingestion requires policy_ref to equal current active policy head "${ctx.activePolicyDigest}", got "${resolvedPolicyRef}"`,
        artifactDigest,
        field: "policy_ref",
        expected: ctx.activePolicyDigest,
        actual: resolvedPolicyRef,
      });
    }

    rpId = ctx.rpId;
    allowedOrigins = ctx.allowedOrigins;
    artifactPolicy = artifact.kind === "policy" ? artifact.policy : effectivePolicy;
    artifactPolicyDigest = artifact.kind === "policy" ? artifactDigest : resolvedPolicyRef;

    // Kind-specific cryptographic binding, CAS, and blob checks
    switch (artifact.kind) {
      case "policy": {
        const currentHead = ctx.getRefHead(artifact.ref);
        if (currentHead !== undefined && currentHead !== firstParent) {
          return err({
            code: "HeadMismatch",
            message: `Ref "${artifact.ref}" head is "${currentHead}", cannot advance from "${firstParent}"`,
            artifactDigest,
            ref: artifact.ref,
            expectedHead: currentHead,
            actualParent: firstParent,
          });
        }
        // V2 — Check self-authorization BEFORE role/quorum check
        const selfAuthRes = checkPolicySelfAuthorization(
          artifact,
          artifactDigest,
          effectivePolicy,
          clockNow,
        );
        if (!selfAuthRes.ok) {
          return selfAuthRes;
        }
        const quorum = effectivePolicy.policyQuorum ?? effectivePolicy.promotionQuorum;
        requiredRoles = quorum.roles ?? ["promoter"];
        requiredQuorumK = quorum.k;
        if (
          isMonotonicEmergencyRevocation(
            effectivePolicy,
            artifact.policy,
            artifact.signed_at,
          )
        ) {
          emergencyRevocationRule = effectivePolicy.emergencyRevocation;
        }
        break;
      }

      case "commit": {
        const tdRes = await computeTreeDigest(artifact.tree, ports.crypto);
        if (!tdRes.ok) return tdRes;
        if (tdRes.value !== artifact.tree_digest) {
          return err({
            code: "BindingMismatch",
            message: "Commit tree_digest does not match canonical hash of tree",
            artifactDigest,
            field: "tree_digest",
            expected: tdRes.value,
            actual: artifact.tree_digest,
          });
        }
        const currentHead = ctx.getRefHead(artifact.ref);
        if (currentHead !== undefined && currentHead !== firstParent) {
          return err({
            code: "HeadMismatch",
            message: `Ref "${artifact.ref}" head is "${currentHead}", cannot commit from "${firstParent}"`,
            artifactDigest,
            ref: artifact.ref,
            expectedHead: currentHead,
            actualParent: firstParent,
          });
        }
        const commitApplicableGates = getApplicableApprovalGates(
          artifact.ref,
          effectivePolicy,
        );
        if (commitApplicableGates.length > 0) {
          return err({
            code: "InsufficientRole",
            message: `Direct commit to ref "${artifact.ref}" is not permitted while approval gates [${commitApplicableGates.map((g) => g.scope).join(", ")}] apply; use stage and approval-backed promote`,
            artifactDigest,
            requiredRoles: effectivePolicy.promotionQuorum.roles ?? ["promoter"],
            kind: "commit",
            ref: artifact.ref,
          });
        }
        const blobCheck = await verifyTreeBlobs(
          artifact.tree,
          ports,
          requireBlobs,
          verifiedBlobs,
        );
        if (!blobCheck.ok) return blobCheck;

        if (effectivePolicy.pathRules !== undefined && effectivePolicy.pathRules.length > 0) {
          const refTree = ctx.getRefTree(artifact.ref);
          const parentTree =
            refTree !== undefined
              ? refTree
              : resolveTreeAtArtifactFromContext(ctx, firstParent, true);
          changedPathsForTreeMutation = diffTrees(parentTree, artifact.tree).entries.map(
            (e) => e.path,
          );
        }
        resultingTree = artifact.tree;
        resultingTreeDigest = artifact.tree_digest;
        requiredRoles = defaultRolesForKind("commit", effectivePolicy, artifact.ref);
        requiredQuorumK =
          isProtectedRef(artifact.ref, effectivePolicy) &&
          effectivePolicy.promotionQuorum.k > 1
            ? effectivePolicy.promotionQuorum.k
            : 1;
        break;
      }

      case "stage": {
        if (artifact.base_commit !== firstParent) {
          return err({
            code: "BindingMismatch",
            message: "Stage base_commit must match parents[0]",
            artifactDigest,
            field: "base_commit",
            expected: firstParent,
            actual: artifact.base_commit,
          });
        }
        const tdRes = await computeTreeDigest(artifact.tree, ports.crypto);
        if (!tdRes.ok) return tdRes;
        if (tdRes.value !== artifact.tree_digest) {
          return err({
            code: "BindingMismatch",
            message: "Stage tree_digest does not match canonical hash of tree",
            artifactDigest,
            field: "tree_digest",
            expected: tdRes.value,
            actual: artifact.tree_digest,
          });
        }
        const blobCheck = await verifyTreeBlobs(
          artifact.tree,
          ports,
          requireBlobs,
          verifiedBlobs,
        );
        if (!blobCheck.ok) return blobCheck;

        resultingTree = artifact.tree;
        resultingTreeDigest = artifact.tree_digest;
        requiredRoles = defaultRolesForKind("stage", effectivePolicy);
        requiredQuorumK = 1;
        break;
      }

      case "promote": {
        const stage = ctx.getStage(artifact.stage_digest);
        if (!stage) {
          return err({
            code: "BindingMismatch",
            message: `Stage artifact "${artifact.stage_digest}" does not exist in repository`,
            artifactDigest,
            field: "stage_digest",
            actual: artifact.stage_digest,
          });
        }
        // V4 — Causal monotonicity: stage.signed_at <= promote.signed_at
        if (artifact.signed_at < stage.signedAt) {
          return err({
            code: "BindingMismatch",
            message: `Causal monotonicity violated: promote signed_at (${artifact.signed_at}) < stage "${artifact.stage_digest}" signed_at (${stage.signedAt})`,
            artifactDigest,
            field: "signed_at",
            expected: `>=${stage.signedAt}`,
            actual: String(artifact.signed_at),
          });
        }
        if (stage.targetRef !== undefined && stage.targetRef !== artifact.ref) {
          return err({
            code: "BindingMismatch",
            message: `Stage "${artifact.stage_digest}" targets ref "${stage.targetRef}", cannot promote onto "${artifact.ref}"`,
            artifactDigest,
            field: "ref",
            expected: stage.targetRef,
            actual: artifact.ref,
          });
        }
        for (const parentDigest of artifact.parents) {
          const parentEntry = ctx.getArtifact(parentDigest);
          if (!parentEntry || !COMMITTED_PARENT_KINDS.has(parentEntry.artifact.kind)) {
            return err({
              code: "BindingMismatch",
              message: `Promote parent "${parentDigest}" must be a committed inception, policy, commit, or promote artifact`,
              artifactDigest,
              field: "parents",
              actual: parentEntry?.artifact.kind ?? parentDigest,
            });
          }
        }
        const currentHead = ctx.getRefHead(artifact.ref);
        if (currentHead !== undefined && currentHead !== firstParent) {
          return err({
            code: "HeadMismatch",
            message: `Ref "${artifact.ref}" head is "${currentHead}", cannot promote onto "${firstParent}"`,
            artifactDigest,
            ref: artifact.ref,
            expectedHead: currentHead,
            actualParent: firstParent,
          });
        }
        if (stage.status === "promoted") {
          return err({
            code: "BindingMismatch",
            message: `Stage "${artifact.stage_digest}" was already promoted by "${String(stage.promotedByDigest)}"; a stage can be promoted once`,
            artifactDigest,
            field: "stage_digest",
            actual: artifact.stage_digest,
          });
        }
        if (isStageExpiredAt(stage, artifact.signed_at)) {
          return err({
            code: "BindingMismatch",
            message: `Stage "${artifact.stage_digest}" expired: promote signed_at (${artifact.signed_at}) must be before stage signed_at (${stage.signedAt}) + ttl_ms (${String(stage.ttlMs)})`,
            artifactDigest,
            field: "signed_at",
            expected: `<${stage.signedAt + stage.ttlMs!}`,
            actual: String(artifact.signed_at),
          });
        }
        promoteApplicableGates = getApplicableApprovalGates(
          artifact.ref,
          effectivePolicy,
        );
        if (artifact.approval_digests !== undefined || promoteApplicableGates.length > 0) {
          if (artifact.parents.length !== 1) {
            return err({
              code: "BindingMismatch",
              message: "Approval-backed or gated promote must be fast-forward (parents.length === 1)",
              artifactDigest,
              field: "parents",
              expected: "1",
              actual: String(artifact.parents.length),
            });
          }
          if (artifact.tree_digest !== stage.treeDigest) {
            return err({
              code: "BindingMismatch",
              message: "Approval-backed or gated promote tree_digest must match promoted stage tree_digest",
              artifactDigest,
              field: "tree_digest",
              expected: stage.treeDigest,
              actual: artifact.tree_digest,
            });
          }
        }
        if (artifact.approval_digests !== undefined) {
          resolvedApprovalEntries = [];
          for (const appDigest of artifact.approval_digests) {
            const appEntry = ctx.getArtifact(appDigest);
            if (!appEntry || appEntry.artifact.kind !== "approval") {
              return err({
                code: "BindingMismatch",
                message: `Referenced approval digest "${appDigest}" does not resolve to an existing verified approval artifact`,
                artifactDigest,
                field: "approval_digests",
                actual: appDigest,
              });
            }
            const appArt = appEntry.artifact;
            if (appArt.decision !== "approved") {
              return err({
                code: "BindingMismatch",
                message: `Referenced approval "${appDigest}" has decision "${appArt.decision}", expected "approved"`,
                artifactDigest,
                field: "approval_digests",
                expected: "approved",
                actual: appArt.decision,
              });
            }
            if (appArt.target_digest !== artifact.stage_digest) {
              return err({
                code: "BindingMismatch",
                message: `Referenced approval "${appDigest}" targets "${appArt.target_digest}", expected stage "${artifact.stage_digest}"`,
                artifactDigest,
                field: "approval_digests",
                expected: artifact.stage_digest,
                actual: appArt.target_digest,
              });
            }
            if (appArt.signed_at < stage.signedAt || appArt.signed_at > artifact.signed_at) {
              return err({
                code: "BindingMismatch",
                message: `Referenced approval "${appDigest}" signed_at (${appArt.signed_at}) must fall within [stage.signed_at (${stage.signedAt}), promote.signed_at (${artifact.signed_at})]`,
                artifactDigest,
                field: "approval_digests",
                expected: `[${stage.signedAt}, ${artifact.signed_at}]`,
                actual: String(appArt.signed_at),
              });
            }
            resolvedApprovalEntries.push({ seq: appEntry.seq, digest: appDigest, artifact: appArt });
          }
        }
        if (artifact.parents.length === 1) {
          if (stage.baseCommit !== firstParent) {
            return err({
              code: "HeadMismatch",
              message: `Stage base_commit "${stage.baseCommit}" does not match current ref head "${firstParent}"`,
              artifactDigest,
              ref: artifact.ref,
              expectedHead: firstParent,
              actualParent: stage.baseCommit,
            });
          }
          if (artifact.tree !== undefined) {
            const tdRes = await computeTreeDigest(artifact.tree, ports.crypto);
            if (!tdRes.ok) return tdRes;
            if (tdRes.value !== artifact.tree_digest) {
              return err({
                code: "BindingMismatch",
                message: "Promote tree_digest does not match canonical hash of tree",
                artifactDigest,
                field: "tree_digest",
                expected: tdRes.value,
                actual: artifact.tree_digest,
              });
            }
            if (artifact.tree_digest !== stage.treeDigest) {
              return err({
                code: "BindingMismatch",
                message: "Promote tree_digest does not match promoted stage tree_digest",
                artifactDigest,
                field: "tree_digest",
                expected: stage.treeDigest,
                actual: artifact.tree_digest,
              });
            }
            const blobCheck = await verifyTreeBlobs(
              artifact.tree,
              ports,
              requireBlobs,
              verifiedBlobs,
            );
            if (!blobCheck.ok) return blobCheck;
          } else {
            if (artifact.tree_digest !== stage.treeDigest) {
              return err({
                code: "BindingMismatch",
                message: "Promote tree_digest does not match promoted stage tree_digest",
                artifactDigest,
                field: "tree_digest",
                expected: stage.treeDigest,
                actual: artifact.tree_digest,
              });
            }
            const blobCheck = await verifyTreeBlobs(
              stage.tree,
              ports,
              requireBlobs,
              verifiedBlobs,
            );
            if (!blobCheck.ok) return blobCheck;
          }
        } else {
          if (!artifact.parents.includes(stage.baseCommit)) {
            return err({
              code: "HeadMismatch",
              message: `Stage base_commit "${stage.baseCommit}" must match one of the merge promote parents`,
              artifactDigest,
              ref: artifact.ref,
              expectedHead: firstParent,
              actualParent: stage.baseCommit,
            });
          }
          if (artifact.tree === undefined) {
            return err({
              code: "BindingMismatch",
              message:
                "Multi-parent merge promote must explicitly supply merged tree matching tree_digest",
              artifactDigest,
              field: "tree",
            });
          }
          const tdRes = await computeTreeDigest(artifact.tree, ports.crypto);
          if (!tdRes.ok) return tdRes;
          if (tdRes.value !== artifact.tree_digest) {
            return err({
              code: "BindingMismatch",
              message: "Promote tree_digest does not match canonical hash of merged tree",
              artifactDigest,
              field: "tree_digest",
              expected: tdRes.value,
              actual: artifact.tree_digest,
            });
          }
          if (effectivePolicy.promotionQuorum.distinctFromAuthor === true) {
            const parentTrees = artifact.parents.map((p) =>
              resolveTreeAtArtifactFromContext(ctx, p, true),
            );
            const matchesVerbatim = (
              sourceTree: FileTree,
              filePath: string,
              target: {
                readonly sha256: string;
                readonly size: number;
                readonly mode: string;
              },
            ): boolean => {
              const candidate = getOwn(sourceTree, filePath);
              return (
                candidate !== undefined &&
                candidate.sha256 === target.sha256 &&
                candidate.size === target.size &&
                candidate.mode === target.mode
              );
            };
            for (const [filePath, entry] of Object.entries(artifact.tree)) {
              const inStage = matchesVerbatim(stage.tree, filePath, entry);
              const inParent =
                !inStage &&
                parentTrees.some((pt) => matchesVerbatim(pt, filePath, entry));
              if (!inStage && !inParent) {
                return err({
                  code: "BindingMismatch",
                  message: `Multi-parent merge promote under distinctFromAuthor=true cannot introduce entry "${filePath}" not present verbatim in the promoted stage or merge parents`,
                  artifactDigest,
                  field: "tree",
                  actual: filePath,
                });
              }
            }
            const baseParentIdx = artifact.parents.indexOf(stage.baseCommit);
            const baseTree = parentTrees[baseParentIdx]!;
            const nonBaseParentTrees: FileTree[] = [];
            for (let i = 0; i < artifact.parents.length; i++) {
              if (artifact.parents[i] !== stage.baseCommit) {
                nonBaseParentTrees.push(parentTrees[i]!);
              }
            }
            const headTree = parentTrees[0]!;
            const protectedPaths = new Set<string>([
              ...Object.keys(headTree),
              ...Object.keys(stage.tree),
            ]);
            for (const filePath of protectedPaths) {
              if (getOwn(artifact.tree, filePath) !== undefined) {
                continue;
              }
              const inBase = getOwn(baseTree, filePath) !== undefined;
              const deletedInStage =
                inBase && getOwn(stage.tree, filePath) === undefined;
              const deletedInNonBaseParent =
                inBase &&
                nonBaseParentTrees.some(
                  (pt) => getOwn(pt, filePath) === undefined,
                );
              if (!deletedInStage && !deletedInNonBaseParent) {
                return err({
                  code: "BindingMismatch",
                  message: `Multi-parent merge promote under distinctFromAuthor=true cannot unilaterally delete "${filePath}" without deletion in the promoted stage or a merge parent`,
                  artifactDigest,
                  field: "tree",
                  actual: filePath,
                });
              }
            }
          }
          const blobCheck = await verifyTreeBlobs(
            artifact.tree,
            ports,
            requireBlobs,
            verifiedBlobs,
          );
          if (!blobCheck.ok) return blobCheck;
        }

        resultingTree = artifact.tree ?? stage.tree;
        resultingTreeDigest = artifact.tree_digest;
        if (effectivePolicy.pathRules !== undefined && effectivePolicy.pathRules.length > 0) {
          const parentTree =
            ctx.getRefTree(artifact.ref) ??
            resolveTreeAtArtifactFromContext(ctx, firstParent);
          changedPathsForTreeMutation = diffTrees(parentTree, resultingTree).entries.map(
            (e) => e.path,
          );
        }

        const quorum = effectivePolicy.promotionQuorum;
        requiredRoles = quorum.roles ?? ["promoter"];
        requiredQuorumK = quorum.k;
        distinctFromAuthor = quorum.distinctFromAuthor === true;
        if (
          promoteApplicableGates.length > 0 &&
          effectivePolicy.approvalGateExecutorRoles !== undefined
        ) {
          gateExecutorRoles = effectivePolicy.approvalGateExecutorRoles;
        }
        stageAuthorExclusions = collectStageAuthorExclusions(
          stage,
          ctx.getArtifact(artifact.stage_digest),
          ctx.getPolicyAtArtifact(stage.policyRef),
          effectivePolicy,
        );
        break;
      }

      case "ticket_delta": {
        if (artifact.prev_ticket_delta !== undefined) {
          const prevEntry = ctx.getArtifact(artifact.prev_ticket_delta);
          if (!prevEntry) {
            return err({
              code: "BindingMismatch",
              message: `Referenced prev_ticket_delta "${artifact.prev_ticket_delta}" does not exist in repository`,
              artifactDigest,
              field: "prev_ticket_delta",
              actual: artifact.prev_ticket_delta,
            });
          }
          if (prevEntry.artifact.kind !== "ticket_delta") {
            return err({
              code: "BindingMismatch",
              message: `Referenced prev_ticket_delta "${artifact.prev_ticket_delta}" has kind "${prevEntry.artifact.kind}", expected "ticket_delta"`,
              artifactDigest,
              field: "prev_ticket_delta",
              expected: "ticket_delta",
              actual: prevEntry.artifact.kind,
            });
          }
          if (prevEntry.artifact.ticket_id !== artifact.ticket_id) {
            return err({
              code: "BindingMismatch",
              message: `Referenced prev_ticket_delta "${artifact.prev_ticket_delta}" belongs to ticket "${prevEntry.artifact.ticket_id}", expected "${artifact.ticket_id}"`,
              artifactDigest,
              field: "prev_ticket_delta",
              expected: artifact.ticket_id,
              actual: prevEntry.artifact.ticket_id,
            });
          }
          if (artifact.signed_at < prevEntry.artifact.signed_at) {
            return err({
              code: "BindingMismatch",
              message: `ticket_delta signed_at (${artifact.signed_at}) precedes prev_ticket_delta signed_at (${prevEntry.artifact.signed_at})`,
              artifactDigest,
              field: "prev_ticket_delta",
              expected: `>= ${prevEntry.artifact.signed_at}`,
              actual: String(artifact.signed_at),
            });
          }
          if (isLiveMode) {
            const currentTicketHead = ctx.getTicketLastDelta?.(artifact.ticket_id);
            if (
              currentTicketHead !== undefined &&
              currentTicketHead !== artifact.prev_ticket_delta
            ) {
              return err({
                code: "HeadMismatch",
                message: `Ticket "${artifact.ticket_id}" head is "${currentTicketHead}", cannot chain from "${artifact.prev_ticket_delta}"`,
                artifactDigest,
                expectedHead: currentTicketHead,
                actualParent: artifact.prev_ticket_delta,
              });
            }
          }
        }
        requiredRoles = defaultRolesForKind(artifact.kind, effectivePolicy);
        requiredQuorumK = 1;
        break;
      }

      case "alert": {
        if (artifact.resolves_alert !== undefined) {
          const targetAlert = ctx.getArtifact(artifact.resolves_alert);
          if (!targetAlert || targetAlert.artifact.kind !== "alert") {
            return err({
              code: "BindingMismatch",
              message: `Alert resolves_alert "${artifact.resolves_alert}" does not reference an existing alert artifact`,
              artifactDigest,
              field: "resolves_alert",
              actual: artifact.resolves_alert,
            });
          }
          resolvedAlertEntry = targetAlert;
        }
        requiredRoles = defaultRolesForKind(artifact.kind, effectivePolicy);
        requiredQuorumK = 1;
        break;
      }

      case "note":
      case "approval": {
        requiredRoles = defaultRolesForKind(artifact.kind, effectivePolicy);
        requiredQuorumK = 1;
        break;
      }
    }
  }

  // 5. Verify signatures (V4 key windows & revocation, Role/delegation checks, V5 WebAuthn, Ed25519)
  const verifiedSigners = new Set<string>();
  const verifiedEntries: Array<{
    readonly signerId: string;
    readonly keyFp: string;
    readonly roles: readonly Role[];
  }> = [];
  let verifiedDelegation: VerifiedDelegationAttribution | undefined;

  for (const sig of artifact.signatures) {
    if (sig.algorithm === "delegated-ed25519") {
      // 1. Strict kind ceiling: only stage, ticket_delta, note, alert are delegatable
      if (!DELEGATABLE_KIND_SET.has(artifact.kind) || ctx === null) {
        return err({
          code: "InsufficientRole",
          message: `Artifact kind "${artifact.kind}" cannot be signed via delegated-ed25519 (allowed: ${DELEGATABLE_ARTIFACT_KINDS.join(", ")})`,
          artifactDigest,
          signerId: sig.signer_id,
          requiredRoles,
          kind: artifact.kind,
          ...("ref" in artifact ? { ref: artifact.ref } : {}),
        });
      }

      const delegation = sig.delegation;

      // 2. Binding checks & defense-in-depth against nested delegation
      if (sig.signer_id !== delegation.delegate_id) {
        return err({
          code: "BindingMismatch",
          message: `Delegated signature signer_id "${sig.signer_id}" does not match delegation.delegate_id "${delegation.delegate_id}"`,
          artifactDigest,
          field: "signatures.signer_id",
          expected: delegation.delegate_id,
          actual: sig.signer_id,
        });
      }
      if (Object.hasOwn(effectivePolicy.signers, delegation.delegate_id)) {
        return err({
          code: "BindingMismatch",
          message: `Delegation delegate_id "${delegation.delegate_id}" cannot match an existing registered signer in the governing policy`,
          artifactDigest,
          field: "delegation.delegate_id",
          actual: delegation.delegate_id,
        });
      }
      if (
        artifact.kind === "alert" &&
        artifact.resolves_alert !== undefined &&
        resolvedAlertEntry !== undefined
      ) {
        const targetDel = resolvedAlertEntry.delegation;
        const sameDelegate =
          targetDel !== undefined &&
          targetDel.issuerId === delegation.issuer_id &&
          targetDel.delegateId === delegation.delegate_id;
        if (!sameDelegate) {
          return err({
            code: "InsufficientRole",
            message: `Delegated alert signer "${delegation.delegate_id}" (issuer "${delegation.issuer_id}") cannot resolve alert "${artifact.resolves_alert}" authored by another signer`,
            artifactDigest,
            signerId: delegation.delegate_id,
            kind: artifact.kind,
          });
        }
      }
      if (delegation.issuer_signature.signer_id !== delegation.issuer_id) {
        return err({
          code: "BindingMismatch",
          message: `Delegation issuer_signature.signer_id "${delegation.issuer_signature.signer_id}" does not match delegation.issuer_id "${delegation.issuer_id}"`,
          artifactDigest,
          field: "delegation.issuer_signature.signer_id",
          expected: delegation.issuer_id,
          actual: delegation.issuer_signature.signer_id,
        });
      }
      if (
        delegation.issuer_signature.algorithm !== "ed25519" &&
        delegation.issuer_signature.algorithm !== "webauthn-es256"
      ) {
        return err({
          code: "InvalidManifest",
          message: "Nested delegation inside delegation.issuer_signature is not permitted",
          artifactDigest,
          path: "$.signatures.delegation.issuer_signature.algorithm",
        });
      }

      // 3. Repo & policy binding
      if (delegation.bedstone_id !== ctx.bedstoneId) {
        return err({
          code: "BindingMismatch",
          message: `Delegation certificate bedstone_id "${delegation.bedstone_id}" does not match repository "${ctx.bedstoneId}"`,
          artifactDigest,
          field: "delegation.bedstone_id",
          expected: ctx.bedstoneId,
          actual: delegation.bedstone_id,
        });
      }
      const certPolicyRefEntry = ctx.getArtifact(delegation.policy_ref);
      if (
        !certPolicyRefEntry ||
        (certPolicyRefEntry.artifact.kind !== "inception" &&
          certPolicyRefEntry.artifact.kind !== "policy")
      ) {
        return err({
          code: "BindingMismatch",
          message: `Delegation policy_ref "${delegation.policy_ref}" must reference an existing committed inception or policy artifact`,
          artifactDigest,
          field: "delegation.policy_ref",
          actual: delegation.policy_ref,
        });
      }
      if (delegation.issued_at < certPolicyRefEntry.artifact.signed_at) {
        return err({
          code: "BindingMismatch",
          message: `Causal monotonicity violated: delegation issued_at (${delegation.issued_at}) < policy_ref "${delegation.policy_ref}" signed_at (${certPolicyRefEntry.artifact.signed_at})`,
          artifactDigest,
          field: "delegation.issued_at",
          expected: `>=${certPolicyRefEntry.artifact.signed_at}`,
          actual: String(delegation.issued_at),
        });
      }

      // 4. Issuer lookup & V4 checks against governing effectivePolicy
      const issuer = getOwn(effectivePolicy.signers, delegation.issuer_id);
      if (!issuer || issuer.delegation === undefined) {
        return err({
          code: "InsufficientRole",
          message: !issuer
            ? `Delegation issuer "${delegation.issuer_id}" is not registered in the governing policy`
            : `Signer "${delegation.issuer_id}" does not have delegation authority configured in the governing policy`,
          artifactDigest,
          signerId: delegation.issuer_id,
          kind: artifact.kind,
        });
      }

      if (
        isRevokedInPolicy(issuer, delegation.issued_at) ||
        isRevokedInPolicy(issuer, artifact.signed_at) ||
        (clockNow !== undefined && isRevokedInPolicy(issuer, clockNow))
      ) {
        return err({
          code: "KeyRevoked",
          message: `Delegation issuer "${delegation.issuer_id}" is revoked in governing policy`,
          artifactDigest,
          signerId: delegation.issuer_id,
          ...(issuer.revokedAt !== undefined ? { revokedAt: issuer.revokedAt } : {}),
        });
      }

      if (!isWithinValidityWindow(issuer, delegation.issued_at)) {
        return err({
          code: "KeyExpired",
          message: `Delegation issuer "${delegation.issuer_id}" is outside its validity window at delegation issued_at ${delegation.issued_at}`,
          artifactDigest,
          signerId: delegation.issuer_id,
          timestamp: delegation.issued_at,
          ...(issuer.notBefore !== undefined ? { notBefore: issuer.notBefore } : {}),
          ...(issuer.notAfter !== undefined ? { notAfter: issuer.notAfter } : {}),
        });
      }
      if (!isWithinValidityWindow(issuer, artifact.signed_at)) {
        return err({
          code: "KeyExpired",
          message: `Delegation issuer "${delegation.issuer_id}" is outside its validity window at artifact signed_at ${artifact.signed_at}`,
          artifactDigest,
          signerId: delegation.issuer_id,
          timestamp: artifact.signed_at,
          ...(issuer.notBefore !== undefined ? { notBefore: issuer.notBefore } : {}),
          ...(issuer.notAfter !== undefined ? { notAfter: issuer.notAfter } : {}),
        });
      }
      if (clockNow !== undefined && !isWithinValidityWindow(issuer, clockNow)) {
        return err({
          code: "KeyExpired",
          message: `Delegation issuer "${delegation.issuer_id}" is outside its validity window at live host clock ${clockNow}`,
          artifactDigest,
          signerId: delegation.issuer_id,
          timestamp: clockNow,
          ...(issuer.notBefore !== undefined ? { notBefore: issuer.notBefore } : {}),
          ...(issuer.notAfter !== undefined ? { notAfter: issuer.notAfter } : {}),
        });
      }

      // 5. Monotonic attenuation checks
      const issuerAuth = issuer.delegation;
      if (delegation.not_before > delegation.not_after) {
        return err({
          code: "BindingMismatch",
          message: "Delegation certificate not_before must be <= not_after",
          artifactDigest,
          field: "delegation.not_after",
        });
      }
      if (delegation.issued_at > delegation.not_after) {
        return err({
          code: "BindingMismatch",
          message: "Delegation certificate issued_at must be <= not_after",
          artifactDigest,
          field: "delegation.issued_at",
        });
      }
      if (
        issuer.notBefore !== undefined &&
        delegation.not_before < issuer.notBefore
      ) {
        return err({
          code: "KeyExpired",
          message: `Delegation certificate not_before (${delegation.not_before}) precedes issuer "${delegation.issuer_id}" notBefore (${issuer.notBefore})`,
          artifactDigest,
          signerId: delegation.issuer_id,
          timestamp: delegation.not_before,
          notBefore: issuer.notBefore,
          ...(issuer.notAfter !== undefined ? { notAfter: issuer.notAfter } : {}),
        });
      }
      if (
        issuer.notAfter !== undefined &&
        delegation.not_after > issuer.notAfter
      ) {
        return err({
          code: "KeyExpired",
          message: `Delegation certificate not_after (${delegation.not_after}) exceeds issuer "${delegation.issuer_id}" notAfter (${issuer.notAfter})`,
          artifactDigest,
          signerId: delegation.issuer_id,
          timestamp: delegation.not_after,
          ...(issuer.notBefore !== undefined ? { notBefore: issuer.notBefore } : {}),
          notAfter: issuer.notAfter,
        });
      }
      if (delegation.not_after - delegation.not_before > issuerAuth.maxTtlMs) {
        return err({
          code: "InsufficientRole",
          message: `Delegation certificate TTL (${delegation.not_after - delegation.not_before} ms) exceeds issuer maxTtlMs (${issuerAuth.maxTtlMs} ms)`,
          artifactDigest,
          signerId: delegation.issuer_id,
          kind: artifact.kind,
        });
      }

      for (const certKind of delegation.allowed_kinds) {
        if (!issuerAuth.allowedKinds.includes(certKind)) {
          return err({
            code: "InsufficientRole",
            message: `Delegation certificate kind "${certKind}" exceeds issuer allowedKinds [${issuerAuth.allowedKinds.join(", ")}]`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
      }
      if (!delegation.allowed_kinds.includes(artifact.kind as DelegatableArtifactKind)) {
        return err({
          code: "InsufficientRole",
          message: `Delegated signer "${delegation.delegate_id}" is not authorized for artifact kind "${artifact.kind}" (allowed: [${delegation.allowed_kinds.join(", ")}])`,
          artifactDigest,
          signerId: delegation.delegate_id,
          kind: artifact.kind,
        });
      }

      // Path prefix attenuation (segment-safe)
      if (issuerAuth.allowedPathPrefixes !== undefined) {
        if (
          delegation.allowed_path_prefixes === undefined ||
          delegation.allowed_path_prefixes.length === 0
        ) {
          return err({
            code: "InsufficientRole",
            message: `Delegation certificate must specify allowed_path_prefixes within issuer bounds [${issuerAuth.allowedPathPrefixes.join(", ")}]`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
        for (const certPrefix of delegation.allowed_path_prefixes) {
          const covered = issuerAuth.allowedPathPrefixes.some((parentPrefix) =>
            isPathPrefixWithin(certPrefix, parentPrefix),
          );
          if (!covered) {
            return err({
              code: "InsufficientRole",
              message: `Delegation certificate path prefix "${certPrefix}" exceeds issuer allowedPathPrefixes [${issuerAuth.allowedPathPrefixes.join(", ")}]`,
              artifactDigest,
              signerId: delegation.issuer_id,
              kind: artifact.kind,
            });
          }
        }
      }

      if (
        artifact.kind === "stage" &&
        (delegation.allowed_path_prefixes !== undefined ||
          issuerAuth.allowedPathPrefixes !== undefined)
      ) {
        if (stageChangedPaths === undefined) {
          const baseTree = resolveTreeAtArtifactFromContext(ctx, artifact.base_commit);
          stageChangedPaths = diffTrees(baseTree, artifact.tree).entries.map(
            (e) => e.path,
          );
        }
        for (const changedPath of stageChangedPaths) {
          if (delegation.allowed_path_prefixes !== undefined) {
            const matchedCert = delegation.allowed_path_prefixes.some((prefix) =>
              matchesPathPrefix(changedPath, prefix),
            );
            if (!matchedCert) {
              return err({
                code: "InsufficientRole",
                message: `Delegated stage modifies path "${changedPath}" outside certificate allowed_path_prefixes [${delegation.allowed_path_prefixes.join(", ")}]`,
                artifactDigest,
                signerId: delegation.delegate_id,
                kind: artifact.kind,
              });
            }
          }
          if (issuerAuth.allowedPathPrefixes !== undefined) {
            const matchedIssuer = issuerAuth.allowedPathPrefixes.some((prefix) =>
              matchesPathPrefix(changedPath, prefix),
            );
            if (!matchedIssuer) {
              return err({
                code: "InsufficientRole",
                message: `Delegated stage modifies path "${changedPath}" outside issuer allowedPathPrefixes [${issuerAuth.allowedPathPrefixes.join(", ")}]`,
                artifactDigest,
                signerId: delegation.issuer_id,
                kind: artifact.kind,
              });
            }
          }
        }
      }

      // Target ref attenuation
      if (issuerAuth.allowedTargetRefs !== undefined) {
        if (
          delegation.allowed_target_refs === undefined ||
          delegation.allowed_target_refs.length === 0
        ) {
          return err({
            code: "InsufficientRole",
            message: `Delegation certificate must specify allowed_target_refs within issuer bounds [${issuerAuth.allowedTargetRefs.join(", ")}]`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
        for (const certRef of delegation.allowed_target_refs) {
          if (!issuerAuth.allowedTargetRefs.includes(certRef)) {
            return err({
              code: "InsufficientRole",
              message: `Delegation certificate target ref "${certRef}" exceeds issuer allowedTargetRefs [${issuerAuth.allowedTargetRefs.join(", ")}]`,
              artifactDigest,
              signerId: delegation.issuer_id,
              kind: artifact.kind,
            });
          }
        }
      }

      if (artifact.kind === "stage") {
        if (delegation.allowed_target_refs !== undefined) {
          if (
            artifact.target_ref === undefined ||
            !delegation.allowed_target_refs.includes(artifact.target_ref)
          ) {
            return err({
              code: "InsufficientRole",
              message: `Delegated stage target_ref "${String(artifact.target_ref)}" is not permitted by certificate allowed_target_refs [${delegation.allowed_target_refs.join(", ")}]`,
              artifactDigest,
              signerId: delegation.delegate_id,
              kind: artifact.kind,
              ...(artifact.target_ref !== undefined ? { ref: artifact.target_ref } : {}),
            });
          }
        }
        if (issuerAuth.allowedTargetRefs !== undefined) {
          if (
            artifact.target_ref === undefined ||
            !issuerAuth.allowedTargetRefs.includes(artifact.target_ref)
          ) {
            return err({
              code: "InsufficientRole",
              message: `Delegated stage target_ref "${String(artifact.target_ref)}" is not permitted by issuer allowedTargetRefs [${issuerAuth.allowedTargetRefs.join(", ")}]`,
              artifactDigest,
              signerId: delegation.issuer_id,
              kind: artifact.kind,
              ...(artifact.target_ref !== undefined ? { ref: artifact.target_ref } : {}),
            });
          }
        }
      }

      // Optional stage pinning attenuation: allowedBaseCommits / allowed_base_commits
      if (issuerAuth.allowedBaseCommits !== undefined) {
        if (
          delegation.allowed_base_commits === undefined ||
          delegation.allowed_base_commits.length === 0
        ) {
          return err({
            code: "InsufficientRole",
            message: `Delegation certificate must specify allowed_base_commits within issuer bounds [${issuerAuth.allowedBaseCommits.join(", ")}]`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
        for (const certBase of delegation.allowed_base_commits) {
          if (!issuerAuth.allowedBaseCommits.includes(certBase)) {
            return err({
              code: "InsufficientRole",
              message: `Delegation certificate base commit "${certBase}" exceeds issuer allowedBaseCommits [${issuerAuth.allowedBaseCommits.join(", ")}]`,
              artifactDigest,
              signerId: delegation.issuer_id,
              kind: artifact.kind,
            });
          }
        }
      }
      if (artifact.kind === "stage") {
        if (
          delegation.allowed_base_commits !== undefined &&
          !delegation.allowed_base_commits.includes(artifact.base_commit)
        ) {
          return err({
            code: "InsufficientRole",
            message: `Delegated stage base_commit "${artifact.base_commit}" is not permitted by certificate allowed_base_commits [${delegation.allowed_base_commits.join(", ")}]`,
            artifactDigest,
            signerId: delegation.delegate_id,
            kind: artifact.kind,
          });
        }
        if (
          issuerAuth.allowedBaseCommits !== undefined &&
          !issuerAuth.allowedBaseCommits.includes(artifact.base_commit)
        ) {
          return err({
            code: "InsufficientRole",
            message: `Delegated stage base_commit "${artifact.base_commit}" is not permitted by issuer allowedBaseCommits [${issuerAuth.allowedBaseCommits.join(", ")}]`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
      }

      // Optional stage pinning attenuation: maxStageTtlMs / max_stage_ttl_ms
      if (issuerAuth.maxStageTtlMs !== undefined) {
        if (delegation.max_stage_ttl_ms === undefined) {
          return err({
            code: "InsufficientRole",
            message: `Delegation certificate must specify max_stage_ttl_ms <= issuer maxStageTtlMs (${issuerAuth.maxStageTtlMs} ms)`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
        if (delegation.max_stage_ttl_ms > issuerAuth.maxStageTtlMs) {
          return err({
            code: "InsufficientRole",
            message: `Delegation certificate max_stage_ttl_ms (${delegation.max_stage_ttl_ms} ms) exceeds issuer maxStageTtlMs (${issuerAuth.maxStageTtlMs} ms)`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
      }
      if (artifact.kind === "stage") {
        if (
          delegation.max_stage_ttl_ms !== undefined &&
          (artifact.ttl_ms === undefined ||
            artifact.ttl_ms > delegation.max_stage_ttl_ms)
        ) {
          return err({
            code: "InsufficientRole",
            message: `Delegated stage ttl_ms (${String(artifact.ttl_ms)}) must be set and <= certificate max_stage_ttl_ms (${delegation.max_stage_ttl_ms} ms)`,
            artifactDigest,
            signerId: delegation.delegate_id,
            kind: artifact.kind,
          });
        }
        if (
          issuerAuth.maxStageTtlMs !== undefined &&
          (artifact.ttl_ms === undefined ||
            artifact.ttl_ms > issuerAuth.maxStageTtlMs)
        ) {
          return err({
            code: "InsufficientRole",
            message: `Delegated stage ttl_ms (${String(artifact.ttl_ms)}) must be set and <= issuer maxStageTtlMs (${issuerAuth.maxStageTtlMs} ms)`,
            artifactDigest,
            signerId: delegation.issuer_id,
            kind: artifact.kind,
          });
        }
      }

      // 6. Certificate validity & causal monotonicity
      if (delegation.issued_at > artifact.signed_at) {
        return err({
          code: "BindingMismatch",
          message: `Causal monotonicity violated: delegation issued_at (${delegation.issued_at}) > artifact signed_at (${artifact.signed_at})`,
          artifactDigest,
          field: "delegation.issued_at",
          expected: `<=${artifact.signed_at}`,
          actual: String(delegation.issued_at),
        });
      }
      if (
        artifact.signed_at < delegation.not_before ||
        artifact.signed_at > delegation.not_after
      ) {
        return err({
          code: "KeyExpired",
          message: `Delegation certificate for "${delegation.delegate_id}" is outside its validity window [${delegation.not_before}, ${delegation.not_after}] at signed_at ${artifact.signed_at}`,
          artifactDigest,
          signerId: delegation.delegate_id,
          timestamp: artifact.signed_at,
          notBefore: delegation.not_before,
          notAfter: delegation.not_after,
        });
      }
      if (
        clockNow !== undefined &&
        (clockNow < delegation.not_before || clockNow > delegation.not_after)
      ) {
        return err({
          code: "KeyExpired",
          message: `Delegation certificate for "${delegation.delegate_id}" is outside its validity window [${delegation.not_before}, ${delegation.not_after}] at live host clock ${clockNow}`,
          artifactDigest,
          signerId: delegation.delegate_id,
          timestamp: clockNow,
          notBefore: delegation.not_before,
          notAfter: delegation.not_after,
        });
      }

      // 7. Cryptographic verification of issuer_signature over certDigest, then delegate signature over artifactDigest
      const certDigestRes = await computeDelegationCertDigest(
        delegation,
        ports.crypto,
      );
      if (!certDigestRes.ok) {
        return certDigestRes;
      }
      const certDigest = certDigestRes.value;

      const issuerSig = delegation.issuer_signature;
      if (issuerSig.algorithm !== issuer.algorithm) {
        return err({
          code: "BindingMismatch",
          message: `Delegation issuer_signature algorithm "${issuerSig.algorithm}" does not match registered algorithm "${issuer.algorithm}" for "${delegation.issuer_id}"`,
          artifactDigest,
          field: "delegation.issuer_signature.algorithm",
          expected: issuer.algorithm,
          actual: issuerSig.algorithm,
        });
      }

      if (issuerSig.algorithm === "ed25519") {
        const issuerEdRes = await verifyEd25519(
          issuer.public_key as string | Ed25519PublicKeyJwk,
          certDigest,
          issuerSig.signature,
          ports.crypto,
        );
        if (!issuerEdRes.ok) {
          return issuerEdRes;
        }
        if (!issuerEdRes.value) {
          return err({
            code: "BindingMismatch",
            message: `Delegation certificate Ed25519 issuer_signature verification failed for issuer "${delegation.issuer_id}"`,
            artifactDigest,
            field: "delegation.issuer_signature",
          });
        }
      } else {
        if (
          issuer.credential_id !== undefined &&
          issuerSig.credential_id !== undefined &&
          issuer.credential_id !== issuerSig.credential_id
        ) {
          return err({
            code: "BindingMismatch",
            message: `WebAuthn credential_id mismatch for delegation issuer "${delegation.issuer_id}"`,
            artifactDigest,
            field: "delegation.issuer_signature.credential_id",
            expected: issuer.credential_id,
            actual: issuerSig.credential_id,
          });
        }
        const issuerWaRes = await verifyWebAuthnAssertion(
          {
            artifactDigest: certDigest,
            rpId,
            allowedOrigins,
            publicKey: issuer.public_key as string | EcdsaP256PublicKeyJwk,
            authenticatorData: issuerSig.authenticator_data,
            clientDataJSON: issuerSig.client_data_json,
            signature: issuerSig.signature,
            deviceBoundOnly: effectivePolicy.deviceBoundOnly === true,
            expectedOrigin: options?.expectedOrigin,
            signerId: delegation.issuer_id,
          },
          ports.crypto,
        );
        if (!issuerWaRes.ok) {
          return issuerWaRes;
        }
      }

      const delegateEdRes = await verifyEd25519(
        delegation.delegate_public_key,
        artifactDigest,
        sig.signature,
        ports.crypto,
      );
      if (!delegateEdRes.ok) {
        return delegateEdRes;
      }
      if (!delegateEdRes.value) {
        return err({
          code: "BindingMismatch",
          message: `Delegated Ed25519 signature verification failed for delegate "${delegation.delegate_id}"`,
          artifactDigest,
          field: "signatures",
        });
      }

      const delegateKeyFp = canonicalPublicKeyFingerprint(
        "ed25519",
        delegation.delegate_public_key,
      );
      if (!delegateKeyFp.ok) {
        return delegateKeyFp;
      }
      verifiedSigners.add(sig.signer_id);
      verifiedEntries.push({
        signerId: sig.signer_id,
        keyFp: delegateKeyFp.value,
        roles: [],
      });
      if (verifiedDelegation === undefined) {
        verifiedDelegation = {
          issuerId: delegation.issuer_id,
          delegateId: delegation.delegate_id,
          certDigest,
          ...(delegation.claims !== undefined ? { claims: delegation.claims } : {}),
        };
      }
      continue;
    }

    const signer = getOwn(effectivePolicy.signers, sig.signer_id);
    if (!signer) {
      return err({
        code: "InsufficientRole",
        message: `Signer "${sig.signer_id}" is not registered in the governing policy`,
        artifactDigest,
        signerId: sig.signer_id,
        requiredRoles,
        kind: artifact.kind,
        ...("ref" in artifact ? { ref: artifact.ref } : {}),
      });
    }

    // V4 — Revocation check (offline: at signed_at; live: at signed_at AND host clock)
    if (
      isRevokedInPolicy(signer, artifact.signed_at) ||
      (clockNow !== undefined && isRevokedInPolicy(signer, clockNow))
    ) {
      return err({
        code: "KeyRevoked",
        message: `Signer key "${sig.signer_id}" is revoked in governing policy`,
        artifactDigest,
        signerId: sig.signer_id,
        ...(signer.revokedAt !== undefined ? { revokedAt: signer.revokedAt } : {}),
      });
    }

    // V4 — Validity window check [notBefore, notAfter]
    // Offline mode evaluates against artifact.signed_at (never Date.now()).
    // Live ingestion mode evaluates against both artifact.signed_at and injected host clock.
    if (!isWithinValidityWindow(signer, artifact.signed_at)) {
      return err({
        code: "KeyExpired",
        message: `Signer key "${sig.signer_id}" is outside its validity window at signed_at ${artifact.signed_at}`,
        artifactDigest,
        signerId: sig.signer_id,
        timestamp: artifact.signed_at,
        ...(signer.notBefore !== undefined ? { notBefore: signer.notBefore } : {}),
        ...(signer.notAfter !== undefined ? { notAfter: signer.notAfter } : {}),
      });
    }
    if (clockNow !== undefined && !isWithinValidityWindow(signer, clockNow)) {
      return err({
        code: "KeyExpired",
        message: `Signer key "${sig.signer_id}" is outside its validity window at live host clock ${clockNow}`,
        artifactDigest,
        signerId: sig.signer_id,
        timestamp: clockNow,
        ...(signer.notBefore !== undefined ? { notBefore: signer.notBefore } : {}),
        ...(signer.notAfter !== undefined ? { notAfter: signer.notAfter } : {}),
      });
    }

    // Role check (also allows emergencyRevocation roles and approvalGateExecutorRoles when applicable)
    const hasPolicyOrKindRole = hasAnyRole(signer.roles, requiredRoles);
    const hasEmergencyRole =
      emergencyRevocationRule !== undefined &&
      hasAnyRole(signer.roles, emergencyRevocationRule.roles);
    const hasGateExecutorRole =
      gateExecutorRoles !== undefined &&
      hasAnyRole(signer.roles, gateExecutorRoles);
    if (!hasPolicyOrKindRole && !hasEmergencyRole && !hasGateExecutorRole) {
      return err({
        code: "InsufficientRole",
        message: `Signer "${sig.signer_id}" lacks required role [${requiredRoles.join(", ")}] for "${artifact.kind}"`,
        artifactDigest,
        signerId: sig.signer_id,
        signerRoles: signer.roles,
        requiredRoles,
        kind: artifact.kind,
        ...("ref" in artifact ? { ref: artifact.ref } : {}),
      });
    }

    // Path rules check for tree-mutating branch artifacts (commit and promote)
    if (
      (artifact.kind === "commit" || artifact.kind === "promote") &&
      effectivePolicy.pathRules !== undefined &&
      changedPathsForTreeMutation.length > 0
    ) {
      for (const changedPath of changedPathsForTreeMutation) {
        for (const rule of effectivePolicy.pathRules) {
          if (matchesPathRulePrefix(changedPath, rule.prefix)) {
            if (!hasAnyRole(signer.roles, rule.allowedRoles)) {
              return err({
                code: "InsufficientRole",
                message: `Signer "${sig.signer_id}" lacks permitted role for path "${changedPath}"`,
                artifactDigest,
                signerId: sig.signer_id,
                signerRoles: signer.roles,
                requiredRoles: rule.allowedRoles,
                kind: artifact.kind,
                ref: artifact.ref,
              });
            }
          }
        }
      }
    }

    // Algorithm binding check
    if (sig.algorithm !== signer.algorithm) {
      return err({
        code: "BindingMismatch",
        message: `Signature algorithm "${sig.algorithm}" does not match registered algorithm "${signer.algorithm}" for "${sig.signer_id}"`,
        artifactDigest,
        field: "signatures.algorithm",
        expected: signer.algorithm,
        actual: sig.algorithm,
      });
    }

    if (sig.algorithm === "ed25519") {
      const edRes = await verifyEd25519(
        signer.public_key as string | Ed25519PublicKeyJwk,
        artifactDigest,
        sig.signature,
        ports.crypto,
      );
      if (!edRes.ok) {
        return edRes;
      }
      if (!edRes.value) {
        return err({
          code: "BindingMismatch",
          message: `Ed25519 signature verification failed for signer "${sig.signer_id}"`,
          artifactDigest,
          field: "signatures",
        });
      }
    } else {
      // V5 — WebAuthn ECDSA P-256 promoter assertion
      if (
        signer.credential_id !== undefined &&
        sig.credential_id !== undefined &&
        signer.credential_id !== sig.credential_id
      ) {
        return err({
          code: "BindingMismatch",
          message: `WebAuthn credential_id mismatch for signer "${sig.signer_id}"`,
          artifactDigest,
          field: "credential_id",
          expected: signer.credential_id,
          actual: sig.credential_id,
        });
      }
      const waRes = await verifyWebAuthnAssertion(
        {
          artifactDigest,
          rpId,
          allowedOrigins,
          publicKey: signer.public_key as string | EcdsaP256PublicKeyJwk,
          authenticatorData: sig.authenticator_data,
          clientDataJSON: sig.client_data_json,
          signature: sig.signature,
          deviceBoundOnly: effectivePolicy.deviceBoundOnly === true,
          expectedOrigin: options?.expectedOrigin,
          signerId: sig.signer_id,
        },
        ports.crypto,
      );
      if (!waRes.ok) {
        return waRes;
      }
    }

    const signerKeyFp = canonicalPublicKeyFingerprint(
      signer.algorithm,
      signer.public_key,
    );
    if (!signerKeyFp.ok) {
      return signerKeyFp;
    }
    verifiedSigners.add(sig.signer_id);
    verifiedEntries.push({
      signerId: sig.signer_id,
      keyFp: signerKeyFp.value,
      roles: signer.roles,
    });
  }

  // 6. V6 — Scoped approval gates, approval-backed quorum, executor authorization & distinctFromAuthor enforcement
  if (artifact.kind === "promote" && promoteApplicableGates.length > 0 && ctx !== null) {
    const rejections = collectStageRejections(
      ctx,
      artifact.stage_digest,
      effectivePolicy,
    );
    const unmetGates: UnmetGateDetail[] = [];
    let firstQuorumFailure: { readonly gate: ApprovalGate; readonly achieved: number } | null = null;
    for (const gate of promoteApplicableGates) {
      const gateEval = evaluateSingleApprovalGate(
        ctx,
        gate,
        resolvedApprovalEntries,
        rejections,
        effectivePolicy,
        stageAuthorExclusions,
        artifact.signed_at,
        clockNow,
        activePolicySignedAt,
      );
      if (!gateEval.status.satisfied) {
        if (firstQuorumFailure === null) {
          if (
            gateEval.status.deviceBoundOnly &&
            gateEval.withoutDeviceBoundCount >= gate.k
          ) {
            return err({
              code: "DeviceBoundKeyRequired",
              message: `Approval gate "${gate.scope}" requires ${gate.k} device-bound WebAuthn approval(s) (BE = 0); synced passkeys are not accepted`,
              artifactDigest,
            });
          }
          if (
            gateEval.status.requireWebAuthn &&
            gateEval.uvFailed &&
            gateEval.withoutWebAuthnCount >= gate.k
          ) {
            return err({
              code: "UserVerificationRequired",
              message: `Approval gate "${gate.scope}" requires WebAuthn User Verification (UV = 1)`,
              artifactDigest,
            });
          }
          firstQuorumFailure = { gate, achieved: gateEval.status.achieved };
        }
        unmetGates.push({
          scope: gate.scope,
          required: gate.k,
          achieved: gateEval.status.achieved,
          distinctFromAuthor: gateEval.status.distinctFromAuthor,
        });
      }
    }
    if (firstQuorumFailure !== null) {
      return err({
        code: "QuorumNotMet",
        message: `Approval gate "${firstQuorumFailure.gate.scope}" requires ${firstQuorumFailure.gate.k} distinct eligible approval(s); got ${firstQuorumFailure.achieved}`,
        artifactDigest,
        required: firstQuorumFailure.gate.k,
        achieved: firstQuorumFailure.achieved,
        reason: "insufficient_signatures",
        stageDigest: artifact.stage_digest,
        evaluatedPolicy: artifactPolicyDigest,
        unmetGates,
        nextActions: unmetGates.map((g) => ({
          kind: "request_approval" as const,
          scope: g.scope,
        })),
      });
    }

    // All applicable gates satisfied; authorize promote.signatures via approvalGateExecutorRoles (k=1) OR promotionQuorum
    const executorKeyFps = new Set<string>();
    const promoKeyFps = new Set<string>();
    let excludedAuthor = false;
    for (const ve of verifiedEntries) {
      if (gateExecutorRoles !== undefined && hasAnyRole(ve.roles, gateExecutorRoles)) {
        executorKeyFps.add(ve.keyFp);
      }
      if (hasAnyRole(ve.roles, requiredRoles)) {
        if (
          distinctFromAuthor &&
          (stageAuthorExclusions.authorIds.has(ve.signerId) ||
            stageAuthorExclusions.authorKeyFps.has(ve.keyFp))
        ) {
          excludedAuthor = true;
        } else {
          promoKeyFps.add(ve.keyFp);
        }
      }
    }
    const authorized =
      (gateExecutorRoles !== undefined && executorKeyFps.size >= 1) ||
      promoKeyFps.size >= requiredQuorumK;
    if (!authorized) {
      return err({
        code: "QuorumNotMet",
        message: excludedAuthor
          ? `Promotion quorum requires ${requiredQuorumK} distinct signer(s) excluding stage author; got ${promoKeyFps.size}`
          : `Promotion quorum requires ${requiredQuorumK} distinct authorized signer(s); got ${promoKeyFps.size}`,
        artifactDigest,
        required: requiredQuorumK,
        achieved: promoKeyFps.size,
        reason: excludedAuthor
          ? "distinctFromAuthor"
          : artifact.signatures.length >= requiredQuorumK
            ? "duplicate_signer_ids"
            : "insufficient_signatures",
        stageDigest: artifact.stage_digest,
        evaluatedPolicy: artifactPolicyDigest,
        unmetGates: [],
        nextActions: [
          {
            kind: "promote",
            stageDigest: artifact.stage_digest,
            ref: artifact.ref,
          },
        ],
      });
    }
  } else if (emergencyRevocationRule !== undefined) {
    const policyQuorumKeys = new Set<string>();
    const emergencyQuorumKeys = new Set<string>();
    for (const ve of verifiedEntries) {
      if (hasAnyRole(ve.roles, requiredRoles)) {
        policyQuorumKeys.add(ve.keyFp);
      }
      if (hasAnyRole(ve.roles, emergencyRevocationRule.roles)) {
        emergencyQuorumKeys.add(ve.keyFp);
      }
    }
    const satisfied =
      policyQuorumKeys.size >= requiredQuorumK ||
      emergencyQuorumKeys.size >= emergencyRevocationRule.k;
    if (!satisfied) {
      const useEmergencyMetrics =
        emergencyQuorumKeys.size > 0 && policyQuorumKeys.size === 0;
      const reqK = useEmergencyMetrics
        ? emergencyRevocationRule.k
        : requiredQuorumK;
      const achK = useEmergencyMetrics
        ? emergencyQuorumKeys.size
        : policyQuorumKeys.size;
      return err({
        code: "QuorumNotMet",
        message: `Quorum requires ${reqK} distinct authorized signer(s); got ${achK}`,
        artifactDigest,
        required: reqK,
        achieved: achK,
        reason:
          artifact.signatures.length >= reqK
            ? "duplicate_signer_ids"
            : "insufficient_signatures",
      });
    }
  } else {
    if (artifact.kind === "promote" && ctx !== null) {
      const rejection = evaluateUngatedStageRejection(ctx, {
        stage: ctx.getStage(artifact.stage_digest)!,
        policy: effectivePolicy,
        policySignedAt: activePolicySignedAt,
        evalTimeMs: artifact.signed_at,
        clockNowMs: clockNow,
      });
      if (rejection.rejected) {
        return err({
          code: "QuorumNotMet",
          message: `Stage "${artifact.stage_digest}" has an active rejection; ${rejection.required} eligible signer(s) must approve it before it can be promoted, got ${rejection.achieved}`,
          artifactDigest,
          required: rejection.required,
          achieved: rejection.achieved,
          reason: "active_rejection",
          stageDigest: artifact.stage_digest,
          evaluatedPolicy: artifactPolicyDigest,
          unmetGates: [],
          nextActions: [],
        });
      }
    }

    const eligibleKeyFingerprints = new Set<string>();
    const withoutDeviceBoundKeyFps = new Set<string>();
    let excludedAuthor = false;
    for (const ve of verifiedEntries) {
      if (
        distinctFromAuthor &&
        (stageAuthorExclusions.authorIds.has(ve.signerId) ||
          stageAuthorExclusions.authorKeyFps.has(ve.keyFp))
      ) {
        excludedAuthor = true;
        continue;
      }
      eligibleKeyFingerprints.add(ve.keyFp);
      withoutDeviceBoundKeyFps.add(ve.keyFp);
    }

    // Rule 8: Unscoped approval-backed promotionQuorum when applicableGates.length === 0
    if (artifact.kind === "promote" && resolvedApprovalEntries.length > 0 && ctx !== null) {
      const rejections = collectStageRejections(
        ctx,
        artifact.stage_digest,
        effectivePolicy,
      );
      const requireDeviceBound = effectivePolicy.deviceBoundOnly === true;
      for (const appEntry of resolvedApprovalEntries) {
        const appArt = appEntry.artifact;
        if (appArt.scope !== undefined) continue;
        for (const sig of appArt.signatures) {
          if (sig.algorithm === "delegated-ed25519") continue;
          const checked = checkApprovalSignerInPolicy(
            ctx,
            appArt,
            sig,
            effectivePolicy,
            artifact.signed_at,
            clockNow,
            activePolicySignedAt,
          );
          if (checked === null) continue;
          if (!hasAnyRole(checked.signer.roles, requiredRoles)) continue;
          if (
            effectivePolicy.pathRules !== undefined &&
            changedPathsForTreeMutation.length > 0
          ) {
            let pathPermitted = true;
            for (const changedPath of changedPathsForTreeMutation) {
              for (const rule of effectivePolicy.pathRules) {
                if (matchesPathRulePrefix(changedPath, rule.prefix)) {
                  if (!hasAnyRole(checked.signer.roles, rule.allowedRoles)) {
                    pathPermitted = false;
                    break;
                  }
                }
              }
              if (!pathPermitted) break;
            }
            if (!pathPermitted) continue;
          }
          if (
            distinctFromAuthor &&
            (stageAuthorExclusions.authorIds.has(sig.signer_id) ||
              stageAuthorExclusions.authorKeyFps.has(checked.keyFp))
          ) {
            excludedAuthor = true;
            continue;
          }
          if (
            isInvalidatedByRejection(
              checked.keyFp,
              appArt.scope,
              appEntry.seq,
              rejections,
            )
          ) {
            continue;
          }
          let deviceBoundOk = true;
          if (requireDeviceBound) {
            if (sig.algorithm === "webauthn-es256") {
              const flagsRes = extractWebAuthnAuthenticatorFlags(sig.authenticator_data);
              deviceBoundOk = flagsRes.ok && flagsRes.value.up && flagsRes.value.uv && flagsRes.value.deviceBound;
            } else {
              deviceBoundOk = false;
            }
          }
          withoutDeviceBoundKeyFps.add(checked.keyFp);
          if (deviceBoundOk) {
            eligibleKeyFingerprints.add(checked.keyFp);
          }
        }
      }
    }

    if (eligibleKeyFingerprints.size < requiredQuorumK) {
      if (
        effectivePolicy.deviceBoundOnly === true &&
        withoutDeviceBoundKeyFps.size >= requiredQuorumK
      ) {
        return err({
          code: "DeviceBoundKeyRequired",
          message: "Policy requires device-bound WebAuthn approvals (BE = 0) to satisfy promotion quorum",
          artifactDigest,
        });
      }
      return err({
        code: "QuorumNotMet",
        message: excludedAuthor
          ? `Promotion quorum requires ${requiredQuorumK} distinct signer(s) excluding stage author; got ${eligibleKeyFingerprints.size}`
          : `Quorum requires ${requiredQuorumK} distinct authorized signer(s); got ${eligibleKeyFingerprints.size}`,
        artifactDigest,
        required: requiredQuorumK,
        achieved: eligibleKeyFingerprints.size,
        reason: excludedAuthor
          ? "distinctFromAuthor"
          : artifact.signatures.length >= requiredQuorumK
            ? "duplicate_signer_ids"
            : "insufficient_signatures",
        ...(artifact.kind === "promote"
          ? {
              stageDigest: artifact.stage_digest,
              evaluatedPolicy: artifactPolicyDigest,
              unmetGates: [],
              nextActions: [
                {
                  kind: "collect_quorum_signatures" as const,
                  required: requiredQuorumK,
                  achieved: eligibleKeyFingerprints.size,
                  roles: [...requiredRoles],
                },
              ],
            }
          : {}),
      });
    }
  }

  const entry: VerifiedArtifactEntry = {
    seq: input.seq ?? 1,
    digest: artifactDigest,
    artifact,
    verifiedSigners: Array.from(verifiedSigners),
    ...(verifiedDelegation !== undefined
      ? { delegation: verifiedDelegation }
      : {}),
  };

  return ok({
    entry,
    bedstoneId,
    artifactPolicy,
    artifactPolicyDigest,
    ...(resultingTree !== undefined ? { resultingTree } : {}),
    ...(resultingTreeDigest !== undefined ? { resultingTreeDigest } : {}),
  });
}

/**
 * Verifies a single artifact against V0–V6 using a minimal indexed ArtifactVerificationContext
 * without loading or replaying the full artifact history.
 */
export async function verifyArtifactIncremental(
  input: VerifyArtifactIncrementalInput,
  options?: VerifyOptions,
): Promise<Result<VerifyArtifactIncrementalResult, BedstoneError>> {
  const ports = createDefaultPorts(options?.ports);
  return verifyArtifactCore(input, ports, options);
}

/**
 * Verifies a single artifact against V0–V6 (and updates the VerifiedRepoState incrementally).
 */
export async function verifyArtifact(
  input: VerifyArtifactInput,
  options?: VerifyOptions,
): Promise<Result<VerifyArtifactResult, BedstoneError>> {
  const ports = createDefaultPorts(options?.ports);
  const prevState = input.state ?? null;
  const ctx = prevState !== null ? createContextFromVerifiedState(prevState) : null;
  const seq = prevState ? prevState.artifacts.length + 1 : 1;

  const coreRes = await verifyArtifactCore(
    {
      artifact: input.artifact,
      rawJson: input.rawJson,
      expectedDigest: input.expectedDigest,
      context: ctx,
      seq,
      expectedBedstoneId: input.expectedBedstoneId,
      expectedPolicyRef: input.expectedPolicyRef,
      expectedRef: input.expectedRef,
      expectedParents: input.expectedParents,
      expectedTargetDigest: input.expectedTargetDigest,
    },
    ports,
    options,
  );
  if (!coreRes.ok) {
    return coreRes;
  }

  const { entry } = coreRes.value;
  let nextProjection: RepoProjection;
  if (prevState === null) {
    const initRes = createMutableProjection(entry);
    if (!initRes.ok) return initRes;
    nextProjection = freezeMutableProjection(initRes.value);
  } else {
    const resolvedParentTree =
      entry.artifact.kind === "policy"
        ? resolveTreeAtArtifactFromContext(ctx!, entry.artifact.parents[0]!)
        : undefined;
    const stepProjRes = applyVerifiedEntryToProjection(
      prevState,
      entry,
      resolvedParentTree,
    );
    if (!stepProjRes.ok) return stepProjRes;
    nextProjection = stepProjRes.value;
  }

  const allEntries: VerifiedArtifactEntry[] = prevState
    ? [...prevState.artifacts, entry]
    : [entry];
  const artifactByDigest: Record<string, VerifiedArtifactEntry> = prevState
    ? { ...prevState.artifactByDigest }
    : {};
  setOwn(artifactByDigest, entry.digest, entry);

  const nextState: VerifiedRepoState = {
    ...nextProjection,
    inceptionDigest: prevState ? prevState.inceptionDigest : entry.digest,
    artifacts: allEntries,
    artifactByDigest,
  };

  return ok({ entry, state: nextState });
}

export interface RepositoryArtifactRecord {
  readonly artifact?: unknown;
  readonly rawJson?: string;
  readonly expectedDigest?: string;
}

export interface VerifyRepositoryInput {
  /** Expected repository ID (bedstone:<sha256>); verified against inception (V0). */
  readonly expectedBedstoneId?: string;
  /** Ordered artifact log starting with inception. Accepts SignedArtifact objects or RepositoryArtifactRecord wrappers. */
  readonly artifacts: readonly (SignedArtifact | RepositoryArtifactRecord)[];
  /** Optional claimed/cached projection (e.g., from SQLite) to validate under V7 (CorruptProjection). */
  readonly claimedProjection?: Partial<RepoProjection>;
}

function isRecordWrapper(
  item: SignedArtifact | RepositoryArtifactRecord,
): item is RepositoryArtifactRecord {
  return (
    typeof item === "object" &&
    item !== null &&
    !("kind" in item) &&
    ("artifact" in item || "rawJson" in item)
  );
}

/**
 * Walks an entire repository from inception in O(A) linear time with deduplicated blob verification,
 * strictly enforcing V0–V7, and returns Result<VerifiedRepoState, BedstoneError>.
 */
export async function verifyRepository(
  input: VerifyRepositoryInput,
  options?: VerifyOptions,
): Promise<Result<VerifiedRepoState, BedstoneError>> {
  if (!Array.isArray(input.artifacts) || input.artifacts.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Repository artifact log cannot be empty",
    });
  }

  const ports = createDefaultPorts(options?.ports);
  const verifiedBlobs = options?.verifiedBlobs ?? new Map<string, number>();
  const stepOptions: VerifyOptions = {
    ...options,
    verifiedBlobs,
  };

  let mutableProjection: MutableProjection | null = null;
  let inceptionDigest = "";
  const artifacts: VerifiedArtifactEntry[] = [];
  const artifactByDigest: Record<string, VerifiedArtifactEntry> = {};
  let mutableCtx: ArtifactVerificationContext | null = null;

  for (let i = 0; i < input.artifacts.length; i++) {
    const item = input.artifacts[i]!;
    const wrapped: RepositoryArtifactRecord = isRecordWrapper(item)
      ? item
      : { artifact: item };

    const stepRes = await verifyArtifactCore(
      {
        artifact: wrapped.artifact,
        rawJson: wrapped.rawJson,
        expectedDigest: wrapped.expectedDigest,
        context: mutableCtx,
        seq: i + 1,
        expectedBedstoneId:
          i === 0 ? input.expectedBedstoneId : mutableProjection?.bedstoneId,
      },
      ports,
      stepOptions,
    );
    if (!stepRes.ok) {
      return stepRes;
    }

    const { entry } = stepRes.value;
    if (mutableProjection === null) {
      const initRes = createMutableProjection(entry);
      if (!initRes.ok) return initRes;
      mutableProjection = initRes.value;
      inceptionDigest = entry.digest;
      artifacts.push(entry);
      setOwn(artifactByDigest, entry.digest, entry);
      mutableCtx = createContextFromMutableAccumulator(
        mutableProjection,
        artifactByDigest,
        inceptionDigest,
      );
    } else {
      const applyRes = applyEntryToMutableProjection(mutableProjection, entry);
      if (!applyRes.ok) return applyRes;
      artifacts.push(entry);
      setOwn(artifactByDigest, entry.digest, entry);
    }
  }

  if (mutableProjection === null) {
    return err({
      code: "InvalidManifest",
      message: "Repository verification produced no state",
    });
  }

  const finalProjection = freezeMutableProjection(mutableProjection);

  // V7 — Claimed projection integrity verification
  if (input.claimedProjection !== undefined) {
    const claimedCheck = verifyProjectionIntegrity(
      finalProjection,
      input.claimedProjection,
    );
    if (!claimedCheck.ok) {
      return claimedCheck;
    }
  }

  return ok({
    ...finalProjection,
    inceptionDigest,
    artifacts,
    artifactByDigest,
  });
}

function isValidTargetRefName(ref: string): boolean {
  return (
    REF_NAME_RE.test(ref) &&
    !ref.includes("..") &&
    !ref.includes("//") &&
    !ref.endsWith("/") &&
    !RESERVED_PROTO_KEYS.has(ref)
  );
}

/**
 * Evaluates all applicable scoped ApprovalGates for a stage using an indexed ArtifactVerificationContext.
 * Uses the exact same governing-policy V4 checks, distinctFromAuthor exclusions (including delegated
 * stage issuer + delegate), latest-decision-wins rejection rules, and WebAuthn BE=0 checks as verifyArtifactCore.
 */
export function evaluateStageGatesWithContext(
  ctx: ArtifactVerificationContext,
  stageDigest: string,
  targetRef?: string,
  nowMs?: number,
): Result<StageGateEvaluation, BedstoneError> {
  if (
    nowMs !== undefined &&
    (!Number.isSafeInteger(nowMs) || nowMs < 0)
  ) {
    return err({
      code: "InvalidManifest",
      message: "nowMs must be a non-negative safe integer",
      path: "nowMs",
    });
  }
  if (targetRef !== undefined && !isValidTargetRefName(targetRef)) {
    return err({
      code: "InvalidManifest",
      message: `Invalid target ref "${targetRef}"`,
      path: "ref",
    });
  }

  const stage = ctx.getStage(stageDigest);
  if (!stage) {
    return err({
      code: "BindingMismatch",
      message: `Stage "${stageDigest}" does not exist in repository`,
      field: "stage_digest",
      actual: stageDigest,
    });
  }

  if (targetRef !== undefined && stage.targetRef !== undefined && targetRef !== stage.targetRef) {
    return err({
      code: "BindingMismatch",
      message: `Stage "${stageDigest}" targets ref "${stage.targetRef}", cannot evaluate for "${targetRef}"`,
      field: "ref",
      expected: stage.targetRef,
      actual: targetRef,
    });
  }

  const resolvedTargetRef = targetRef ?? stage.targetRef ?? "main";
  const effectivePolicy =
    ctx.activePolicy ?? ctx.getPolicyAtArtifact(ctx.activePolicyDigest);
  if (!effectivePolicy) {
    return err({
      code: "CorruptProjection",
      message: `No active policy recorded for activePolicyDigest "${ctx.activePolicyDigest}"`,
      field: "activePolicy",
    });
  }

  const activePolicyEntry = ctx.getArtifact(ctx.activePolicyDigest);
  const activePolicySignedAt = activePolicyEntry?.artifact.signed_at;
  const applicableGates = getApplicableApprovalGates(
    resolvedTargetRef,
    effectivePolicy,
  );
  const exclusions = collectStageAuthorExclusions(
    stage,
    ctx.getArtifact(stageDigest),
    ctx.getPolicyAtArtifact(stage.policyRef),
    effectivePolicy,
  );
  const rejections = collectStageRejections(
    ctx,
    stageDigest,
    effectivePolicy,
  );

  const candidateApprovedEntries = collectApprovedEntries(ctx, stage);

  const gates: StageGateStatus[] = [];
  const missingScopes: string[] = [];
  let rejected = false;
  let ungatedRejectionDigests: readonly string[] = [];
  for (const gate of applicableGates) {
    const evaluated = evaluateSingleApprovalGate(
      ctx,
      gate,
      candidateApprovedEntries,
      rejections,
      effectivePolicy,
      exclusions,
      nowMs,
      nowMs,
      activePolicySignedAt,
    );
    gates.push({ scope: gate.scope, ...evaluated.status });
    if (!evaluated.status.satisfied) {
      missingScopes.push(gate.scope);
      rejected ||= evaluated.rejectionDigests.length > 0;
    }
  }
  if (applicableGates.length === 0) {
    const ungated = evaluateUngatedStageRejection(ctx, {
      stage,
      policy: effectivePolicy,
      policySignedAt: activePolicySignedAt,
      evalTimeMs: nowMs,
    });
    rejected = ungated.rejected;
    ungatedRejectionDigests = ungated.rejectionDigests;
  }

  return ok({
    bedstoneId: ctx.bedstoneId,
    ready: missingScopes.length === 0 && !rejected,
    rejected,
    stageDigest,
    targetRef: resolvedTargetRef,
    missingScopes,
    gates,
    ungatedRejectionDigests,
  });
}

/**
 * Pure gate-readiness evaluator for a stage in a verified repository state.
 */
export function evaluateStageGates(
  state: VerifiedRepoState,
  stageDigest: string,
  targetRef?: string,
  nowMs?: number,
): Result<StageGateEvaluation, BedstoneError> {
  return evaluateStageGatesWithContext(
    createContextFromVerifiedState(state),
    stageDigest,
    targetRef,
    nowMs,
  );
}

export interface DetailedStageGateResult {
  readonly scope: string;
  readonly required: number;
  readonly achieved: number;
  readonly satisfied: boolean;
  readonly distinctFromAuthor: boolean;
  readonly requireWebAuthn: boolean;
  readonly deviceBoundOnly: boolean;
  readonly approvalDigests: readonly string[];
  readonly rejectionDigests: readonly string[];
  readonly rejectedBy: readonly string[];
}

export interface DetailedStageGateEvaluation {
  readonly bedstoneId: string;
  readonly stageDigest: string;
  readonly targetRef: string;
  readonly policyDigest: string;
  readonly ready: boolean;
  readonly missingScopes: readonly string[];
  readonly gates: readonly DetailedStageGateResult[];
  readonly hasActiveGateRejection: boolean;
  readonly hasActiveUngatedRejection: boolean;
  readonly ungatedRejectionDigests: readonly string[];
}

export interface EvaluateStageGatesDetailedInput {
  readonly stageDigest: string;
  readonly targetRef?: string;
  readonly asOfMs?: number;
  readonly policyDigest?: string;
  readonly maxSeq?: number;
  readonly explicitApprovalDigests?: readonly string[];
}

/**
 * Detailed gate-readiness evaluator for `explainArtifact`.
 * Reuses the exact verifier V4/V6 gate evaluation rules, while exposing deterministic
 * approval/rejection digests and supporting historical policy/log-position evaluation.
 */
export function evaluateStageGatesDetailed(
  state: VerifiedRepoState,
  input: EvaluateStageGatesDetailedInput,
): Result<DetailedStageGateEvaluation, BedstoneError> {
  const { stageDigest, targetRef, asOfMs, policyDigest, maxSeq, explicitApprovalDigests } =
    input;
  if (asOfMs !== undefined && (!Number.isSafeInteger(asOfMs) || asOfMs < 0)) {
    return err({
      code: "InvalidManifest",
      message: "asOfMs must be a non-negative safe integer",
      path: "asOfMs",
    });
  }
  if (targetRef !== undefined && !isValidTargetRefName(targetRef)) {
    return err({
      code: "InvalidManifest",
      message: `Invalid target ref "${targetRef}"`,
      path: "ref",
    });
  }

  const ctx = createContextFromVerifiedState(state);
  const stage = ctx.getStage(stageDigest);
  if (!stage) {
    return err({
      code: "BindingMismatch",
      message: `Stage "${stageDigest}" does not exist in repository`,
      field: "stage_digest",
      actual: stageDigest,
    });
  }

  if (
    targetRef !== undefined &&
    stage.targetRef !== undefined &&
    targetRef !== stage.targetRef
  ) {
    return err({
      code: "BindingMismatch",
      message: `Stage "${stageDigest}" targets ref "${stage.targetRef}", cannot evaluate for "${targetRef}"`,
      field: "ref",
      expected: stage.targetRef,
      actual: targetRef,
    });
  }

  const resolvedTargetRef = targetRef ?? stage.targetRef ?? "main";
  const resolvedPolicyDigest = policyDigest ?? ctx.activePolicyDigest;
  const effectivePolicy =
    policyDigest !== undefined
      ? ctx.getPolicyAtArtifact(policyDigest)
      : (ctx.activePolicy ?? ctx.getPolicyAtArtifact(ctx.activePolicyDigest));
  if (!effectivePolicy) {
    return err({
      code: "CorruptProjection",
      message: `No policy recorded for policyDigest "${resolvedPolicyDigest}"`,
      field: "policyAtArtifact",
    });
  }

  const policyEntry = ctx.getArtifact(resolvedPolicyDigest);
  const policySignedAt = policyEntry?.artifact.signed_at;
  const applicableGates = getApplicableApprovalGates(
    resolvedTargetRef,
    effectivePolicy,
  );
  const exclusions = collectStageAuthorExclusions(
    stage,
    ctx.getArtifact(stageDigest),
    ctx.getPolicyAtArtifact(stage.policyRef),
    effectivePolicy,
  );
  const rejections = collectStageRejections(
    ctx,
    stageDigest,
    effectivePolicy,
    maxSeq,
  );

  const candidateApprovedEntries: Array<{
    readonly seq: number;
    readonly digest: string;
    readonly artifact: ApprovalArtifact;
  }> = [];
  const sourceDigests =
    explicitApprovalDigests ??
    ctx.getApprovalDigestsForTarget?.(stageDigest) ??
    [];
  for (const d of sourceDigests) {
    const entry = ctx.getArtifact(d);
    if (!entry || entry.artifact.kind !== "approval") continue;
    if (maxSeq !== undefined && entry.seq > maxSeq) continue;
    const art = entry.artifact;
    if (art.decision !== "approved") continue;
    if (art.target_digest !== stageDigest) continue;
    if (art.signed_at < stage.signedAt) continue;
    if (asOfMs !== undefined && art.signed_at > asOfMs && maxSeq !== undefined) {
      continue;
    }
    candidateApprovedEntries.push({ seq: entry.seq, digest: d, artifact: art });
  }

  const gates: DetailedStageGateResult[] = [];
  const missingScopes: string[] = [];
  let hasActiveGateRejection = false;
  for (const gate of applicableGates) {
    const evaluated = evaluateSingleApprovalGate(
      ctx,
      gate,
      candidateApprovedEntries,
      rejections,
      effectivePolicy,
      exclusions,
      asOfMs,
      asOfMs,
      policySignedAt,
    );
    gates.push({
      scope: gate.scope,
      required: evaluated.status.required,
      achieved: evaluated.status.achieved,
      satisfied: evaluated.status.satisfied,
      distinctFromAuthor: evaluated.status.distinctFromAuthor,
      requireWebAuthn: evaluated.status.requireWebAuthn,
      deviceBoundOnly: evaluated.status.deviceBoundOnly,
      approvalDigests: evaluated.approvalDigests,
      rejectionDigests: evaluated.rejectionDigests,
      rejectedBy: evaluated.status.rejectedBy,
    });
    if (!evaluated.status.satisfied) {
      missingScopes.push(gate.scope);
      if (evaluated.rejectionDigests.length > 0) {
        hasActiveGateRejection = true;
      }
    }
  }

  const ungated =
    applicableGates.length === 0
      ? evaluateUngatedStageRejection(ctx, {
          stage,
          policy: effectivePolicy,
          policySignedAt,
          evalTimeMs: asOfMs,
          maxSeq,
        })
      : undefined;
  const hasActiveUngatedRejection = ungated?.rejected === true;

  return ok({
    bedstoneId: ctx.bedstoneId,
    stageDigest,
    targetRef: resolvedTargetRef,
    policyDigest: resolvedPolicyDigest,
    ready: missingScopes.length === 0 && !hasActiveUngatedRejection,
    missingScopes,
    gates,
    hasActiveGateRejection,
    hasActiveUngatedRejection,
    ungatedRejectionDigests: ungated?.rejectionDigests ?? [],
  });
}
