import { verifyEd25519, verifyWebAuthnAssertion } from "./crypto.js";
import { diffTrees } from "./diff.js";
import { computeTreeDigest, digestManifest, sha256Hex } from "./jcs.js";
import { createDefaultPorts, type BedstonePorts } from "./ports.js";
import { reduceProjections, verifyProjectionIntegrity } from "./reducer.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import {
  formatBedstoneId,
  type ArtifactKind,
  type FileTree,
  type Policy,
  type PolicyArtifact,
  type RepoProjection,
  type Role,
  type SignedArtifact,
  type SignerEntry,
  type VerifiedArtifactEntry,
  type VerifiedRepoState,
} from "./types.js";
import { parseStrictCanonicalJson, validateSignedArtifact } from "./validators.js";

const DEFAULT_PROTECTED_REFS = new Set(["main", "policy"]);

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
      if (ref !== undefined && policy.commitRolesByRef?.[ref] !== undefined) {
        return policy.commitRolesByRef[ref]!;
      }
      const protectedSet = policy.protectedRefs
        ? new Set(policy.protectedRefs)
        : DEFAULT_PROTECTED_REFS;
      const isProtected = ref !== undefined && protectedSet.has(ref);
      return isProtected
        ? ["promoter"]
        : ["promoter", "steward", "contributor"];
    }
    case "stage":
      return policy.kindRoles?.stage ?? ["stage", "contributor", "steward", "promoter"];
    case "ticket_delta":
      return (
        policy.kindRoles?.ticket_delta ?? ["contributor", "steward", "promoter"]
      );
    case "note":
      return policy.kindRoles?.note ?? ["contributor", "steward", "promoter"];
    case "alert":
      return policy.kindRoles?.alert ?? ["observer", "steward", "promoter"];
    case "approval":
      return policy.kindRoles?.approval ?? ["approver", "promoter"];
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
): Result<void, BedstoneError> {
  const quorum = parentPolicy.policyQuorum ?? parentPolicy.promotionQuorum;
  const requiredRoles = quorum.roles ?? ["promoter"];

  for (const sig of artifact.signatures) {
    const prev = parentPolicy.signers[sig.signer_id];
    const next = artifact.policy.signers[sig.signer_id];

    const prevHasRole =
      prev !== undefined && hasAnyRole(prev.roles, requiredRoles);
    const prevActive =
      prev !== undefined &&
      !isRevokedInPolicy(prev, artifact.created_at) &&
      isWithinValidityWindow(prev, artifact.created_at);

    const nextHasRole =
      next !== undefined && hasAnyRole(next.roles, requiredRoles);
    const nextActive =
      next !== undefined &&
      !isRevokedInPolicy(next, artifact.created_at) &&
      isWithinValidityWindow(next, artifact.created_at);

    // Signer was not authorized under parentPolicy, yet proposed policy grants/restores authority
    if ((!prevHasRole || !prevActive) && nextHasRole && nextActive) {
      return err({
        code: "SelfAuthorization",
        message: `Signer "${sig.signer_id}" cannot authorize a policy artifact that adds, elevates, unrevokes, or extends its own authority`,
        artifactDigest,
        signerId: sig.signer_id,
      });
    }

  }

  return ok(undefined);
}

async function verifyTreeBlobs(
  tree: FileTree,
  ports: BedstonePorts,
  requireAllBlobs: boolean,
): Promise<Result<void, BedstoneError>> {
  for (const [path, entry] of Object.entries(tree)) {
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
  }
  return ok(undefined);
}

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
  /** Optional expected ref binding (V3). */
  readonly expectedRef?: string;
  /** Optional expected parents binding (V3). */
  readonly expectedParents?: readonly string[];
  /** Optional expected target_digest binding for approvals (V3). */
  readonly expectedTargetDigest?: string;
}

export interface VerifyOptions {
  readonly ports?: Partial<BedstonePorts>;
  /** When true, every blob referenced in a tree MUST exist in ports.blobs and match its sha256/size. */
  readonly verifyBlobs?: boolean;
  /** When true, also enforce signer [notBefore, notAfter] against ports.clock.now() in addition to artifact.created_at. */
  readonly enforceClockWindow?: boolean;
  /** Optional expected WebAuthn clientDataJSON.origin for live host verification. */
  readonly expectedOrigin?: string;
}

export interface VerifyArtifactResult {
  readonly entry: VerifiedArtifactEntry;
  readonly state: VerifiedRepoState;
}

/**
 * Verifies a single artifact against V0–V6 (and updates the VerifiedRepoState).
 */
export async function verifyArtifact(
  input: VerifyArtifactInput,
  options?: VerifyOptions,
): Promise<Result<VerifyArtifactResult, BedstoneError>> {
  const ports = createDefaultPorts(options?.ports);
  const requireBlobs = options?.verifyBlobs === true;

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

  const prevState = input.state ?? null;

  // 4. V0 — Inception root of trust vs non-inception parent-policy checks
  let effectivePolicy: Policy;
  let rpId: string;
  let requiredRoles: readonly Role[];
  let requiredQuorumK = 1;
  let distinctFromAuthor = false;
  let stageAuthorIds: readonly string[] = [];
  let changedPathsForCommit: readonly string[] = [];

  if (artifact.kind === "inception") {
    if (prevState !== null) {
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
      );
      if (!blobCheck.ok) return blobCheck;
    }

    effectivePolicy = artifact.policy;
    rpId = artifact.rp_id;
    const quorum = effectivePolicy.policyQuorum ?? effectivePolicy.promotionQuorum;
    requiredRoles = quorum.roles ?? ["promoter"];
    requiredQuorumK = quorum.k;
  } else {
    if (prevState === null) {
      return err({
        code: "InvalidManifest",
        message: `First artifact in repository must be "inception", got "${artifact.kind}"`,
        artifactDigest,
      });
    }

    // V3 — Repository ID binding
    const targetRepoId = input.expectedBedstoneId ?? prevState.bedstoneId;
    if (artifact.bedstone_id !== targetRepoId || artifact.bedstone_id !== prevState.bedstoneId) {
      return err({
        code: "BindingMismatch",
        message: `Artifact bedstone_id "${artifact.bedstone_id}" does not match repository "${prevState.bedstoneId}"`,
        artifactDigest,
        field: "bedstone_id",
        expected: prevState.bedstoneId,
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

    // V3 — All referenced parents must exist in this repository
    for (const parentDigest of artifact.parents) {
      if (!prevState.artifactByDigest[parentDigest]) {
        return err({
          code: "BindingMismatch",
          message: `Parent artifact "${parentDigest}" does not exist in repository "${prevState.bedstoneId}"`,
          artifactDigest,
          field: "parents",
          actual: parentDigest,
        });
      }
    }

    // V1 — Resolve policy active at first parent
    const firstParent = artifact.parents[0]!;
    const parentPolicy = prevState.policyAtArtifact[firstParent];
    if (!parentPolicy) {
      return err({
        code: "CorruptProjection",
        message: `No active policy recorded for parent "${firstParent}"`,
        field: "policyAtArtifact",
      });
    }
    effectivePolicy = parentPolicy;
    rpId = prevState.rpId;

    // Kind-specific cryptographic binding, CAS, and blob checks
    switch (artifact.kind) {
      case "policy": {
        const currentHead = prevState.refs[artifact.ref];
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
          parentPolicy,
        );
        if (!selfAuthRes.ok) {
          return selfAuthRes;
        }
        const quorum = parentPolicy.policyQuorum ?? parentPolicy.promotionQuorum;
        requiredRoles = quorum.roles ?? ["promoter"];
        requiredQuorumK = quorum.k;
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
        const currentHead = prevState.refs[artifact.ref];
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
        const blobCheck = await verifyTreeBlobs(artifact.tree, ports, requireBlobs);
        if (!blobCheck.ok) return blobCheck;

        const parentTree = prevState.trees[artifact.ref] ?? {};
        changedPathsForCommit = diffTrees(parentTree, artifact.tree).entries.map(
          (e) => e.path,
        );
        requiredRoles = defaultRolesForKind("commit", parentPolicy, artifact.ref);
        requiredQuorumK = 1;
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
        const blobCheck = await verifyTreeBlobs(artifact.tree, ports, requireBlobs);
        if (!blobCheck.ok) return blobCheck;

        requiredRoles = defaultRolesForKind("stage", parentPolicy);
        requiredQuorumK = 1;
        break;
      }

      case "promote": {
        const stage = prevState.stages[artifact.stage_digest];
        if (!stage) {
          return err({
            code: "BindingMismatch",
            message: `Stage artifact "${artifact.stage_digest}" does not exist in repository`,
            artifactDigest,
            field: "stage_digest",
            actual: artifact.stage_digest,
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
        const currentHead = prevState.refs[artifact.ref];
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
        if (artifact.parents.length === 1 && stage.baseCommit !== firstParent) {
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
          const blobCheck = await verifyTreeBlobs(artifact.tree, ports, requireBlobs);
          if (!blobCheck.ok) return blobCheck;
        } else {
          const blobCheck = await verifyTreeBlobs(stage.tree, ports, requireBlobs);
          if (!blobCheck.ok) return blobCheck;
        }
        if (artifact.parents.length === 1 && artifact.tree_digest !== stage.treeDigest) {
          return err({
            code: "BindingMismatch",
            message: "Promote tree_digest does not match promoted stage tree_digest",
            artifactDigest,
            field: "tree_digest",
            expected: stage.treeDigest,
            actual: artifact.tree_digest,
          });
        }

        const quorum = parentPolicy.promotionQuorum;
        requiredRoles = quorum.roles ?? ["promoter"];
        requiredQuorumK = quorum.k;
        distinctFromAuthor = quorum.distinctFromAuthor === true;
        stageAuthorIds = stage.authorIds;
        break;
      }

      case "ticket_delta":
      case "note":
      case "alert":
      case "approval": {
        requiredRoles = defaultRolesForKind(artifact.kind, parentPolicy);
        requiredQuorumK = 1;
        break;
      }
    }
  }

  // 5. Verify signatures (V4 key windows & revocation, Role checks, V5 WebAuthn, Ed25519)
  const verifiedSigners = new Set<string>();
  const clockNow = options?.enforceClockWindow ? ports.clock.now() : undefined;

  for (const sig of artifact.signatures) {
    const signer = effectivePolicy.signers[sig.signer_id];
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

    // V4 — Revocation check
    if (isRevokedInPolicy(signer, artifact.created_at)) {
      return err({
        code: "KeyRevoked",
        message: `Signer key "${sig.signer_id}" is revoked in governing policy`,
        artifactDigest,
        signerId: sig.signer_id,
        ...(signer.revokedAt !== undefined ? { revokedAt: signer.revokedAt } : {}),
      });
    }

    // V4 — Validity window check [notBefore, notAfter]
    if (!isWithinValidityWindow(signer, artifact.created_at)) {
      return err({
        code: "KeyExpired",
        message: `Signer key "${sig.signer_id}" is outside its validity window at timestamp ${artifact.created_at}`,
        artifactDigest,
        signerId: sig.signer_id,
        timestamp: artifact.created_at,
        ...(signer.notBefore !== undefined ? { notBefore: signer.notBefore } : {}),
        ...(signer.notAfter !== undefined ? { notAfter: signer.notAfter } : {}),
      });
    }
    if (clockNow !== undefined && !isWithinValidityWindow(signer, clockNow)) {
      return err({
        code: "KeyExpired",
        message: `Signer key "${sig.signer_id}" is outside its validity window at current clock ${clockNow}`,
        artifactDigest,
        signerId: sig.signer_id,
        timestamp: clockNow,
        ...(signer.notBefore !== undefined ? { notBefore: signer.notBefore } : {}),
        ...(signer.notAfter !== undefined ? { notAfter: signer.notAfter } : {}),
      });
    }

    // Role check
    if (!hasAnyRole(signer.roles, requiredRoles)) {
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

    // Path rules check for direct commits
    if (
      artifact.kind === "commit" &&
      effectivePolicy.pathRules !== undefined &&
      changedPathsForCommit.length > 0
    ) {
      for (const changedPath of changedPathsForCommit) {
        for (const rule of effectivePolicy.pathRules) {
          if (
            changedPath === rule.prefix ||
            changedPath.startsWith(rule.prefix)
          ) {
            if (!hasAnyRole(signer.roles, rule.allowedRoles)) {
              return err({
                code: "InsufficientRole",
                message: `Signer "${sig.signer_id}" lacks permitted role for path "${changedPath}"`,
                artifactDigest,
                signerId: sig.signer_id,
                signerRoles: signer.roles,
                requiredRoles: rule.allowedRoles,
                kind: "commit",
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
        signer.public_key,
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
          publicKey: signer.public_key,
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

    verifiedSigners.add(sig.signer_id);
  }

  // 6. V6 — Quorum distinctness & distinctFromAuthor enforcement
  const eligibleSigners = new Set<string>(verifiedSigners);
  let excludedAuthor = false;
  if (distinctFromAuthor && stageAuthorIds.length > 0) {
    for (const authorId of stageAuthorIds) {
      if (eligibleSigners.delete(authorId)) {
        excludedAuthor = true;
      }
    }
  }

  if (eligibleSigners.size < requiredQuorumK) {
    return err({
      code: "QuorumNotMet",
      message: excludedAuthor
        ? `Promotion quorum requires ${requiredQuorumK} distinct signer(s) excluding stage author; got ${eligibleSigners.size}`
        : `Quorum requires ${requiredQuorumK} distinct authorized signer(s); got ${eligibleSigners.size}`,
      artifactDigest,
      required: requiredQuorumK,
      achieved: eligibleSigners.size,
      reason: excludedAuthor
        ? "distinctFromAuthor"
        : artifact.signatures.length >= requiredQuorumK
          ? "duplicate_signer_ids"
          : "insufficient_signatures",
    });
  }

  // 7. Build updated VerifiedRepoState via pure reducer
  const seq = prevState ? prevState.artifacts.length + 1 : 1;
  const entry: VerifiedArtifactEntry = {
    seq,
    digest: artifactDigest,
    artifact,
    verifiedSigners: Array.from(verifiedSigners),
  };

  const allEntries: VerifiedArtifactEntry[] = prevState
    ? [...prevState.artifacts, entry]
    : [entry];

  const reducedRes = reduceProjections(allEntries);
  if (!reducedRes.ok) {
    return reducedRes;
  }

  const artifactByDigest: Record<string, VerifiedArtifactEntry> = prevState
    ? { ...prevState.artifactByDigest, [artifactDigest]: entry }
    : { [artifactDigest]: entry };

  const nextState: VerifiedRepoState = {
    ...reducedRes.value,
    inceptionDigest: prevState ? prevState.inceptionDigest : artifactDigest,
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
 * Walks an entire repository from inception, strictly enforcing V0–V7,
 * and returns Result<VerifiedRepoState, BedstoneError>.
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

  let currentState: VerifiedRepoState | null = null;

  for (let i = 0; i < input.artifacts.length; i++) {
    const item = input.artifacts[i]!;
    const wrapped: RepositoryArtifactRecord = isRecordWrapper(item)
      ? item
      : { artifact: item };

    const stepRes = await verifyArtifact(
      {
        artifact: wrapped.artifact,
        rawJson: wrapped.rawJson,
        expectedDigest: wrapped.expectedDigest,
        state: currentState,
        expectedBedstoneId:
          i === 0 ? input.expectedBedstoneId : currentState?.bedstoneId,
      },
      options,
    );
    if (!stepRes.ok) {
      return stepRes;
    }
    currentState = stepRes.value.state;
  }

  if (currentState === null) {
    return err({
      code: "InvalidManifest",
      message: "Repository verification produced no state",
    });
  }

  // V7 — Projection Integrity verification via deterministic replay
  const replayRes = reduceProjections(currentState.artifacts);
  if (!replayRes.ok) {
    return replayRes;
  }
  const selfCheck = verifyProjectionIntegrity(replayRes.value, currentState);
  if (!selfCheck.ok) {
    return selfCheck;
  }

  if (input.claimedProjection !== undefined) {
    const claimedCheck = verifyProjectionIntegrity(
      replayRes.value,
      input.claimedProjection,
    );
    if (!claimedCheck.ok) {
      return claimedCheck;
    }
  }

  return ok(currentState);
}
