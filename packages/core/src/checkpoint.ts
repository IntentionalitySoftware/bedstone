import { signEd25519, verifyEd25519, verifyWebAuthnAssertion } from "./crypto.js";
import { canonicalizeJcs, compareUtf16CodeUnits, sha256Hex } from "./jcs.js";
import {
  createDefaultPorts,
  createWebCryptoPort,
  type BedstonePorts,
  type CryptoPort,
} from "./ports.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import {
  FORMAT_VERSION,
  PERMANENT_NON_BRANCH_KINDS,
  type ArtifactKind,
  type CheckpointTimestampProof,
  type CheckpointUnsigned,
  type EcdsaP256PublicKeyJwk,
  type Ed25519PublicKeyJwk,
  type Ed25519Signature,
  type PermanentNonBranchDigest,
  type PinnedCheckpoint,
  type RepoProjection,
  type SignedCheckpoint,
  type SignerEntry,
  type VerifiedArtifactEntry,
  type VerifiedCheckpointResult,
  type VerifiedRepoState,
} from "./types.js";
import {
  canonicalPublicKeyFingerprint,
  parseStrictCanonicalJson,
  validateCheckpointUnsigned,
  validatePinnedCheckpoint,
  validateSignedCheckpoint,
} from "./validators.js";
import type { VerificationMode } from "./verifier.js";

const PERMANENT_NON_BRANCH_KIND_SET = new Set<string>(
  PERMANENT_NON_BRANCH_KINDS,
);

function getOwn<T>(
  record: Readonly<Record<string, T>> | undefined,
  key: string,
): T | undefined {
  return record !== undefined && Object.hasOwn(record, key)
    ? record[key]
    : undefined;
}

function isRevokedAt(signer: SignerEntry, timestamp: number): boolean {
  if (signer.revoked === true) {
    return true;
  }
  if (signer.revokedAt !== undefined && timestamp >= signer.revokedAt) {
    return true;
  }
  return false;
}

function isWithinValidityAt(signer: SignerEntry, timestamp: number): boolean {
  if (signer.notBefore !== undefined && timestamp < signer.notBefore) {
    return false;
  }
  if (signer.notAfter !== undefined && timestamp > signer.notAfter) {
    return false;
  }
  return true;
}

export type PermanentNonBranchInput =
  | VerifiedRepoState
  | readonly VerifiedArtifactEntry[]
  | readonly { readonly kind: ArtifactKind; readonly digest: string }[];

/**
 * Computes SHA-256 of canonical RFC 8785 JCS log-ordered array of digests of all
 * permanent non-branch artifacts (ticket_delta, note, alert, approval).
 * Preserves append-only log sequence order (never sorted alphabetically) and
 * deliberately excludes GC-able unpromoted stage artifacts so gcStages() never
 * alters the ordered permanent prefix.
 */
export async function computePermanentNonBranchDigest(
  stateOrEntries: PermanentNonBranchInput,
  cryptoPort?: CryptoPort,
): Promise<Result<PermanentNonBranchDigest, BedstoneError>> {
  const entries = Array.isArray(stateOrEntries)
    ? stateOrEntries
    : (stateOrEntries as VerifiedRepoState).artifacts;
  const digests: string[] = [];
  for (const item of entries) {
    const kind =
      "artifact" in item
        ? item.artifact.kind
        : (item as { readonly kind: ArtifactKind }).kind;
    if (PERMANENT_NON_BRANCH_KIND_SET.has(kind)) {
      digests.push(item.digest);
    }
  }
  const jcsRes = canonicalizeJcs(digests);
  if (!jcsRes.ok) {
    return jcsRes;
  }
  const digest = await sha256Hex(jcsRes.value, cryptoPort);
  return ok({
    digest,
    count: digests.length,
  });
}

function isAncestorOrEqual(
  artifactByDigest: Readonly<Record<string, VerifiedArtifactEntry>>,
  headDigest: string,
  targetDigest: string,
): boolean {
  if (getOwn(artifactByDigest, headDigest) === undefined) {
    return false;
  }
  if (headDigest === targetDigest) {
    return true;
  }
  const visited = new Set<string>([headDigest]);
  const stack: string[] = [headDigest];
  while (stack.length > 0) {
    const current = stack.pop()!;
    const entry = getOwn(artifactByDigest, current);
    if (!entry || entry.artifact.kind === "inception") {
      continue;
    }
    for (const parent of entry.artifact.parents) {
      if (parent === targetDigest) {
        return getOwn(artifactByDigest, targetDigest) !== undefined;
      }
      if (!visited.has(parent)) {
        visited.add(parent);
        stack.push(parent);
      }
    }
  }
  return false;
}

/**
 * Pure extension-proof TUF pin verification: proves that `state` strictly extends
 * `pin` without rolling back active policy, rolling back or deleting any pinned ref,
 * or truncating/omitting/substituting/reordering any pinned permanent non-branch artifact.
 */
export async function verifyStateExtendsPin(
  state: VerifiedRepoState,
  pin: PinnedCheckpoint,
  cryptoPort?: CryptoPort,
): Promise<Result<void, BedstoneError>> {
  const pinVal = validatePinnedCheckpoint(pin, "$.pinnedCheckpoint");
  if (!pinVal.ok) return pinVal;
  const validatedPin = pinVal.value;

  if (validatedPin.bedstoneId !== state.bedstoneId) {
    return err({
      code: "BindingMismatch",
      message: `Pinned checkpoint belongs to repository "${validatedPin.bedstoneId}", expected "${state.bedstoneId}"`,
      field: "pinnedCheckpoint.bedstoneId",
      expected: validatedPin.bedstoneId,
      actual: state.bedstoneId,
    });
  }

  if (
    !isAncestorOrEqual(
      state.artifactByDigest,
      state.activePolicyDigest,
      validatedPin.activePolicyDigest,
    )
  ) {
    return err({
      code: "HeadMismatch",
      message: `Active policy rollback detected: pinned activePolicyDigest "${validatedPin.activePolicyDigest}" is not an ancestor of "${state.activePolicyDigest}"`,
      expectedHead: validatedPin.activePolicyDigest,
      actualParent: state.activePolicyDigest,
    });
  }

  for (const [refName, pinnedHead] of Object.entries(validatedPin.refs)) {
    const currentHead = getOwn(state.refs, refName);
    if (currentHead === undefined) {
      return err({
        code: "HeadMismatch",
        message: `Pinned ref "${refName}" (head "${pinnedHead}") is missing from verified repository state`,
        ref: refName,
        expectedHead: pinnedHead,
      });
    }
    if (!isAncestorOrEqual(state.artifactByDigest, currentHead, pinnedHead)) {
      return err({
        code: "HeadMismatch",
        message: `Ref "${refName}" rollback detected: pinned head "${pinnedHead}" is not an ancestor of current head "${currentHead}"`,
        ref: refName,
        expectedHead: pinnedHead,
        actualParent: currentHead,
      });
    }
  }

  const orderedPermanentDigests: string[] = [];
  for (const entry of state.artifacts) {
    if (PERMANENT_NON_BRANCH_KIND_SET.has(entry.artifact.kind)) {
      orderedPermanentDigests.push(entry.digest);
    }
  }
  if (orderedPermanentDigests.length < validatedPin.permanentNonBranchCount) {
    return err({
      code: "HeadMismatch",
      message: `Permanent non-branch artifact log truncated: verified state has ${orderedPermanentDigests.length} permanent artifact(s), fewer than pinned count ${validatedPin.permanentNonBranchCount}`,
      expectedHead: String(validatedPin.permanentNonBranchCount),
      actualParent: String(orderedPermanentDigests.length),
    });
  }

  const prefix = orderedPermanentDigests.slice(
    0,
    validatedPin.permanentNonBranchCount,
  );
  const prefixJcs = canonicalizeJcs(prefix);
  if (!prefixJcs.ok) return prefixJcs;
  const prefixDigest = await sha256Hex(
    prefixJcs.value,
    cryptoPort ?? createWebCryptoPort(),
  );
  if (prefixDigest !== validatedPin.permanentNonBranchDigest) {
    return err({
      code: "DigestMismatch",
      message:
        "Verified permanent non-branch artifact prefix does not extend pinned permanentNonBranchDigest (omission, substitution, or reordering detected)",
      expected: validatedPin.permanentNonBranchDigest,
      actual: prefixDigest,
      target: "permanent_non_branch_digest",
    });
  }

  return ok(undefined);
}

/**
 * Optional informational digest of currently open stages (sorted by UTF-16 code units).
 * Not required to remain identical across gcStages() sweeps.
 */
export async function computeOpenStagesDigest(
  stateOrDigests: RepoProjection | readonly string[],
  cryptoPort?: CryptoPort,
): Promise<Result<string, BedstoneError>> {
  let digests: string[];
  if (Array.isArray(stateOrDigests)) {
    digests = [...stateOrDigests];
  } else {
    digests = [];
    for (const stage of Object.values((stateOrDigests as RepoProjection).stages)) {
      if (stage.status === "open") {
        digests.push(stage.digest);
      }
    }
  }
  digests.sort(compareUtf16CodeUnits);
  const jcsRes = canonicalizeJcs(digests);
  if (!jcsRes.ok) {
    return jcsRes;
  }
  const digest = await sha256Hex(jcsRes.value, cryptoPort);
  return ok(digest);
}

/**
 * Computes canonical checkpoint_digest = sha256(utf8(jcs(checkpoint_without_signatures))).
 * Automatically strips a top-level `signatures` property if present.
 */
export async function computeCheckpointDigest(
  checkpoint: CheckpointUnsigned | SignedCheckpoint | Record<string, unknown>,
  cryptoPort?: CryptoPort,
): Promise<Result<string, BedstoneError>> {
  if (
    checkpoint === null ||
    typeof checkpoint !== "object" ||
    Array.isArray(checkpoint)
  ) {
    return err({
      code: "InvalidManifest",
      message: "Checkpoint must be a plain JSON object",
    });
  }
  const record = checkpoint as Record<string, unknown>;
  let target: Record<string, unknown> = record;
  if (Object.hasOwn(record, "signatures")) {
    const copy: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(record)) {
      if (key !== "signatures") {
        Object.defineProperty(copy, key, {
          value: val,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }
    }
    target = copy;
  }
  const jcsRes = canonicalizeJcs(target);
  if (!jcsRes.ok) {
    return jcsRes;
  }
  const digest = await sha256Hex(jcsRes.value, cryptoPort);
  return ok(digest);
}

export interface BuildUnsignedCheckpointParams {
  readonly checkpointVersion: number;
  readonly prevCheckpointDigest?: string;
  readonly signedAt: number;
  readonly includeOpenStagesDigest?: boolean;
  readonly timestampProof?: CheckpointTimestampProof;
  readonly crypto?: CryptoPort;
}

/**
 * Builds a validated unsigned checkpoint for a verified repository state.
 */
export async function buildUnsignedCheckpoint(
  state: VerifiedRepoState,
  params: BuildUnsignedCheckpointParams,
): Promise<Result<CheckpointUnsigned, BedstoneError>> {
  const permRes = await computePermanentNonBranchDigest(state, params.crypto);
  if (!permRes.ok) return permRes;

  let openStagesDigest: string | undefined;
  if (params.includeOpenStagesDigest) {
    const osdRes = await computeOpenStagesDigest(state, params.crypto);
    if (!osdRes.ok) return osdRes;
    openStagesDigest = osdRes.value;
  }

  const refsCopy: Record<string, string> = {};
  for (const [r, d] of Object.entries(state.refs)) {
    Object.defineProperty(refsCopy, r, {
      value: d,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  const candidate: CheckpointUnsigned = {
    format: FORMAT_VERSION,
    type: "checkpoint",
    bedstone_id: state.bedstoneId,
    checkpoint_version: params.checkpointVersion,
    ...(params.prevCheckpointDigest !== undefined
      ? { prev_checkpoint_digest: params.prevCheckpointDigest }
      : {}),
    signed_at: params.signedAt,
    policy_ref: state.activePolicyDigest,
    active_policy_digest: state.activePolicyDigest,
    refs: refsCopy,
    permanent_non_branch_digest: permRes.value.digest,
    permanent_non_branch_count: permRes.value.count,
    ...(openStagesDigest !== undefined
      ? { open_stages_digest: openStagesDigest }
      : {}),
    ...(params.timestampProof !== undefined
      ? { timestamp_proof: params.timestampProof }
      : {}),
  };

  return validateCheckpointUnsigned(candidate, "$");
}

/**
 * Produces a single Ed25519 signature over an unsigned checkpoint's canonical digest.
 */
export async function signCheckpointEd25519(
  privateKey: CryptoKey,
  signerId: string,
  unsigned: CheckpointUnsigned,
  cryptoPort?: CryptoPort,
): Promise<Result<Ed25519Signature, BedstoneError>> {
  const valRes = validateCheckpointUnsigned(unsigned, "$");
  if (!valRes.ok) return valRes;
  const digestRes = await computeCheckpointDigest(valRes.value, cryptoPort);
  if (!digestRes.ok) return digestRes;
  const sigRes = await signEd25519(privateKey, digestRes.value, cryptoPort);
  if (!sigRes.ok) return sigRes;
  return ok({
    algorithm: "ed25519",
    signer_id: signerId,
    signature: sigRes.value,
  });
}

/**
 * Validates and signs an unsigned checkpoint using an Ed25519 private key.
 */
export async function signCheckpoint(
  unsigned: CheckpointUnsigned,
  signerId: string,
  privateKey: CryptoKey,
  cryptoPort?: CryptoPort,
): Promise<Result<SignedCheckpoint, BedstoneError>> {
  const valRes = validateCheckpointUnsigned(unsigned, "$");
  if (!valRes.ok) return valRes;
  const sigRes = await signCheckpointEd25519(
    privateKey,
    signerId,
    valRes.value,
    cryptoPort,
  );
  if (!sigRes.ok) return sigRes;
  return ok({
    ...valRes.value,
    signatures: [sigRes.value],
  });
}

export interface VerifyCheckpointInput {
  readonly state: VerifiedRepoState;
  readonly checkpoint: SignedCheckpoint | unknown;
  /** Optional raw canonical JCS string to enforce strict JCS encoding before parsing. */
  readonly rawJson?: string;
  readonly pinnedCheckpoint?: PinnedCheckpoint;
}

export interface VerifyCheckpointOptions {
  readonly mode?: VerificationMode;
  readonly clockNow?: number;
  readonly expectedOrigin?: string;
  readonly ports?: Partial<BedstonePorts>;
  readonly requireTimestampProof?: boolean;
  readonly verifyTimestampProof?: (
    proof: CheckpointTimestampProof,
    checkpointDigest: string,
  ) => Promise<Result<void, BedstoneError>> | Result<void, BedstoneError>;
}

/**
 * Verifies a GC-safe TUF-style SignedCheckpoint against a VerifiedRepoState,
 * enforcing exact refs equality, permanent non-branch artifact completeness
 * (excluding GC-able unpromoted stages), checkpointPolicy quorum & V4/V5 rules,
 * TUF client-pin rollback/equivocation/chain checks, and optional timestamp proof hook.
 */
export async function verifyCheckpoint(
  input: VerifyCheckpointInput,
  options?: VerifyCheckpointOptions,
): Promise<Result<VerifiedCheckpointResult, BedstoneError>> {
  const ports = createDefaultPorts(options?.ports);
  const cryptoPort = ports.crypto ?? createWebCryptoPort();

  // 1. Strict schema & JCS validation
  let candidate: unknown = input.checkpoint;
  if (input.rawJson !== undefined) {
    const parsedRes = parseStrictCanonicalJson(input.rawJson);
    if (!parsedRes.ok) return parsedRes;
    candidate = parsedRes.value;
  }

  const valRes = validateSignedCheckpoint(candidate, "$");
  if (!valRes.ok) return valRes;
  const checkpoint = valRes.value;

  const digestRes = await computeCheckpointDigest(checkpoint, cryptoPort);
  if (!digestRes.ok) return digestRes;
  const checkpointDigest = digestRes.value;

  const { state } = input;

  // 2. Repository, policy, and exact refs binding
  if (checkpoint.bedstone_id !== state.bedstoneId) {
    return err({
      code: "BindingMismatch",
      message: `Checkpoint bedstone_id "${checkpoint.bedstone_id}" does not match repository "${state.bedstoneId}"`,
      artifactDigest: checkpointDigest,
      field: "bedstone_id",
      expected: state.bedstoneId,
      actual: checkpoint.bedstone_id,
    });
  }
  if (checkpoint.policy_ref !== state.activePolicyDigest) {
    return err({
      code: "BindingMismatch",
      message: `Checkpoint policy_ref "${checkpoint.policy_ref}" does not match activePolicyDigest "${state.activePolicyDigest}"`,
      artifactDigest: checkpointDigest,
      field: "policy_ref",
      expected: state.activePolicyDigest,
      actual: checkpoint.policy_ref,
    });
  }
  if (checkpoint.active_policy_digest !== state.activePolicyDigest) {
    return err({
      code: "BindingMismatch",
      message: `Checkpoint active_policy_digest "${checkpoint.active_policy_digest}" does not match activePolicyDigest "${state.activePolicyDigest}"`,
      artifactDigest: checkpointDigest,
      field: "active_policy_digest",
      expected: state.activePolicyDigest,
      actual: checkpoint.active_policy_digest,
    });
  }

  const stateRefKeys = Object.keys(state.refs);
  const cpRefKeys = Object.keys(checkpoint.refs);
  if (stateRefKeys.length !== cpRefKeys.length) {
    return err({
      code: "BindingMismatch",
      message: `Checkpoint refs count (${cpRefKeys.length}) does not match verified state refs count (${stateRefKeys.length})`,
      artifactDigest: checkpointDigest,
      field: "refs",
      expected: String(stateRefKeys.length),
      actual: String(cpRefKeys.length),
    });
  }
  for (const refName of stateRefKeys) {
    const expectedHead = state.refs[refName]!;
    const actualHead = getOwn(checkpoint.refs, refName);
    if (actualHead !== expectedHead) {
      return err({
        code: "BindingMismatch",
        message: `Checkpoint ref "${refName}" head "${actualHead ?? "(missing)"}" does not match verified state head "${expectedHead}"`,
        artifactDigest: checkpointDigest,
        field: `refs.${refName}`,
        expected: expectedHead,
        actual: actualHead ?? "(missing)",
      });
    }
  }

  // 3. Recompute permanent non-branch digest and count (excluding GC-able stages)
  const permRes = await computePermanentNonBranchDigest(state, cryptoPort);
  if (!permRes.ok) return permRes;
  if (checkpoint.permanent_non_branch_digest !== permRes.value.digest) {
    return err({
      code: "DigestMismatch",
      message:
        "Checkpoint permanent_non_branch_digest does not match verified permanent non-branch artifacts",
      expected: checkpoint.permanent_non_branch_digest,
      actual: permRes.value.digest,
      target: "permanent_non_branch_digest",
    });
  }
  if (checkpoint.permanent_non_branch_count !== permRes.value.count) {
    return err({
      code: "DigestMismatch",
      message: `Checkpoint permanent_non_branch_count (${checkpoint.permanent_non_branch_count}) does not match verified count (${permRes.value.count})`,
      expected: String(checkpoint.permanent_non_branch_count),
      actual: String(permRes.value.count),
      target: "permanent_non_branch_count",
    });
  }

  // 4. Verify checkpointPolicy and direct signatures (V4 + V5 + distinct key fingerprints)
  const cpPolicy = state.activePolicy.checkpointPolicy;
  if (!cpPolicy) {
    return err({
      code: "InsufficientRole",
      message: "Active policy does not configure checkpointPolicy",
      artifactDigest: checkpointDigest,
      signerId: checkpoint.signatures[0]?.signer_id ?? "",
    });
  }
  const requiredK = cpPolicy.k ?? 1;
  const authorizedSignerSet = new Set<string>(cpPolicy.signerIds);

  const mode = options?.mode ?? "offline";
  const liveClockNow =
    options?.clockNow !== undefined
      ? options.clockNow
      : mode === "live"
        ? ports.clock.now()
        : undefined;

  const verifiedSignerIds = new Set<string>();
  const verifiedKeyFps = new Set<string>();

  for (const sig of checkpoint.signatures) {
    const signer = getOwn(state.activePolicy.signers, sig.signer_id);
    if (!signer) {
      return err({
        code: "InsufficientRole",
        message: `Unknown checkpoint signer "${sig.signer_id}"`,
        artifactDigest: checkpointDigest,
        signerId: sig.signer_id,
      });
    }
    if (!authorizedSignerSet.has(sig.signer_id)) {
      return err({
        code: "InsufficientRole",
        message: `Signer "${sig.signer_id}" is not authorized in policy.checkpointPolicy.signerIds`,
        artifactDigest: checkpointDigest,
        signerId: sig.signer_id,
      });
    }
    if (signer.algorithm !== sig.algorithm) {
      return err({
        code: "BindingMismatch",
        message: `Checkpoint signature algorithm "${sig.algorithm}" does not match policy signer algorithm "${signer.algorithm}"`,
        artifactDigest: checkpointDigest,
        field: "signatures.algorithm",
        expected: signer.algorithm,
        actual: sig.algorithm,
      });
    }

    // V4: revocation & validity window at checkpoint.signed_at
    if (isRevokedAt(signer, checkpoint.signed_at)) {
      return err({
        code: "KeyRevoked",
        message: `Checkpoint signer "${sig.signer_id}" is revoked at signed_at=${checkpoint.signed_at}`,
        artifactDigest: checkpointDigest,
        signerId: sig.signer_id,
        revokedAt: signer.revokedAt,
      });
    }
    if (!isWithinValidityAt(signer, checkpoint.signed_at)) {
      return err({
        code: "KeyExpired",
        message: `Checkpoint signer "${sig.signer_id}" is outside its validity window at signed_at=${checkpoint.signed_at}`,
        artifactDigest: checkpointDigest,
        signerId: sig.signer_id,
        notBefore: signer.notBefore,
        notAfter: signer.notAfter,
        timestamp: checkpoint.signed_at,
      });
    }

    // V4 live mode: also check revocation & validity window at clockNow
    if (liveClockNow !== undefined) {
      if (isRevokedAt(signer, liveClockNow)) {
        return err({
          code: "KeyRevoked",
          message: `Checkpoint signer "${sig.signer_id}" is revoked at live clock=${liveClockNow}`,
          artifactDigest: checkpointDigest,
          signerId: sig.signer_id,
          revokedAt: signer.revokedAt,
        });
      }
      if (!isWithinValidityAt(signer, liveClockNow)) {
        return err({
          code: "KeyExpired",
          message: `Checkpoint signer "${sig.signer_id}" is outside its validity window at live clock=${liveClockNow}`,
          artifactDigest: checkpointDigest,
          signerId: sig.signer_id,
          notBefore: signer.notBefore,
          notAfter: signer.notAfter,
          timestamp: liveClockNow,
        });
      }
    }

    if (sig.algorithm === "ed25519") {
      const edRes = await verifyEd25519(
        signer.public_key as string | Ed25519PublicKeyJwk,
        checkpointDigest,
        sig.signature,
        cryptoPort,
      );
      if (!edRes.ok) return edRes;
      if (!edRes.value) {
        return err({
          code: "BindingMismatch",
          message: `Checkpoint Ed25519 signature verification failed for signer "${sig.signer_id}"`,
          artifactDigest: checkpointDigest,
          field: "signatures",
          actual: sig.signer_id,
        });
      }
    } else {
      if (
        signer.credential_id !== undefined &&
        sig.credential_id !== undefined &&
        signer.credential_id !== sig.credential_id
      ) {
        return err({
          code: "BindingMismatch",
          message: `WebAuthn credential_id mismatch for checkpoint signer "${sig.signer_id}"`,
          artifactDigest: checkpointDigest,
          field: "signatures.credential_id",
          expected: signer.credential_id,
          actual: sig.credential_id,
        });
      }
      const waRes = await verifyWebAuthnAssertion(
        {
          artifactDigest: checkpointDigest,
          rpId: state.rpId,
          allowedOrigins: state.allowedOrigins,
          expectedOrigin: options?.expectedOrigin,
          deviceBoundOnly: state.activePolicy.deviceBoundOnly === true,
          publicKey: signer.public_key as string | EcdsaP256PublicKeyJwk,
          authenticatorData: sig.authenticator_data,
          clientDataJSON: sig.client_data_json,
          signature: sig.signature,
          signerId: sig.signer_id,
        },
        cryptoPort,
      );
      if (!waRes.ok) return waRes;
    }

    const fpRes = canonicalPublicKeyFingerprint(signer.algorithm, signer.public_key);
    if (!fpRes.ok) return fpRes;
    verifiedSignerIds.add(sig.signer_id);
    verifiedKeyFps.add(fpRes.value);
  }

  if (verifiedKeyFps.size < requiredK) {
    return err({
      code: "QuorumNotMet",
      message: `Checkpoint quorum not met: required ${requiredK} distinct checkpoint signer(s), got ${verifiedKeyFps.size}`,
      artifactDigest: checkpointDigest,
      required: requiredK,
      achieved: verifiedKeyFps.size,
    });
  }

  // 5. TUF-style client pin check
  if (input.pinnedCheckpoint !== undefined) {
    const pinVal = validatePinnedCheckpoint(
      input.pinnedCheckpoint,
      "$.pinnedCheckpoint",
    );
    if (!pinVal.ok) return pinVal;
    const pin = pinVal.value;

    if (pin.bedstoneId !== state.bedstoneId) {
      return err({
        code: "BindingMismatch",
        message: `Pinned checkpoint belongs to repository "${pin.bedstoneId}", expected "${state.bedstoneId}"`,
        artifactDigest: checkpointDigest,
        field: "pinnedCheckpoint.bedstoneId",
        expected: pin.bedstoneId,
        actual: state.bedstoneId,
      });
    }
    if (checkpoint.checkpoint_version < pin.checkpointVersion) {
      return err({
        code: "HeadMismatch",
        message: `Checkpoint rollback detected: version ${checkpoint.checkpoint_version} is older than pinned version ${pin.checkpointVersion}`,
        artifactDigest: checkpointDigest,
        expectedHead: `v${pin.checkpointVersion}:${pin.checkpointDigest}`,
        actualParent: `v${checkpoint.checkpoint_version}:${checkpointDigest}`,
      });
    }
    if (
      checkpoint.checkpoint_version === pin.checkpointVersion &&
      checkpointDigest !== pin.checkpointDigest
    ) {
      return err({
        code: "BindingMismatch",
        message: `Checkpoint equivocation detected at version ${checkpoint.checkpoint_version}: digest does not match pinned digest`,
        artifactDigest: checkpointDigest,
        field: "checkpoint_digest",
        expected: pin.checkpointDigest,
        actual: checkpointDigest,
      });
    }
    if (
      checkpoint.checkpoint_version === pin.checkpointVersion + 1 &&
      checkpoint.prev_checkpoint_digest !== pin.checkpointDigest
    ) {
      return err({
        code: "BindingMismatch",
        message: `Consecutive checkpoint v${checkpoint.checkpoint_version} prev_checkpoint_digest does not match pinned v${pin.checkpointVersion} digest`,
        artifactDigest: checkpointDigest,
        field: "prev_checkpoint_digest",
        expected: pin.checkpointDigest,
        actual: checkpoint.prev_checkpoint_digest,
      });
    }
    const extRes = await verifyStateExtendsPin(state, pin, cryptoPort);
    if (!extRes.ok) return extRes;
  }

  // 6. Optional injected timestamp proof verification hook (zero network calls in @bedstone/core)
  if (
    options?.requireTimestampProof === true &&
    checkpoint.timestamp_proof === undefined
  ) {
    return err({
      code: "BindingMismatch",
      message:
        "Checkpoint omits timestamp_proof, which is required by requireTimestampProof",
      artifactDigest: checkpointDigest,
      field: "timestamp_proof",
    });
  }
  if (
    checkpoint.timestamp_proof !== undefined &&
    options?.verifyTimestampProof !== undefined
  ) {
    const tsRes = await options.verifyTimestampProof(
      checkpoint.timestamp_proof,
      checkpointDigest,
    );
    if (!tsRes.ok) return tsRes;
  }

  const nextPinRefs: Record<string, string> = {};
  for (const [r, d] of Object.entries(state.refs)) {
    Object.defineProperty(nextPinRefs, r, {
      value: d,
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }

  return ok({
    checkpointDigest,
    checkpoint,
    nextPin: {
      bedstoneId: state.bedstoneId,
      checkpointVersion: checkpoint.checkpoint_version,
      checkpointDigest,
      activePolicyDigest: state.activePolicyDigest,
      refs: nextPinRefs,
      permanentNonBranchCount: permRes.value.count,
      permanentNonBranchDigest: permRes.value.digest,
    },
    verifiedSigners: Array.from(verifiedSignerIds),
  });
}
