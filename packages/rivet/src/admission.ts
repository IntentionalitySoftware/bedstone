import {
  canonicalizeJcs,
  computeDelegationCertDigest,
  err,
  isPathPrefixWithin,
  isProtectedRef,
  ok,
  verifyEd25519,
  verifyWebAuthnAssertion,
  type ArtifactSignature,
  type ArtifactVerificationContext,
  type BedstoneError,
  type CryptoPort,
  type DelegatableArtifactKind,
  type DelegatedEd25519Signature,
  type DelegationAuthority,
  type DirectArtifactSignature,
  type EcdsaP256PublicKeyJwk,
  type Ed25519PublicKeyJwk,
  type Policy,
  type Result,
  type Role,
  type SignedArtifact,
  type SignerEntry,
} from "@bedstone/core";

export interface ArtifactAdmissionInput {
  readonly artifact: SignedArtifact;
  readonly artifactDigest: string;
  /** Live repository context, or null before inception. */
  readonly context: ArtifactVerificationContext | null;
  /** Authorize pinned-policy kinds against the active policy, as live ingestion does. */
  readonly requireActivePolicyHead: boolean;
  /** Host clock in live mode; undefined when the caller disabled clock-window enforcement. */
  readonly clockNowMs: number | undefined;
  readonly expectedOrigin?: string;
  /** The caller may already read repository state, so failures can say which signer or check failed. */
  readonly callerCanRead: boolean;
  readonly crypto: CryptoPort;
}

const ANY_WRITER_ROLES: readonly Role[] = ["contributor", "steward", "promoter"];

/** Every role that core could accept for this artifact; core still decides which one is actually required. */
function rolesAcceptableFor(artifact: SignedArtifact, policy: Policy): readonly Role[] {
  const promotionRoles = policy.promotionQuorum.roles ?? ["promoter"];
  switch (artifact.kind) {
    case "inception":
    case "policy":
      return [
        ...((policy.policyQuorum ?? policy.promotionQuorum).roles ?? ["promoter"]),
        ...(policy.emergencyRevocation?.roles ?? []),
      ];
    case "promote":
      return [...promotionRoles, ...(policy.approvalGateExecutorRoles ?? [])];
    case "commit": {
      const byRef = policy.commitRolesByRef;
      if (byRef !== undefined && Object.hasOwn(byRef, artifact.ref)) {
        return byRef[artifact.ref]!;
      }
      return isProtectedRef(artifact.ref, policy) ? ["promoter"] : ANY_WRITER_ROLES;
    }
    case "stage":
      return policy.kindRoles?.stage ?? ["stage", ...ANY_WRITER_ROLES];
    case "ticket_delta":
      return policy.kindRoles?.ticket_delta ?? ANY_WRITER_ROLES;
    case "note":
      return policy.kindRoles?.note ?? ANY_WRITER_ROLES;
    case "alert":
      return policy.kindRoles?.alert ?? ["observer", "steward", "promoter"];
    case "approval":
      return policy.kindRoles?.approval ?? ["approver", "promoter"];
  }
}

function findSigner(policy: Policy, signerId: string): SignerEntry | undefined {
  return Object.hasOwn(policy.signers, signerId) ? policy.signers[signerId] : undefined;
}

export function isSignerRevokedAt(signer: SignerEntry, atMs: number): boolean {
  return signer.revoked === true || (signer.revokedAt !== undefined && atMs >= signer.revokedAt);
}

function checkSignerActive(
  signer: SignerEntry,
  signerId: string,
  artifactDigest: string,
  timestamps: readonly number[],
): Result<void, BedstoneError> {
  for (const timestamp of timestamps) {
    if (isSignerRevokedAt(signer, timestamp)) {
      return err({
        code: "KeyRevoked",
        message: `Signer key "${signerId}" is revoked in governing policy`,
        artifactDigest,
        signerId,
        ...(signer.revokedAt !== undefined ? { revokedAt: signer.revokedAt } : {}),
      });
    }
    if (
      (signer.notBefore !== undefined && timestamp < signer.notBefore) ||
      (signer.notAfter !== undefined && timestamp > signer.notAfter)
    ) {
      return err({
        code: "KeyExpired",
        message: `Signer key "${signerId}" is outside its validity window at ${timestamp}`,
        artifactDigest,
        signerId,
        timestamp,
        ...(signer.notBefore !== undefined ? { notBefore: signer.notBefore } : {}),
        ...(signer.notAfter !== undefined ? { notAfter: signer.notAfter } : {}),
      });
    }
  }
  return ok(undefined);
}

/** Whether a proposed policy gives a signer that is not authorized today some authority over policy, as core defines it. */
function grantsOwnAuthority(
  artifact: SignedArtifact,
  policy: Policy,
  signerId: string,
  timestamps: readonly number[],
): boolean {
  if (artifact.kind !== "policy") return false;
  const next = findSigner(artifact.policy, signerId);
  if (next === undefined || !checkSignerActive(next, signerId, "", timestamps).ok) return false;
  const authorityRoles = [
    ...((policy.policyQuorum ?? policy.promotionQuorum).roles ?? ["promoter"]),
    ...(artifact.policy.emergencyRevocation?.roles ?? []),
    ...(artifact.policy.approvalGateExecutorRoles ?? []),
  ];
  return (
    next.roles.some((role) => authorityRoles.includes(role)) ||
    artifact.policy.checkpointPolicy?.signerIds.includes(signerId) === true
  );
}

/**
 * Proves that every signature on an artifact comes from a key the governing policy (or a delegation certificate it
 * issued) recognizes, using nothing but in-memory crypto. It runs before the host pins blobs, touches the blob store, spends
 * shared budgets, or reports any state-derived detail. Core remains the only judge of validity: anything admitted
 * here is still verified in full, and nothing core would accept is refused here.
 */
export async function verifyArtifactAdmission(
  input: ArtifactAdmissionInput,
): Promise<Result<void, BedstoneError>> {
  const { artifact, artifactDigest, context, crypto } = input;
  let policy: Policy;
  let rpId: string;
  let allowedOrigins: readonly string[];
  if (artifact.kind === "inception") {
    policy = artifact.policy;
    rpId = artifact.rp_id;
    allowedOrigins = artifact.allowed_origins;
  } else {
    if (context === null) {
      return err({
        code: "InvalidManifest",
        message: `First artifact in repository must be "inception", got "${artifact.kind}"`,
        artifactDigest,
      });
    }
    const pinned =
      input.requireActivePolicyHead ||
      artifact.kind === "policy" ||
      artifact.kind === "commit" ||
      artifact.kind === "promote"
        ? undefined
        : context.getPolicyAtArtifact(artifact.policy_ref);
    const active =
      context.activePolicy ?? context.getPolicyAtArtifact(context.activePolicyDigest);
    const governing = pinned ?? active;
    if (governing === undefined) {
      return err({
        code: "CorruptProjection",
        message: "No active policy recorded; run verifyAndRebuild()",
        field: "activePolicy",
      });
    }
    policy = governing;
    rpId = context.rpId;
    allowedOrigins = context.allowedOrigins;
  }

  const unproven = (detail: BedstoneError): Result<void, BedstoneError> =>
    input.callerCanRead
      ? err(detail)
      : err({
          code: "BindingMismatch",
          message: "Artifact signatures do not verify against a signer authorized by the governing policy",
          artifactDigest,
          field: "signatures",
        });
  const timestamps =
    input.clockNowMs === undefined
      ? [artifact.signed_at]
      : [artifact.signed_at, input.clockNowMs];
  const acceptableRoles = rolesAcceptableFor(artifact, policy);
  const isStalePolicyRef =
    input.requireActivePolicyHead &&
    context !== null &&
    "policy_ref" in artifact &&
    artifact.kind !== "policy" &&
    artifact.policy_ref !== context.activePolicyDigest;

  const orSelfAuthorization = (signerId: string, otherwise: BedstoneError): BedstoneError =>
    grantsOwnAuthority(artifact, policy, signerId, timestamps)
      ? {
          code: "SelfAuthorization",
          message: `Signer "${signerId}" cannot authorize a policy artifact that adds, elevates, unrevokes, or extends its own authority`,
          artifactDigest,
          signerId,
        }
      : otherwise;

  /** An artifact built on a replaced policy is refused for that, even when the replacement also retired its signer. */
  const refuseInactive = (inactive: BedstoneError): Result<void, BedstoneError> => {
    if (isStalePolicyRef) {
      return err({
        code: "BindingMismatch",
        message: "Artifact policy_ref is not the current active policy head",
        artifactDigest,
        field: "policy_ref",
        ...(input.callerCanRead ? { expected: context.activePolicyDigest } : {}),
        actual: artifact.policy_ref,
      });
    }
    if (
      input.callerCanRead &&
      context !== null &&
      artifact.kind === "policy" &&
      context.getPolicyDigestAtArtifact(artifact.parents[0]!) !==
        context.activePolicyDigest
    ) {
      return err({
        code: "HeadMismatch",
        message: `Policy parent "${artifact.parents[0]}" does not carry the current active policy "${context.activePolicyDigest}"`,
        artifactDigest,
        ref: artifact.ref,
        expectedHead: context.activePolicyDigest,
        actualParent: artifact.parents[0],
      });
    }
    return err(inactive);
  };

  const verifySignature = async (
    signer: SignerEntry,
    signature: DirectArtifactSignature,
    digest: string,
    signerId: string,
  ): Promise<Result<void, BedstoneError>> => {
    const mismatch = err<BedstoneError>({
      code: "BindingMismatch",
      message: `${signature.algorithm === "ed25519" ? "Ed25519" : "WebAuthn"} signature verification failed for signer "${signerId}"`,
      artifactDigest,
      field: "signatures",
    });
    if (signature.algorithm !== signer.algorithm) return mismatch;
    if (signature.algorithm === "ed25519") {
      const res = await verifyEd25519(
        signer.public_key as string | Ed25519PublicKeyJwk,
        digest,
        signature.signature,
        crypto,
      );
      if (!res.ok) return res;
      return res.value ? ok(undefined) : mismatch;
    }
    const res = await verifyWebAuthnAssertion(
      {
        artifactDigest: digest,
        rpId,
        allowedOrigins,
        publicKey: signer.public_key as string | EcdsaP256PublicKeyJwk,
        authenticatorData: signature.authenticator_data,
        clientDataJSON: signature.client_data_json,
        signature: signature.signature,
        expectedOrigin: input.expectedOrigin,
        signerId,
      },
      crypto,
    );
    return res.ok ? ok(undefined) : res;
  };

  const admitDirect = async (
    signature: DirectArtifactSignature,
  ): Promise<Result<void, BedstoneError>> => {
    const signerId = signature.signer_id;
    const signer = findSigner(policy, signerId);
    if (signer === undefined) {
      return unproven(
        orSelfAuthorization(signerId, {
          code: "InsufficientRole",
          message: `Signer "${signerId}" is not registered in the governing policy`,
          artifactDigest,
          signerId,
          requiredRoles: acceptableRoles,
          kind: artifact.kind,
        }),
      );
    }
    const signatureRes = await verifySignature(signer, signature, artifactDigest, signerId);
    if (!signatureRes.ok) return unproven(signatureRes.error);
    const activeRes = checkSignerActive(signer, signerId, artifactDigest, timestamps);
    if (!activeRes.ok) return refuseInactive(orSelfAuthorization(signerId, activeRes.error));
    if (!signer.roles.some((role) => acceptableRoles.includes(role))) {
      return err(
        orSelfAuthorization(signerId, {
          code: "InsufficientRole",
          message: `Signer "${signerId}" lacks required role [${acceptableRoles.join(", ")}] for "${artifact.kind}"`,
          artifactDigest,
          signerId,
          signerRoles: signer.roles,
          requiredRoles: acceptableRoles,
          kind: artifact.kind,
          ...("ref" in artifact ? { ref: artifact.ref } : {}),
        }),
      );
    }
    return ok(undefined);
  };

  const admitDelegated = async (
    signature: DelegatedEd25519Signature,
  ): Promise<Result<void, BedstoneError>> => {
    const cert = signature.delegation;
    const issuer = findSigner(policy, cert.issuer_id);
    const certDigestRes = await computeDelegationCertDigest(cert, crypto);
    if (!certDigestRes.ok) return certDigestRes;
    const delegateRes = await verifyEd25519(
      cert.delegate_public_key,
      artifactDigest,
      signature.signature,
      crypto,
    );
    if (issuer === undefined) {
      return unproven({
        code: "InsufficientRole",
        message: `Delegation issuer "${cert.issuer_id}" is not registered in the governing policy`,
        artifactDigest,
        signerId: cert.issuer_id,
        kind: artifact.kind,
      });
    }
    if (
      signature.signer_id !== cert.delegate_id ||
      cert.issuer_signature.signer_id !== cert.issuer_id ||
      !delegateRes.ok ||
      !delegateRes.value
    ) {
      return unproven({
        code: "BindingMismatch",
        message: `Delegated signature verification failed for delegate "${cert.delegate_id}" of issuer "${cert.issuer_id}"`,
        artifactDigest,
        field: "signatures",
      });
    }
    const issuerRes = await verifySignature(
      issuer,
      cert.issuer_signature,
      certDigestRes.value,
      cert.issuer_id,
    );
    if (!issuerRes.ok) return unproven(issuerRes.error);
    const activeRes = checkSignerActive(issuer, cert.issuer_id, artifactDigest, [
      cert.issued_at,
      ...timestamps,
    ]);
    if (!activeRes.ok) return refuseInactive(activeRes.error);
    const kind = artifact.kind as DelegatableArtifactKind;
    if (
      issuer.delegation === undefined ||
      !issuer.delegation.allowedKinds.includes(kind) ||
      !cert.allowed_kinds.includes(kind)
    ) {
      return err({
        code: "InsufficientRole",
        message: `Delegated signer "${cert.delegate_id}" is not authorized for artifact kind "${artifact.kind}"`,
        artifactDigest,
        signerId: cert.delegate_id,
        kind: artifact.kind,
      });
    }
    for (const timestamp of timestamps) {
      if (timestamp < cert.not_before || timestamp > cert.not_after) {
        return err({
          code: "KeyExpired",
          message: `Delegation certificate for "${cert.delegate_id}" is outside its validity window [${cert.not_before}, ${cert.not_after}] at ${timestamp}`,
          artifactDigest,
          signerId: cert.delegate_id,
          timestamp,
          notBefore: cert.not_before,
          notAfter: cert.not_after,
        });
      }
    }
    return ok(undefined);
  };

  for (const signature of artifact.signatures as readonly ArtifactSignature[]) {
    const res =
      signature.algorithm === "delegated-ed25519"
        ? await admitDelegated(signature)
        : await admitDirect(signature);
    if (!res.ok) return res;
  }
  return ok(undefined);
}

/** Role lists come from the policy, so a caller that may not read the repository gets the refusal without them. */
export function withholdRoles<E extends { readonly code: string }>(error: E | BedstoneError): E | BedstoneError {
  if (error.code !== "InsufficientRole") return error;
  const { signerRoles: _signerRoles, requiredRoles: _requiredRoles, ...rest } = error as Extract<
    BedstoneError,
    { code: "InsufficientRole" }
  >;
  return { ...rest, message: "Signer lacks a role required for this artifact" };
}

function sameJson(a: unknown, b: unknown): boolean {
  if (a === undefined || b === undefined) return a === b;
  const left = canonicalizeJcs(a);
  const right = canonicalizeJcs(b);
  return left.ok && right.ok && left.value === right.value;
}

function isSubset<T>(next: readonly T[] | undefined, prev: readonly T[] | undefined): boolean {
  return (next ?? []).every((item) => (prev ?? []).includes(item));
}

/** For optional allow-lists where an absent list means "unrestricted". */
function isNarrowedList(
  next: readonly string[] | undefined,
  prev: readonly string[] | undefined,
  within: (n: string, p: string) => boolean = (n, p) => n === p,
): boolean {
  if (prev === undefined) return true;
  return next !== undefined && next.every((n) => prev.some((p) => within(n, p)));
}

function isAtMost(next: number | undefined, prev: number | undefined): boolean {
  return prev === undefined || (next !== undefined && next <= prev);
}

function isAtLeast(next: number | undefined, prev: number | undefined): boolean {
  return prev === undefined || (next !== undefined && next >= prev);
}

function isDelegationNarrowed(
  next: DelegationAuthority | undefined,
  prev: DelegationAuthority | undefined,
): boolean {
  if (next === undefined) return true;
  if (prev === undefined) return false;
  return (
    isSubset(next.allowedKinds, prev.allowedKinds) &&
    next.maxTtlMs <= prev.maxTtlMs &&
    isNarrowedList(next.allowedPathPrefixes, prev.allowedPathPrefixes, isPathPrefixWithin) &&
    isNarrowedList(next.allowedTargetRefs, prev.allowedTargetRefs) &&
    isNarrowedList(next.allowedBaseCommits, prev.allowedBaseCommits) &&
    isAtMost(next.maxStageTtlMs, prev.maxStageTtlMs)
  );
}

function isSignerContained(next: SignerEntry, prev: SignerEntry): boolean {
  return (
    next.id === prev.id &&
    next.algorithm === prev.algorithm &&
    next.credential_id === prev.credential_id &&
    sameJson(next.public_key, prev.public_key) &&
    isSubset(next.roles, prev.roles) &&
    isSubset(next.approvalScopes, prev.approvalScopes) &&
    (prev.revoked !== true || next.revoked === true) &&
    (next.revoked === true || isAtMost(next.revokedAt, prev.revokedAt)) &&
    isAtMost(next.notAfter, prev.notAfter) &&
    isAtLeast(next.notBefore, prev.notBefore) &&
    isDelegationNarrowed(next.delegation, prev.delegation)
  );
}

/**
 * True when a policy artifact only takes authority away from existing signers: revocation, removal, a tighter validity
 * window, fewer roles or scopes, or narrower delegation. Nothing outside `signers` may change, except that removed
 * signers may also leave the checkpoint signer list. These are the only writes that may spend the whole recovery
 * reserve, and they cover every emergency revocation core accepts.
 */
export function isContainmentPolicyChange(
  artifact: SignedArtifact,
  activePolicy: Policy | undefined,
): boolean {
  if (artifact.kind !== "policy" || activePolicy === undefined) return false;
  const next = artifact.policy;
  const { signers: prevSigners, checkpointPolicy: prevCheckpoint, ...prevRest } = activePolicy;
  const { signers: nextSigners, checkpointPolicy: nextCheckpoint, ...nextRest } = next;
  if (!sameJson(nextRest, prevRest)) return false;
  if (!sameJson(nextCheckpoint, prevCheckpoint)) {
    if (
      nextCheckpoint === undefined ||
      prevCheckpoint === undefined ||
      (nextCheckpoint.k ?? 1) < (prevCheckpoint.k ?? 1) ||
      !isSubset(nextCheckpoint.signerIds, prevCheckpoint.signerIds) ||
      prevCheckpoint.signerIds.some(
        (id) => !nextCheckpoint.signerIds.includes(id) && Object.hasOwn(nextSigners, id),
      )
    ) {
      return false;
    }
  }
  for (const [id, signer] of Object.entries(nextSigners)) {
    if (!Object.hasOwn(prevSigners, id)) return false;
    if (!isSignerContained(signer, prevSigners[id]!)) return false;
  }
  return !sameJson(nextSigners, prevSigners);
}
