import {
  base64UrlToBytes,
  BEDSTONE_ERROR_CODES,
  buildUnsignedCheckpoint,
  bytesToBase64Url,
  canonicalizeJcs,
  computeCheckpointDigest,
  computeDelegationCertDigest,
  createMemoryBlobStore,
  decodeBundle,
  digestManifest,
  encodeBundle,
  evaluateStageGates,
  FORMAT_VERSION,
  formatBedstoneId,
  hexToBytes,
  sha256Hex,
  signArtifactWithDelegation,
  signCheckpoint,
  signDelegationCertificate,
  signEd25519,
  utf8Encode,
  verifyArtifact,
  verifyCheckpoint,
  verifyRepository,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type BedstoneError,
  type CheckpointUnsigned,
  type CommitManifestUnsigned,
  type DelegatableArtifactKind,
  type DelegatedEd25519Signature,
  type DelegationCertificate,
  type DelegationCertificateUnsigned,
  type GeneratedEd25519KeyPair,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PinnedCheckpoint,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type SignedCheckpoint,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
  type VerifiedRepoState,
} from "../../packages/core/dist/index.js";
import {
  encodeBlobMapBase64Url,
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
  signArtifactWebAuthn,
  signDigestWebAuthn,
  type GeneratedP256KeyPair,
} from "../shared/crypto-fixtures.js";
import { SeededPrng } from "../shared/prng.js";

const VALID_ERROR_CODES = new Set<string>(BEDSTONE_ERROR_CODES);

export type V02DifferentialSurface =
  | "v02_delegation"
  | "v02_revocation"
  | "v02_approval_gates"
  | "v02_checkpoint_ticket";

export interface V02DifferentialCase {
  readonly id: string;
  readonly surface: V02DifferentialSurface;
  readonly label: string;
  readonly payload: V02DifferentialPayload;
}

export interface V02DifferentialOutcome {
  readonly id: string;
  readonly surface: V02DifferentialSurface;
  readonly ok: boolean;
  readonly code: string | null;
  readonly digest: string | null;
  readonly uncaught: string | null;
}

type V02DifferentialPayload =
  | {
      readonly op: "verify_repo";
      readonly artifacts: readonly unknown[];
      readonly blobs?: Readonly<Record<string, string>>;
      readonly mode?: "offline" | "live";
      readonly clockNowMs?: number;
    }
  | {
      readonly op: "evaluate_and_promote";
      readonly baseArtifacts: readonly unknown[];
      readonly blobs?: Readonly<Record<string, string>>;
      readonly stageDigest: string;
      readonly targetRef: string;
      readonly evalNowMs: number;
      readonly promoteArtifact: unknown;
      readonly mode?: "offline" | "live";
    }
  | {
      readonly op: "verify_checkpoint";
      readonly artifacts: readonly unknown[];
      readonly blobs?: Readonly<Record<string, string>>;
      readonly checkpoint: unknown;
      readonly pinnedCheckpoint?: PinnedCheckpoint;
      readonly mode?: "offline" | "live";
      readonly clockNowMs?: number;
    }
  | {
      readonly op: "decode_bundle_checkpoint";
      readonly bundleB64u: string;
      readonly pinnedCheckpoint?: PinnedCheckpoint;
    };

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";
const BASE_TIME = 1_770_000_000_000;

/** All 8 canonical Ed25519 small-order torsion points (orders 1, 2, 4, 8). */
export const ED25519_LOW_ORDER_HEX: readonly string[] = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

async function mustDigest(artifact: Record<string, unknown>): Promise<string> {
  const r = await digestManifest(artifact);
  if (!r.ok) throw new Error(r.error.message);
  return r.value;
}

function cloneJson<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T;
}

function normalizeCode(err: BedstoneError): string {
  return VALID_ERROR_CODES.has(err.code) ? err.code : "UNKNOWN:" + err.code;
}

async function signRawDelegation(
  issuerKey: CryptoKey,
  unsignedCert: Record<string, unknown>,
  issuerId: string,
): Promise<Record<string, unknown>> {
  const digestRes = await computeDelegationCertDigest(unsignedCert);
  if (!digestRes.ok) throw new Error(digestRes.error.message);
  const sigRes = await signEd25519(issuerKey, digestRes.value);
  if (!sigRes.ok) throw new Error(sigRes.error.message);
  return {
    ...unsignedCert,
    issuer_signature: {
      algorithm: "ed25519",
      signer_id: issuerId,
      signature: sigRes.value,
    },
  };
}

async function signRawWithDelegation(
  delegateKey: CryptoKey,
  delegation: Record<string, unknown>,
  delegateId: string,
  manifest: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const d = await mustDigest(manifest);
  const sigRes = await signEd25519(delegateKey, d);
  if (!sigRes.ok) throw new Error(sigRes.error.message);
  return {
    algorithm: "delegated-ed25519",
    signer_id: delegateId,
    delegation,
    signature: sigRes.value,
  };
}

/**
 * Generates a deterministic, JSON-serializable cross-runtime differential corpus
 * covering all v0.2 Phases 1-4 primitives and adversarial attack vectors.
 */
export async function generateV02DifferentialCases(
  seed: number,
  randomCountPerSurface = 20,
): Promise<V02DifferentialCase[]> {
  const prng = new SeededPrng(seed ^ 0x56303200);
  const cases: V02DifferentialCase[] = [];

  const promoter1: GeneratedP256KeyPair = await generateP256KeyPair();
  const promoter2: GeneratedP256KeyPair = await generateP256KeyPair();
  const steward1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const steward2: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const issuer1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const issuerWa: GeneratedP256KeyPair = await generateP256KeyPair();
  const delegate1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const delegate2: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const approverEd1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const approverEd2: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const approverSync1: GeneratedP256KeyPair = await generateP256KeyPair();
  const approverHw1: GeneratedP256KeyPair = await generateP256KeyPair();
  const approverHw2: GeneratedP256KeyPair = await generateP256KeyPair();
  const rotatedApproverEd1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const executor1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const observer1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const hostCp1: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const hostCp2: GeneratedEd25519KeyPair = await generateEd25519KeyPair();
  const extraSigner: GeneratedEd25519KeyPair = await generateEd25519KeyPair();

  const initTree = await makeTreeWithBlobs({
    "README.md": "# Bedstone v0.2 Differential Repo\n",
    "work/app.ts": "export const v = 1;\n",
    "docs/guide.md": "# Guide\n",
    "secret/key.txt": "protected\n",
  });

  const basePolicy: Policy = {
    signers: {
      promoter1: {
        id: "promoter1",
        algorithm: "webauthn-es256",
        public_key: promoter1.publicKeyJwk,
        roles: ["promoter", "steward", "approver", "contributor"],
        approvalScopes: ["release-signoff", "security-review", "code-review"],
      },
      promoter2: {
        id: "promoter2",
        algorithm: "webauthn-es256",
        public_key: promoter2.publicKeyJwk,
        roles: ["promoter", "steward", "approver"],
        approvalScopes: ["release-signoff", "security-review"],
      },
      steward1: {
        id: "steward1",
        algorithm: "ed25519",
        public_key: steward1.publicKeyBase64Url,
        roles: ["steward", "contributor"],
      },
      steward2: {
        id: "steward2",
        algorithm: "ed25519",
        public_key: steward2.publicKeyBase64Url,
        roles: ["steward"],
      },
      issuer1: {
        id: "issuer1",
        algorithm: "ed25519",
        public_key: issuer1.publicKeyBase64Url,
        roles: ["stage", "contributor", "observer", "approver"],
        approvalScopes: ["code-review"],
        delegation: {
          allowedKinds: ["stage", "ticket_delta", "note", "alert"],
          maxTtlMs: 300_000,
          allowedPathPrefixes: ["work/", "docs/"],
          allowedTargetRefs: ["main", "release"],
        },
      },
      "issuer-wa": {
        id: "issuer-wa",
        algorithm: "webauthn-es256",
        public_key: issuerWa.publicKeyJwk,
        roles: ["stage", "approver"],
        approvalScopes: ["security-review"],
        delegation: {
          allowedKinds: ["stage", "note"],
          maxTtlMs: 240_000,
          allowedPathPrefixes: ["work/"],
          allowedTargetRefs: ["main"],
        },
      },
      "approver-ed-1": {
        id: "approver-ed-1",
        algorithm: "ed25519",
        public_key: approverEd1.publicKeyBase64Url,
        roles: ["approver"],
        approvalScopes: ["code-review"],
      },
      "approver-ed-2": {
        id: "approver-ed-2",
        algorithm: "ed25519",
        public_key: approverEd2.publicKeyBase64Url,
        roles: ["approver"],
        approvalScopes: ["code-review"],
      },
      "approver-sync-1": {
        id: "approver-sync-1",
        algorithm: "webauthn-es256",
        public_key: approverSync1.publicKeyJwk,
        roles: ["approver"],
        approvalScopes: ["security-review", "release-signoff"],
      },
      "approver-hw-1": {
        id: "approver-hw-1",
        algorithm: "webauthn-es256",
        public_key: approverHw1.publicKeyJwk,
        roles: ["approver"],
        approvalScopes: ["release-signoff", "security-review"],
      },
      "approver-hw-2": {
        id: "approver-hw-2",
        algorithm: "webauthn-es256",
        public_key: approverHw2.publicKeyJwk,
        roles: ["approver"],
        approvalScopes: ["release-signoff"],
      },
      executor1: {
        id: "executor1",
        algorithm: "ed25519",
        public_key: executor1.publicKeyBase64Url,
        roles: ["contributor"],
      },
      observer1: {
        id: "observer1",
        algorithm: "ed25519",
        public_key: observer1.publicKeyBase64Url,
        roles: ["observer"],
      },
      "host-cp-1": {
        id: "host-cp-1",
        algorithm: "ed25519",
        public_key: hostCp1.publicKeyBase64Url,
        roles: ["observer"],
      },
      "host-cp-2": {
        id: "host-cp-2",
        algorithm: "ed25519",
        public_key: hostCp2.publicKeyBase64Url,
        roles: ["observer"],
      },
    },
    promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
    policyQuorum: { k: 2, roles: ["promoter"] },
    emergencyRevocation: { k: 1, roles: ["steward"] },
    protectedRefs: ["main", "release", "policy"],
    approvalGates: [
      {
        scope: "code-review",
        k: 1,
        roles: ["approver", "promoter"],
        refs: ["main", "release"],
        requireWebAuthn: false,
        distinctFromAuthor: true,
      },
      {
        scope: "security-review",
        k: 1,
        roles: ["approver", "promoter"],
        refs: ["main", "release"],
        requireWebAuthn: true,
        deviceBoundOnly: false,
        distinctFromAuthor: true,
      },
      {
        scope: "release-signoff",
        k: 1,
        roles: ["approver", "promoter"],
        refs: ["release"],
        requireWebAuthn: true,
        deviceBoundOnly: true,
        distinctFromAuthor: true,
      },
    ],
    approvalGateExecutorRoles: ["contributor"],
    checkpointPolicy: {
      signerIds: ["host-cp-1", "host-cp-2"],
      k: 1,
    },
  };

  const incUnsigned: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: BASE_TIME,
    rp_id: RP_ID,
    allowed_origins: [ORIGIN],
    policy: basePolicy,
    initial_tree: initTree.tree,
    tree_digest: initTree.treeDigest,
  };
  const incArtifact: SignedArtifact = {
    ...incUnsigned,
    signatures: [
      await signArtifactWebAuthn(promoter1.privateKey, incUnsigned, {
        rpId: RP_ID,
        signerId: "promoter1",
        origin: ORIGIN,
        be: false,
      }),
      await signArtifactWebAuthn(promoter2.privateKey, incUnsigned, {
        rpId: RP_ID,
        signerId: "promoter2",
        origin: ORIGIN,
        be: false,
      }),
    ],
  };
  const incDigest = await mustDigest(incArtifact as unknown as Record<string, unknown>);
  const bedstoneId = formatBedstoneId(incDigest);

  const releaseCommitUnsigned: CommitManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "commit",
    bedstone_id: bedstoneId,
    ref: "release",
    parents: [incDigest],
    policy_ref: incDigest,
    signed_at: BASE_TIME + 1_000,
    tree: initTree.tree,
    tree_digest: initTree.treeDigest,
    message: "seed release ref",
  };
  const releaseCommit: SignedArtifact = {
    ...releaseCommitUnsigned,
    signatures: [
      await signArtifactWebAuthn(promoter1.privateKey, releaseCommitUnsigned, {
        rpId: RP_ID,
        signerId: "promoter1",
        origin: ORIGIN,
        be: false,
      }),
    ],
  };
  const releaseHead = incDigest;

  const baseBlobs = encodeBlobMapBase64Url(initTree.blobs);

  const validCertUnsigned: DelegationCertificateUnsigned = {
    format: FORMAT_VERSION,
    type: "delegation_cert",
    bedstone_id: bedstoneId,
    issuer_id: "issuer1",
    policy_ref: incDigest,
    delegate_id: "agent-del-1",
    delegate_algorithm: "ed25519",
    delegate_public_key: delegate1.publicKeyBase64Url,
    allowed_kinds: ["stage", "ticket_delta", "note", "alert"],
    allowed_path_prefixes: ["work/", "docs/"],
    allowed_target_refs: ["main", "release"],
    issued_at: BASE_TIME + 2_000,
    not_before: BASE_TIME + 2_000,
    not_after: BASE_TIME + 200_000,
    claims: { run: "diff-1", tenant: "acme" },
  };
  const validCertRes = await signDelegationCertificate(issuer1.privateKey, validCertUnsigned);
  if (!validCertRes.ok) throw new Error(validCertRes.error.message);
  const validCert = validCertRes.value;

  const validStageTree = await makeTreeWithBlobs({
    "README.md": "# Bedstone v0.2 Differential Repo\n",
    "work/app.ts": "export const v = 2;\n",
    "work/nested/helper.ts": "export const h = true;\n",
    "docs/guide.md": "# Guide\n",
    "secret/key.txt": "protected\n",
  });
  const validStageBlobs = encodeBlobMapBase64Url({
    ...initTree.blobs,
    ...validStageTree.blobs,
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // SURFACE 1: v02_delegation
  // ═══════════════════════════════════════════════════════════════════════════
  let delIdx = 0;
  const pushDel = (label: string, payload: V02DifferentialPayload) => {
    cases.push({
      id: `v02del-${delIdx++}`,
      surface: "v02_delegation",
      label,
      payload,
    });
  };

  const delStageUnsigned: StageManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "stage",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    stage_id: "stg-del-valid",
    base_commit: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 5_000,
    tree: validStageTree.tree,
    tree_digest: validStageTree.treeDigest,
    summary: "valid delegated stage",
    target_ref: "main",
  };
  const delStageSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    validCert,
    delStageUnsigned,
  );
  if (!delStageSig.ok) throw new Error(delStageSig.error.message);
  const delStageArt: SignedArtifact = { ...delStageUnsigned, signatures: [delStageSig.value] };
  const delStageDigest = await mustDigest(delStageArt as unknown as Record<string, unknown>);
  pushDel("valid-delegated-stage-ed25519", {
    op: "verify_repo",
    artifacts: [incArtifact, delStageArt],
    blobs: validStageBlobs,
  });

  const delTicketUnsigned: TicketDeltaManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "ticket_delta",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 5_100,
    ticket_id: "T-DEL-1",
    title: "Delegated ticket",
    status: "open",
  };
  const delTicketSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    validCert,
    delTicketUnsigned,
  );
  if (!delTicketSig.ok) throw new Error(delTicketSig.error.message);
  pushDel("valid-delegated-ticket_delta", {
    op: "verify_repo",
    artifacts: [incArtifact, { ...delTicketUnsigned, signatures: [delTicketSig.value] }],
    blobs: baseBlobs,
  });

  const delNoteUnsigned: NoteManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "note",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 5_200,
    body: "Delegated note",
    tags: ["delegation"],
  };
  const delNoteSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    validCert,
    delNoteUnsigned,
  );
  if (!delNoteSig.ok) throw new Error(delNoteSig.error.message);
  pushDel("valid-delegated-note", {
    op: "verify_repo",
    artifacts: [incArtifact, { ...delNoteUnsigned, signatures: [delNoteSig.value] }],
    blobs: baseBlobs,
  });

  const delAlertUnsigned: AlertManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "alert",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 5_300,
    severity: "medium",
    code: "DEL_CHECK",
    message: "Delegated alert",
    target_digests: [incDigest],
  };
  const delAlertSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    validCert,
    delAlertUnsigned,
  );
  if (!delAlertSig.ok) throw new Error(delAlertSig.error.message);
  pushDel("valid-delegated-alert", {
    op: "verify_repo",
    artifacts: [incArtifact, { ...delAlertUnsigned, signatures: [delAlertSig.value] }],
    blobs: baseBlobs,
  });

  const waCertUnsigned: DelegationCertificateUnsigned = {
    format: FORMAT_VERSION,
    type: "delegation_cert",
    bedstone_id: bedstoneId,
    issuer_id: "issuer-wa",
    policy_ref: incDigest,
    delegate_id: "agent-del-wa",
    delegate_algorithm: "ed25519",
    delegate_public_key: delegate2.publicKeyJwk,
    allowed_kinds: ["stage", "note"],
    allowed_path_prefixes: ["work/"],
    allowed_target_refs: ["main"],
    issued_at: BASE_TIME + 2_500,
    not_before: BASE_TIME + 2_500,
    not_after: BASE_TIME + 120_000,
    claims: { source: "webauthn-issuer" },
  };
  const waCertDigestRes = await computeDelegationCertDigest(waCertUnsigned);
  if (!waCertDigestRes.ok) throw new Error(waCertDigestRes.error.message);
  const waIssuerSig = await signDigestWebAuthn(issuerWa.privateKey, waCertDigestRes.value, {
    rpId: RP_ID,
    signerId: "issuer-wa",
    origin: ORIGIN,
    be: true,
  });
  const waCert: DelegationCertificate = { ...waCertUnsigned, issuer_signature: waIssuerSig };
  const waNoteSig = await signArtifactWithDelegation(
    delegate2.privateKey,
    waCert,
    delNoteUnsigned,
  );
  if (!waNoteSig.ok) throw new Error(waNoteSig.error.message);
  pushDel("valid-delegated-note-webauthn-issuer", {
    op: "verify_repo",
    artifacts: [incArtifact, { ...delNoteUnsigned, signatures: [waNoteSig.value] }],
    blobs: baseBlobs,
  });

  // Forbidden kinds via delegated-ed25519
  const forbiddenUnsigneds: Array<[string, Record<string, unknown>]> = [
    [
      "forbidden-kind-commit",
      {
        format: FORMAT_VERSION,
        kind: "commit",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [incDigest],
        policy_ref: incDigest,
        signed_at: BASE_TIME + 6_000,
        tree: validStageTree.tree,
        tree_digest: validStageTree.treeDigest,
        message: "illegal delegated commit",
      },
    ],
    [
      "forbidden-kind-promote",
      {
        format: FORMAT_VERSION,
        kind: "promote",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [incDigest],
        policy_ref: incDigest,
        signed_at: BASE_TIME + 6_000,
        stage_digest: delStageDigest,
        tree_digest: validStageTree.treeDigest,
      },
    ],
    [
      "forbidden-kind-policy",
      {
        format: FORMAT_VERSION,
        kind: "policy",
        bedstone_id: bedstoneId,
        ref: "policy",
        parents: [incDigest],
        policy_ref: incDigest,
        signed_at: BASE_TIME + 6_000,
        policy: basePolicy,
      },
    ],
    [
      "forbidden-kind-approval",
      {
        format: FORMAT_VERSION,
        kind: "approval",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: BASE_TIME + 6_000,
        target_digest: delStageDigest,
        decision: "approved",
        scope: "code-review",
      },
    ],
  ];
  for (const [lbl, unsigned] of forbiddenUnsigneds) {
    const rawSig = await signRawWithDelegation(
      delegate1.privateKey,
      validCert as unknown as Record<string, unknown>,
      validCert.delegate_id,
      unsigned,
    );
    pushDel(lbl, {
      op: "verify_repo",
      artifacts: [incArtifact, delStageArt, { ...unsigned, signatures: [rawSig] }],
      blobs: validStageBlobs,
    });
  }

  // Nested delegation
  const nestedInnerUnsigned: Record<string, unknown> = {
    ...validCertUnsigned,
    issuer_id: "agent-del-1",
    delegate_id: "agent-del-2",
    delegate_public_key: delegate2.publicKeyBase64Url,
  };
  const nestedInnerDigest = await computeDelegationCertDigest(nestedInnerUnsigned);
  if (!nestedInnerDigest.ok) throw new Error(nestedInnerDigest.error.message);
  const nestedSigBytes = await signEd25519(delegate1.privateKey, nestedInnerDigest.value);
  if (!nestedSigBytes.ok) throw new Error(nestedSigBytes.error.message);
  const nestedCert: Record<string, unknown> = {
    ...nestedInnerUnsigned,
    issuer_signature: {
      algorithm: "delegated-ed25519",
      signer_id: "agent-del-1",
      delegation: validCert,
      signature: nestedSigBytes.value,
    },
  };
  const nestedArtSig = await signRawWithDelegation(
    delegate2.privateKey,
    nestedCert,
    "agent-del-2",
    delNoteUnsigned as unknown as Record<string, unknown>,
  );
  pushDel("nested-delegation-rejected", {
    op: "verify_repo",
    artifacts: [incArtifact, { ...delNoteUnsigned, signatures: [nestedArtSig] }],
    blobs: baseBlobs,
  });

  // TTL exceedance & expiry
  const ttlExceededCert = await signRawDelegation(
    issuer1.privateKey,
    {
      ...validCertUnsigned,
      not_before: BASE_TIME + 2_000,
      not_after: BASE_TIME + 2_000 + 300_001,
    },
    "issuer1",
  );
  pushDel("ttl-exceeded-by-1ms", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...delNoteUnsigned,
        signatures: [
          await signRawWithDelegation(
            delegate1.privateKey,
            ttlExceededCert,
            "agent-del-1",
            delNoteUnsigned as unknown as Record<string, unknown>,
          ),
        ],
      },
    ],
    blobs: baseBlobs,
  });

  const expiredNoteUnsigned: NoteManifestUnsigned = {
    ...delNoteUnsigned,
    signed_at: validCert.not_after + 1,
  };
  const expiredSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    validCert,
    expiredNoteUnsigned,
  );
  if (!expiredSig.ok) throw new Error(expiredSig.error.message);
  pushDel("delegation-expired-by-1ms", {
    op: "verify_repo",
    artifacts: [incArtifact, { ...expiredNoteUnsigned, signatures: [expiredSig.value] }],
    blobs: baseBlobs,
  });

  // Path-prefix escapes
  const siblingTree = await makeTreeWithBlobs({
    "README.md": "# Bedstone v0.2 Differential Repo\n",
    "work/app.ts": "export const v = 1;\n",
    "work2/evil.ts": "export const pwn = true;\n",
    "docs/guide.md": "# Guide\n",
    "secret/key.txt": "protected\n",
  });
  const siblingStage: StageManifestUnsigned = {
    ...delStageUnsigned,
    stage_id: "stg-sibling",
    tree: siblingTree.tree,
    tree_digest: siblingTree.treeDigest,
  };
  pushDel("path-escape-sibling-prefix", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...siblingStage,
        signatures: [
          (await signArtifactWithDelegation(delegate1.privateKey, validCert, siblingStage) as { ok: true; value: DelegatedEd25519Signature }).value,
        ],
      },
    ],
    blobs: encodeBlobMapBase64Url({ ...initTree.blobs, ...siblingTree.blobs }),
  });

  const deletionOutsideTree = await makeTreeWithBlobs({
    "README.md": "# Bedstone v0.2 Differential Repo\n",
    "work/app.ts": "export const v = 1;\n",
    "docs/guide.md": "# Guide\n",
  });
  const deletionStage: StageManifestUnsigned = {
    ...delStageUnsigned,
    stage_id: "stg-del-outside",
    tree: deletionOutsideTree.tree,
    tree_digest: deletionOutsideTree.treeDigest,
  };
  pushDel("path-escape-delete-outside-prefix", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...deletionStage,
        signatures: [
          (await signArtifactWithDelegation(delegate1.privateKey, validCert, deletionStage) as { ok: true; value: DelegatedEd25519Signature }).value,
        ],
      },
    ],
    blobs: encodeBlobMapBase64Url({ ...initTree.blobs, ...deletionOutsideTree.blobs }),
  });

  const widenedPrefixCert = await signRawDelegation(
    issuer1.privateKey,
    { ...validCertUnsigned, allowed_path_prefixes: ["work/", "secret/"] },
    "issuer1",
  );
  pushDel("path-escape-widened-cert-prefix", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...delStageUnsigned,
        signatures: [
          await signRawWithDelegation(
            delegate1.privateKey,
            widenedPrefixCert,
            "agent-del-1",
            delStageUnsigned as unknown as Record<string, unknown>,
          ),
        ],
      },
    ],
    blobs: validStageBlobs,
  });

  const omittedPrefixCert = await signRawDelegation(
    issuer1.privateKey,
    (() => {
      const c = cloneJson(validCertUnsigned) as unknown as Record<string, unknown>;
      delete c["allowed_path_prefixes"];
      return c;
    })(),
    "issuer1",
  );
  pushDel("path-escape-omitted-cert-prefix", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...delStageUnsigned,
        signatures: [
          await signRawWithDelegation(
            delegate1.privateKey,
            omittedPrefixCert,
            "agent-del-1",
            delStageUnsigned as unknown as Record<string, unknown>,
          ),
        ],
      },
    ],
    blobs: validStageBlobs,
  });

  // Target-ref escapes
  const wrongRefStage: StageManifestUnsigned = {
    ...delStageUnsigned,
    stage_id: "stg-wrong-ref",
    target_ref: "staging",
  };
  pushDel("target-ref-escape-disallowed-ref", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...wrongRefStage,
        signatures: [
          (await signArtifactWithDelegation(delegate1.privateKey, validCert, wrongRefStage) as { ok: true; value: DelegatedEd25519Signature }).value,
        ],
      },
    ],
    blobs: validStageBlobs,
  });

  const noRefStage: StageManifestUnsigned = (() => {
    const s = cloneJson(delStageUnsigned) as unknown as Record<string, unknown>;
    delete s["target_ref"];
    return s as unknown as StageManifestUnsigned;
  })();
  pushDel("target-ref-escape-omitted-ref", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...noRefStage,
        signatures: [
          (await signArtifactWithDelegation(delegate1.privateKey, validCert, noRefStage) as { ok: true; value: DelegatedEd25519Signature }).value,
        ],
      },
    ],
    blobs: validStageBlobs,
  });

  // Claims tampering & prototype keys
  const tamperedClaimsCert = cloneJson(validCert) as unknown as Record<string, unknown>;
  (tamperedClaimsCert["claims"] as Record<string, string>)["run"] = "tampered-run";
  pushDel("claims-tampered-after-sign", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...delNoteUnsigned,
        signatures: [
          await signRawWithDelegation(
            delegate1.privateKey,
            tamperedClaimsCert,
            "agent-del-1",
            delNoteUnsigned as unknown as Record<string, unknown>,
          ),
        ],
      },
    ],
    blobs: baseBlobs,
  });

  const protoClaimsCert = await signRawDelegation(
    issuer1.privateKey,
    { ...validCertUnsigned, claims: { toString: "safe", constructor: "bad" } },
    "issuer1",
  );
  pushDel("claims-prototype-key-constructor", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...delNoteUnsigned,
        signatures: [
          await signRawWithDelegation(
            delegate1.privateKey,
            protoClaimsCert,
            "agent-del-1",
            delNoteUnsigned as unknown as Record<string, unknown>,
          ),
        ],
      },
    ],
    blobs: baseBlobs,
  });

  // Cross-repo replay
  const otherRepoCert = await signRawDelegation(
    issuer1.privateKey,
    { ...validCertUnsigned, bedstone_id: formatBedstoneId("a".repeat(64)) },
    "issuer1",
  );
  pushDel("cross-repo-replay", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...delNoteUnsigned,
        signatures: [
          await signRawWithDelegation(
            delegate1.privateKey,
            otherRepoCert,
            "agent-del-1",
            delNoteUnsigned as unknown as Record<string, unknown>,
          ),
        ],
      },
    ],
    blobs: baseBlobs,
  });

  // All 8 small-order Ed25519 torsion points (raw, SPKI, JWK) + non-canonical y = p
  for (let i = 0; i < ED25519_LOW_ORDER_HEX.length; i++) {
    const ptHex = ED25519_LOW_ORDER_HEX[i]!;
    const ptBytes = (hexToBytes(ptHex) as { ok: true; value: Uint8Array }).value;
    const encoding = i % 3;
    let encodedKey: unknown;
    let encLabel: string;
    if (encoding === 0) {
      encodedKey = bytesToBase64Url(ptBytes);
      encLabel = "raw";
    } else if (encoding === 1) {
      const spki = new Uint8Array(44);
      spki.set(ED25519_SPKI_PREFIX, 0);
      spki.set(ptBytes, 12);
      encodedKey = bytesToBase64Url(spki);
      encLabel = "spki";
    } else {
      encodedKey = { kty: "OKP", crv: "Ed25519", x: bytesToBase64Url(ptBytes) };
      encLabel = "jwk";
    }
    const lowOrderCert = await signRawDelegation(
      issuer1.privateKey,
      { ...validCertUnsigned, delegate_public_key: encodedKey },
      "issuer1",
    );
    pushDel(`small-order-ed25519-pt${i}-${encLabel}`, {
      op: "verify_repo",
      artifacts: [
        incArtifact,
        {
          ...delNoteUnsigned,
          signatures: [
            await signRawWithDelegation(
              delegate1.privateKey,
              lowOrderCert,
              "agent-del-1",
              delNoteUnsigned as unknown as Record<string, unknown>,
            ),
          ],
        },
      ],
      blobs: baseBlobs,
    });
  }

  const nonCanonBytes = (
    hexToBytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f") as {
      ok: true;
      value: Uint8Array;
    }
  ).value;
  const nonCanonCert = await signRawDelegation(
    issuer1.privateKey,
    { ...validCertUnsigned, delegate_public_key: bytesToBase64Url(nonCanonBytes) },
    "issuer1",
  );
  pushDel("non-canonical-ed25519-y-eq-p", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      {
        ...delNoteUnsigned,
        signatures: [
          await signRawWithDelegation(
            delegate1.privateKey,
            nonCanonCert,
            "agent-del-1",
            delNoteUnsigned as unknown as Record<string, unknown>,
          ),
        ],
      },
    ],
    blobs: baseBlobs,
  });

  // Live issuer revocation mid-stream
  const policyRevokingIssuer1: Policy = {
    ...basePolicy,
    signers: {
      ...basePolicy.signers,
      issuer1: {
        ...basePolicy.signers["issuer1"]!,
        revoked: true,
        revokedAt: BASE_TIME + 10_000,
      },
    },
  };
  const revIssuerPolUnsigned: PolicyManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: bedstoneId,
    ref: "policy",
    parents: [incDigest],
    policy_ref: incDigest,
    signed_at: BASE_TIME + 10_000,
    policy: policyRevokingIssuer1,
    reason: "emergency revoke issuer1",
  };
  const revIssuerPol: SignedArtifact = {
    ...revIssuerPolUnsigned,
    signatures: [await mustSignEd25519(steward1, "steward1", revIssuerPolUnsigned)],
  };
  const revIssuerPolDigest = await mustDigest(revIssuerPol as unknown as Record<string, unknown>);
  const postRevNoteUnsigned: NoteManifestUnsigned = {
    ...delNoteUnsigned,
    policy_ref: revIssuerPolDigest,
    parents: [revIssuerPolDigest],
    signed_at: BASE_TIME + 12_000,
    body: "after issuer revoked",
  };
  const postRevNoteSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    validCert,
    postRevNoteUnsigned,
  );
  if (!postRevNoteSig.ok) throw new Error(postRevNoteSig.error.message);
  pushDel("live-issuer-revocation-midstream", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      delStageArt,
      revIssuerPol,
      { ...postRevNoteUnsigned, signatures: [postRevNoteSig.value] },
    ],
    blobs: validStageBlobs,
    mode: "live",
    clockNowMs: BASE_TIME + 12_500,
  });

  // Issuer self-promotion under distinctFromAuthor
  const noGatesPolicy: Policy = {
    ...basePolicy,
    approvalGates: undefined,
    approvalGateExecutorRoles: undefined,
    signers: {
      ...basePolicy.signers,
      issuer1: {
        ...basePolicy.signers["issuer1"]!,
        roles: ["promoter", "stage", "contributor"],
      },
    },
  };
  const ngIncUnsigned: InceptionManifestUnsigned = { ...incUnsigned, policy: noGatesPolicy };
  const ngIncArt: SignedArtifact = {
    ...ngIncUnsigned,
    signatures: [
      await signArtifactWebAuthn(promoter1.privateKey, ngIncUnsigned, {
        rpId: RP_ID,
        signerId: "promoter1",
        origin: ORIGIN,
        be: false,
      }),
      await signArtifactWebAuthn(promoter2.privateKey, ngIncUnsigned, {
        rpId: RP_ID,
        signerId: "promoter2",
        origin: ORIGIN,
        be: false,
      }),
    ],
  };
  const ngIncDigest = await mustDigest(ngIncArt as unknown as Record<string, unknown>);
  const ngBedstoneId = formatBedstoneId(ngIncDigest);
  const ngCertRes = await signDelegationCertificate(issuer1.privateKey, {
    ...validCertUnsigned,
    bedstone_id: ngBedstoneId,
    policy_ref: ngIncDigest,
  });
  if (!ngCertRes.ok) throw new Error(ngCertRes.error.message);
  const ngStageUnsigned: StageManifestUnsigned = {
    ...delStageUnsigned,
    bedstone_id: ngBedstoneId,
    policy_ref: ngIncDigest,
    base_commit: ngIncDigest,
    parents: [ngIncDigest],
  };
  const ngStageSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    ngCertRes.value,
    ngStageUnsigned,
  );
  if (!ngStageSig.ok) throw new Error(ngStageSig.error.message);
  const ngStageArt: SignedArtifact = { ...ngStageUnsigned, signatures: [ngStageSig.value] };
  const ngStageDigest = await mustDigest(ngStageArt as unknown as Record<string, unknown>);
  const issuerSelfPromoteUnsigned: PromoteManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "promote",
    bedstone_id: ngBedstoneId,
    ref: "main",
    parents: [ngIncDigest],
    policy_ref: ngIncDigest,
    signed_at: BASE_TIME + 7_000,
    stage_digest: ngStageDigest,
    tree_digest: validStageTree.treeDigest,
  };
  pushDel("issuer-self-promotion-distinctFromAuthor", {
    op: "verify_repo",
    artifacts: [
      ngIncArt,
      ngStageArt,
      {
        ...issuerSelfPromoteUnsigned,
        signatures: [await mustSignEd25519(issuer1, "issuer1", issuerSelfPromoteUnsigned)],
      },
    ],
    blobs: validStageBlobs,
  });

  // Seeded randomized delegation mutations
  for (let i = 0; i < randomCountPerSurface; i++) {
    const kindChoice = prng.pick<DelegatableArtifactKind>(["stage", "ticket_delta", "note", "alert"]);
    const mutateKind = prng.int(6);
    const certMod = cloneJson(validCertUnsigned) as unknown as Record<string, unknown>;
    let targetUnsigned: Record<string, unknown>;
    if (kindChoice === "stage") {
      targetUnsigned = cloneJson(delStageUnsigned) as unknown as Record<string, unknown>;
      targetUnsigned["stage_id"] = `stg-rnd-${i}`;
    } else if (kindChoice === "ticket_delta") {
      targetUnsigned = cloneJson(delTicketUnsigned) as unknown as Record<string, unknown>;
      targetUnsigned["ticket_id"] = `T-RND-${i}`;
    } else if (kindChoice === "note") {
      targetUnsigned = cloneJson(delNoteUnsigned) as unknown as Record<string, unknown>;
      targetUnsigned["body"] = `rnd note ${i}`;
    } else {
      targetUnsigned = cloneJson(delAlertUnsigned) as unknown as Record<string, unknown>;
      targetUnsigned["code"] = `RND_${i}`;
    }

    if (mutateKind === 0) {
      certMod["allowed_kinds"] = [kindChoice];
      certMod["not_after"] = BASE_TIME + 2_000 + prng.range(10_000, 300_000);
      certMod["claims"] = { seedIdx: String(i) };
    } else if (mutateKind === 1) {
      certMod["allowed_kinds"] = (["stage", "ticket_delta", "note", "alert"] as const).filter(
        (k) => k !== kindChoice,
      );
    } else if (mutateKind === 2) {
      certMod["not_after"] = BASE_TIME + 2_000 + 300_000 + prng.range(1, 50_000);
    } else if (mutateKind === 3) {
      certMod["issued_at"] = (targetUnsigned["signed_at"] as number) + prng.range(1, 1000);
    } else if (mutateKind === 4) {
      certMod["delegate_id"] = `mismatch-${i}`;
    } else {
      const hex = prng.pick(ED25519_LOW_ORDER_HEX);
      certMod["delegate_public_key"] = bytesToBase64Url(
        (hexToBytes(hex) as { ok: true; value: Uint8Array }).value,
      );
    }

    const signedCert = await signRawDelegation(issuer1.privateKey, certMod, "issuer1");
    const sig = await signRawWithDelegation(
      delegate1.privateKey,
      signedCert,
      mutateKind === 4 ? "wrong-id" : String(certMod["delegate_id"]),
      targetUnsigned,
    );
    pushDel(`rnd-delegation-${i}-m${mutateKind}-${kindChoice}`, {
      op: "verify_repo",
      artifacts: [incArtifact, { ...targetUnsigned, signatures: [sig] }],
      blobs: validStageBlobs,
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // SURFACE 2: v02_revocation
  // ═══════════════════════════════════════════════════════════════════════════
  let revIdx = 0;
  const pushRev = (label: string, payload: V02DifferentialPayload) => {
    cases.push({
      id: `v02rev-${revIdx++}`,
      surface: "v02_revocation",
      label,
      payload,
    });
  };

  const makeStewardPolicyArt = async (
    nextPolicy: Policy,
    parentDigest: string,
    signedAt: number,
    stewardPair: GeneratedEd25519KeyPair = steward1,
    stewardId = "steward1",
  ): Promise<SignedArtifact> => {
    const unsigned: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "policy",
      parents: [parentDigest],
      policy_ref: parentDigest,
      signed_at: signedAt,
      policy: nextPolicy,
      reason: "steward emergency op",
    };
    return {
      ...unsigned,
      signatures: [await mustSignEd25519(stewardPair, stewardId, unsigned)],
    };
  };

  const validRevPolicy: Policy = {
    ...basePolicy,
    signers: {
      ...basePolicy.signers,
      "approver-ed-2": {
        ...basePolicy.signers["approver-ed-2"]!,
        revoked: true,
        revokedAt: BASE_TIME + 9_000,
      },
    },
  };
  const validRevArt = await makeStewardPolicyArt(validRevPolicy, incDigest, BASE_TIME + 10_000);
  const validRevDigest = await mustDigest(validRevArt as unknown as Record<string, unknown>);
  pushRev("valid-steward-emergency-revocation", {
    op: "verify_repo",
    artifacts: [incArtifact, validRevArt],
    blobs: baseBlobs,
  });

  pushRev("adv-sneak-signer-addition", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt(
        {
          ...validRevPolicy,
          signers: {
            ...validRevPolicy.signers,
            "sneaky-signer": {
              id: "sneaky-signer",
              algorithm: "ed25519",
              public_key: extraSigner.publicKeyBase64Url,
              roles: ["contributor"],
            },
          },
        },
        incDigest,
        BASE_TIME + 10_000,
      ),
    ],
    blobs: baseBlobs,
  });

  const sneakDelSigners = { ...validRevPolicy.signers };
  delete sneakDelSigners["observer1"];
  pushRev("adv-sneak-signer-deletion", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt({ ...validRevPolicy, signers: sneakDelSigners }, incDigest, BASE_TIME + 10_000),
    ],
    blobs: baseBlobs,
  });

  pushRev("adv-sneak-role-tweak", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt(
        {
          ...validRevPolicy,
          signers: {
            ...validRevPolicy.signers,
            observer1: {
              ...validRevPolicy.signers["observer1"]!,
              roles: ["observer", "contributor"],
            },
          },
        },
        incDigest,
        BASE_TIME + 10_000,
      ),
    ],
    blobs: baseBlobs,
  });

  pushRev("adv-unrevoke-signer", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      validRevArt,
      await makeStewardPolicyArt(
        {
          ...validRevPolicy,
          signers: {
            ...validRevPolicy.signers,
            "approver-ed-2": { ...basePolicy.signers["approver-ed-2"]!, revoked: false },
            observer1: { ...validRevPolicy.signers["observer1"]!, revoked: true },
          },
        },
        validRevDigest,
        BASE_TIME + 12_000,
      ),
    ],
    blobs: baseBlobs,
  });

  pushRev("adv-delay-revokedAt", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      validRevArt,
      await makeStewardPolicyArt(
        {
          ...validRevPolicy,
          signers: {
            ...validRevPolicy.signers,
            "approver-ed-2": {
              ...validRevPolicy.signers["approver-ed-2"]!,
              revoked: true,
              revokedAt: BASE_TIME + 11_000,
            },
            observer1: { ...validRevPolicy.signers["observer1"]!, revoked: true },
          },
        },
        validRevDigest,
        BASE_TIME + 12_000,
      ),
    ],
    blobs: baseBlobs,
  });

  pushRev("adv-future-revokedAt", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt(
        {
          ...basePolicy,
          signers: {
            ...basePolicy.signers,
            observer1: {
              ...basePolicy.signers["observer1"]!,
              revoked: true,
              revokedAt: BASE_TIME + 15_000,
            },
          },
        },
        incDigest,
        BASE_TIME + 10_000,
      ),
    ],
    blobs: baseBlobs,
  });

  pushRev("adv-revoke-promoter", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt(
        {
          ...basePolicy,
          signers: {
            ...basePolicy.signers,
            promoter2: { ...basePolicy.signers["promoter2"]!, revoked: true },
          },
        },
        incDigest,
        BASE_TIME + 10_000,
      ),
    ],
    blobs: baseBlobs,
  });

  const tightGatePolicy: Policy = {
    ...basePolicy,
    approvalGates: [
      ...basePolicy.approvalGates!,
      { scope: "exclusive-gate", k: 1, roles: ["approver"], refs: ["main"] },
    ],
    signers: {
      ...basePolicy.signers,
      "approver-ed-2": {
        ...basePolicy.signers["approver-ed-2"]!,
        approvalScopes: ["code-review", "exclusive-gate"],
      },
    },
  };
  const tgIncUnsigned: InceptionManifestUnsigned = { ...incUnsigned, policy: tightGatePolicy };
  const tgInc: SignedArtifact = {
    ...tgIncUnsigned,
    signatures: [
      await signArtifactWebAuthn(promoter1.privateKey, tgIncUnsigned, {
        rpId: RP_ID,
        signerId: "promoter1",
        origin: ORIGIN,
        be: false,
      }),
      await signArtifactWebAuthn(promoter2.privateKey, tgIncUnsigned, {
        rpId: RP_ID,
        signerId: "promoter2",
        origin: ORIGIN,
        be: false,
      }),
    ],
  };
  const tgIncDigest = await mustDigest(tgInc as unknown as Record<string, unknown>);
  const tgBedstoneId = formatBedstoneId(tgIncDigest);
  const gateLockoutPolUnsigned: PolicyManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: tgBedstoneId,
    ref: "policy",
    parents: [tgIncDigest],
    policy_ref: tgIncDigest,
    signed_at: BASE_TIME + 10_000,
    policy: {
      ...tightGatePolicy,
      signers: {
        ...tightGatePolicy.signers,
        "approver-ed-2": { ...tightGatePolicy.signers["approver-ed-2"]!, revoked: true },
      },
    },
  };
  pushRev("adv-approval-gate-lockout", {
    op: "verify_repo",
    artifacts: [
      tgInc,
      {
        ...gateLockoutPolUnsigned,
        signatures: [await mustSignEd25519(steward1, "steward1", gateLockoutPolUnsigned)],
      },
    ],
    blobs: baseBlobs,
  });

  pushRev("adv-checkpoint-signer-lockout", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt(
        {
          ...basePolicy,
          signers: {
            ...basePolicy.signers,
            "host-cp-1": { ...basePolicy.signers["host-cp-1"]!, revoked: true },
            "host-cp-2": { ...basePolicy.signers["host-cp-2"]!, revoked: true },
          },
        },
        incDigest,
        BASE_TIME + 10_000,
      ),
    ],
    blobs: baseBlobs,
  });

  pushRev("valid-revoke-one-of-two-checkpoint-signers", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt(
        {
          ...basePolicy,
          signers: {
            ...basePolicy.signers,
            "host-cp-2": { ...basePolicy.signers["host-cp-2"]!, revoked: true },
          },
        },
        incDigest,
        BASE_TIME + 10_000,
      ),
    ],
    blobs: baseBlobs,
  });

  pushRev("adv-non-signers-tweak", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      await makeStewardPolicyArt(
        { ...validRevPolicy, protectedRefs: ["main", "policy", "release", "staging"] },
        incDigest,
        BASE_TIME + 10_000,
      ),
    ],
    blobs: baseBlobs,
  });

  // Time-windowed checkpoint-signer lockout (schema-valid because host-cp-2 is unrevoked,
  // but host-cp-2 has notAfter < signed_at so revoking host-cp-1 locks out checkpoints at signed_at!)
  const timedCpPolicy: Policy = {
    ...basePolicy,
    signers: {
      ...basePolicy.signers,
      "host-cp-2": {
        ...basePolicy.signers["host-cp-2"]!,
        notBefore: BASE_TIME,
        notAfter: BASE_TIME + 5_000,
      },
    },
  };
  const tcpIncUnsigned: InceptionManifestUnsigned = { ...incUnsigned, policy: timedCpPolicy };
  const tcpInc: SignedArtifact = {
    ...tcpIncUnsigned,
    signatures: [
      await signArtifactWebAuthn(promoter1.privateKey, tcpIncUnsigned, {
        rpId: RP_ID,
        signerId: "promoter1",
        origin: ORIGIN,
        be: false,
      }),
      await signArtifactWebAuthn(promoter2.privateKey, tcpIncUnsigned, {
        rpId: RP_ID,
        signerId: "promoter2",
        origin: ORIGIN,
        be: false,
      }),
    ],
  };
  const tcpIncDigest = await mustDigest(tcpInc as unknown as Record<string, unknown>);
  const tcpBedstoneId = formatBedstoneId(tcpIncDigest);
  const tcpLockoutPolUnsigned: PolicyManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: tcpBedstoneId,
    ref: "policy",
    parents: [tcpIncDigest],
    policy_ref: tcpIncDigest,
    signed_at: BASE_TIME + 10_000,
    policy: {
      ...timedCpPolicy,
      signers: {
        ...timedCpPolicy.signers,
        "host-cp-1": { ...timedCpPolicy.signers["host-cp-1"]!, revoked: true },
      },
    },
  };
  pushRev("adv-checkpoint-signer-lockout-expired-peer", {
    op: "verify_repo",
    artifacts: [
      tcpInc,
      {
        ...tcpLockoutPolUnsigned,
        signatures: [await mustSignEd25519(steward1, "steward1", tcpLockoutPolUnsigned)],
      },
    ],
    blobs: baseBlobs,
  });
  pushRev("adv-noop-revocation", {
    op: "verify_repo",
    artifacts: [incArtifact, await makeStewardPolicyArt(basePolicy, incDigest, BASE_TIME + 10_000)],
    blobs: baseBlobs,
  });

  const expendableIds = ["observer1", "executor1", "issuer1", "approver-ed-2", "host-cp-2"] as const;
  for (let i = 0; i < randomCountPerSurface; i++) {
    const mode = prng.int(5);
    const targetId = prng.pick(expendableIds);
    const mutPolicy = cloneJson(basePolicy) as unknown as {
      signers: Record<string, Record<string, unknown>>;
      [k: string]: unknown;
    };
    const signedAt = BASE_TIME + 10_000 + i * 100;
    if (mode === 0) {
      mutPolicy.signers[targetId]!["revoked"] = true;
      mutPolicy.signers[targetId]!["revokedAt"] = signedAt - prng.range(0, 500);
    } else if (mode === 1) {
      mutPolicy.signers[targetId]!["revoked"] = true;
      mutPolicy.signers["observer1"]!["approvalScopes"] = ["code-review"];
    } else if (mode === 2) {
      mutPolicy.signers[targetId]!["revoked"] = true;
      mutPolicy.signers[targetId]!["revokedAt"] = signedAt + prng.range(1, 5000);
    } else if (mode === 3) {
      mutPolicy.signers["promoter1"]!["revoked"] = true;
    } else {
      mutPolicy.signers[targetId]!["revoked"] = true;
      mutPolicy["deviceBoundOnly"] = true;
    }
    pushRev(`rnd-revocation-${i}-m${mode}-${targetId}`, {
      op: "verify_repo",
      artifacts: [
        incArtifact,
        await makeStewardPolicyArt(mutPolicy as unknown as Policy, incDigest, signedAt, steward2, "steward2"),
      ],
      blobs: baseBlobs,
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // SURFACE 3: v02_approval_gates
  // ═══════════════════════════════════════════════════════════════════════════
  let gateIdx = 0;
  const pushGate = (label: string, payload: V02DifferentialPayload) => {
    cases.push({
      id: `v02gate-${gateIdx++}`,
      surface: "v02_approval_gates",
      label,
      payload,
    });
  };

  const relStageUnsigned: StageManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "stage",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    stage_id: "stg-rel-1",
    base_commit: releaseHead,
    parents: [releaseHead],
    signed_at: BASE_TIME + 5_000,
    tree: validStageTree.tree,
    tree_digest: validStageTree.treeDigest,
    summary: "release candidate stage",
    target_ref: "release",
  };
  const relStageSig = await signArtifactWithDelegation(
    delegate1.privateKey,
    validCert,
    relStageUnsigned,
  );
  if (!relStageSig.ok) throw new Error(relStageSig.error.message);
  const relStageArt: SignedArtifact = { ...relStageUnsigned, signatures: [relStageSig.value] };
  const relStageDigest = await mustDigest(relStageArt as unknown as Record<string, unknown>);

  const mkEdApproval = async (
    signer: GeneratedEd25519KeyPair,
    signerId: string,
    targetDigest: string,
    decision: "approved" | "rejected",
    scope: string | undefined,
    signedAt: number,
    policyRef = incDigest,
  ): Promise<{ art: SignedArtifact; digest: string }> => {
    const unsigned: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: policyRef,
      parents: [policyRef],
      signed_at: signedAt,
      target_digest: targetDigest,
      decision,
      ...(scope !== undefined ? { scope } : {}),
    };
    const art: SignedArtifact = {
      ...unsigned,
      signatures: [await mustSignEd25519(signer, signerId, unsigned)],
    };
    return { art, digest: await mustDigest(art as unknown as Record<string, unknown>) };
  };

  const mkWaApproval = async (
    signer: GeneratedP256KeyPair,
    signerId: string,
    targetDigest: string,
    decision: "approved" | "rejected",
    scope: string | undefined,
    signedAt: number,
    be: boolean,
    policyRef = incDigest,
  ): Promise<{ art: SignedArtifact; digest: string }> => {
    const unsigned: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: policyRef,
      parents: [policyRef],
      signed_at: signedAt,
      target_digest: targetDigest,
      decision,
      ...(scope !== undefined ? { scope } : {}),
    };
    const art: SignedArtifact = {
      ...unsigned,
      signatures: [
        await signArtifactWebAuthn(signer.privateKey, unsigned, {
          rpId: RP_ID,
          signerId,
          origin: ORIGIN,
          be,
        }),
      ],
    };
    return { art, digest: await mustDigest(art as unknown as Record<string, unknown>) };
  };

  const mkGatePromote = async (
    executor: GeneratedEd25519KeyPair,
    executorId: string,
    ref: string,
    parentHead: string,
    stageDigest: string,
    treeDigest: string,
    approvalDigests: readonly string[],
    signedAt: number,
    policyRef = incDigest,
  ): Promise<SignedArtifact> => {
    const unsigned: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref,
      parents: [parentHead],
      policy_ref: policyRef,
      signed_at: signedAt,
      stage_digest: stageDigest,
      approval_digests: approvalDigests,
      tree_digest: treeDigest,
    };
    return {
      ...unsigned,
      signatures: [await mustSignEd25519(executor, executorId, unsigned)],
    };
  };

  const appCodeOk = await mkEdApproval(approverEd1, "approver-ed-1", relStageDigest, "approved", "code-review", BASE_TIME + 6_000);
  const appSecBe1 = await mkWaApproval(approverSync1, "approver-sync-1", relStageDigest, "approved", "security-review", BASE_TIME + 6_100, true);
  const appRelBe1 = await mkWaApproval(approverSync1, "approver-sync-1", relStageDigest, "approved", "release-signoff", BASE_TIME + 6_200, true);
  const appRelBe0 = await mkWaApproval(approverHw1, "approver-hw-1", relStageDigest, "approved", "release-signoff", BASE_TIME + 6_300, false);
  const appIssuerSelf = await mkEdApproval(issuer1, "issuer1", relStageDigest, "approved", "code-review", BASE_TIME + 6_400);
  const rejCode = await mkEdApproval(approverEd1, "approver-ed-1", relStageDigest, "rejected", "code-review", BASE_TIME + 7_000);
  const reAppCode = await mkEdApproval(approverEd1, "approver-ed-1", relStageDigest, "approved", "code-review", BASE_TIME + 8_000);
  const tieRejCode = await mkEdApproval(approverEd1, "approver-ed-1", relStageDigest, "rejected", "code-review", BASE_TIME + 6_000);
  const unscopedRejSec = await mkWaApproval(approverSync1, "approver-sync-1", relStageDigest, "rejected", undefined, BASE_TIME + 7_100, true);

  // Direct commit to gated ref "release" must be rejected
  pushGate("direct-commit-blocked-by-approval-gates", {
    op: "verify_repo",
    artifacts: [incArtifact, releaseCommit],
    blobs: baseBlobs,
  });

  pushGate("all-3-gates-ready-executor-promotes", {
    op: "evaluate_and_promote",
    baseArtifacts: [incArtifact, relStageArt, appCodeOk.art, appSecBe1.art, appRelBe0.art],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appCodeOk.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
    ),
  });

  pushGate("be1-rejected-on-deviceBoundOnly-gate", {
    op: "evaluate_and_promote",
    baseArtifacts: [incArtifact, relStageArt, appCodeOk.art, appSecBe1.art, appRelBe1.art],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appCodeOk.digest, appSecBe1.digest, appRelBe1.digest],
      BASE_TIME + 9_000,
    ),
  });

  pushGate("delegated-issuer-excluded-from-approval-gate", {
    op: "evaluate_and_promote",
    baseArtifacts: [incArtifact, relStageArt, appIssuerSelf.art, appSecBe1.art, appRelBe0.art],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appIssuerSelf.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
    ),
  });

  pushGate("scoped-rejection-invalidates-approval", {
    op: "evaluate_and_promote",
    baseArtifacts: [incArtifact, relStageArt, appCodeOk.art, appSecBe1.art, appRelBe0.art, rejCode.art],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appCodeOk.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
    ),
  });

  pushGate("reject-then-reapprove-latest-wins", {
    op: "evaluate_and_promote",
    baseArtifacts: [
      incArtifact,
      relStageArt,
      appCodeOk.art,
      appSecBe1.art,
      appRelBe0.art,
      rejCode.art,
      reAppCode.art,
    ],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [reAppCode.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
    ),
  });

  pushGate("same-timestamp-rejection-wins", {
    op: "evaluate_and_promote",
    baseArtifacts: [
      incArtifact,
      relStageArt,
      appCodeOk.art,
      tieRejCode.art,
      appSecBe1.art,
      appRelBe0.art,
    ],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appCodeOk.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
    ),
  });

  pushGate("unscoped-rejection-invalidates-scoped-approval", {
    op: "evaluate_and_promote",
    baseArtifacts: [
      incArtifact,
      relStageArt,
      appCodeOk.art,
      appSecBe1.art,
      appRelBe0.art,
      unscopedRejSec.art,
    ],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appCodeOk.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
    ),
  });

  pushGate("unauthorized-executor-rejected", {
    op: "evaluate_and_promote",
    baseArtifacts: [incArtifact, relStageArt, appCodeOk.art, appSecBe1.art, appRelBe0.art],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      observer1,
      "observer1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appCodeOk.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
    ),
  });

  const rotatedPolicy: Policy = {
    ...basePolicy,
    signers: {
      ...basePolicy.signers,
      "approver-ed-1": {
        ...basePolicy.signers["approver-ed-1"]!,
        public_key: rotatedApproverEd1.publicKeyBase64Url,
      },
    },
  };
  const rotPolUnsigned: PolicyManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: bedstoneId,
    ref: "policy",
    parents: [incDigest],
    policy_ref: incDigest,
    signed_at: BASE_TIME + 7_500,
    policy: rotatedPolicy,
    reason: "rotate approver-ed-1",
  };
  const rotPol: SignedArtifact = {
    ...rotPolUnsigned,
    signatures: [
      await signArtifactWebAuthn(promoter1.privateKey, rotPolUnsigned, { rpId: RP_ID, signerId: "promoter1", origin: ORIGIN, be: false }),
      await signArtifactWebAuthn(promoter2.privateKey, rotPolUnsigned, { rpId: RP_ID, signerId: "promoter2", origin: ORIGIN, be: false }),
    ],
  };
  const rotPolDigest = await mustDigest(rotPol as unknown as Record<string, unknown>);
  pushGate("approver-key-rotation-invalidates-old-approval", {
    op: "evaluate_and_promote",
    baseArtifacts: [incArtifact, relStageArt, appCodeOk.art, appSecBe1.art, appRelBe0.art, rotPol],
    blobs: validStageBlobs,
    stageDigest: relStageDigest,
    targetRef: "release",
    evalNowMs: BASE_TIME + 9_000,
    promoteArtifact: await mkGatePromote(
      executor1,
      "executor1",
      "release",
      releaseHead,
      relStageDigest,
      validStageTree.treeDigest,
      [appCodeOk.digest, appSecBe1.digest, appRelBe0.digest],
      BASE_TIME + 9_000,
      rotPolDigest,
    ),
  });

  const poolApprovals = [
    appCodeOk,
    appSecBe1,
    appRelBe1,
    appRelBe0,
    appIssuerSelf,
    rejCode,
    reAppCode,
    unscopedRejSec,
  ];
  for (let i = 0; i < randomCountPerSurface; i++) {
    const subset: Array<{ art: SignedArtifact; digest: string }> = [];
    for (const item of poolApprovals) {
      if (prng.bool(0.5)) subset.push(item);
    }
    subset.sort((a, b) => a.art.signed_at - b.art.signed_at);
    const approvedDigests = subset
      .filter((x) => x.art.kind === "approval" && x.art.decision === "approved")
      .map((x) => x.digest);
    const useBadExec = prng.bool(0.15);
    pushGate(`rnd-gates-${i}-n${subset.length}-${useBadExec ? "badexec" : "exec"}`, {
      op: "evaluate_and_promote",
      baseArtifacts: [incArtifact, relStageArt, ...subset.map((x) => x.art)],
      blobs: validStageBlobs,
      stageDigest: relStageDigest,
      targetRef: "release",
      evalNowMs: BASE_TIME + 9_500,
      promoteArtifact: await mkGatePromote(
        useBadExec ? observer1 : executor1,
        useBadExec ? "observer1" : "executor1",
        "release",
        releaseHead,
        relStageDigest,
        validStageTree.treeDigest,
        approvedDigests,
        BASE_TIME + 9_500,
      ),
    });
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // SURFACE 4: v02_checkpoint_ticket
  // ═══════════════════════════════════════════════════════════════════════════
  let cpIdx = 0;
  const pushCp = (label: string, payload: V02DifferentialPayload) => {
    cases.push({
      id: `v02cp-${cpIdx++}`,
      surface: "v02_checkpoint_ticket",
      label,
      payload,
    });
  };

  const t1Delta1Unsigned: TicketDeltaManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "ticket_delta",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 3_000,
    ticket_id: "T-1",
    title: "Ticket One",
    status: "open",
  };
  const t1Delta1: SignedArtifact = {
    ...t1Delta1Unsigned,
    signatures: [await mustSignEd25519(executor1, "executor1", t1Delta1Unsigned)],
  };
  const t1Delta1Digest = await mustDigest(t1Delta1 as unknown as Record<string, unknown>);

  const t1Delta2Unsigned: TicketDeltaManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "ticket_delta",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [t1Delta1Digest],
    signed_at: BASE_TIME + 4_000,
    ticket_id: "T-1",
    prev_ticket_delta: t1Delta1Digest,
    status: "in_progress",
    comment: "step 2",
  };
  const t1Delta2: SignedArtifact = {
    ...t1Delta2Unsigned,
    signatures: [await mustSignEd25519(executor1, "executor1", t1Delta2Unsigned)],
  };
  const t1Delta2Digest = await mustDigest(t1Delta2 as unknown as Record<string, unknown>);

  const t2Delta1Unsigned: TicketDeltaManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "ticket_delta",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 4_200,
    ticket_id: "T-2",
    title: "Ticket Two",
    status: "open",
  };
  const t2Delta1: SignedArtifact = {
    ...t2Delta1Unsigned,
    signatures: [await mustSignEd25519(executor1, "executor1", t2Delta1Unsigned)],
  };
  const t2Delta1Digest = await mustDigest(t2Delta1 as unknown as Record<string, unknown>);

  const note1Unsigned: NoteManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "note",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 4_500,
    body: "permanent note 1",
  };
  const note1: SignedArtifact = {
    ...note1Unsigned,
    signatures: [await mustSignEd25519(executor1, "executor1", note1Unsigned)],
  };
  const note1Digest = await mustDigest(note1 as unknown as Record<string, unknown>);

  const alert1Unsigned: AlertManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "alert",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    parents: [incDigest],
    signed_at: BASE_TIME + 4_600,
    severity: "high",
    code: "AUDIT_1",
    message: "permanent alert 1",
    target_digests: [incDigest],
  };
  const alert1: SignedArtifact = {
    ...alert1Unsigned,
    signatures: [await mustSignEd25519(observer1, "observer1", alert1Unsigned)],
  };

  const memBlobs = createMemoryBlobStore();
  for (const [k, v] of Object.entries({ ...initTree.blobs, ...validStageTree.blobs })) {
    await memBlobs.put(k, v);
  }
  const verifyToState = async (arts: SignedArtifact[]): Promise<VerifiedRepoState> => {
    const r = await verifyRepository(
      { artifacts: arts.map((a) => ({ artifact: a })) },
      { ports: { blobs: memBlobs }, mode: "offline", verifyBlobs: true },
    );
    if (!r.ok) throw new Error(`Fixture verifyRepository failed: ${r.error.code} ${r.error.message}`);
    return r.value;
  };

  const v1Arts = [incArtifact, t1Delta1];
  const v2ArtsWithStage = [incArtifact, t1Delta1, t1Delta2, t2Delta1, note1, alert1, delStageArt, appCodeOk.art];
  const v2ArtsPostGc = [incArtifact, t1Delta1, t1Delta2, t2Delta1, note1, alert1, appCodeOk.art];

  const stateV1 = await verifyToState(v1Arts);
  const stateV2 = await verifyToState(v2ArtsWithStage);

  const cpV1Unsigned = (await buildUnsignedCheckpoint(stateV1, {
    checkpointVersion: 1,
    signedAt: BASE_TIME + 3_500,
  }) as { ok: true; value: CheckpointUnsigned }).value;
  const cpV1 = (await signCheckpoint(cpV1Unsigned, "host-cp-1", hostCp1.privateKey) as { ok: true; value: SignedCheckpoint }).value;
  const cpV1Digest = (await computeCheckpointDigest(cpV1) as { ok: true; value: string }).value;
  const pinV1: PinnedCheckpoint = {
    bedstoneId,
    checkpointVersion: 1,
    checkpointDigest: cpV1Digest,
    activePolicyDigest: cpV1Unsigned.active_policy_digest,
    refs: cpV1Unsigned.refs,
    permanentNonBranchCount: cpV1Unsigned.permanent_non_branch_count,
    permanentNonBranchDigest: cpV1Unsigned.permanent_non_branch_digest,
  };

  const cpV2Unsigned = (await buildUnsignedCheckpoint(stateV2, {
    checkpointVersion: 2,
    prevCheckpointDigest: cpV1Digest,
    signedAt: BASE_TIME + 6_500,
    includeOpenStagesDigest: true,
  }) as { ok: true; value: CheckpointUnsigned }).value;
  const cpV2 = (await signCheckpoint(cpV2Unsigned, "host-cp-1", hostCp1.privateKey) as { ok: true; value: SignedCheckpoint }).value;
  const cpV2Digest = (await computeCheckpointDigest(cpV2) as { ok: true; value: string }).value;
  const pinV2: PinnedCheckpoint = {
    bedstoneId,
    checkpointVersion: 2,
    checkpointDigest: cpV2Digest,
    activePolicyDigest: cpV2Unsigned.active_policy_digest,
    refs: cpV2Unsigned.refs,
    permanentNonBranchCount: cpV2Unsigned.permanent_non_branch_count,
    permanentNonBranchDigest: cpV2Unsigned.permanent_non_branch_digest,
  };

  pushCp("checkpoint-v1-valid", {
    op: "verify_checkpoint",
    artifacts: v1Arts,
    blobs: baseBlobs,
    checkpoint: cpV1,
  });
  pushCp("checkpoint-v2-valid-chained-from-pinV1", {
    op: "verify_checkpoint",
    artifacts: v2ArtsWithStage,
    blobs: validStageBlobs,
    checkpoint: cpV2,
    pinnedCheckpoint: pinV1,
  });
  pushCp("checkpoint-v2-valid-after-stage-gc", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc,
    blobs: baseBlobs,
    checkpoint: cpV2,
    pinnedCheckpoint: pinV2,
  });

  pushCp("checkpoint-omit-ticket_delta", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc.filter((a) => a !== t2Delta1),
    blobs: baseBlobs,
    checkpoint: cpV2,
  });
  pushCp("checkpoint-omit-note", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc.filter((a) => a !== note1),
    blobs: baseBlobs,
    checkpoint: cpV2,
  });
  pushCp("checkpoint-omit-alert", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc.filter((a) => a !== alert1),
    blobs: baseBlobs,
    checkpoint: cpV2,
  });
  pushCp("checkpoint-omit-approval", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc.filter((a) => a !== appCodeOk.art),
    blobs: baseBlobs,
    checkpoint: cpV2,
  });

  const tamperedRefsUnsigned: CheckpointUnsigned = {
    ...cpV2Unsigned,
    refs: { ...cpV2Unsigned.refs, main: "b".repeat(64) },
  };
  pushCp("checkpoint-tampered-refs", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc,
    blobs: baseBlobs,
    checkpoint: (await signCheckpoint(tamperedRefsUnsigned, "host-cp-1", hostCp1.privateKey) as { ok: true; value: SignedCheckpoint }).value,
  });

  const tamperedCountUnsigned: CheckpointUnsigned = {
    ...cpV2Unsigned,
    permanent_non_branch_count: cpV2Unsigned.permanent_non_branch_count - 1,
  };
  pushCp("checkpoint-tampered-perm-count", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc,
    blobs: baseBlobs,
    checkpoint: (await signCheckpoint(tamperedCountUnsigned, "host-cp-1", hostCp1.privateKey) as { ok: true; value: SignedCheckpoint }).value,
  });

  pushCp("checkpoint-rollback-v1-against-pinV2", {
    op: "verify_checkpoint",
    artifacts: v1Arts,
    blobs: baseBlobs,
    checkpoint: cpV1,
    pinnedCheckpoint: pinV2,
  });

  const equivV2Unsigned: CheckpointUnsigned = {
    ...cpV2Unsigned,
    signed_at: cpV2Unsigned.signed_at + 1,
  };
  const equivV2 = (await signCheckpoint(equivV2Unsigned, "host-cp-1", hostCp1.privateKey) as { ok: true; value: SignedCheckpoint }).value;
  pushCp("checkpoint-equivocation-at-v2", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc,
    blobs: baseBlobs,
    checkpoint: equivV2,
    pinnedCheckpoint: pinV2,
  });

  const brokenV3Unsigned: CheckpointUnsigned = {
    ...cpV2Unsigned,
    checkpoint_version: 3,
    prev_checkpoint_digest: "c".repeat(64),
    signed_at: BASE_TIME + 7_000,
  };
  const brokenV3 = (await signCheckpoint(brokenV3Unsigned, "host-cp-1", hostCp1.privateKey) as { ok: true; value: SignedCheckpoint }).value;
  pushCp("checkpoint-broken-prev-digest-at-v3", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc,
    blobs: baseBlobs,
    checkpoint: brokenV3,
    pinnedCheckpoint: pinV2,
  });

  const badCpSigner = (await signCheckpoint(cpV2Unsigned, "observer1", observer1.privateKey) as { ok: true; value: SignedCheckpoint }).value;
  pushCp("checkpoint-unauthorized-signer", {
    op: "verify_checkpoint",
    artifacts: v2ArtsPostGc,
    blobs: baseBlobs,
    checkpoint: badCpSigner,
  });

  const validBundleRes = await encodeBundle({
    artifacts: v2ArtsPostGc,
    blobs: initTree.blobs,
    checkpoint: cpV2,
  });
  if (!validBundleRes.ok) throw new Error(validBundleRes.error.message);
  pushCp("bundle-with-valid-checkpoint", {
    op: "decode_bundle_checkpoint",
    bundleB64u: bytesToBase64Url(utf8Encode(validBundleRes.value)),
    pinnedCheckpoint: pinV1,
  });
  const tamperedBundle = validBundleRes.value.replace(cpV2Digest, "d".repeat(64));
  pushCp("bundle-with-tampered-checkpoint-digest", {
    op: "decode_bundle_checkpoint",
    bundleB64u: bytesToBase64Url(utf8Encode(tamperedBundle)),
  });

  pushCp("ticket-chain-valid-linear", {
    op: "verify_repo",
    artifacts: [incArtifact, t1Delta1, t1Delta2],
    blobs: baseBlobs,
    mode: "live",
    clockNowMs: BASE_TIME + 5_000,
  });

  const wrongTicketUnsigned: TicketDeltaManifestUnsigned = {
    ...t1Delta2Unsigned,
    ticket_id: "T-1",
    prev_ticket_delta: t2Delta1Digest,
    signed_at: BASE_TIME + 5_000,
  };
  pushCp("ticket-chain-wrong-ticket", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      t1Delta1,
      t2Delta1,
      { ...wrongTicketUnsigned, signatures: [await mustSignEd25519(executor1, "executor1", wrongTicketUnsigned)] },
    ],
    blobs: baseBlobs,
    mode: "live",
    clockNowMs: BASE_TIME + 5_500,
  });

  const wrongKindUnsigned: TicketDeltaManifestUnsigned = {
    ...t1Delta2Unsigned,
    prev_ticket_delta: note1Digest,
    signed_at: BASE_TIME + 5_000,
  };
  pushCp("ticket-chain-wrong-kind-note", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      t1Delta1,
      note1,
      { ...wrongKindUnsigned, signatures: [await mustSignEd25519(executor1, "executor1", wrongKindUnsigned)] },
    ],
    blobs: baseBlobs,
    mode: "live",
    clockNowMs: BASE_TIME + 5_500,
  });

  const missingPrevUnsigned: TicketDeltaManifestUnsigned = {
    ...t1Delta2Unsigned,
    prev_ticket_delta: "e".repeat(64),
    signed_at: BASE_TIME + 5_000,
  };
  pushCp("ticket-chain-missing-prev-digest", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      t1Delta1,
      { ...missingPrevUnsigned, signatures: [await mustSignEd25519(executor1, "executor1", missingPrevUnsigned)] },
    ],
    blobs: baseBlobs,
    mode: "live",
    clockNowMs: BASE_TIME + 5_500,
  });

  const tsRegressUnsigned: TicketDeltaManifestUnsigned = {
    ...t1Delta2Unsigned,
    prev_ticket_delta: t1Delta1Digest,
    signed_at: t1Delta1.signed_at - 1,
  };
  pushCp("ticket-chain-timestamp-regression", {
    op: "verify_repo",
    artifacts: [
      incArtifact,
      t1Delta1,
      { ...tsRegressUnsigned, signatures: [await mustSignEd25519(executor1, "executor1", tsRegressUnsigned)] },
    ],
    blobs: baseBlobs,
  });

  const liveForkUnsigned: TicketDeltaManifestUnsigned = {
    ...t1Delta2Unsigned,
    parents: [t1Delta2Digest],
    prev_ticket_delta: t1Delta1Digest,
    signed_at: BASE_TIME + 5_000,
    comment: "fork attempt",
  };
  const liveForkArt: SignedArtifact = {
    ...liveForkUnsigned,
    signatures: [await mustSignEd25519(executor1, "executor1", liveForkUnsigned)],
  };
  pushCp("ticket-chain-live-fork-rejected", {
    op: "verify_repo",
    artifacts: [incArtifact, t1Delta1, t1Delta2, liveForkArt],
    blobs: baseBlobs,
    mode: "live",
    clockNowMs: BASE_TIME + 5_500,
  });
  pushCp("ticket-chain-offline-fork-parity", {
    op: "verify_repo",
    artifacts: [incArtifact, t1Delta1, t1Delta2, liveForkArt],
    blobs: baseBlobs,
    mode: "offline",
  });

  for (let i = 0; i < randomCountPerSurface; i++) {
    const kind = prng.int(4);
    if (kind === 0) {
      const mutCp = cloneJson(cpV2) as unknown as Record<string, unknown>;
      const field = prng.pick(["checkpoint_version", "prev_checkpoint_digest", "permanent_non_branch_count", "permanent_non_branch_digest", "policy_ref"]);
      if (field === "checkpoint_version") mutCp[field] = prng.pick([0, -1, 1, 999]);
      else if (field === "permanent_non_branch_count") mutCp[field] = prng.range(0, 20);
      else mutCp[field] = prng.hex(64);
      pushCp(`rnd-cp-mut-${i}-${field}`, {
        op: "verify_checkpoint",
        artifacts: v2ArtsPostGc,
        blobs: baseBlobs,
        checkpoint: mutCp,
        pinnedCheckpoint: pinV1,
      });
    } else if (kind === 1) {
      const v3u: CheckpointUnsigned = {
        ...cpV2Unsigned,
        checkpoint_version: 3,
        prev_checkpoint_digest: cpV2Digest,
        signed_at: BASE_TIME + 7_000 + i,
      };
      const signerId = prng.bool(0.5) ? "host-cp-1" : "host-cp-2";
      const signerKey = signerId === "host-cp-1" ? hostCp1.privateKey : hostCp2.privateKey;
      const v3s = (await signCheckpoint(v3u, signerId, signerKey) as { ok: true; value: SignedCheckpoint }).value;
      pushCp(`rnd-cp-valid-v3-${i}-${signerId}`, {
        op: "verify_checkpoint",
        artifacts: v2ArtsPostGc,
        blobs: baseBlobs,
        checkpoint: v3s,
        pinnedCheckpoint: pinV2,
      });
    } else if (kind === 2) {
      const prevPick = prng.pick([t1Delta1Digest, t1Delta2Digest, t2Delta1Digest, note1Digest, prng.hex(64)]);
      const signedAt = BASE_TIME + prng.range(2_500, 6_000);
      const u: TicketDeltaManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [t1Delta2Digest],
        signed_at: signedAt,
        ticket_id: "T-1",
        prev_ticket_delta: prevPick,
        comment: `rnd-${i}`,
      };
      pushCp(`rnd-ticket-chain-${i}`, {
        op: "verify_repo",
        artifacts: [
          incArtifact,
          t1Delta1,
          t1Delta2,
          t2Delta1,
          note1,
          { ...u, signatures: [await mustSignEd25519(executor1, "executor1", u)] },
        ],
        blobs: baseBlobs,
        mode: "live",
        clockNowMs: BASE_TIME + 6_500,
      });
    } else {
      const protoCp = cloneJson(cpV2) as unknown as Record<string, unknown>;
      (protoCp["refs"] as Record<string, string>)["toString"] = prng.hex(64);
      pushCp(`rnd-cp-proto-ref-${i}`, {
        op: "verify_checkpoint",
        artifacts: v2ArtsPostGc,
        blobs: baseBlobs,
        checkpoint: protoCp,
      });
    }
  }

  return cases;
}

async function decodeBlobsToStore(blobs?: Readonly<Record<string, string>>) {
  const store = createMemoryBlobStore();
  if (blobs) {
    for (const [sha, b64] of Object.entries(blobs)) {
      const r = base64UrlToBytes(b64);
      if (r.ok) {
        await store.put(sha, r.value);
      }
    }
  }
  return store;
}

/**
 * Evaluates a single v0.2 differential case identically inside Node 24, Bun 1.4.4, and workerd.
 */
export async function evaluateV02DifferentialCase(
  c: V02DifferentialCase,
): Promise<V02DifferentialOutcome> {
  try {
    const p = c.payload;
    if (p.op === "verify_repo") {
      const blobs = await decodeBlobsToStore(p.blobs);
      const res = await verifyRepository(
        { artifacts: p.artifacts.map((a) => ({ artifact: a })) },
        {
          ports: {
            blobs,
            ...(p.clockNowMs !== undefined ? { clock: { now: () => p.clockNowMs! } } : {}),
          },
          mode: p.mode ?? "offline",
          verifyBlobs: p.blobs !== undefined,
        },
      );
      if (res.ok) {
        const canon = canonicalizeJcs(res.value);
        const digest = canon.ok ? await sha256Hex(canon.value) : null;
        return { id: c.id, surface: c.surface, ok: true, code: null, digest, uncaught: null };
      }
      return {
        id: c.id,
        surface: c.surface,
        ok: false,
        code: normalizeCode(res.error),
        digest: null,
        uncaught: null,
      };
    }

    if (p.op === "evaluate_and_promote") {
      const blobs = await decodeBlobsToStore(p.blobs);
      const baseRes = await verifyRepository(
        { artifacts: p.baseArtifacts.map((a) => ({ artifact: a })) },
        {
          ports: { blobs, clock: { now: () => p.evalNowMs } },
          mode: "offline",
          verifyBlobs: p.blobs !== undefined,
        },
      );
      if (!baseRes.ok) {
        return {
          id: c.id,
          surface: c.surface,
          ok: false,
          code: "BASE:" + normalizeCode(baseRes.error),
          digest: null,
          uncaught: null,
        };
      }
      const gateRes = evaluateStageGates(
        baseRes.value,
        p.stageDigest,
        p.targetRef,
        p.evalNowMs,
      );
      const promRes = await verifyArtifact(
        { artifact: p.promoteArtifact, state: baseRes.value },
        {
          ports: { blobs, clock: { now: () => p.evalNowMs } },
          mode: p.mode ?? "live",
          verifyBlobs: p.blobs !== undefined,
        },
      );
      const summary = {
        gateOk: gateRes.ok,
        gateCode: gateRes.ok ? null : normalizeCode(gateRes.error),
        ready: gateRes.ok ? gateRes.value.ready : null,
        missingScopes: gateRes.ok ? gateRes.value.missingScopes : null,
        achieved: gateRes.ok ? gateRes.value.gates.map((g) => [g.scope, g.achieved, g.satisfied]) : null,
        promOk: promRes.ok,
        promCode: promRes.ok ? null : normalizeCode(promRes.error),
      };
      const canon = canonicalizeJcs(summary);
      const digest = canon.ok ? await sha256Hex(canon.value) : null;
      return {
        id: c.id,
        surface: c.surface,
        ok: promRes.ok,
        code: promRes.ok ? null : normalizeCode(promRes.error),
        digest,
        uncaught: null,
      };
    }

    if (p.op === "verify_checkpoint") {
      const blobs = await decodeBlobsToStore(p.blobs);
      const repoRes = await verifyRepository(
        { artifacts: p.artifacts.map((a) => ({ artifact: a })) },
        { ports: { blobs }, mode: "offline", verifyBlobs: p.blobs !== undefined },
      );
      if (!repoRes.ok) {
        return {
          id: c.id,
          surface: c.surface,
          ok: false,
          code: "REPO:" + normalizeCode(repoRes.error),
          digest: null,
          uncaught: null,
        };
      }
      const cpRes = await verifyCheckpoint(
        {
          checkpoint: p.checkpoint,
          state: repoRes.value,
          ...(p.pinnedCheckpoint !== undefined ? { pinnedCheckpoint: p.pinnedCheckpoint } : {}),
        },
        {
          mode: p.mode ?? "offline",
          ...(p.clockNowMs !== undefined ? { ports: { clock: { now: () => p.clockNowMs! } } } : {}),
        },
      );
      if (cpRes.ok) {
        return {
          id: c.id,
          surface: c.surface,
          ok: true,
          code: null,
          digest: cpRes.value.checkpointDigest,
          uncaught: null,
        };
      }
      return {
        id: c.id,
        surface: c.surface,
        ok: false,
        code: normalizeCode(cpRes.error),
        digest: null,
        uncaught: null,
      };
    }

    // decode_bundle_checkpoint
    const bytesRes = base64UrlToBytes(p.bundleB64u);
    if (!bytesRes.ok) {
      return {
        id: c.id,
        surface: c.surface,
        ok: false,
        code: normalizeCode(bytesRes.error),
        digest: null,
        uncaught: null,
      };
    }
    const decRes = await decodeBundle(bytesRes.value);
    if (!decRes.ok) {
      return {
        id: c.id,
        surface: c.surface,
        ok: false,
        code: normalizeCode(decRes.error),
        digest: null,
        uncaught: null,
      };
    }
    const verRes = await verifyRepository(
      {
        expectedBedstoneId: decRes.value.bedstoneId,
        artifacts: decRes.value.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
      },
      { ports: { blobs: decRes.value.blobStore }, mode: "offline", verifyBlobs: true },
    );
    if (!verRes.ok) {
      return {
        id: c.id,
        surface: c.surface,
        ok: false,
        code: normalizeCode(verRes.error),
        digest: null,
        uncaught: null,
      };
    }
    if (decRes.value.checkpoint === undefined) {
      return {
        id: c.id,
        surface: c.surface,
        ok: false,
        code: "MISSING_CHECKPOINT",
        digest: null,
        uncaught: null,
      };
    }
    const cpRes = await verifyCheckpoint(
      {
        checkpoint: decRes.value.checkpoint,
        state: verRes.value,
        ...(p.pinnedCheckpoint !== undefined ? { pinnedCheckpoint: p.pinnedCheckpoint } : {}),
      },
      { mode: "offline" },
    );
    if (cpRes.ok) {
      return {
        id: c.id,
        surface: c.surface,
        ok: true,
        code: null,
        digest: cpRes.value.checkpointDigest,
        uncaught: null,
      };
    }
    return {
      id: c.id,
      surface: c.surface,
      ok: false,
      code: normalizeCode(cpRes.error),
      digest: null,
      uncaught: null,
    };
  } catch (e) {
    return {
      id: c.id,
      surface: c.surface,
      ok: false,
      code: null,
      digest: null,
      uncaught: e instanceof Error ? e.name + ": " + e.message : String(e),
    };
  }
}
