import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  buildUnsignedCheckpoint,
  canonicalizeJcs,
  computeCheckpointDigest,
  computeOpenStagesDigest,
  computePermanentNonBranchDigest,
  computeTreeDigest,
  createMemoryBlobStore,
  decodeBundle,
  digestManifest,
  encodeBundle,
  err,
  FORMAT_VERSION,
  formatBedstoneId,
  generateEd25519KeyPair,
  ok,
  signArtifactEd25519,
  signArtifactWithDelegation,
  signCheckpoint,
  signCheckpointEd25519,
  signDelegationCertificate,
  validatePolicy,
  validateSignedCheckpoint,
  verifyArtifact,
  verifyCheckpoint,
  verifyRepository,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type CheckpointUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type SignedArtifact,
  type SignedCheckpoint,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "../src/index.js";
import {
  buildWebAuthnAssertionForDigest,
  generateP256KeyPair,
  makeTreeWithBlobs,
} from "./helpers.js";

function makeBlobStore(blobs: Map<string, Uint8Array>) {
  const store = createMemoryBlobStore();
  return {
    get: async (sha: string) => blobs.get(sha) ?? store.get(sha),
    put: async (sha: string, bytes: Uint8Array) => {
      blobs.set(sha, bytes);
      await store.put(sha, bytes);
    },
    has: async (sha: string) => blobs.has(sha) || store.has(sha),
  };
}

async function signArtifactWithKeys<T extends import("../src/index.js").UnsignedArtifact>(
  unsigned: T,
  signers: ReadonlyArray<{ readonly signerId: string; readonly privateKey: CryptoKey }>,
): Promise<T & { readonly signatures: readonly import("../src/index.js").Ed25519Signature[] }> {
  const signatures: import("../src/index.js").Ed25519Signature[] = [];
  for (const s of signers) {
    const res = await signArtifactEd25519(s.privateKey, s.signerId, unsigned);
    if (!res.ok) throw new Error(res.error.message);
    signatures.push(res.value);
  }
  return { ...unsigned, signatures };
}

const BASE_TIME = 1_767_000_000_000;

async function buildBaseRepo(options?: {
  readonly includeCheckpointPolicy?: boolean;
  readonly checkpointK?: number;
  readonly useWebAuthnCheckpoint?: boolean;
}) {
  const founder = await generateEd25519KeyPair();
  const contrib = await generateEd25519KeyPair();
  const stager = await generateEd25519KeyPair();
  const approver = await generateEd25519KeyPair();
  const cp1 = await generateEd25519KeyPair();
  const cp2 = await generateEd25519KeyPair();
  const cpWebAuthn = await generateP256KeyPair();

  const { tree: initTree, blobs } = await makeTreeWithBlobs({
    "README.md": "# Phase 4 Test Repo\n",
  });
  const initTreeDigest = (await computeTreeDigest(initTree)).ok
    ? ((await computeTreeDigest(initTree)) as { ok: true; value: string }).value
    : "";

  const signers: Record<string, Policy["signers"][string]> = {
    founder: {
      id: "founder",
      algorithm: "ed25519",
      public_key: founder.publicKeyBase64Url,
      roles: ["promoter", "steward", "contributor", "approver"],
    },
    contrib: {
      id: "contrib",
      algorithm: "ed25519",
      public_key: contrib.publicKeyBase64Url,
      roles: ["contributor", "observer"],
    },
    stager: {
      id: "stager",
      algorithm: "ed25519",
      public_key: stager.publicKeyBase64Url,
      roles: ["stage"],
    },
    approver: {
      id: "approver",
      algorithm: "ed25519",
      public_key: approver.publicKeyBase64Url,
      roles: ["approver"],
    },
    "cp-1": {
      id: "cp-1",
      algorithm: "ed25519",
      public_key: cp1.publicKeyBase64Url,
      roles: ["observer"],
    },
    "cp-2": {
      id: "cp-2",
      algorithm: "ed25519",
      public_key: cp2.publicKeyBase64Url,
      roles: ["observer"],
    },
    "cp-wa": {
      id: "cp-wa",
      algorithm: "webauthn-es256",
      public_key: cpWebAuthn.publicKeyJwk,
      credential_id: "cred-cp-wa",
      roles: ["observer"],
    },
  };

  const checkpointSignerIds = options?.useWebAuthnCheckpoint
    ? ["cp-wa"]
    : (options?.checkpointK ?? 1) > 1
      ? ["cp-1", "cp-2"]
      : ["cp-1"];

  const policy: Policy = {
    signers,
    promotionQuorum: { k: 1, roles: ["promoter"] },
    policyQuorum: { k: 1, roles: ["promoter"] },
    emergencyRevocation: { k: 1, roles: ["steward"] },
    ...(options?.includeCheckpointPolicy !== false
      ? {
          checkpointPolicy: {
            signerIds: checkpointSignerIds,
            ...(options?.checkpointK !== undefined
              ? { k: options.checkpointK }
              : {}),
          },
        }
      : {}),
  };

  const inceptionUnsigned: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: BASE_TIME,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy,
    initial_tree: initTree,
    tree_digest: initTreeDigest,
  };
  const inception = await signArtifactWithKeys(inceptionUnsigned, [
    { signerId: "founder", privateKey: founder.privateKey },
  ]);
  const incDigestRes = await digestManifest(
    inception as unknown as Record<string, unknown>,
  );
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const inceptionDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(inceptionDigest);

  return {
    keys: { founder, contrib, stager, approver, cp1, cp2, cpWebAuthn },
    policy,
    inception,
    inceptionDigest,
    bedstoneId,
    blobs,
    blobStore: makeBlobStore(blobs),
  };
}

describe("@bedstone/core Phase 4A: GC-safe TUF-style Checkpoints", () => {
  it("validates checkpointPolicy satisfiability and rejects invalid configs", async () => {
    const base = await buildBaseRepo();

    // Unknown signer ID -> InvalidManifest
    const unknownRes = validatePolicy({
      ...base.policy,
      checkpointPolicy: { signerIds: ["does-not-exist"], k: 1 },
    });
    expect(unknownRes.ok).toBe(false);
    if (!unknownRes.ok) expect(unknownRes.error.code).toBe("InvalidManifest");

    // Duplicate signer IDs -> InvalidManifest
    const dupRes = validatePolicy({
      ...base.policy,
      checkpointPolicy: { signerIds: ["cp-1", "cp-1"], k: 1 },
    });
    expect(dupRes.ok).toBe(false);
    if (!dupRes.ok) expect(dupRes.error.code).toBe("InvalidManifest");

    // k > signerIds.length -> InvalidManifest
    const kTooHigh = validatePolicy({
      ...base.policy,
      checkpointPolicy: { signerIds: ["cp-1"], k: 2 },
    });
    expect(kTooHigh.ok).toBe(false);
    if (!kTooHigh.ok) expect(kTooHigh.error.code).toBe("InvalidManifest");

    // Revoked checkpoint signer makes k=2 unsatisfiable -> InvalidManifest
    const revokedUnsat = validatePolicy({
      ...base.policy,
      signers: {
        ...base.policy.signers,
        "cp-2": { ...base.policy.signers["cp-2"]!, revoked: true },
      },
      checkpointPolicy: { signerIds: ["cp-1", "cp-2"], k: 2 },
    });
    expect(revokedUnsat.ok).toBe(false);
    if (!revokedUnsat.ok) expect(revokedUnsat.error.code).toBe("InvalidManifest");
  });

  it("enforces anti-lockout on emergencyRevocation and no self-authorization for checkpointPolicy", async () => {
    const stewardOnly = await generateEd25519KeyPair();
    const base = await buildBaseRepo();

    // Admit a steward-only key (not promoter) under policyQuorum=2 or promoter-only
    const policyWithSteward: Policy = {
      ...base.policy,
      signers: {
        ...base.policy.signers,
        steward1: {
          id: "steward1",
          algorithm: "ed25519",
          public_key: stewardOnly.publicKeyBase64Url,
          roles: ["steward"],
        },
      },
      checkpointPolicy: { signerIds: ["cp-1"], k: 1 },
    };
    const incUnsigned: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: BASE_TIME,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: policyWithSteward,
    };
    const inc = await signArtifactWithKeys(incUnsigned, [
      { signerId: "founder", privateKey: base.keys.founder.privateKey },
    ]);
    const incDigest = (
      (await digestManifest(inc as unknown as Record<string, unknown>)) as {
        ok: true;
        value: string;
      }
    ).value;
    const bedstoneId = formatBedstoneId(incDigest);
    const repoRes = await verifyRepository({ artifacts: [inc] });
    expect(repoRes.ok).toBe(true);
    if (!repoRes.ok) return;

    // 1. Steward tries emergency revocation of cp-1 (the sole checkpoint signer) -> blocked by anti-lockout!
    const badEmerg: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "policy",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: BASE_TIME + 1000,
      policy: {
        ...policyWithSteward,
        signers: {
          ...policyWithSteward.signers,
          "cp-1": { ...policyWithSteward.signers["cp-1"]!, revoked: true },
        },
      },
    };
    const signedBadEmerg = await signArtifactWithKeys(badEmerg, [
      { signerId: "steward1", privateKey: stewardOnly.privateKey },
    ]);
    const badEmergRes = await verifyArtifact({
      artifact: signedBadEmerg,
      state: repoRes.value,
    });
    expect(badEmergRes.ok).toBe(false);

    // 2. Unauthorized signer tries to grant itself checkpointPolicy authority -> SelfAuthorization!
    const selfAuthPolicy: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "policy",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: BASE_TIME + 1000,
      policy: {
        ...policyWithSteward,
        checkpointPolicy: { signerIds: ["cp-1", "contrib"], k: 1 },
      },
    };
    const signedSelfAuth = await signArtifactWithKeys(selfAuthPolicy, [
      { signerId: "contrib", privateKey: base.keys.contrib.privateKey },
    ]);
    const selfAuthRes = await verifyArtifact({
      artifact: signedSelfAuth,
      state: repoRes.value,
    });
    expect(selfAuthRes.ok).toBe(false);
    if (!selfAuthRes.ok) {
      expect(selfAuthRes.error.code).toBe("SelfAuthorization");
    }
  });

  it("verifies GC-safe checkpoints across stage removal, rejects omission of any permanent non-branch artifact, and enforces TUF pin rollback/equivocation/chain rules", async () => {
    const base = await buildBaseRepo();

    // Add a stage (GC-able) + one of every permanent non-branch kind (ticket_delta, note, alert, approval)
    const { tree: stageTree, blobs: stageBlobs } = await makeTreeWithBlobs({
      "README.md": "# Staged change\n",
    });
    for (const [k, v] of stageBlobs) base.blobs.set(k, v);
    const stageTreeDigest = (
      (await computeTreeDigest(stageTree)) as { ok: true; value: string }
    ).value;

    const stageArt = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        stage_id: "s-ephemeral",
        base_commit: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 1000,
        tree: stageTree,
        tree_digest: stageTreeDigest,
        summary: "Ephemeral stage that will be GC'd",
        ttl_ms: 60_000,
      } satisfies StageManifestUnsigned,
      [{ signerId: "stager", privateKey: base.keys.stager.privateKey }],
    );

    const ticketArt = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 2000,
        ticket_id: "T-1",
        title: "Track work",
        status: "open",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );

    const noteArt = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 3000,
        body: "Design note",
      } satisfies NoteManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );

    const alertArt = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "alert",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 4000,
        severity: "low",
        code: "CHECK_WARN",
        message: "Minor warning",
        target_digests: [base.inceptionDigest],
      } satisfies AlertManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );

    const approvalArt = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "approval",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 5000,
        target_digest: base.inceptionDigest,
        decision: "approved",
        comment: "Looks good",
      } satisfies ApprovalManifestUnsigned,
      [{ signerId: "approver", privateKey: base.keys.approver.privateKey }],
    );

    const allArtifacts: SignedArtifact[] = [
      base.inception,
      stageArt,
      ticketArt,
      noteArt,
      alertArt,
      approvalArt,
    ];
    const fullStateRes = await verifyRepository(
      { artifacts: allArtifacts },
      { verifyBlobs: true, ports: { blobs: base.blobStore } },
    );
    expect(fullStateRes.ok).toBe(true);
    if (!fullStateRes.ok) return;
    const fullState = fullStateRes.value;

    // Build & sign checkpoint v1 (including optional open_stages_digest)
    const unsignedV1Res = await buildUnsignedCheckpoint(fullState, {
      checkpointVersion: 1,
      signedAt: BASE_TIME + 5500,
      includeOpenStagesDigest: true,
    });
    expect(unsignedV1Res.ok).toBe(true);
    if (!unsignedV1Res.ok) return;
    expect(unsignedV1Res.value.permanent_non_branch_count).toBe(4);
    expect(unsignedV1Res.value.open_stages_digest).toMatch(/^[0-9a-f]{64}$/);
    expect(unsignedV1Res.value.prev_checkpoint_digest).toBeUndefined();

    const signedV1Res = await signCheckpoint(
      unsignedV1Res.value,
      "cp-1",
      base.keys.cp1.privateKey,
    );
    expect(signedV1Res.ok).toBe(true);
    if (!signedV1Res.ok) return;
    const cpV1 = signedV1Res.value;

    // Verify v1 against full state
    const verifyV1 = await verifyCheckpoint({
      state: fullState,
      checkpoint: cpV1,
    });
    expect(verifyV1.ok).toBe(true);
    if (!verifyV1.ok) return;
    const pinV1 = verifyV1.value.nextPin;

    // GC simulation: remove the unpromoted stage from the repository state -> verifyCheckpoint v1 MUST STILL PASS!
    const postGcStateRes = await verifyRepository(
      { artifacts: [base.inception, ticketArt, noteArt, alertArt, approvalArt] },
      { verifyBlobs: true, ports: { blobs: base.blobStore } },
    );
    expect(postGcStateRes.ok).toBe(true);
    if (!postGcStateRes.ok) return;
    const postGcVerify = await verifyCheckpoint({
      state: postGcStateRes.value,
      checkpoint: cpV1,
      pinnedCheckpoint: pinV1,
    });
    expect(postGcVerify.ok).toBe(true);

    // Omitting ANY permanent non-branch artifact (ticket_delta, note, alert, approval) -> DigestMismatch!
    const removable: Array<[string, SignedArtifact]> = [
      ["ticket_delta", ticketArt],
      ["note", noteArt],
      ["alert", alertArt],
      ["approval", approvalArt],
    ];
    for (const [label, omitted] of removable) {
      const subset = allArtifacts.filter((a) => a !== omitted);
      const subStateRes = await verifyRepository(
        { artifacts: subset },
        { verifyBlobs: true, ports: { blobs: base.blobStore } },
      );
      expect(subStateRes.ok, `subset without ${label} should verify as DAG`).toBe(true);
      if (!subStateRes.ok) continue;
      const omitRes = await verifyCheckpoint({
        state: subStateRes.value,
        checkpoint: cpV1,
      });
      expect(omitRes.ok, `verifyCheckpoint must reject omission of ${label}`).toBe(false);
      if (!omitRes.ok) {
        expect(omitRes.error.code).toBe("DigestMismatch");
      }
    }

    // Emit another permanent write -> checkpoint v2 chained from v1
    const note2 = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 6000,
        body: "Second note",
      } satisfies NoteManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const stateV2Res = await verifyRepository(
      { artifacts: [base.inception, ticketArt, noteArt, alertArt, approvalArt, note2] },
      { verifyBlobs: true, ports: { blobs: base.blobStore } },
    );
    expect(stateV2Res.ok).toBe(true);
    if (!stateV2Res.ok) return;
    const stateV2 = stateV2Res.value;

    const unsignedV2Res = await buildUnsignedCheckpoint(stateV2, {
      checkpointVersion: 2,
      prevCheckpointDigest: pinV1.checkpointDigest,
      signedAt: BASE_TIME + 6500,
    });
    expect(unsignedV2Res.ok).toBe(true);
    if (!unsignedV2Res.ok) return;
    const cpV2 = (
      (await signCheckpoint(
        unsignedV2Res.value,
        "cp-1",
        base.keys.cp1.privateKey,
      )) as { ok: true; value: SignedCheckpoint }
    ).value;

    const verifyV2 = await verifyCheckpoint({
      state: stateV2,
      checkpoint: cpV2,
      pinnedCheckpoint: pinV1,
    });
    expect(verifyV2.ok).toBe(true);
    if (!verifyV2.ok) return;
    const pinV2 = verifyV2.value.nextPin;
    expect(pinV2.checkpointVersion).toBe(2);

    // Rollback attack: serving valid v1 to a consumer pinned at v2 -> HeadMismatch
    const rollbackRes = await verifyCheckpoint({
      state: postGcStateRes.value,
      checkpoint: cpV1,
      pinnedCheckpoint: pinV2,
    });
    expect(rollbackRes.ok).toBe(false);
    if (!rollbackRes.ok) {
      expect(rollbackRes.error.code).toBe("HeadMismatch");
    }

    // Equivocation attack: serving a differently signed/timestamped v2 with different digest to consumer pinned at v2 -> BindingMismatch
    const forkedUnsignedV2 = (
      (await buildUnsignedCheckpoint(stateV2, {
        checkpointVersion: 2,
        prevCheckpointDigest: pinV1.checkpointDigest,
        signedAt: BASE_TIME + 6501,
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const forkedCpV2 = (
      (await signCheckpoint(
        forkedUnsignedV2,
        "cp-1",
        base.keys.cp1.privateKey,
      )) as { ok: true; value: SignedCheckpoint }
    ).value;
    const equivRes = await verifyCheckpoint({
      state: stateV2,
      checkpoint: forkedCpV2,
      pinnedCheckpoint: pinV2,
    });
    expect(equivRes.ok).toBe(false);
    if (!equivRes.ok) {
      expect(equivRes.error.code).toBe("BindingMismatch");
    }

    // Broken consecutive chain: v2 with wrong prev_checkpoint_digest against pinV1 -> BindingMismatch
    const brokenChainUnsigned = (
      (await buildUnsignedCheckpoint(stateV2, {
        checkpointVersion: 2,
        prevCheckpointDigest: "a".repeat(64),
        signedAt: BASE_TIME + 6500,
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const brokenChainCp = (
      (await signCheckpoint(
        brokenChainUnsigned,
        "cp-1",
        base.keys.cp1.privateKey,
      )) as { ok: true; value: SignedCheckpoint }
    ).value;
    const brokenChainRes = await verifyCheckpoint({
      state: stateV2,
      checkpoint: brokenChainCp,
      pinnedCheckpoint: pinV1,
    });
    expect(brokenChainRes.ok).toBe(false);
    if (!brokenChainRes.ok) {
      expect(brokenChainRes.error.code).toBe("BindingMismatch");
    }

    // Wrong repo pin -> BindingMismatch
    const wrongRepoRes = await verifyCheckpoint({
      state: stateV2,
      checkpoint: cpV2,
      pinnedCheckpoint: {
        bedstoneId: `bedstone:${"b".repeat(64)}`,
        checkpointVersion: 1,
        checkpointDigest: pinV1.checkpointDigest,
      },
    });
    expect(wrongRepoRes.ok).toBe(false);
    if (!wrongRepoRes.ok) {
      expect(wrongRepoRes.error.code).toBe("BindingMismatch");
    }
  });

  it("supports injected verifyTimestampProof hook, k-of-n checkpoint quorums, WebAuthn checkpoint signers, and rejects delegated checkpoint signatures", async () => {
    // 1. k=2 quorum + timestamp_proof hook
    const baseK2 = await buildBaseRepo({ checkpointK: 2 });
    const stateRes = await verifyRepository(
      { artifacts: [baseK2.inception] },
      { verifyBlobs: true, ports: { blobs: baseK2.blobStore } },
    );
    expect(stateRes.ok).toBe(true);
    if (!stateRes.ok) return;

    const unsignedRes = await buildUnsignedCheckpoint(stateRes.value, {
      checkpointVersion: 1,
      signedAt: BASE_TIME + 1000,
      timestampProof: {
        authority: "tsa.example.org",
        token: "rfc3161-token-opaque-payload",
      },
    });
    expect(unsignedRes.ok).toBe(true);
    if (!unsignedRes.ok) return;

    const sig1 = await signCheckpointEd25519(
      baseK2.keys.cp1.privateKey,
      "cp-1",
      unsignedRes.value,
    );
    const sig2 = await signCheckpointEd25519(
      baseK2.keys.cp2.privateKey,
      "cp-2",
      unsignedRes.value,
    );
    expect(sig1.ok && sig2.ok).toBe(true);
    if (!sig1.ok || !sig2.ok) return;

    // 1 signature when k=2 -> QuorumNotMet
    const oneSigRes = await verifyCheckpoint({
      state: stateRes.value,
      checkpoint: { ...unsignedRes.value, signatures: [sig1.value] },
    });
    expect(oneSigRes.ok).toBe(false);
    if (!oneSigRes.ok) expect(oneSigRes.error.code).toBe("QuorumNotMet");

    // 2 distinct signatures + timestamp hook accept
    const twoSigCp: SignedCheckpoint = {
      ...unsignedRes.value,
      signatures: [sig1.value, sig2.value],
    };
    let observedDigest = "";
    const accepted = await verifyCheckpoint(
      { state: stateRes.value, checkpoint: twoSigCp },
      {
        verifyTimestampProof: async (proof, digest) => {
          observedDigest = digest;
          expect(proof.authority).toBe("tsa.example.org");
          return ok(undefined);
        },
      },
    );
    expect(accepted.ok).toBe(true);
    if (accepted.ok) {
      expect(observedDigest).toBe(accepted.value.checkpointDigest);
      expect(accepted.value.verifiedSigners).toEqual(["cp-1", "cp-2"]);
    }

    // Timestamp hook reject path
    const rejected = await verifyCheckpoint(
      { state: stateRes.value, checkpoint: twoSigCp },
      {
        verifyTimestampProof: () =>
          err({
            code: "BindingMismatch",
            message: "Timestamp authority proof invalid",
            field: "timestamp_proof",
          }),
      },
    );
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) expect(rejected.error.code).toBe("BindingMismatch");

    // 2. WebAuthn checkpoint signer (V5)
    const baseWa = await buildBaseRepo({ useWebAuthnCheckpoint: true });
    const waStateRes = await verifyRepository(
      { artifacts: [baseWa.inception] },
      { verifyBlobs: true, ports: { blobs: baseWa.blobStore } },
    );
    expect(waStateRes.ok).toBe(true);
    if (!waStateRes.ok) return;

    const waUnsigned = (
      (await buildUnsignedCheckpoint(waStateRes.value, {
        checkpointVersion: 1,
        signedAt: BASE_TIME + 1000,
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const waDigest = (
      (await computeCheckpointDigest(waUnsigned)) as { ok: true; value: string }
    ).value;
    const waSig = await buildWebAuthnAssertionForDigest(
      baseWa.keys.cpWebAuthn.privateKey,
      waDigest,
      {
        rpId: "bedstone.dev",
        signerId: "cp-wa",
        credentialId: "cred-cp-wa",
      },
    );
    const waVerify = await verifyCheckpoint({
      state: waStateRes.value,
      checkpoint: { ...waUnsigned, signatures: [waSig] },
    });
    expect(waVerify.ok).toBe(true);

    // 3. Delegated signature MUST NEVER be accepted on a checkpoint
    const delegateKey = await generateEd25519KeyPair();
    const certRes = await signDelegationCertificate(baseK2.keys.cp1.privateKey, {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: baseK2.bedstoneId,
      issuer_id: "cp-1",
      policy_ref: baseK2.inceptionDigest,
      delegate_id: "del-cp",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegateKey.publicKeyBase64Url,
      allowed_kinds: ["note"],
      issued_at: BASE_TIME,
      not_before: BASE_TIME,
      not_after: BASE_TIME + 60_000,
    });
    expect(certRes.ok).toBe(true);
    if (!certRes.ok) return;
    const delSig = await signArtifactWithDelegation(
      delegateKey.privateKey,
      certRes.value,
      unsignedRes.value as unknown as Record<string, unknown>,
    );
    expect(delSig.ok).toBe(true);
    if (!delSig.ok) return;
    const delCheck = validateSignedCheckpoint({
      ...unsignedRes.value,
      signatures: [delSig.value],
    });
    expect(delCheck.ok).toBe(false);
    if (!delCheck.ok) expect(delCheck.error.code).toBe("InvalidManifest");
  });

  it("encodes and decodes optional trailing checkpoint line in NDJSON bundles and rejects malformed ordering/duplicates", async () => {
    const base = await buildBaseRepo();
    const stateRes = await verifyRepository(
      { artifacts: [base.inception] },
      { verifyBlobs: true, ports: { blobs: base.blobStore } },
    );
    expect(stateRes.ok).toBe(true);
    if (!stateRes.ok) return;

    const unsignedV1 = (
      (await buildUnsignedCheckpoint(stateRes.value, {
        checkpointVersion: 1,
        signedAt: BASE_TIME + 500,
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const cpV1 = (
      (await signCheckpoint(unsignedV1, "cp-1", base.keys.cp1.privateKey)) as {
        ok: true;
        value: SignedCheckpoint;
      }
    ).value;

    const encodedRes = await encodeBundle({
      artifacts: [base.inception],
      blobs: base.blobStore,
      checkpoint: cpV1,
    });
    expect(encodedRes.ok).toBe(true);
    if (!encodedRes.ok) return;

    const decodedRes = await decodeBundle(encodedRes.value);
    expect(decodedRes.ok).toBe(true);
    if (!decodedRes.ok) return;
    expect(decodedRes.value.checkpoint).toEqual(cpV1);
    expect(decodedRes.value.checkpointDigest).toMatch(/^[0-9a-f]{64}$/);

    // Duplicate checkpoint line -> InvalidManifest
    const lines = encodedRes.value.trim().split("\n");
    const cpLine = lines[lines.length - 1]!;
    const dupBundle = encodedRes.value + cpLine + "\n";
    const dupDecoded = await decodeBundle(dupBundle);
    expect(dupDecoded.ok).toBe(false);
    if (!dupDecoded.ok) expect(dupDecoded.error.code).toBe("InvalidManifest");

    // Checkpoint before artifacts -> InvalidManifest
    const beforeArt = [lines[0]!, cpLine, ...lines.slice(1, -1)].join("\n") + "\n";
    const beforeDecoded = await decodeBundle(beforeArt);
    expect(beforeDecoded.ok).toBe(false);
    if (!beforeDecoded.ok) expect(beforeDecoded.error.code).toBe("InvalidManifest");

    // Tampered checkpoint digest -> DigestMismatch
    const parsedCp = JSON.parse(cpLine) as {
      type: "checkpoint";
      digest: string;
      checkpoint: SignedCheckpoint;
    };
    const tamperedCpLine = (
      canonicalizeJcs({
        type: "checkpoint",
        digest: "f".repeat(64),
        checkpoint: parsedCp.checkpoint,
      }) as { ok: true; value: string }
    ).value;
    const tamperedBundle = [...lines.slice(0, -1), tamperedCpLine].join("\n") + "\n";
    const tamperedDecoded = await decodeBundle(tamperedBundle);
    expect(tamperedDecoded.ok).toBe(false);
    if (!tamperedDecoded.ok) expect(tamperedDecoded.error.code).toBe("DigestMismatch");
  });

  it("validates packages/core/tools.json includes Phase 4 checkpoint and prev_ticket_delta definitions", async () => {
    const raw = await readFile(
      new URL("../tools.json", import.meta.url),
      "utf8",
    );
    const schema = JSON.parse(raw) as {
      $defs: Record<string, Record<string, unknown>>;
      tools: Array<{ name: string; inputSchema: Record<string, unknown> }>;
    };
    expect(schema.$defs["CheckpointPolicy"]).toBeDefined();
    expect(schema.$defs["CheckpointTimestampProof"]).toBeDefined();
    expect(schema.$defs["CheckpointUnsigned"]).toBeDefined();
    expect(schema.$defs["SignedCheckpoint"]).toBeDefined();
    expect(schema.$defs["PinnedCheckpoint"]).toBeDefined();
    const policyProps = (schema.$defs["Policy"] as { properties: Record<string, unknown> })
      .properties;
    expect(policyProps["checkpointPolicy"]).toBeDefined();
    const tdProps = (
      schema.$defs["TicketDeltaManifest"] as { properties: Record<string, unknown> }
    ).properties;
    expect(tdProps["prev_ticket_delta"]).toBeDefined();
    expect(
      schema.tools.some((t) => t.name === "bedstone_verify_checkpoint"),
    ).toBe(true);
  });
});

describe("@bedstone/core Phase 4B: Optional Per-Ticket Chaining", () => {
  it("verifies valid prev_ticket_delta chains, detects mid-thread deletion, rejects wrong ticket_id/non-ticket_delta/timestamp regression, and rejects live-mode forks", async () => {
    const base = await buildBaseRepo();

    const noteArt = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 500,
        body: "Not a ticket delta",
      } satisfies NoteManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const noteDigest = (
      (await digestManifest(noteArt as unknown as Record<string, unknown>)) as {
        ok: true;
        value: string;
      }
    ).value;

    // Ticket A delta 1 (no prev_ticket_delta)
    const d1 = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 1000,
        ticket_id: "TICK-A",
        title: "Ticket A",
        status: "open",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const d1Digest = (
      (await digestManifest(d1 as unknown as Record<string, unknown>)) as {
        ok: true;
        value: string;
      }
    ).value;

    // Ticket B delta 1
    const b1 = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 1500,
        ticket_id: "TICK-B",
        title: "Ticket B",
        status: "open",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const b1Digest = (
      (await digestManifest(b1 as unknown as Record<string, unknown>)) as {
        ok: true;
        value: string;
      }
    ).value;

    // Ticket A delta 2 chained to d1
    const d2 = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 2000,
        ticket_id: "TICK-A",
        prev_ticket_delta: d1Digest,
        status: "in_progress",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const d2Digest = (
      (await digestManifest(d2 as unknown as Record<string, unknown>)) as {
        ok: true;
        value: string;
      }
    ).value;

    // Ticket A delta 3 chained to d2
    const d3 = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 3000,
        ticket_id: "TICK-A",
        prev_ticket_delta: d2Digest,
        status: "resolved",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const d3Digest = (
      (await digestManifest(d3 as unknown as Record<string, unknown>)) as {
        ok: true;
        value: string;
      }
    ).value;

    // Full chain verifies cleanly and tracks lastDeltaDigest
    const fullRes = await verifyRepository(
      { artifacts: [base.inception, noteArt, d1, b1, d2, d3] },
      { verifyBlobs: true, ports: { blobs: base.blobStore } },
    );
    expect(fullRes.ok).toBe(true);
    if (!fullRes.ok) return;
    expect(fullRes.value.tickets["TICK-A"]?.lastDeltaDigest).toBe(d3Digest);
    expect(fullRes.value.tickets["TICK-A"]?.deltas).toEqual([
      d1Digest,
      d2Digest,
      d3Digest,
    ]);

    // Mid-thread deletion (dropping d2) breaks offline bundle verification!
    const midDeletedRes = await verifyRepository(
      { artifacts: [base.inception, noteArt, d1, b1, d3] },
      { verifyBlobs: true, ports: { blobs: base.blobStore } },
    );
    expect(midDeletedRes.ok).toBe(false);
    if (!midDeletedRes.ok) {
      expect(midDeletedRes.error.code).toBe("BindingMismatch");
    }

    // Wrong ticket_id in prev_ticket_delta -> BindingMismatch
    const wrongTicketDelta = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 4000,
        ticket_id: "TICK-A",
        prev_ticket_delta: b1Digest,
        comment: "Wrong ticket",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const wrongTicketRes = await verifyArtifact({
      artifact: wrongTicketDelta,
      state: fullRes.value,
    });
    expect(wrongTicketRes.ok).toBe(false);
    if (!wrongTicketRes.ok) {
      expect(wrongTicketRes.error.code).toBe("BindingMismatch");
    }

    // Non-ticket_delta in prev_ticket_delta -> BindingMismatch
    const nonTicketDelta = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 4000,
        ticket_id: "TICK-A",
        prev_ticket_delta: noteDigest,
        comment: "Points at note",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const nonTicketRes = await verifyArtifact({
      artifact: nonTicketDelta,
      state: fullRes.value,
    });
    expect(nonTicketRes.ok).toBe(false);
    if (!nonTicketRes.ok) {
      expect(nonTicketRes.error.code).toBe("BindingMismatch");
    }

    // Timestamp regression (signed_at < d3.signed_at) -> BindingMismatch
    const regressDelta = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 2500,
        ticket_id: "TICK-A",
        prev_ticket_delta: d3Digest,
        comment: "Backdated",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const regressRes = await verifyArtifact({
      artifact: regressDelta,
      state: fullRes.value,
    });
    expect(regressRes.ok).toBe(false);
    if (!regressRes.ok) {
      expect(regressRes.error.code).toBe("BindingMismatch");
    }

    // Live-mode fork (pointing at d2 when head is d3) -> HeadMismatch
    const forkedDelta = await signArtifactWithKeys(
      {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: base.bedstoneId,
        policy_ref: base.inceptionDigest,
        parents: [base.inceptionDigest],
        signed_at: BASE_TIME + 4000,
        ticket_id: "TICK-A",
        prev_ticket_delta: d2Digest,
        comment: "Forked branch",
      } satisfies TicketDeltaManifestUnsigned,
      [{ signerId: "contrib", privateKey: base.keys.contrib.privateKey }],
    );
    const forkLiveRes = await verifyArtifact(
      { artifact: forkedDelta, state: fullRes.value },
      { mode: "live", ports: { clock: { now: () => BASE_TIME + 4000 } } },
    );
    expect(forkLiveRes.ok).toBe(false);
    if (!forkLiveRes.ok) {
      expect(forkLiveRes.error.code).toBe("HeadMismatch");
    }
  });
});
