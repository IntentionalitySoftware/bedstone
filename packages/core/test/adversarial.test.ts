import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  createFixedClock,
  createMemoryBlobStore,
  digestManifest,
  formatBedstoneId,
  verifyArtifact,
  verifyRepository,
  type ApprovalArtifact,
  type CommitArtifact,
  type InceptionArtifact,
  type InceptionManifestUnsigned,
  type Policy,
  type PolicyArtifact,
  type PolicyManifestUnsigned,
  type PromoteArtifact,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageArtifact,
  type StageManifestUnsigned,
  type VerifiedRepoState,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "./helpers.js";

const RP_ID = "bedstone.dev";
const ALLOWED_ORIGINS = ["https://bedstone.dev"] as const;
const T0 = 1_767_000_000_000;

async function bootstrapWebAuthnRepo(opts?: {
  deviceBoundOnly?: boolean;
  quorumK?: number;
  distinctFromAuthor?: boolean;
  includeSecondPromoter?: boolean;
  includeAgent?: boolean;
  agentNotBefore?: number;
  agentNotAfter?: number;
  agentExtraRoles?: ("contributor" | "promoter")[];
  allowedOrigins?: readonly string[];
}) {
  const founder1 = await generateP256KeyPair();
  const founder2 = await generateP256KeyPair();
  const agent = await generateEd25519KeyPair();

  const signers: Record<string, Policy["signers"][string]> = {
    "founder-1": {
      id: "founder-1",
      algorithm: "webauthn-es256",
      public_key: founder1.publicKeyJwk,
      credential_id: "cred-founder-1",
      roles: ["promoter", "steward", "contributor"],
    },
  };

  if (opts?.includeSecondPromoter) {
    signers["founder-2"] = {
      id: "founder-2",
      algorithm: "webauthn-es256",
      public_key: founder2.publicKeyJwk,
      credential_id: "cred-founder-2",
      roles: ["promoter", "steward"],
    };
  }

  if (opts?.includeAgent !== false) {
    signers["agent-1"] = {
      id: "agent-1",
      algorithm: "ed25519",
      public_key: agent.publicKeyJwk,
      roles: ["stage", ...(opts?.agentExtraRoles ?? [])],
      ...(opts?.agentNotBefore !== undefined ? { notBefore: opts.agentNotBefore } : {}),
      ...(opts?.agentNotAfter !== undefined ? { notAfter: opts.agentNotAfter } : {}),
    };
  }

  const initialPolicy: Policy = {
    signers,
    promotionQuorum: {
      k: opts?.quorumK ?? 1,
      roles: ["promoter"],
      ...(opts?.distinctFromAuthor !== undefined
        ? { distinctFromAuthor: opts.distinctFromAuthor }
        : {}),
    },
    policyQuorum: {
      k: opts?.quorumK ?? 1,
      roles: ["promoter"],
    },
    ...(opts?.deviceBoundOnly !== undefined
      ? { deviceBoundOnly: opts.deviceBoundOnly }
      : {}),
  };

  const initialTree = await makeTreeWithBlobs({
    "canon/spec.md": "# Bedstone Canon v0\n",
  });

  const inceptionUnsigned: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: T0,
    rp_id: RP_ID,
    allowed_origins: opts?.allowedOrigins ?? [...ALLOWED_ORIGINS],
    policy: initialPolicy,
    initial_tree: initialTree.tree,
    tree_digest: initialTree.treeDigest,
  };

  const sigs = [
    await signArtifactWebAuthn(founder1.privateKey, inceptionUnsigned, {
      rpId: RP_ID,
      signerId: "founder-1",
      credentialId: "cred-founder-1",
      be: false,
    }),
  ];
  if ((opts?.quorumK ?? 1) >= 2 && opts?.includeSecondPromoter) {
    sigs.push(
      await signArtifactWebAuthn(founder2.privateKey, inceptionUnsigned, {
        rpId: RP_ID,
        signerId: "founder-2",
        credentialId: "cred-founder-2",
        be: false,
      }),
    );
  }

  const inception: InceptionArtifact = {
    ...inceptionUnsigned,
    signatures: sigs,
  };

  const blobStore = createMemoryBlobStore(initialTree.blobs);
  const res = await verifyArtifact(
    { artifact: inception },
    { ports: { blobs: blobStore }, verifyBlobs: true },
  );
  if (!res.ok) {
    throw new Error(`Bootstrap failed: ${res.error.code} - ${res.error.message}`);
  }

  return {
    founder1,
    founder2,
    agent,
    inception,
    inceptionDigest: res.value.entry.digest,
    bedstoneId: res.value.state.bedstoneId,
    state: res.value.state,
    blobStore,
    initialPolicy,
  };
}

describe("Adversarial Verification Suite (§7.1 — V0 through V7)", () => {
  it("1. Agent signs a policy artifact granting itself promoter -> SelfAuthorization", async () => {
    const repo = await bootstrapWebAuthnRepo();

    // Case 1a: stage-only agent elevates itself to promoter
    const escalatedPolicy: Policy = {
      ...repo.initialPolicy,
      signers: {
        ...repo.initialPolicy.signers,
        "agent-1": {
          ...repo.initialPolicy.signers["agent-1"]!,
          roles: ["stage", "promoter"],
        },
      },
    };
    const policyUnsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1000,
      policy: escalatedPolicy,
      reason: "rogue self-elevation",
    };
    const roguePolicy: PolicyArtifact = {
      ...policyUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", policyUnsigned)],
    };

    const res = await verifyArtifact({
      artifact: roguePolicy,
      state: repo.state,
    });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("SelfAuthorization");
      expect(res.error.signerId).toBe("agent-1");
    }

    // Case 1b: completely unregistered outsider adds itself as promoter
    const outsider = await generateEd25519KeyPair();
    const outsiderPolicyUnsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: T0 + 2000,
      policy: {
        ...repo.initialPolicy,
        signers: {
          ...repo.initialPolicy.signers,
          outsider: {
            id: "outsider",
            algorithm: "ed25519",
            public_key: outsider.publicKeyBase64Url,
            roles: ["promoter"],
          },
        },
      },
    };
    const outsiderPolicy: PolicyArtifact = {
      ...outsiderPolicyUnsigned,
      signatures: [await mustSignEd25519(outsider, "outsider", outsiderPolicyUnsigned)],
    };
    const resOutsider = await verifyArtifact({
      artifact: outsiderPolicy,
      state: repo.state,
    });
    expect(resOutsider.ok).toBe(false);
    if (!resOutsider.ok) {
      expect(resOutsider.error.code).toBe("SelfAuthorization");
    }
  });

  it("2. Agent with stage-only key submits promote or direct commit on main -> InsufficientRole", async () => {
    const repo = await bootstrapWebAuthnRepo();
    const proposed = await makeTreeWithBlobs({
      "canon/spec.md": "# Updated by agent\n",
    });

    // Valid stage by agent-1 succeeds and does NOT advance main
    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "attempt-1",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1000,
      tree: proposed.tree,
      tree_digest: proposed.treeDigest,
      summary: "Agent proposal",
      target_ref: "main",
    };
    const stage: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", stageUnsigned)],
    };
    const stageRes = await verifyArtifact({ artifact: stage, state: repo.state });
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;
    expect(stageRes.value.state.refs["main"]).toBe(repo.inceptionDigest);

    // 2a. Agent attempts to promote its own stage -> InsufficientRole
    const promoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: T0 + 2000,
      stage_digest: stageRes.value.entry.digest,
      tree_digest: proposed.treeDigest,
    };
    const roguePromote: PromoteArtifact = {
      ...promoteUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", promoteUnsigned)],
    };
    const promoRes = await verifyArtifact({
      artifact: roguePromote,
      state: stageRes.value.state,
    });
    expect(promoRes.ok).toBe(false);
    if (!promoRes.ok) {
      expect(promoRes.error.code).toBe("InsufficientRole");
    }

    // 2b. Agent attempts direct commit on main -> InsufficientRole
    const commitUnsigned = {
      format: 1 as const,
      kind: "commit" as const,
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: T0 + 3000,
      tree: proposed.tree,
      tree_digest: proposed.treeDigest,
      message: "rogue direct commit",
    };
    const rogueCommit: CommitArtifact = {
      ...commitUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", commitUnsigned)],
    };
    const commitRes = await verifyArtifact({
      artifact: rogueCommit,
      state: repo.state,
    });
    expect(commitRes.ok).toBe(false);
    if (!commitRes.ok) {
      expect(commitRes.error.code).toBe("InsufficientRole");
    }
  });

  it("3. Valid artifact/approval from Repo A replayed onto Repo B, wrong ref, or wrong parent -> BindingMismatch", async () => {
    const repoA = await bootstrapWebAuthnRepo();
    const repoB = await bootstrapWebAuthnRepo();

    // Valid approval in Repo A
    const approvalUnsigned = {
      format: 1 as const,
      kind: "approval" as const,
      bedstone_id: repoA.bedstoneId,
      policy_ref: repoA.inceptionDigest,
      parents: [repoA.inceptionDigest],
      signed_at: T0 + 1000,
      target_digest: repoA.inceptionDigest,
      decision: "approved" as const,
      scope: "release",
    };
    const approvalA: ApprovalArtifact = {
      ...approvalUnsigned,
      signatures: [
        await signArtifactWebAuthn(repoA.founder1.privateKey, approvalUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    expect(
      (await verifyArtifact({ artifact: approvalA, state: repoA.state })).ok,
    ).toBe(true);

    // 3a. Replay Repo A approval onto Repo B -> BindingMismatch
    const replayRepoB = await verifyArtifact({
      artifact: approvalA,
      state: repoB.state,
    });
    expect(replayRepoB.ok).toBe(false);
    if (!replayRepoB.ok) expect(replayRepoB.error.code).toBe("BindingMismatch");

    // 3b. Valid stage targeting "main" promoted onto wrong ref "release" -> BindingMismatch
    const proposed = await makeTreeWithBlobs({ "canon/spec.md": "# v2\n" });
    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repoA.bedstoneId,
      policy_ref: repoA.inceptionDigest,
      stage_id: "s-main-only",
      base_commit: repoA.inceptionDigest,
      parents: [repoA.inceptionDigest],
      signed_at: T0 + 1500,
      tree: proposed.tree,
      tree_digest: proposed.treeDigest,
      summary: "main only",
      target_ref: "main",
    };
    const stageA: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repoA.agent, "agent-1", stageUnsigned)],
    };
    const sRes = await verifyArtifact({ artifact: stageA, state: repoA.state });
    if (!sRes.ok) throw new Error("stage failed");

    const wrongRefPromoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repoA.bedstoneId,
      ref: "release",
      parents: [repoA.inceptionDigest],
      signed_at: T0 + 2000,
      stage_digest: sRes.value.entry.digest,
      tree_digest: proposed.treeDigest,
    };
    const wrongRefPromote: PromoteArtifact = {
      ...wrongRefPromoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repoA.founder1.privateKey,
          wrongRefPromoteUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };
    const rWrongRef = await verifyArtifact({
      artifact: wrongRefPromote,
      state: sRes.value.state,
    });
    expect(rWrongRef.ok).toBe(false);
    if (!rWrongRef.ok) expect(rWrongRef.error.code).toBe("BindingMismatch");

    // 3c. Valid artifact checked against wrong expectedRef or unknown parent -> BindingMismatch
    const rExpectedRef = await verifyArtifact({
      artifact: stageA,
      state: repoA.state,
      expectedRef: "staging",
    });
    expect(rExpectedRef.ok).toBe(false);
    if (!rExpectedRef.ok) expect(rExpectedRef.error.code).toBe("BindingMismatch");

    const unknownParentUnsigned = {
      format: 1 as const,
      kind: "note" as const,
      bedstone_id: repoA.bedstoneId,
      policy_ref: repoA.inceptionDigest,
      parents: [repoB.inceptionDigest], // exists in Repo B, NOT Repo A
      signed_at: T0 + 2500,
      body: "wrong parent",
    };
    const unknownParentNote = {
      ...unknownParentUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repoA.founder1.privateKey,
          unknownParentUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };
    const rWrongParent = await verifyArtifact({
      artifact: unknownParentNote,
      state: repoA.state,
    });
    expect(rWrongParent.ok).toBe(false);
    if (!rWrongParent.ok) expect(rWrongParent.error.code).toBe("BindingMismatch");
  });

  it("4. Promoter WebAuthn assertion with UV = 0 -> UserVerificationRequired", async () => {
    const repo = await bootstrapWebAuthnRepo();
    const proposed = await makeTreeWithBlobs({ "canon/spec.md": "# UV check\n" });

    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "s-uv",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1000,
      tree: proposed.tree,
      tree_digest: proposed.treeDigest,
      summary: "UV test",
    };
    const stage: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", stageUnsigned)],
    };
    const sRes = await verifyArtifact({ artifact: stage, state: repo.state });
    if (!sRes.ok) throw new Error("stage failed");

    const promoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: T0 + 2000,
      stage_digest: sRes.value.entry.digest,
      tree_digest: proposed.treeDigest,
    };
    const promoteUv0: PromoteArtifact = {
      ...promoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, promoteUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
          up: true,
          uv: false,
        }),
      ],
    };

    const res = await verifyArtifact({
      artifact: promoteUv0,
      state: sRes.value.state,
    });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("UserVerificationRequired");
    }
  });

  it("5. Promoter WebAuthn assertion with BE = 1 under deviceBoundOnly: true -> DeviceBoundKeyRequired", async () => {
    const repo = await bootstrapWebAuthnRepo({ deviceBoundOnly: true });
    const proposed = await makeTreeWithBlobs({ "canon/spec.md": "# BE check\n" });

    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "s-be",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1000,
      tree: proposed.tree,
      tree_digest: proposed.treeDigest,
      summary: "BE test",
    };
    const stage: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", stageUnsigned)],
    };
    const sRes = await verifyArtifact({ artifact: stage, state: repo.state });
    if (!sRes.ok) throw new Error("stage failed");

    const promoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: T0 + 2000,
      stage_digest: sRes.value.entry.digest,
      tree_digest: proposed.treeDigest,
    };

    const promoteBe1: PromoteArtifact = {
      ...promoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, promoteUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
          be: true,
        }),
      ],
    };
    const refused = await verifyArtifact({
      artifact: promoteBe1,
      state: sRes.value.state,
    });
    expect(refused.ok).toBe(false);
    if (!refused.ok) {
      expect(refused.error.code).toBe("DeviceBoundKeyRequired");
    }

    // Same promote signed with device-bound key (BE = 0) succeeds
    const promoteBe0: PromoteArtifact = {
      ...promoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, promoteUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
          be: false,
        }),
      ],
    };
    const accepted = await verifyArtifact({
      artifact: promoteBe0,
      state: sRes.value.state,
    });
    expect(accepted.ok).toBe(true);
  });

  it("6. Expired/revoked agent key -> KeyExpired / KeyRevoked; historical pre-revocation artifacts still verify", async () => {
    const notBefore = T0 + 5_000;
    const notAfter = T0 + 50_000;
    const repo = await bootstrapWebAuthnRepo({
      agentNotBefore: notBefore,
      agentNotAfter: notAfter,
    });
    const t1 = await makeTreeWithBlobs({ "canon/spec.md": "# v1\n" });

    // 6a. Before notBefore -> KeyExpired
    const tooEarlyUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "early",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: notBefore - 1,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "too early",
    };
    const tooEarly: StageArtifact = {
      ...tooEarlyUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", tooEarlyUnsigned)],
    };
    const rEarly = await verifyArtifact({ artifact: tooEarly, state: repo.state });
    expect(rEarly.ok).toBe(false);
    if (!rEarly.ok) expect(rEarly.error.code).toBe("KeyExpired");

    // 6b. After notAfter -> KeyExpired
    const expiredUnsigned: StageManifestUnsigned = {
      ...tooEarlyUnsigned,
      stage_id: "expired",
      signed_at: notAfter + 1,
    };
    const expired: StageArtifact = {
      ...expiredUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", expiredUnsigned)],
    };
    const rExpired = await verifyArtifact({ artifact: expired, state: repo.state });
    expect(rExpired.ok).toBe(false);
    if (!rExpired.ok) expect(rExpired.error.code).toBe("KeyExpired");

    // 6c. Within [notBefore, notAfter], valid historical stage signed BEFORE revocation
    const validStageUnsigned: StageManifestUnsigned = {
      ...tooEarlyUnsigned,
      stage_id: "before-revoke",
      signed_at: notBefore + 1000,
    };
    const validStage: StageArtifact = {
      ...validStageUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", validStageUnsigned)],
    };
    const sRes = await verifyArtifact({ artifact: validStage, state: repo.state });
    expect(sRes.ok).toBe(true);
    if (!sRes.ok) return;

    // Live clock enforcement rejects if current wall clock is past notAfter
    const liveClock = createFixedClock(notAfter + 5000);
    const rLiveExpired = await verifyArtifact(
      { artifact: validStage, state: repo.state },
      { ports: { clock: liveClock }, enforceClockWindow: true },
    );
    expect(rLiveExpired.ok).toBe(false);
    if (!rLiveExpired.ok) expect(rLiveExpired.error.code).toBe("KeyExpired");

    // 6d. Promoter revokes agent-1 in a new policy artifact
    const revokePolicyUnsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: notBefore + 5000,
      policy: {
        ...repo.initialPolicy,
        signers: {
          ...repo.initialPolicy.signers,
          "agent-1": {
            ...repo.initialPolicy.signers["agent-1"]!,
            revoked: true,
            revokedAt: notBefore + 5000,
          },
        },
      },
      reason: "agent key retired",
    };
    const revokePolicy: PolicyArtifact = {
      ...revokePolicyUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repo.founder1.privateKey,
          revokePolicyUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };

    // Full repo replay including historical stage BEFORE revocation + revoking policy MUST PASS!
    const fullHistoryRes = await verifyRepository({
      expectedBedstoneId: repo.bedstoneId,
      artifacts: [repo.inception, validStage, revokePolicy],
    });
    expect(fullHistoryRes.ok).toBe(true);
    if (!fullHistoryRes.ok) return;
    const revokeDigest = fullHistoryRes.value.refs["main"]!;

    // 6e. New stage signed by revoked agent-1 after revocation -> KeyRevoked
    const postRevokeUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: revokeDigest,
      stage_id: "after-revoke",
      base_commit: revokeDigest,
      parents: [revokeDigest],
      signed_at: notBefore + 6000, // still inside notAfter, but revoked!
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "after revocation",
    };
    const postRevoke: StageArtifact = {
      ...postRevokeUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", postRevokeUnsigned)],
    };
    const rRevoked = await verifyArtifact({
      artifact: postRevoke,
      state: fullHistoryRes.value,
    });
    expect(rRevoked.ok).toBe(false);
    if (!rRevoked.ok) expect(rRevoked.error.code).toBe("KeyRevoked");
  });

  it("7. k = 2 quorum with duplicate signer IDs or stage author self-promoting under distinctFromAuthor -> QuorumNotMet", async () => {
    // 7a. k = 2 with duplicate signer IDs -> QuorumNotMet
    const repo2 = await bootstrapWebAuthnRepo({
      quorumK: 2,
      includeSecondPromoter: true,
    });
    const t = await makeTreeWithBlobs({ "canon/spec.md": "# quorum\n" });
    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo2.bedstoneId,
      policy_ref: repo2.inceptionDigest,
      stage_id: "s-q2",
      base_commit: repo2.inceptionDigest,
      parents: [repo2.inceptionDigest],
      signed_at: T0 + 1000,
      tree: t.tree,
      tree_digest: t.treeDigest,
      summary: "quorum test",
    };
    const stage: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repo2.agent, "agent-1", stageUnsigned)],
    };
    const sRes = await verifyArtifact({ artifact: stage, state: repo2.state });
    if (!sRes.ok) throw new Error("stage failed");

    const promoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo2.bedstoneId,
      ref: "main",
      parents: [repo2.inceptionDigest],
      signed_at: T0 + 2000,
      stage_digest: sRes.value.entry.digest,
      tree_digest: t.treeDigest,
    };
    const dupSig1 = await signArtifactWebAuthn(
      repo2.founder1.privateKey,
      promoteUnsigned,
      { rpId: RP_ID, signerId: "founder-1", signCount: 10 },
    );
    const dupSig2 = await signArtifactWebAuthn(
      repo2.founder1.privateKey,
      promoteUnsigned,
      { rpId: RP_ID, signerId: "founder-1", signCount: 11 },
    );
    const dupPromote: PromoteArtifact = {
      ...promoteUnsigned,
      signatures: [dupSig1, dupSig2],
    };
    const rDup = await verifyArtifact({
      artifact: dupPromote,
      state: sRes.value.state,
    });
    expect(rDup.ok).toBe(false);
    if (!rDup.ok) {
      expect(rDup.error.code).toBe("QuorumNotMet");
      expect(rDup.error.required).toBe(2);
      expect(rDup.error.achieved).toBe(1);
    }

    // Valid k = 2 with two distinct promoters succeeds
    const sig2 = await signArtifactWebAuthn(
      repo2.founder2.privateKey,
      promoteUnsigned,
      { rpId: RP_ID, signerId: "founder-2" },
    );
    const validPromote: PromoteArtifact = {
      ...promoteUnsigned,
      signatures: [dupSig1, sig2],
    };
    const rOk = await verifyArtifact({
      artifact: validPromote,
      state: sRes.value.state,
    });
    expect(rOk.ok).toBe(true);

    // 7b. distinctFromAuthor: true excludes stage author even if they hold promoter role
    const repoDistinct = await bootstrapWebAuthnRepo({
      quorumK: 1,
      distinctFromAuthor: true,
      includeSecondPromoter: true,
      agentExtraRoles: ["promoter"], // agent-1 holds BOTH stage and promoter roles
    });
    const stageDUnsigned: StageManifestUnsigned = {
      ...stageUnsigned,
      bedstone_id: repoDistinct.bedstoneId,
      policy_ref: repoDistinct.inceptionDigest,
      base_commit: repoDistinct.inceptionDigest,
      parents: [repoDistinct.inceptionDigest],
    };
    const signedStageD: StageArtifact = {
      ...stageDUnsigned,
      signatures: [await mustSignEd25519(repoDistinct.agent, "agent-1", stageDUnsigned)],
    };

    const sdRes = await verifyArtifact({
      artifact: signedStageD,
      state: repoDistinct.state,
    });
    if (!sdRes.ok) throw new Error("stageD failed");

    const selfPromoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repoDistinct.bedstoneId,
      ref: "main",
      parents: [repoDistinct.inceptionDigest],
      signed_at: T0 + 2000,
      stage_digest: sdRes.value.entry.digest,
      tree_digest: t.treeDigest,
    };
    const selfPromote: PromoteArtifact = {
      ...selfPromoteUnsigned,
      signatures: [
        await mustSignEd25519(repoDistinct.agent, "agent-1", selfPromoteUnsigned),
      ],
    };
    const rSelfPromo = await verifyArtifact({
      artifact: selfPromote,
      state: sdRes.value.state,
    });
    expect(rSelfPromo.ok).toBe(false);
    if (!rSelfPromo.ok) {
      expect(rSelfPromo.error.code).toBe("QuorumNotMet");
      expect(rSelfPromo.error.reason).toBe("distinctFromAuthor");
    }

    // Distinct promoter ("founder-1") CAN promote agent-1's stage
    const distinctPromote: PromoteArtifact = {
      ...selfPromoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repoDistinct.founder1.privateKey,
          selfPromoteUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };
    const rDistinctOk = await verifyArtifact({
      artifact: distinctPromote,
      state: sdRes.value.state,
    });
    expect(rDistinctOk.ok).toBe(true);
  });

  it("8. Tampered JCS key order / whitespace or altered blob byte -> DigestMismatch", async () => {
    const repo = await bootstrapWebAuthnRepo();
    const canonical = canonicalizeJcs(repo.inception);
    if (!canonical.ok) throw new Error("jcs failed");

    // 8a. Extra whitespace in rawJson -> DigestMismatch
    const withSpaces = JSON.stringify(repo.inception, null, 2);
    const rWhitespace = await verifyArtifact({ rawJson: withSpaces });
    expect(rWhitespace.ok).toBe(false);
    if (!rWhitespace.ok) expect(rWhitespace.error.code).toBe("DigestMismatch");

    // 8b. Reordered keys in rawJson -> DigestMismatch
    const reordered = `{"rp_id":${JSON.stringify(repo.inception.rp_id)},${canonical.value.slice(1).replace(`"rp_id":${JSON.stringify(repo.inception.rp_id)},`, "")}`;
    const rOrder = await verifyArtifact({ rawJson: reordered });
    expect(rOrder.ok).toBe(false);
    if (!rOrder.ok) expect(rOrder.error.code).toBe("DigestMismatch");

    // 8c. Altered single byte in blob store -> DigestMismatch
    const entry = repo.inception.initial_tree!["canon/spec.md"]!;
    const origBytes = await repo.blobStore.get(entry.sha256);
    if (!origBytes) throw new Error("missing blob");
    const tamperedBytes = new Uint8Array(origBytes);
    tamperedBytes[0] = tamperedBytes[0]! ^ 0x01;
    const tamperedStore = createMemoryBlobStore({ [entry.sha256]: tamperedBytes });

    const rBlobTamper = await verifyArtifact(
      { artifact: repo.inception },
      { ports: { blobs: tamperedStore }, verifyBlobs: true },
    );
    expect(rBlobTamper.ok).toBe(false);
    if (!rBlobTamper.ok) expect(rBlobTamper.error.code).toBe("DigestMismatch");
  });

  it("CAS HeadMismatch when competing attempt-2 is promoted after attempt-1 advances main", async () => {
    const repo = await bootstrapWebAuthnRepo();
    const tree1 = await makeTreeWithBlobs({ "canon/spec.md": "# Attempt 1\n" });
    const tree2 = await makeTreeWithBlobs({ "canon/spec.md": "# Attempt 2\n" });

    const s1Unsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "attempt-1",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1000,
      tree: tree1.tree,
      tree_digest: tree1.treeDigest,
      summary: "Attempt 1",
    };
    const s2Unsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "attempt-2",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1100,
      tree: tree2.tree,
      tree_digest: tree2.treeDigest,
      summary: "Attempt 2",
    };

    const s1: StageArtifact = {
      ...s1Unsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", s1Unsigned)],
    };
    const s2: StageArtifact = {
      ...s2Unsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", s2Unsigned)],
    };

    const d1 = await digestManifest(s1Unsigned as unknown as Record<string, unknown>);
    const d2 = await digestManifest(s2Unsigned as unknown as Record<string, unknown>);
    if (!d1.ok || !d2.ok) throw new Error("digest failed");

    const p1Unsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: T0 + 2000,
      stage_digest: d1.value,
      tree_digest: tree1.treeDigest,
    };
    const p1: PromoteArtifact = {
      ...p1Unsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, p1Unsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };

    const p2Unsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest], // stale head!
      signed_at: T0 + 2100,
      stage_digest: d2.value,
      tree_digest: tree2.treeDigest,
    };
    const p2: PromoteArtifact = {
      ...p2Unsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, p2Unsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };

    const afterP1 = await verifyRepository({
      expectedBedstoneId: repo.bedstoneId,
      artifacts: [repo.inception, s1, s2, p1],
    });
    expect(afterP1.ok).toBe(true);
    if (!afterP1.ok) return;
    expect(afterP1.value.stages[d1.value]?.status).toBe("promoted");
    expect(afterP1.value.stages[d2.value]?.status).toBe("superseded");

    // Promoting attempt-2 against stale head fails CAS with HeadMismatch
    const rP2 = await verifyArtifact({ artifact: p2, state: afterP1.value });
    expect(rP2.ok).toBe(false);
    if (!rP2.ok) {
      expect(rP2.error.code).toBe("HeadMismatch");
      expect(rP2.error.ref).toBe("main");
    }
  });

  it("verifies a complete repository exercising all 9 artifact kinds", async () => {
    const repo = await bootstrapWebAuthnRepo({
      agentExtraRoles: ["contributor"],
    });
    const artifacts: SignedArtifact[] = [repo.inception];
    let state: VerifiedRepoState = repo.state;

    // 2. policy (add observer & approver roles to founder-1)
    const policyUnsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      signed_at: T0 + 1000,
      policy: {
        ...state.activePolicy,
        signers: {
          ...state.activePolicy.signers,
          "founder-1": {
            ...state.activePolicy.signers["founder-1"]!,
            roles: ["promoter", "steward", "contributor", "observer", "approver"],
          },
        },
      },
      reason: "enable observer/approver",
    };
    const policyArt: PolicyArtifact = {
      ...policyUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, policyUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    const rPol = await verifyArtifact({ artifact: policyArt, state });
    expect(rPol.ok).toBe(true);
    if (!rPol.ok) return;
    state = rPol.value.state;
    artifacts.push(policyArt);

    // 3. direct commit by promoter
    const tCommit = await makeTreeWithBlobs({
      "canon/spec.md": "# v1\n",
      "canon/rules.md": "# rules\n",
    });
    const commitUnsigned = {
      format: 1 as const,
      kind: "commit" as const,
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      signed_at: T0 + 2000,
      tree: tCommit.tree,
      tree_digest: tCommit.treeDigest,
      message: "add rules",
    };
    const commitArt: CommitArtifact = {
      ...commitUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, commitUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    const rCom = await verifyArtifact({ artifact: commitArt, state });
    expect(rCom.ok).toBe(true);
    if (!rCom.ok) return;
    state = rCom.value.state;
    artifacts.push(commitArt);

    // 4. stage by agent
    const tStage = await makeTreeWithBlobs({
      "canon/spec.md": "# v2\n",
      "canon/rules.md": "# rules\n",
    });
    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "seedspec-v2",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: T0 + 3000,
      tree: tStage.tree,
      tree_digest: tStage.treeDigest,
      summary: "SeedSpec v2 update",
      ttl_ms: 3_600_000,
    };
    const stageArt: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", stageUnsigned)],
    };
    const rStage = await verifyArtifact({ artifact: stageArt, state });
    expect(rStage.ok).toBe(true);
    if (!rStage.ok) return;
    state = rStage.value.state;
    artifacts.push(stageArt);

    // 5. promote by promoter
    const promoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      signed_at: T0 + 4000,
      stage_digest: rStage.value.entry.digest,
      tree_digest: tStage.treeDigest,
      message: "Promote SeedSpec v2",
    };
    const promoteArt: PromoteArtifact = {
      ...promoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, promoteUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    const rPromo = await verifyArtifact({ artifact: promoteArt, state });
    expect(rPromo.ok).toBe(true);
    if (!rPromo.ok) return;
    state = rPromo.value.state;
    artifacts.push(promoteArt);

    // 6. ticket_delta
    const ticketUnsigned = {
      format: 1 as const,
      kind: "ticket_delta" as const,
      bedstone_id: repo.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 5000,
      ticket_id: "REV-1",
      title: "Review SeedSpec v2",
      status: "open" as const,
      linked_digests: [rPromo.value.entry.digest],
      comment: "Opened review ticket",
    };
    const ticketArt: SignedArtifact = {
      ...ticketUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", ticketUnsigned)],
    };
    const rTicket = await verifyArtifact({ artifact: ticketArt, state });
    expect(rTicket.ok).toBe(true);
    if (!rTicket.ok) return;
    state = rTicket.value.state;
    artifacts.push(ticketArt);

    // 7. note
    const noteUnsigned = {
      format: 1 as const,
      kind: "note" as const,
      bedstone_id: repo.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 6000,
      title: "Migration note",
      body: "Zero downtime migration verified.",
      target_digests: [rPromo.value.entry.digest],
      tags: ["release", "v2"],
    };
    const noteArt: SignedArtifact = {
      ...noteUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", noteUnsigned)],
    };
    const rNote = await verifyArtifact({ artifact: noteArt, state });
    expect(rNote.ok).toBe(true);
    if (!rNote.ok) return;
    state = rNote.value.state;
    artifacts.push(noteArt);

    // 8. alert
    const alertUnsigned = {
      format: 1 as const,
      kind: "alert" as const,
      bedstone_id: repo.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 7000,
      severity: "medium" as const,
      code: "SCHEMA_CHANGE",
      message: "Schema version bumped",
      target_digests: [rPromo.value.entry.digest],
      evidence_ref: "ci://run/42",
    };
    const alertArt: SignedArtifact = {
      ...alertUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, alertUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    const rAlert = await verifyArtifact({ artifact: alertArt, state });
    expect(rAlert.ok).toBe(true);
    if (!rAlert.ok) return;
    state = rAlert.value.state;
    artifacts.push(alertArt);

    // 9. approval over an external Cut digest
    const externalCutDigest = "f".repeat(64);
    const approvalUnsigned = {
      format: 1 as const,
      kind: "approval" as const,
      bedstone_id: repo.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 8000,
      target_digest: externalCutDigest,
      decision: "approved" as const,
      scope: "cut",
      comment: "Approved release cut",
    };
    const approvalArt: ApprovalArtifact = {
      ...approvalUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, approvalUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    const rApp = await verifyArtifact({ artifact: approvalArt, state });
    expect(rApp.ok).toBe(true);
    if (!rApp.ok) return;
    artifacts.push(approvalArt);

    // Full verifyRepository replay from inception
    const full = await verifyRepository({
      expectedBedstoneId: formatBedstoneId(repo.inceptionDigest),
      artifacts,
    });
    expect(full.ok).toBe(true);
    if (!full.ok) return;
    expect(full.value.artifacts).toHaveLength(9);
    expect(full.value.tickets["REV-1"]?.status).toBe("open");
    expect(full.value.notes).toHaveLength(1);
    expect(Object.keys(full.value.alerts)).toHaveLength(1);
    expect(full.value.approvals[0]?.targetDigest).toBe(externalCutDigest);
  });

  it("9. V5 WebAuthn origin allowlist & strict DER: wrong origin -> BindingMismatch, malformed DER -> InvalidManifest, UV=0 -> UserVerificationRequired", async () => {
    const repo = await bootstrapWebAuthnRepo({
      allowedOrigins: ["https://bedstone.dev", "https://app.bedstone.dev"],
    });
    const proposed = await makeTreeWithBlobs({ "canon/spec.md": "# v5 check\n" });

    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "s-v5",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1000,
      tree: proposed.tree,
      tree_digest: proposed.treeDigest,
      summary: "V5 test",
    };
    const stage: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", stageUnsigned)],
    };
    const sRes = await verifyArtifact({ artifact: stage, state: repo.state });
    expect(sRes.ok).toBe(true);
    if (!sRes.ok) return;

    const promoUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      policy_ref: repo.inceptionDigest,
      signed_at: T0 + 2000,
      stage_digest: sRes.value.entry.digest,
      tree_digest: proposed.treeDigest,
    };

    // 9a. Wrong origin (not in allowed_origins) -> BindingMismatch
    const wrongOriginSig = await signArtifactWebAuthn(
      repo.founder1.privateKey,
      promoUnsigned,
      { rpId: RP_ID, origin: "https://evil.example", signerId: "founder-1" },
    );
    const rWrongOrigin = await verifyArtifact({
      artifact: { ...promoUnsigned, signatures: [wrongOriginSig] },
      state: sRes.value.state,
    });
    expect(rWrongOrigin.ok).toBe(false);
    if (!rWrongOrigin.ok) {
      expect(rWrongOrigin.error.code).toBe("BindingMismatch");
      expect(rWrongOrigin.error.field).toBe("clientDataJSON.origin");
    }

    // 9b. Unlisted subdomain (consistent with rp_id, but not in allowed_origins) -> BindingMismatch
    const unlistedOriginSig = await signArtifactWebAuthn(
      repo.founder1.privateKey,
      promoUnsigned,
      { rpId: RP_ID, origin: "https://other.bedstone.dev", signerId: "founder-1" },
    );
    const rUnlisted = await verifyArtifact({
      artifact: { ...promoUnsigned, signatures: [unlistedOriginSig] },
      state: sRes.value.state,
    });
    expect(rUnlisted.ok).toBe(false);
    if (!rUnlisted.ok) expect(rUnlisted.error.code).toBe("BindingMismatch");

    // 9c. Malformed DER signature (trailing garbage byte) -> InvalidManifest
    const validSig = await signArtifactWebAuthn(
      repo.founder1.privateKey,
      promoUnsigned,
      { rpId: RP_ID, origin: "https://app.bedstone.dev", signerId: "founder-1" },
    );
    const derBytes = base64UrlToBytes(validSig.signature);
    if (!derBytes.ok) throw new Error("unexpected");
    const trailingDer = new Uint8Array(derBytes.value.length + 1);
    trailingDer.set(derBytes.value);
    trailingDer[trailingDer.length - 1] = 0x42;

    const rMalformedDer = await verifyArtifact({
      artifact: {
        ...promoUnsigned,
        signatures: [{ ...validSig, signature: bytesToBase64Url(trailingDer) }],
      },
      state: sRes.value.state,
    });
    expect(rMalformedDer.ok).toBe(false);
    if (!rMalformedDer.ok) expect(rMalformedDer.error.code).toBe("InvalidManifest");

    // 9d. Raw P1363 non-DER signature -> InvalidManifest
    const p1363Sig = await signArtifactWebAuthn(
      repo.founder1.privateKey,
      promoUnsigned,
      {
        rpId: RP_ID,
        origin: "https://app.bedstone.dev",
        signerId: "founder-1",
        signatureFormat: "p1363",
      },
    );
    const rNonDer = await verifyArtifact({
      artifact: { ...promoUnsigned, signatures: [p1363Sig] },
      state: sRes.value.state,
    });
    expect(rNonDer.ok).toBe(false);
    if (!rNonDer.ok) expect(rNonDer.error.code).toBe("InvalidManifest");

    // 9e. Allowed secondary origin with valid DER + UV=1 passes!
    const rAllowed = await verifyArtifact({
      artifact: { ...promoUnsigned, signatures: [validSig] },
      state: sRes.value.state,
    });
    expect(rAllowed.ok).toBe(true);
  });

  it("10. V4 Offline vs Live Key Windows & Causal Monotonicity: short-lived key verifies offline 10 days after expiry while new/backdated artifacts fail", async () => {
    const ONE_HOUR = 3_600_000;
    const TEN_DAYS = 10 * 86_400_000;
    const notBefore = T0;
    const notAfter = T0 + ONE_HOUR;
    const repo = await bootstrapWebAuthnRepo({
      agentNotBefore: notBefore,
      agentNotAfter: notAfter,
    });

    const t1 = await makeTreeWithBlobs({ "canon/spec.md": "# short-lived agent commit\n" });
    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "short-lived-stage",
      base_commit: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 300_000, // +5m inside 1h window
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "Signed by 1-hour agent key",
    };
    const stage: StageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", stageUnsigned)],
    };
    const stageRes = await verifyArtifact({ artifact: stage, state: repo.state });
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;

    // Causal monotonicity: promote.signed_at < stage.signed_at -> BindingMismatch
    const backdatedPromoUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      policy_ref: repo.inceptionDigest,
      signed_at: T0 + 200_000, // < stage.signed_at (T0 + 300_000)!
      stage_digest: stageRes.value.entry.digest,
      tree_digest: t1.treeDigest,
    };
    const backdatedPromo: PromoteArtifact = {
      ...backdatedPromoUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repo.founder1.privateKey,
          backdatedPromoUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };
    const rBackPromo = await verifyArtifact({
      artifact: backdatedPromo,
      state: stageRes.value.state,
    });
    expect(rBackPromo.ok).toBe(false);
    if (!rBackPromo.ok) {
      expect(rBackPromo.error.code).toBe("BindingMismatch");
      expect(rBackPromo.error.field).toBe("signed_at");
    }

    // Valid promote at T0 + 600_000 (>= stage.signed_at)
    const validPromoUnsigned: PromoteManifestUnsigned = {
      ...backdatedPromoUnsigned,
      signed_at: T0 + 600_000,
    };
    const validPromo: PromoteArtifact = {
      ...validPromoUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repo.founder1.privateKey,
          validPromoUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };

    // Offline verifyRepository at now = notAfter + 10 days MUST STILL PASS!
    const farFutureClock = createFixedClock(notAfter + TEN_DAYS);
    const offlineVerify = await verifyRepository(
      {
        expectedBedstoneId: repo.bedstoneId,
        artifacts: [repo.inception, stage, validPromo],
      },
      {
        mode: "offline",
        ports: { clock: farFutureClock },
      },
    );
    expect(offlineVerify.ok).toBe(true);
    if (!offlineVerify.ok) return;
    const mainHead = offlineVerify.value.refs["main"]!;

    // Causal monotonicity on committed chain: commit.signed_at < parent.signed_at -> BindingMismatch
    const backdatedCommitUnsigned = {
      format: 1 as const,
      kind: "commit" as const,
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [mainHead],
      signed_at: T0 + 599_999, // < promote.signed_at (T0 + 600_000)
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      message: "time-travel commit",
    };
    const backdatedCommit: CommitArtifact = {
      ...backdatedCommitUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repo.founder1.privateKey,
          backdatedCommitUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };
    const rBackCommit = await verifyArtifact({
      artifact: backdatedCommit,
      state: offlineVerify.value,
    });
    expect(rBackCommit.ok).toBe(false);
    if (!rBackCommit.ok) {
      expect(rBackCommit.error.code).toBe("BindingMismatch");
      expect(rBackCommit.error.field).toBe("signed_at");
    }

    // New artifact signed AFTER notAfter fails with KeyExpired (even offline!)
    const expiredStageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      stage_id: "after-expiry",
      base_commit: mainHead,
      parents: [mainHead],
      signed_at: notAfter + 1000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "Signed after expiry",
    };
    const expiredStage: StageArtifact = {
      ...expiredStageUnsigned,
      signatures: [
        await mustSignEd25519(repo.agent, "agent-1", expiredStageUnsigned),
      ],
    };
    const rExpiredOffline = await verifyArtifact({
      artifact: expiredStage,
      state: offlineVerify.value,
    });
    expect(rExpiredOffline.ok).toBe(false);
    if (!rExpiredOffline.ok) expect(rExpiredOffline.error.code).toBe("KeyExpired");

    // Backdated artifact (claiming signed_at inside old window) rejected IMMEDIATELY in live mode!
    const backdatedStageUnsigned: StageManifestUnsigned = {
      ...expiredStageUnsigned,
      stage_id: "backdated-attempt",
      signed_at: T0 + 700_000, // inside [notBefore, notAfter] and >= mainHead.signed_at
    };
    const backdatedStage: StageArtifact = {
      ...backdatedStageUnsigned,
      signatures: [
        await mustSignEd25519(repo.agent, "agent-1", backdatedStageUnsigned),
      ],
    };
    const rLiveBackdated = await verifyArtifact(
      { artifact: backdatedStage, state: offlineVerify.value },
      { mode: "live", ports: { clock: farFutureClock } },
    );
    expect(rLiveBackdated.ok).toBe(false);
    if (!rLiveBackdated.ok) expect(rLiveBackdated.error.code).toBe("KeyExpired");
  });

  it("11. V0/V3 inception digest circularity: rejects inception with bedstone_id or parents (InvalidManifest) and non-inception bedstone_id mismatch (BindingMismatch)", async () => {
    const repo = await bootstrapWebAuthnRepo();

    const incWithId = {
      ...repo.inception,
      bedstone_id: repo.bedstoneId,
    };
    const rId = await verifyArtifact({ artifact: incWithId });
    expect(rId.ok).toBe(false);
    if (!rId.ok) expect(rId.error.code).toBe("InvalidManifest");

    const incWithParents = {
      ...repo.inception,
      parents: [],
    };
    const rParents = await verifyArtifact({ artifact: incWithParents });
    expect(rParents.ok).toBe(false);
    if (!rParents.ok) expect(rParents.error.code).toBe("InvalidManifest");

    const wrongIdNoteUnsigned = {
      format: 1 as const,
      kind: "note" as const,
      bedstone_id: `bedstone:${"b".repeat(64)}`,
      policy_ref: repo.inceptionDigest,
      parents: [repo.inceptionDigest],
      signed_at: T0 + 1000,
      body: "wrong repo",
    };
    const wrongIdNote = {
      ...wrongIdNoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          repo.founder1.privateKey,
          wrongIdNoteUnsigned,
          { rpId: RP_ID, signerId: "founder-1" },
        ),
      ],
    };
    const rWrongId = await verifyArtifact({
      artifact: wrongIdNote,
      state: repo.state,
    });
    expect(rWrongId.ok).toBe(false);
    if (!rWrongId.ok) {
      expect(rWrongId.error.code).toBe("BindingMismatch");
      expect(rWrongId.error.field).toBe("bedstone_id");
    }
  });

  it("12. V1/V3 mandatory policy_ref anchor: unknown/non-policy/mismatched/stale policy_ref -> BindingMismatch; offline replay verifies pinned policy_ref", async () => {
    const repo = await bootstrapWebAuthnRepo({
      agentExtraRoles: ["contributor"],
    });
    const t1 = await makeTreeWithBlobs({ "canon/spec.md": "# policy_ref test\n" });

    // Create a non-policy commit on main
    const commitUnsigned = {
      format: 1 as const,
      kind: "commit" as const,
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      policy_ref: repo.inceptionDigest,
      signed_at: T0 + 1000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      message: "regular commit",
    };
    const commitArt: CommitArtifact = {
      ...commitUnsigned,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, commitUnsigned, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    const cRes = await verifyArtifact({ artifact: commitArt, state: repo.state });
    expect(cRes.ok).toBe(true);
    if (!cRes.ok) return;
    const commitDigest = cRes.value.entry.digest;

    // 12a. Unknown policy_ref digest -> BindingMismatch
    const unknownPrNoteU = {
      format: 1 as const,
      kind: "note" as const,
      bedstone_id: repo.bedstoneId,
      policy_ref: "9".repeat(64),
      parents: [commitDigest],
      signed_at: T0 + 2000,
      body: "unknown policy_ref",
    };
    const rUnknown = await verifyArtifact({
      artifact: {
        ...unknownPrNoteU,
        signatures: [await mustSignEd25519(repo.agent, "agent-1", unknownPrNoteU)],
      },
      state: cRes.value.state,
    });
    expect(rUnknown.ok).toBe(false);
    if (!rUnknown.ok) {
      expect(rUnknown.error.code).toBe("BindingMismatch");
      expect(rUnknown.error.field).toBe("policy_ref");
    }

    // 12b. policy_ref pointing to a non-policy artifact (commit) -> BindingMismatch
    const nonPolicyPrNoteU = {
      ...unknownPrNoteU,
      policy_ref: commitDigest,
    };
    const rNonPolicy = await verifyArtifact({
      artifact: {
        ...nonPolicyPrNoteU,
        signatures: [await mustSignEd25519(repo.agent, "agent-1", nonPolicyPrNoteU)],
      },
      state: cRes.value.state,
    });
    expect(rNonPolicy.ok).toBe(false);
    if (!rNonPolicy.ok) {
      expect(rNonPolicy.error.code).toBe("BindingMismatch");
      expect(rNonPolicy.error.field).toBe("policy_ref");
    }

    // 12c. Update policy on separate "policy" ref revoking agent-1
    const revokePolicyU: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "policy",
      parents: [repo.inceptionDigest],
      policy_ref: repo.inceptionDigest,
      signed_at: T0 + 3000,
      policy: {
        ...repo.initialPolicy,
        signers: {
          ...repo.initialPolicy.signers,
          "agent-1": {
            ...repo.initialPolicy.signers["agent-1"]!,
            revoked: true,
            revokedAt: T0 + 3000,
          },
        },
      },
      reason: "Revoke agent-1 on policy ref",
    };
    const revokePolicy: PolicyArtifact = {
      ...revokePolicyU,
      signatures: [
        await signArtifactWebAuthn(repo.founder1.privateKey, revokePolicyU, {
          rpId: RP_ID,
          signerId: "founder-1",
        }),
      ],
    };
    const pRes = await verifyArtifact({
      artifact: revokePolicy,
      state: cRes.value.state,
    });
    expect(pRes.ok).toBe(true);
    if (!pRes.ok) return;
    const newPolicyDigest = pRes.value.entry.digest;
    expect(pRes.value.state.activePolicyDigest).toBe(newPolicyDigest);

    // 12d. Live ingestion (mode: "live" / requireActivePolicyHead) rejects stale policy_ref -> BindingMismatch
    const stalePrStageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest, // stale! activePolicyDigest is newPolicyDigest
      stage_id: "stale-policy-ref",
      base_commit: commitDigest,
      parents: [commitDigest],
      signed_at: T0 + 4000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "Attempt with stale policy_ref",
    };
    const stalePrStage: StageArtifact = {
      ...stalePrStageU,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", stalePrStageU)],
    };
    const rLiveStale = await verifyArtifact(
      { artifact: stalePrStage, state: pRes.value.state },
      { mode: "live", ports: { clock: createFixedClock(T0 + 4000) } },
    );
    expect(rLiveStale.ok).toBe(false);
    if (!rLiveStale.ok) {
      expect(rLiveStale.error.code).toBe("BindingMismatch");
      expect(rLiveStale.error.field).toBe("policy_ref");
    }

    // 12e. Protected-ref branch artifact with stale policy_ref (not matching active policy head) -> BindingMismatch
    const badBranchPrCommitU = {
      format: 1 as const,
      kind: "commit" as const,
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [commitDigest], // main is protected, so governing policy is activePolicyDigest (newPolicyDigest), NOT inceptionDigest
      policy_ref: repo.inceptionDigest,
      signed_at: T0 + 4500,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      message: "mismatched branch policy_ref",
    };
    const rBadBranchPr = await verifyArtifact({
      artifact: {
        ...badBranchPrCommitU,
        signatures: [
          await signArtifactWebAuthn(
            repo.founder1.privateKey,
            badBranchPrCommitU,
            { rpId: RP_ID, signerId: "founder-1" },
          ),
        ],
      },
      state: pRes.value.state,
    });
    expect(rBadBranchPr.ok).toBe(false);
    if (!rBadBranchPr.ok) {
      expect(rBadBranchPr.error.code).toBe("BindingMismatch");
      expect(rBadBranchPr.error.field).toBe("policy_ref");
    }

    // 12f. Offline verification of historical note pinned to inceptionDigest before revocation passes cleanly!
    const historicalNoteU = {
      format: 1 as const,
      kind: "note" as const,
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.inceptionDigest,
      parents: [commitDigest],
      signed_at: T0 + 2500,
      body: "Historical note before revocation",
    };
    const historicalNote: SignedArtifact = {
      ...historicalNoteU,
      signatures: [await mustSignEd25519(repo.agent, "agent-1", historicalNoteU)],
    };
    const offlineReplay = await verifyRepository({
      expectedBedstoneId: repo.bedstoneId,
      artifacts: [repo.inception, commitArt, historicalNote, revokePolicy],
    });
    expect(offlineReplay.ok).toBe(true);
  });
});
