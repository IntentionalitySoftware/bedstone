import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  utf8Encode,
  type ApprovalManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
} from "@bedstone/core";
import { BedstoneDO } from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

/** Ahead of the real clock, so expiry alarms, which run on real time, never fire mid-test. */
const FUTURE_T0 = Date.now() + 86_400_000;

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

async function setupGovernanceRepo(repoName: string, t0: number) {
  const founder = await generateEd25519KeyPair();
  const steward = await generateEd25519KeyPair();
  const finance = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();
  const compromised = await generateEd25519KeyPair();

  const init = await makeTreeWithBlobs({
    "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 200 }),
  });

  const policy: Policy = {
    signers: {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: founder.publicKeyBase64Url,
        roles: ["promoter", "contributor", "observer"],
      },
      steward: {
        id: "steward",
        algorithm: "ed25519",
        public_key: steward.publicKeyBase64Url,
        roles: ["steward", "contributor"],
      },
      finance: {
        id: "finance",
        algorithm: "ed25519",
        public_key: finance.publicKeyBase64Url,
        roles: ["approver"],
        approvalScopes: ["finance"],
      },
      agent: {
        id: "agent",
        algorithm: "ed25519",
        public_key: agent.publicKeyBase64Url,
        roles: ["stage", "contributor"],
      },
      compromised: {
        id: "compromised",
        algorithm: "ed25519",
        public_key: compromised.publicKeyBase64Url,
        roles: ["stage"],
      },
    },
    promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
    policyQuorum: { k: 1, roles: ["promoter"] },
    emergencyRevocation: { k: 1, roles: ["steward"] },
    approvalGates: [
      { scope: "finance", k: 1, refs: ["main"], distinctFromAuthor: true },
    ],
  };

  const incU: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: t0,
    rp_id: RP_ID,
    allowed_origins: [ORIGIN],
    policy,
    initial_tree: init.tree,
    tree_digest: init.treeDigest,
  };
  const inc = {
    ...incU,
    signatures: [await mustSignEd25519(founder, "founder", incU)],
  };
  const incDigest = (
    (await digestManifest(inc as unknown as Record<string, unknown>)) as {
      ok: true;
      value: string;
    }
  ).value;
  const bedstoneId = formatBedstoneId(incDigest);
  const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoName));
  const token = await mintTestToken(bedstoneId, [
    "read",
    "stage",
    "append",
    "promote",
  ]);

  expect(
    (await stub.inception({ artifact: inc, blobs: init.blobs, token, nowMs: t0 }))
      .ok,
  ).toBe(true);

  return {
    stub,
    bedstoneId,
    incDigest,
    token,
    policy,
    founder,
    steward,
    finance,
    agent,
    compromised,
  };
}

describe("Wave 3 (@bedstone/cloudflare workerd): 4-Band Hysteresis, DO Restarts, SQLITE_FULL Recovery & Outbox Retention", () => {
  it("transitions across normal -> elevated -> constrained -> critical with hysteresis and persists/recomputes cleanly across DO restarts in EVERY band", async () => {
    const t0 = Date.now() - 60_000;
    const repo = await setupGovernanceRepo(
      `w3-bands-${crypto.randomUUID()}`,
      t0,
    );

    // Seed one open stage + one already-expired stage + one delivered old outbox event
    // so we can test elevated auto-cleanup, constrained/critical approval+promote, and real databaseSize!
    const validStageFiles = await makeTreeWithBlobs({
      "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 500 }),
    });
    const validStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "open-for-approval",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1_000,
      tree: validStageFiles.tree,
      tree_digest: validStageFiles.treeDigest,
      summary: "Raise refund limit to 500",
      target_ref: "main",
    };
    const validStageRes = await repo.stub.submitArtifact({
      artifact: {
        ...validStageU,
        signatures: [await mustSignEd25519(repo.agent, "agent", validStageU)],
      },
      blobs: validStageFiles.blobs,
      token: repo.token,
      nowMs: t0 + 1_000,
    });
    expect(validStageRes.ok).toBe(true);
    if (!validStageRes.ok) return;
    const openStageDigest = validStageRes.value.digest;
    expect(validStageRes.value.capacityWarning).toBeUndefined(); // normal band

    const expStageFiles = await makeTreeWithBlobs({
      "tmp/exp.txt": "x".repeat(24_000),
    });
    const expStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "exp-for-elevated-cleanup",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1_100,
      ttl_ms: 500,
      tree: expStageFiles.tree,
      tree_digest: expStageFiles.treeDigest,
      summary: "Short-lived stage for elevated auto-cleanup",
      target_ref: "main",
    };
    expect(
      (
        await repo.stub.submitArtifact({
          artifact: {
            ...expStageU,
            signatures: [await mustSignEd25519(repo.agent, "agent", expStageU)],
          },
          blobs: expStageFiles.blobs,
          token: repo.token,
          nowMs: t0 + 1_100,
        })
      ).ok,
    ).toBe(true);

    // Drain outbox at t0 + 1_200 so those 3 rows become delivered
    expect(
      (
        await repo.stub.drainOutbox({
          token: repo.token,
          acknowledgeWithoutSink: true,
          nowMs: t0 + 1_200,
        })
      ).ok,
    ).toBe(true);

    const status0 = await repo.stub.getResourceStatus({
      token: repo.token,
      nowMs: t0 + 2_000,
    });
    expect(status0.ok).toBe(true);
    if (!status0.ok) return;
    const dbSize = status0.value.databaseSizeBytes;
    expect(dbSize).toBeGreaterThan(0);
    expect(status0.value.capacityBand).toBe("normal");

    // Helper: simulate a REAL DO restart by constructing a brand-new BedstoneDO(state, env)
    // against the exact persisted SQLite storage with zero in-memory state!
    const restartAndInspect = async (
      budgetBytes: number,
      reserveBytes?: number,
    ) => {
      return runInDurableObject(repo.stub, async (_inst, state) => {
        const freshEnv = {
          ...env,
          BEDSTONE_RESOURCE_LIMITS: {
            operatingStorageBudgetBytes: budgetBytes,
            ...(reserveBytes !== undefined
              ? { recoveryReserveBytes: reserveBytes }
              : {}),
            deliveredOutboxRetentionMs: 500,
          },
        };
        const restarted = new BedstoneDO(state, freshEnv);
        const st = await restarted.getResourceStatus({
          token: repo.token,
          nowMs: t0 + 5_000,
        });
        if (!st.ok) throw new Error(st.error.message);
        return st.value;
      });
    };

    // --- BAND 1: NORMAL restart check (< 70%) ---
    const normalRestart = await restartAndInspect(Math.round(dbSize / 0.5));
    expect(normalRestart.capacityBand).toBe("normal");
    expect(normalRestart.inFlightOperations).toBe(0);
    expect(normalRestart.inFlightBytes).toBe(0);

    // --- BAND 2: ELEVATED (75% utilization: >= 70% and < 85%) ---
    const elevatedBudget = Math.round(dbSize / 0.75);
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        operatingStorageBudgetBytes: elevatedBudget,
        deliveredOutboxRetentionMs: 500,
      });
    });
    const elevatedStatus = await repo.stub.getResourceStatus({
      token: repo.token,
      nowMs: t0 + 5_000,
    });
    expect(elevatedStatus.ok).toBe(true);
    if (!elevatedStatus.ok) return;
    expect(elevatedStatus.value.capacityBand).toBe("elevated");

    // Submit a note via HTTP in elevated band -> admitted, emits warning headers & metadata,
    // AND triggers bounded background cleanup of the expired stage + old delivered outbox rows!
    const noteElevatedU: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: Date.now() - 1_000,
      title: "Elevated write",
      body: "Admitted with warning and triggers bounded cleanup",
    };
    const httpElevated = await repo.stub.fetch("https://bedstone.do/artifacts", {
      method: "POST",
      headers: {
        authorization: `Bearer ${repo.token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        artifact: {
          ...noteElevatedU,
          signatures: [
            await mustSignEd25519(repo.founder, "founder", noteElevatedU),
          ],
        },
      }),
    });
    expect(httpElevated.status).toBe(201);
    expect(httpElevated.headers.get("x-bedstone-capacity-band")).toBe("elevated");
    expect(httpElevated.headers.get("x-bedstone-capacity-warning")).toContain(
      "elevated",
    );
    const httpElevatedJson = (await httpElevated.json()) as {
      ok: boolean;
      value: { capacityWarning?: { band: string } };
    };
    expect(httpElevatedJson.ok).toBe(true);
    expect(httpElevatedJson.value.capacityWarning?.band).toBe("elevated");

    // Confirm bounded background cleanup cleaned up the expired stage & pruned old delivered outbox rows!
    const afterElevatedCleanup = await repo.stub.getResourceStatus({
      token: repo.token,
      nowMs: Date.now(),
    });
    expect(afterElevatedCleanup.ok).toBe(true);
    if (!afterElevatedCleanup.ok) return;
    expect(afterElevatedCleanup.value.openStagesCount).toBe(1); // exp-for-elevated-cleanup was cleaned!
    expect(afterElevatedCleanup.value.tombstoneCount).toBe(1);
    expect(afterElevatedCleanup.value.deliveredOutboxCount).toBe(0); // old delivered outbox pruned!
    expect(afterElevatedCleanup.value.pendingOutboxCount).toBe(1); // new note's pending outbox preserved!

    const dbSizeAfterElev = afterElevatedCleanup.value.databaseSizeBytes;
    // Hysteresis + DO restart in ELEVATED: set budget so utilization = 67% (>= 65% exit threshold -> MUST stay elevated!)
    const elevHoldRestart = await restartAndInspect(
      Math.round(dbSizeAfterElev / 0.67),
    );
    expect(elevHoldRestart.capacityBand).toBe("elevated");
    // Drop below 65% (60%) -> resumes normal across restart!
    const elevExitRestart = await restartAndInspect(
      Math.round(dbSizeAfterElev / 0.6),
    );
    expect(elevExitRestart.capacityBand).toBe("normal");

    // --- BAND 3: CONSTRAINED (88% utilization: >= 85% and < 95%) ---
    const constrainedBudget = Math.round(dbSizeAfterElev / 0.88);
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        operatingStorageBudgetBytes: constrainedBudget,
        recoveryReserveBytes: Math.floor(constrainedBudget * 0.05),
      });
    });

    // Speculative stage refused with 507 CapacityExceeded (retryable: true) over BOTH HTTP and RPC!
    const blockedStageFiles = await makeTreeWithBlobs({ "blocked.txt": "nope" });
    const blockedStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "blocked-in-constrained",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: Date.now() - 500,
      tree: blockedStageFiles.tree,
      tree_digest: blockedStageFiles.treeDigest,
      summary: "Should be refused in constrained band",
      target_ref: "main",
    };
    const blockedStageArt = {
      ...blockedStageU,
      signatures: [await mustSignEd25519(repo.agent, "agent", blockedStageU)],
    };
    const rpcBlockedStage = await repo.stub.submitArtifact({
      artifact: blockedStageArt,
      blobs: blockedStageFiles.blobs,
      token: repo.token,
      nowMs: Date.now(),
    });
    expect(rpcBlockedStage.ok).toBe(false);
    if (!rpcBlockedStage.ok) {
      expect(rpcBlockedStage.error.code).toBe("CapacityExceeded");
      if (rpcBlockedStage.error.code === "CapacityExceeded") {
        expect(rpcBlockedStage.error.capacityBand).toBe("constrained");
        expect(rpcBlockedStage.error.retryable).toBe(true);
        expect(rpcBlockedStage.error.retryAfterMs).toBeGreaterThan(0);
      }
    }

    const httpBlockedBlob = await repo.stub.fetch("https://bedstone.do/blobs", {
      method: "PUT",
      headers: {
        authorization: `Bearer ${repo.token}`,
        "content-type": "application/octet-stream",
      },
      body: utf8Encode("standalone upload refused in constrained"),
    });
    expect(httpBlockedBlob.status).toBe(507);
    expect(httpBlockedBlob.headers.get("x-bedstone-capacity-band")).toBe(
      "constrained",
    );
    expect(Number(httpBlockedBlob.headers.get("retry-after"))).toBeGreaterThanOrEqual(
      1,
    );
    const httpBlockedBlobBody = (await httpBlockedBlob.json()) as {
      ok: boolean;
      error: { code: string; capacityBand: string; retryable: boolean };
    };
    expect(httpBlockedBlobBody.ok).toBe(false);
    expect(httpBlockedBlobBody.error.code).toBe("CapacityExceeded");
    expect(httpBlockedBlobBody.error.capacityBand).toBe("constrained");
    expect(httpBlockedBlobBody.error.retryable).toBe(true);

    // Approvals STILL ADMITTED in constrained band!
    const approvalU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: Date.now(),
      target_digest: openStageDigest,
      decision: "approved",
      scope: "finance",
    };
    const approvalRes = await repo.stub.submitArtifact({
      artifact: {
        ...approvalU,
        signatures: [await mustSignEd25519(repo.finance, "finance", approvalU)],
      },
      token: repo.token,
      nowMs: Date.now(),
    });
    expect(approvalRes.ok).toBe(true);
    if (!approvalRes.ok) return;
    const approvalDigest = approvalRes.value.digest;

    const dbSizeAfterConstr = (
      (await repo.stub.getResourceStatus({ token: repo.token })) as {
        ok: true;
        value: { databaseSizeBytes: number };
      }
    ).value.databaseSizeBytes;

    // Hysteresis + DO restart in CONSTRAINED: 82% (>= 80% exit) stays constrained; 77% (< 80%) steps to elevated!
    const constrHoldRestart = await restartAndInspect(
      Math.round(dbSizeAfterConstr / 0.82),
      Math.floor(Math.round(dbSizeAfterConstr / 0.82) * 0.05),
    );
    expect(constrHoldRestart.capacityBand).toBe("constrained");
    const constrExitRestart = await restartAndInspect(
      Math.round(dbSizeAfterConstr / 0.77),
      Math.floor(Math.round(dbSizeAfterConstr / 0.77) * 0.05),
    );
    expect(constrExitRestart.capacityBand).toBe("elevated");

    // --- BAND 4: CRITICAL (>= 95%, explicit recoveryReserveBytes) ---
    // Put dbSize at ~96% of budget with a 10% reserve so ~4% (~10-20 KiB) fits critical writes!
    const criticalBudget = Math.round(dbSizeAfterConstr / 0.96);
    const criticalReserve = Math.floor(criticalBudget * 0.08);
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        operatingStorageBudgetBytes: criticalBudget,
        recoveryReserveBytes: criticalReserve,
      });
    });

    const critStatus = await repo.stub.getResourceStatus({ token: repo.token });
    expect(critStatus.ok).toBe(true);
    if (!critStatus.ok) return;
    expect(critStatus.value.capacityBand).toBe("critical");

    // Discretionary note write MUST be paused in critical band (507 CapacityExceeded, retryable: false)
    const noteCritU: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: Date.now(),
      title: "Discretionary note in critical",
      body: "Must be refused",
    };
    const critNoteRes = await repo.stub.submitArtifact({
      artifact: {
        ...noteCritU,
        signatures: [await mustSignEd25519(repo.founder, "founder", noteCritU)],
      },
      token: repo.token,
      nowMs: Date.now(),
    });
    expect(critNoteRes.ok).toBe(false);
    if (!critNoteRes.ok) {
      expect(critNoteRes.error.code).toBe("CapacityExceeded");
      if (critNoteRes.error.code === "CapacityExceeded") {
        expect(critNoteRes.error.capacityBand).toBe("critical");
        expect(critNoteRes.error.retryable).toBe(false);
      }
    }

    // Cheap reads (getRefs, getResourceStatus, getFile), gcStages, and drainOutbox remain admitted in critical!
    expect((await repo.stub.getRefs({ token: repo.token })).ok).toBe(true);
    expect(
      (await repo.stub.getFile({ path: "refunds.json", token: repo.token })).ok,
    ).toBe(true);
    expect((await repo.stub.gcStages({ token: repo.token })).ok).toBe(true);

    // Critical completion (promote) fitting within explicit recoveryReserveBytes IS ADMITTED!
    const promoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.incDigest],
      signed_at: Date.now() + 10,
      stage_digest: openStageDigest,
      tree_digest: validStageFiles.treeDigest,
      approval_digests: [approvalDigest],
    };
    const promoRes = await repo.stub.submitArtifact({
      artifact: {
        ...promoU,
        signatures: [await mustSignEd25519(repo.founder, "founder", promoU)],
      },
      token: repo.token,
      nowMs: Date.now() + 10,
    });
    expect(promoRes.ok).toBe(true);
    if (!promoRes.ok) return;

    // Emergency key revocation policy fitting within recoveryReserveBytes IS ALSO ADMITTED in critical!
    const revokePolicy: Policy = {
      ...repo.policy,
      signers: {
        ...repo.policy.signers,
        compromised: {
          ...repo.policy.signers["compromised"]!,
          revoked: true,
          revokedAt: Date.now() + 20,
        },
      },
    };
    const revU: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [promoRes.value.digest],
      signed_at: Date.now() + 20,
      policy: revokePolicy,
      reason: "Emergency revocation of compromised key",
    };
    // Ensure enough reserve headroom for emergency revocation (~3 KiB)
    const dbBeforeRev = (
      (await repo.stub.getResourceStatus({ token: repo.token })) as {
        ok: true;
        value: { databaseSizeBytes: number };
      }
    ).value.databaseSizeBytes;
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        operatingStorageBudgetBytes: dbBeforeRev + 16_384,
        recoveryReserveBytes: Math.floor((dbBeforeRev + 16_384) * 0.1),
      });
    });
    const revRes = await repo.stub.submitArtifact({
      artifact: {
        ...revU,
        signatures: [await mustSignEd25519(repo.steward, "steward", revU)],
      },
      token: repo.token,
      nowMs: Date.now() + 20,
    });
    expect(revRes.ok).toBe(true);

    // Critical write that EXCEEDS remaining recoveryReserveBytes (budget === dbSize) IS REFUSED cleanly!
    const dbExhausted = (
      (await repo.stub.getResourceStatus({ token: repo.token })) as {
        ok: true;
        value: { databaseSizeBytes: number };
      }
    ).value.databaseSizeBytes;
    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        operatingStorageBudgetBytes: dbExhausted,
        recoveryReserveBytes: Math.floor(dbExhausted * 0.05),
      });
    });
    const overReserveApprovalU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: repo.bedstoneId,
      policy_ref: revRes.ok ? revRes.value.digest : repo.incDigest,
      parents: [revRes.ok ? revRes.value.digest : repo.incDigest],
      signed_at: Date.now() + 30,
      target_digest: openStageDigest,
      decision: "approved",
      scope: "finance",
    };
    const overReserveRes = await repo.stub.submitArtifact({
      artifact: {
        ...overReserveApprovalU,
        signatures: [
          await mustSignEd25519(repo.finance, "finance", overReserveApprovalU),
        ],
      },
      token: repo.token,
      nowMs: Date.now() + 30,
    });
    expect(overReserveRes.ok).toBe(false);
    if (!overReserveRes.ok) {
      expect(overReserveRes.error.code).toBe("CapacityExceeded");
      if (overReserveRes.error.code === "CapacityExceeded") {
        expect(overReserveRes.error.capacityBand).toBe("critical");
        expect(overReserveRes.error.retryable).toBe(false);
      }
    }

    // Hysteresis + DO restart in CRITICAL:
    // At 92% with 5% reserve: 92% >= 90% criticalExit -> MUST stay critical across DO restart!
    const critHoldRestart = await restartAndInspect(
      Math.round(dbExhausted / 0.92),
      Math.floor(Math.round(dbExhausted / 0.92) * 0.05),
    );
    expect(critHoldRestart.capacityBand).toBe("critical");
    // Drop below 90% (87%) -> exits critical into constrained across DO restart!
    const critToConstrRestart = await restartAndInspect(
      Math.round(dbExhausted / 0.87),
      Math.floor(Math.round(dbExhausted / 0.87) * 0.05),
    );
    expect(critToConstrRestart.capacityBand).toBe("constrained");
    // Operator raises budget massively (30%) -> steps all the way back to normal across DO restart!
    const critToNormalRestart = await restartAndInspect(
      Math.round(dbExhausted / 0.3),
    );
    expect(critToNormalRestart.capacityBand).toBe("normal");

    await runInDurableObject(repo.stub, async (_inst, state) => {
      await state.storage.deleteAlarm();
    });
  });

  it("SQLITE_FULL-safe gcStages: frees heavy rows BEFORE tombstone insert, recovers via pure-delete + reverse-topological micro-batches, and fails closed without partial state on persistent SQLITE_FULL", async () => {
    const t0 = FUTURE_T0;
    const repo = await setupGovernanceRepo(
      `w3-sqlite-full-${crypto.randomUUID()}`,
      t0,
    );

    // Stage parent (sParent) and child (sChild -> parents: [sParent]), plus independent stage (sSolo), all expired
    const mkStage = async (
      stageId: string,
      parentDigest: string,
      payload: string,
      at: number,
    ) => {
      const f = await makeTreeWithBlobs({ [`data/${stageId}.txt`]: payload });
      const u: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: repo.bedstoneId,
        policy_ref: repo.incDigest,
        stage_id: stageId,
        base_commit: parentDigest,
        parents: [parentDigest],
        signed_at: at,
        ttl_ms: 1_000,
        tree: f.tree,
        tree_digest: f.treeDigest,
        summary: stageId,
        target_ref: "main",
      };
      const art = {
        ...u,
        signatures: [await mustSignEd25519(repo.agent, "agent", u)],
      };
      const r = await repo.stub.submitArtifact({
        artifact: art,
        blobs: f.blobs,
        token: repo.token,
        nowMs: at,
      });
      if (!r.ok) throw new Error(r.error.message);
      return { digest: r.value.digest, artifact: art, blobs: f.blobs };
    };

    const sParent = await mkStage(
      "s-parent",
      repo.incDigest,
      "P".repeat(20_000),
      t0 + 100,
    );
    const sChild = await mkStage(
      "s-child",
      sParent.digest,
      "C".repeat(20_000),
      t0 + 200,
    );
    const sSolo = await mkStage(
      "s-solo",
      repo.incDigest,
      "S".repeat(20_000),
      t0 + 300,
    );

    // Drain outbox for inception + sParent + sChild + sSolo (4 delivered rows), then add 1 undelivered note
    expect(
      (
        await repo.stub.drainOutbox({
          token: repo.token,
          acknowledgeWithoutSink: true,
          nowMs: t0 + 400,
        })
      ).ok,
    ).toBe(true);

    const pendingNoteU: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 500,
      title: "Undelivered pending note",
      body: "Must remain protected in event_outbox even during SQLITE_FULL recovery!",
    };
    expect(
      (
        await repo.stub.submitArtifact({
          artifact: {
            ...pendingNoteU,
            signatures: [
              await mustSignEd25519(repo.founder, "founder", pendingNoteU),
            ],
          },
          token: repo.token,
          nowMs: t0 + 500,
        })
      ).ok,
    ).toBe(true);

    // --- Subtest A: Near-full SQLite proof (DELETEs MUST precede INSERT INTO gc_stage_tombstones!) ---
    const subtestA = await runInDurableObject(
      repo.stub,
      async (instance, state) => {
        instance.setResourceLimits({ deliveredOutboxRetentionMs: 1_000 });
        const rawSql = state.storage.sql;
        let sawStageOrArtifactDelete = false;
        let sawTombstoneInsertBeforeDelete = false;
        let fullBatchInjectedOnce = false;
        const wrappedSql = new Proxy(rawSql, {
          get(target, prop) {
            if (prop === "exec") {
              return <T extends Record<string, SqlStorageValue>>(
                query: string,
                ...bindings: unknown[]
              ): SqlStorageCursor<T> => {
                const q = query.trim();
                if (
                  q.startsWith("DELETE FROM stages") ||
                  q.startsWith("DELETE FROM artifacts") ||
                  q.startsWith("DELETE FROM inline_blobs")
                ) {
                  sawStageOrArtifactDelete = true;
                }
                if (q.startsWith("INSERT OR REPLACE INTO gc_stage_tombstones")) {
                  if (!sawStageOrArtifactDelete) {
                    sawTombstoneInsertBeforeDelete = true;
                    throw new Error("database or disk is full: SQLITE_FULL");
                  }
                  // Also inject ONE SQLITE_FULL on the first full-batch attempt to test
                  // atomic rollback -> pure-delete recovery -> reverse-topological micro-batch fallback!
                  if (!fullBatchInjectedOnce) {
                    fullBatchInjectedOnce = true;
                    throw new Error("database or disk is full: SQLITE_FULL");
                  }
                }
                return target.exec<T>(query, ...bindings);
              };
            }
            const v = Reflect.get(target, prop, target);
            return typeof v === "function" ? v.bind(target) : v;
          },
        });
        (instance as unknown as { sql: SqlStorage }).sql = wrappedSql;
        try {
          const gcRes = await instance.gcStages({
            token: repo.token,
            nowMs: t0 + 10_000,
          });
          return {
            gcRes,
            sawStageOrArtifactDelete,
            sawTombstoneInsertBeforeDelete,
            fullBatchInjectedOnce,
          };
        } finally {
          (instance as unknown as { sql: SqlStorage }).sql = rawSql;
        }
      },
    );

    expect(subtestA.sawStageOrArtifactDelete).toBe(true);
    expect(subtestA.sawTombstoneInsertBeforeDelete).toBe(false);
    expect(subtestA.fullBatchInjectedOnce).toBe(true);
    expect(subtestA.gcRes.ok).toBe(true);
    if (!subtestA.gcRes.ok) return;
    expect(subtestA.gcRes.value.deletedStages).toHaveLength(3);
    // Reverse-topological order: child deleted before parent!
    const childIdx = subtestA.gcRes.value.deletedStages.indexOf(sChild.digest);
    const parentIdx = subtestA.gcRes.value.deletedStages.indexOf(sParent.digest);
    expect(childIdx).toBeGreaterThanOrEqual(0);
    expect(parentIdx).toBeGreaterThan(childIdx);
    // Old delivered outbox rows pruned in pure-delete recovery, while pending undelivered row stayed intact!
    expect(subtestA.gcRes.value.prunedDeliveredOutboxCount).toBe(4);

    const statusAfterRecovery = await repo.stub.getResourceStatus({
      token: repo.token,
      nowMs: t0 + 10_000,
    });
    expect(statusAfterRecovery.ok).toBe(true);
    if (!statusAfterRecovery.ok) return;
    expect(statusAfterRecovery.value.openStagesCount).toBe(0);
    expect(statusAfterRecovery.value.tombstoneCount).toBe(3);
    expect(statusAfterRecovery.value.pendingOutboxCount).toBe(1); // Undelivered note protected!
    expect(statusAfterRecovery.value.deliveredOutboxCount).toBe(0);

    // Replay of every collected stage MUST still fail with BindingMismatch!
    for (const s of [sParent, sChild, sSolo]) {
      const replay = await repo.stub.submitArtifact({
        artifact: s.artifact,
        blobs: s.blobs,
        token: repo.token,
        nowMs: t0 + 11_000,
      });
      expect(replay.ok).toBe(false);
      if (!replay.ok) expect(replay.error.code).toBe("BindingMismatch");
    }

    // Zero drift after SQLITE_FULL recovery!
    const rebuildAfterA = await repo.stub.verifyAndRebuild({
      token: repo.token,
      nowMs: t0 + 12_000,
    });
    expect(rebuildAfterA.ok).toBe(true);
    if (rebuildAfterA.ok) expect(rebuildAfterA.value.divergenceDetected).toBe(false);

    // --- Subtest B: Persistent SQLITE_FULL on every INSERT -> atomic rollback, ZERO partial state, typed 507 ---
    const sPersist = await mkStage(
      "s-persist-full",
      repo.incDigest,
      "Z".repeat(10_000),
      t0 + 20_000,
    );

    const subtestB = await runInDurableObject(
      repo.stub,
      async (instance, state) => {
        const rawSql = state.storage.sql;
        const wrappedSql = new Proxy(rawSql, {
          get(target, prop) {
            if (prop === "exec") {
              return <T extends Record<string, SqlStorageValue>>(
                query: string,
                ...bindings: unknown[]
              ): SqlStorageCursor<T> => {
                const q = query.trim();
                if (
                  q.startsWith("INSERT OR REPLACE INTO gc_stage_tombstones") ||
                  q.startsWith("INSERT INTO artifacts")
                ) {
                  throw new Error("database or disk is full: SQLITE_FULL");
                }
                return target.exec<T>(query, ...bindings);
              };
            }
            const v = Reflect.get(target, prop, target);
            return typeof v === "function" ? v.bind(target) : v;
          },
        });
        (instance as unknown as { sql: SqlStorage }).sql = wrappedSql;
        try {
          const gcFail = await instance.gcStages({
            token: repo.token,
            nowMs: t0 + 30_000,
          });
          const noteU: NoteManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "note",
            bedstone_id: repo.bedstoneId,
            policy_ref: repo.incDigest,
            parents: [repo.incDigest],
            signed_at: t0 + 30_100,
            title: "Write hitting SQLITE_FULL",
            body: "Should roll back cleanly with CapacityExceeded",
          };
          const writeFail = await instance.submitArtifact({
            artifact: {
              ...noteU,
              signatures: [
                await mustSignEd25519(repo.founder, "founder", noteU),
              ],
            },
            token: repo.token,
            nowMs: t0 + 30_100,
          });
          return { gcFail, writeFail };
        } finally {
          (instance as unknown as { sql: SqlStorage }).sql = rawSql;
        }
      },
    );

    expect(subtestB.gcFail.ok).toBe(false);
    if (!subtestB.gcFail.ok) {
      expect(subtestB.gcFail.error.code).toBe("CapacityExceeded");
      if (subtestB.gcFail.error.code === "CapacityExceeded") {
        expect(subtestB.gcFail.error.capacityBand).toBe("critical");
      }
    }
    expect(subtestB.writeFail.ok).toBe(false);
    if (!subtestB.writeFail.ok) {
      expect(subtestB.writeFail.error.code).toBe("CapacityExceeded");
    }

    // sPersist MUST still exist intact (ZERO partial state, ZERO deleted stage without tombstone!)
    const postPersistStatus = await repo.stub.getResourceStatus({
      token: repo.token,
      nowMs: t0 + 30_200,
    });
    expect(postPersistStatus.ok).toBe(true);
    if (!postPersistStatus.ok) return;
    expect(postPersistStatus.value.openStagesCount).toBe(1);
    expect(postPersistStatus.value.tombstoneCount).toBe(3);

    const rebuildAfterB = await repo.stub.verifyAndRebuild({
      token: repo.token,
      nowMs: t0 + 30_300,
    });
    expect(rebuildAfterB.ok).toBe(true);
    if (rebuildAfterB.ok) expect(rebuildAfterB.value.divergenceDetected).toBe(false);

    await runInDurableObject(repo.stub, async (_inst, state) => {
      await state.storage.deleteAlarm();
    });
  });

  it("enforces outbox retention bounds (maxPendingOutboxEvents backpressure + deliveredOutboxRetentionMs pruning without ever discarding pending retries)", async () => {
    const t0 = FUTURE_T0;
    const repo = await setupGovernanceRepo(
      `w3-outbox-bounds-${crypto.randomUUID()}`,
      t0,
    );

    await runInDurableObject(repo.stub, (inst) => {
      inst.setResourceLimits({
        maxPendingOutboxEvents: 4, // inception is #1 -> 3 more discretionary writes fit
        deliveredOutboxRetentionMs: 10_000,
      });
    });

    // Submit 3 notes (#2, #3, #4) -> all succeed
    for (let i = 0; i < 3; i++) {
      const nU: NoteManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: repo.bedstoneId,
        policy_ref: repo.incDigest,
        parents: [repo.incDigest],
        signed_at: t0 + 100 + i,
        body: `Note ${i}`,
      };
      expect(
        (
          await repo.stub.submitArtifact({
            artifact: {
              ...nU,
              signatures: [await mustSignEd25519(repo.founder, "founder", nU)],
            },
            token: repo.token,
            nowMs: t0 + 100 + i,
          })
        ).ok,
      ).toBe(true);
    }

    // 4th discretionary write (#5) MUST be backpressured with 507 CapacityExceeded (outbox_pending)
    const blockedNoteU: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 200,
      body: "Blocked by slow outbox consumer",
    };
    const blockedRes = await repo.stub.submitArtifact({
      artifact: {
        ...blockedNoteU,
        signatures: [
          await mustSignEd25519(repo.founder, "founder", blockedNoteU),
        ],
      },
      token: repo.token,
      nowMs: t0 + 200,
    });
    expect(blockedRes.ok).toBe(false);
    if (!blockedRes.ok) {
      expect(blockedRes.error.code).toBe("CapacityExceeded");
      if (blockedRes.error.code === "CapacityExceeded") {
        expect(blockedRes.error.resource).toBe("outbox_pending");
        expect(blockedRes.error.retryable).toBe(true);
      }
    }

    // Running gcStages does NOT discard ANY pending undelivered outbox rows!
    const gcBeforeDrain = await repo.stub.gcStages({
      token: repo.token,
      nowMs: t0 + 50_000,
    });
    expect(gcBeforeDrain.ok).toBe(true);
    if (gcBeforeDrain.ok) {
      expect(gcBeforeDrain.value.prunedDeliveredOutboxCount).toBe(0);
    }
    const pendingStill4 = await repo.stub.getResourceStatus({
      token: repo.token,
      nowMs: t0 + 50_000,
    });
    expect(pendingStill4.ok).toBe(true);
    if (pendingStill4.ok) {
      expect(pendingStill4.value.pendingOutboxCount).toBe(4);
    }

    // Drain 2 events -> discretionary writes immediately resume!
    const drained = await repo.stub.drainOutbox({
      token: repo.token,
      limit: 2,
      acknowledgeWithoutSink: true,
      nowMs: t0 + 51_000,
    });
    expect(drained.ok).toBe(true);
    if (drained.ok) expect(drained.value.deliveredCount).toBe(2);

    expect(
      (
        await repo.stub.submitArtifact({
          artifact: {
            ...blockedNoteU,
            signatures: [
              await mustSignEd25519(repo.founder, "founder", blockedNoteU),
            ],
          },
          token: repo.token,
          nowMs: t0 + 52_000,
        })
      ).ok,
    ).toBe(true);

    // Before deliveredOutboxRetentionMs (10s) expires -> delivered rows are retained
    const gcTooEarly = await repo.stub.gcStages({
      token: repo.token,
      nowMs: t0 + 55_000,
    });
    expect(gcTooEarly.ok).toBe(true);
    if (gcTooEarly.ok) expect(gcTooEarly.value.prunedDeliveredOutboxCount).toBe(0);

    // Past deliveredOutboxRetentionMs -> ONLY the 2 old delivered rows pruned; 3 pending rows stay intact!
    const gcAfterRetention = await repo.stub.gcStages({
      token: repo.token,
      nowMs: t0 + 62_000,
    });
    expect(gcAfterRetention.ok).toBe(true);
    if (gcAfterRetention.ok) {
      expect(gcAfterRetention.value.prunedDeliveredOutboxCount).toBe(2);
    }

    const finalOutboxStatus = await repo.stub.getResourceStatus({
      token: repo.token,
      nowMs: t0 + 62_000,
    });
    expect(finalOutboxStatus.ok).toBe(true);
    if (finalOutboxStatus.ok) {
      expect(finalOutboxStatus.value.deliveredOutboxCount).toBe(0);
      expect(finalOutboxStatus.value.pendingOutboxCount).toBe(3);
    }
  });
});
