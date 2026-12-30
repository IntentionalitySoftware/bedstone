import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  createFixedClock,
  decodeBundle,
  digestManifest,
  explainArtifact,
  FORMAT_VERSION,
  formatBedstoneId,
  signArtifactWithDelegation,
  signDelegationCertificate,
  verifyCheckpoint,
  verifyRepository,
  type ApprovalManifestUnsigned,
  type DelegationCertificateUnsigned,
  type InceptionManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignerEntry,
  type StageManifestUnsigned,
} from "@bedstone/core";
import {
  createBedstoneWorker,
  issueCapabilityTokenHs256,
  type BedstoneEnv,
  type ProposalActivityResponse,
  type TelemetryThresholdNotification,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
  TEST_HMAC_SECRET,
} from "./helpers.js";

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

const REFUND_200 = JSON.stringify({ automatic_refund_limit_usd: 200 });
const REFUND_500 = JSON.stringify({ automatic_refund_limit_usd: 500 });

async function buildStage(params: {
  readonly bedstoneId: string;
  readonly baseCommit: string;
  readonly policyRef: string;
  readonly stageId: string;
  readonly signerId: string;
  readonly signerKey: Awaited<ReturnType<typeof generateEd25519KeyPair>>;
  readonly signedAt: number;
  readonly ttlMs?: number;
  readonly summary?: string;
  readonly targetRef?: string;
  readonly treeFiles?: Record<string, string>;
}) {
  const { tree, treeDigest, blobs } = await makeTreeWithBlobs(
    params.treeFiles ?? { "refunds.json": REFUND_500 },
  );
  const unsigned: StageManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "stage",
    bedstone_id: params.bedstoneId,
    policy_ref: params.policyRef,
    stage_id: params.stageId,
    base_commit: params.baseCommit,
    parents: [params.baseCommit],
    signed_at: params.signedAt,
    tree,
    tree_digest: treeDigest,
    summary: params.summary ?? `Raise refund limit (${params.stageId})`,
    target_ref: params.targetRef ?? "main",
    ...(params.ttlMs !== undefined ? { ttl_ms: params.ttlMs } : {}),
  };
  const sig = await mustSignEd25519(params.signerKey, params.signerId, unsigned);
  return {
    artifact: { ...unsigned, signatures: [sig] },
    blobs,
    tree,
    treeDigest,
  };
}

function encodeBlobsMap(
  blobs: Record<string, Uint8Array>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [sha, bytes] of Object.entries(blobs)) {
    out[sha] = bytesToBase64Url(bytes);
  }
  return out;
}

describe("Wave 4 (@bedstone/cloudflare workerd): Bounded, Separately Authorized Observer Telemetry (proposal_activity)", () => {
  it("100-agent scenario (limits OFF & limits ON): exact proposal_activity aggregate, refusal categories, capacityBand & live storage snapshot", async () => {
    // Aligned inside a single 900s window: 1_893_456_000_000 is divisible by 900_000
    const windowStart = 1_893_456_000_000;
    const t0 = windowStart + 10_000;
    const founder = await generateEd25519KeyPair();
    const agents = await Promise.all(
      Array.from({ length: 100 }, () => generateEd25519KeyPair()),
    );

    const signers: Record<string, SignerEntry> = {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: founder.publicKeyBase64Url,
        roles: ["promoter", "steward", "approver"],
      },
    };
    for (let i = 0; i < agents.length; i++) {
      const id = `agent-${String(i + 1).padStart(3, "0")}`;
      signers[id] = {
        id,
        algorithm: "ed25519",
        public_key: agents[i]!.publicKeyBase64Url,
        roles: ["stage"],
      };
    }

    const init = await makeTreeWithBlobs({ "refunds.json": REFUND_200 });
    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: t0,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy: {
        signers,
        promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
        policyQuorum: { k: 1, roles: ["promoter"] },
      },
      initial_tree: init.tree,
      tree_digest: init.treeDigest,
    };
    const inc = {
      ...incU,
      signatures: [await mustSignEd25519(founder, "founder", incU)],
    };
    const incDigestRes = await digestManifest(
      inc as unknown as Record<string, unknown>,
    );
    expect(incDigestRes.ok).toBe(true);
    if (!incDigestRes.ok) return;
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    // Pre-build all 100 signed stages once so we can replay them cleanly across limits-OFF and limits-ON DOs
    const ttlMs = 120_000;
    const preparedStages = await Promise.all(
      agents.map((key, i) =>
        buildStage({
          bedstoneId,
          baseCommit: incDigest,
          policyRef: incDigest,
          stageId: `refund-500-${i + 1}`,
          signerId: `agent-${String(i + 1).padStart(3, "0")}`,
          signerKey: key,
          signedAt: t0 + 1_000 + i,
          ttlMs,
        }),
      ),
    );
    const expectedTreeDigest = preparedStages[0]!.treeDigest;

    // --- Part A: Limits OFF (default generous budgets) ---
    const stubOff = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`w4-100-off-${crypto.randomUUID()}`),
    );
    await runInDurableObject(stubOff, async (inst) => {
      inst.setClock(createFixedClock(t0 + 5_000));
    });
    const rwToken = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { nowMs: t0, ttlMs: 3_600_000 },
    );
    const telemetryToken = await mintTestToken(bedstoneId, ["telemetry"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });

    expect(
      (
        await stubOff.inception({
          artifact: inc,
          blobs: init.blobs,
          token: rwToken,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);
    // Drain inception outbox event so pending outbox reflects the 100 stage events exactly
    expect(
      (
        await stubOff.drainOutbox({
          token: rwToken,
          acknowledgeWithoutSink: true,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);

    for (let i = 0; i < preparedStages.length; i++) {
      const st = preparedStages[i]!;
      const res = await stubOff.submitArtifact({
        artifact: st.artifact,
        blobs: st.blobs,
        token: rwToken,
        nowMs: t0 + 1_000 + i,
      });
      expect(res.ok).toBe(true);
    }

    const httpOffResp = await stubOff.fetch(
      "https://bedstone.do/telemetry/proposal-activity",
      { headers: { authorization: `Bearer ${telemetryToken}` } },
    );
    const httpOffJson = (await httpOffResp.json()) as {
      ok: boolean;
      value: ProposalActivityResponse;
    };
    expect(httpOffResp.status).toBe(200);
    expect(httpOffJson.ok).toBe(true);

    const activityOff = httpOffJson.value;
    expect(activityOff.type).toBe("proposal_activity");
    expect(activityOff.bedstoneId).toBe(bedstoneId);
    expect(activityOff.windowStartMs).toBe(windowStart);
    expect(activityOff.windowEndMs).toBe(windowStart + 900_000);
    expect(activityOff.windowSeconds).toBe(900);
    expect(activityOff.scope).toBe("repository");
    expect(activityOff.verifiedSubmissions).toBe(100);
    expect(activityOff.distinctSigners).toBe(100);
    expect(activityOff.distinctIssuers).toBe(0);
    expect(activityOff.distinctProposedTrees).toBe(1);
    expect(activityOff.admittedStages).toBe(100);
    expect(activityOff.exactRetries).toBe(0);
    expect(activityOff.bytesIngested).toBeGreaterThan(0);
    expect(activityOff.capacityBand).toBe("normal");
    expect(activityOff.rateLimited).toBe(0);
    expect(activityOff.preAuthRefusals).toBe(0);
    expect(activityOff.refusalsByCategory).toEqual({});
    expect(activityOff.outboxPending).toBe(100);
    expect(activityOff.outboxDelivered).toBe(1);
    expect(activityOff.tombstoneCount).toBe(0);
    expect(activityOff.partial).toBe(false);
    expect(activityOff.proposalGroups).toHaveLength(1);
    expect(activityOff.proposalGroups[0]).toMatchObject({
      targetRef: "main",
      baseCommit: incDigest,
      policyDigest: incDigest,
      treeDigest: expectedTreeDigest,
      admittedStages: 100,
      distinctSigners: 100,
      distinctIssuers: 0,
      exactRetries: 0,
      partial: false,
    });

    // Verify DO RPC matches HTTP exactly
    const rpcOff = await stubOff.getProposalActivity({
      token: telemetryToken,
      nowMs: t0 + 5_000,
    });
    expect(rpcOff.ok).toBe(true);
    if (rpcOff.ok) {
      expect(rpcOff.value).toEqual(activityOff);
    }

    // Advance clock past 2-minute TTL (still inside the same 15-min window) and run GC
    const gcTime = t0 + 180_000;
    await runInDurableObject(stubOff, async (inst) => {
      inst.setClock(createFixedClock(gcTime));
    });
    const gcRes = await stubOff.gcStages({ token: rwToken, nowMs: gcTime });
    expect(gcRes.ok).toBe(true);
    const afterGc = await stubOff.getProposalActivity({
      token: telemetryToken,
      nowMs: gcTime,
    });
    expect(afterGc.ok).toBe(true);
    if (afterGc.ok) {
      expect(afterGc.value.tombstoneCount).toBe(100);
      expect(afterGc.value.outboxPending).toBe(100);
      expect(afterGc.value.admittedStages).toBe(100);
    }

    // --- Part B: Limits ON (rate limit + open-stage capacity cap) ---
    const stubOn = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`w4-100-on-${crypto.randomUUID()}`),
    );
    await runInDurableObject(stubOn, async (inst) => {
      inst.setClock(createFixedClock(t0 + 5_000));
    });
    expect(
      (
        await stubOn.inception({
          artifact: inc,
          blobs: init.blobs,
          token: rwToken,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);
    // Apply tight host limits AFTER inception: 25 max open stages, 40 max writes/window
    await stubOn.setResourceLimits({
      maxOpenStagesPerRepo: 25,
      repoMaxWritesPerWindow: 40,
      repoMaxRequestsPerWindow: 200,
    });

    let admitted = 0;
    let capacityRefused = 0;
    let rateLimitedRefused = 0;
    for (let i = 0; i < preparedStages.length; i++) {
      const st = preparedStages[i]!;
      const res = await stubOn.submitArtifact({
        artifact: st.artifact,
        blobs: st.blobs,
        token: rwToken,
        nowMs: t0 + 1_000 + i,
      });
      if (res.ok) {
        admitted++;
      } else if (res.error.code === "CapacityExceeded") {
        capacityRefused++;
      } else if (res.error.code === "RateLimited") {
        rateLimitedRefused++;
      }
    }
    // 1 inception write + 39 stage attempts consume repoMaxWritesPerWindow (40):
    //   first 25 succeed (maxOpenStagesPerRepo=25), next 14 fail CapacityExceeded (total 40 writes recorded),
    //   remaining 61 fail RateLimited!
    expect(admitted).toBe(25);
    expect(capacityRefused).toBe(14);
    expect(rateLimitedRefused).toBe(61);

    const activityOn = await stubOn.getProposalActivity({
      token: telemetryToken,
      nowMs: t0 + 5_000,
    });
    expect(activityOn.ok).toBe(true);
    if (!activityOn.ok) return;
    expect(activityOn.value.admittedStages).toBe(25);
    expect(activityOn.value.verifiedSubmissions).toBe(25);
    expect(activityOn.value.distinctSigners).toBe(25);
    expect(activityOn.value.distinctProposedTrees).toBe(1);
    expect(activityOn.value.rateLimited).toBe(61);
    expect(activityOn.value.preAuthRefusals).toBe(0);
    expect(activityOn.value.refusalsByCategory).toEqual({
      RateLimited: 61,
      CapacityExceeded: 14,
    });
    expect(activityOn.value.capacityBand).toBe("normal");
    expect(activityOn.value.partial).toBe(false);
  }, 30_000);

  it("enforces strict separate capability authorization for telemetry scope across HTTP, Worker router, and DO RPC", async () => {
    const t0 = 1_893_456_000_000 + 2_000;
    const founder = await generateEd25519KeyPair();
    const init = await makeTreeWithBlobs({ "refunds.json": REFUND_200 });
    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: t0,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter", "stage", "approver", "steward"],
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
      },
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
    const repoName = `w4-scope-${crypto.randomUUID()}`;
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoName));
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(t0 + 1_000));
    });

    const fullNonTelemetry = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { nowMs: t0, ttlMs: 3_600_000 },
    );
    const readOnly = await mintTestToken(bedstoneId, ["read"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });
    const stageOnly = await mintTestToken(bedstoneId, ["stage"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });
    const appendOnly = await mintTestToken(bedstoneId, ["append"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });
    const promoteOnly = await mintTestToken(bedstoneId, ["promote"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });
    const telemetryOnly = await mintTestToken(bedstoneId, ["telemetry"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });

    expect(
      (
        await stub.inception({
          artifact: inc,
          blobs: init.blobs,
          token: fullNonTelemetry,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);

    // Non-telemetry scopes MUST be rejected with 403 InsufficientRole on GET & DELETE /telemetry/proposal-activity
    for (const badToken of [
      readOnly,
      stageOnly,
      appendOnly,
      promoteOnly,
      fullNonTelemetry,
    ]) {
      const rGet = await stub.fetch(
        "https://bedstone.do/telemetry/proposal-activity",
        { headers: { authorization: `Bearer ${badToken}` } },
      );
      const bGet = (await rGet.json()) as {
        ok: boolean;
        error: { code: string };
      };
      expect(rGet.status).toBe(403);
      expect(bGet.ok).toBe(false);
      expect(bGet.error.code).toBe("InsufficientRole");

      const rDel = await stub.fetch(
        "https://bedstone.do/telemetry/proposal-activity",
        {
          method: "DELETE",
          headers: { authorization: `Bearer ${badToken}` },
        },
      );
      const bDel = (await rDel.json()) as {
        ok: boolean;
        error: { code: string };
      };
      expect(rDel.status).toBe(403);
      expect(bDel.error.code).toBe("InsufficientRole");
    }

    // Probing /telemetry/* with wrong scopes MUST NOT pollute preAuthRefusals
    const cleanCheck = await stub.getProposalActivity({
      token: telemetryOnly,
      nowMs: t0 + 1_000,
    });
    expect(cleanCheck.ok).toBe(true);
    if (cleanCheck.ok) {
      expect(cleanCheck.value.preAuthRefusals).toBe(0);
      expect(cleanCheck.value.refusalsByCategory).toEqual({});
    }

    // telemetry-only token works via Worker router on GET /telemetry/proposal-activity & GET /resources
    const worker = createBedstoneWorker();
    const dummyCtx = {} as ExecutionContext;
    const workerTelemetryResp = await worker.fetch(
      new Request(
        `https://bedstone.dev/repos/${repoName}/telemetry/proposal-activity`,
        { headers: { authorization: `Bearer ${telemetryOnly}` } },
      ),
      env as unknown as BedstoneEnv,
      dummyCtx,
    );
    const workerTelemetryBody = (await workerTelemetryResp.json()) as {
      ok: boolean;
      value: ProposalActivityResponse;
    };
    expect(workerTelemetryResp.status).toBe(200);
    expect(workerTelemetryBody.ok).toBe(true);
    expect(workerTelemetryBody.value.type).toBe("proposal_activity");

    const resourcesResp = await stub.fetch("https://bedstone.do/resources", {
      headers: { authorization: `Bearer ${telemetryOnly}` },
    });
    const resourcesBody = (await resourcesResp.json()) as { ok: boolean };
    expect(resourcesResp.status).toBe(200);
    expect(resourcesBody.ok).toBe(true);

    // telemetry-only token MUST be rejected with 403 InsufficientRole on repository data & write routes
    const blobSha = init.tree["refunds.json"]!.sha256;
    const forbiddenReads = [
      "/bundle",
      "/files",
      "/files/refunds.json",
      `/blobs/${blobSha}`,
      "/state",
      "/refs",
      "/history",
      "/search?q=refund",
      "/outbox",
    ];
    for (const path of forbiddenReads) {
      const resp = await stub.fetch(`https://bedstone.do${path}`, {
        headers: { authorization: `Bearer ${telemetryOnly}` },
      });
      const body = (await resp.json()) as {
        ok: boolean;
        error: { code: string };
      };
      expect(resp.status, `GET ${path} must be 403 for telemetry-only token`).toBe(
        403,
      );
      expect(body.error.code).toBe("InsufficientRole");
    }

    const postArt = await stub.fetch("https://bedstone.do/artifacts", {
      method: "POST",
      headers: {
        authorization: `Bearer ${telemetryOnly}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ artifact: {} }),
    });
    const postArtBody = (await postArt.json()) as {
      ok: boolean;
      error: { code: string };
    };
    expect(postArt.status).toBe(403);
    expect(postArtBody.error.code).toBe("InsufficientRole");

    const putBlob = await stub.fetch("https://bedstone.do/blobs", {
      method: "PUT",
      headers: { authorization: `Bearer ${telemetryOnly}` },
      body: new Uint8Array([1, 2, 3]),
    });
    const putBlobBody = (await putBlob.json()) as {
      ok: boolean;
      error: { code: string };
    };
    expect(putBlob.status).toBe(403);
    expect(putBlobBody.error.code).toBe("InsufficientRole");
  });

  it("strictly separates pre-auth 401/403/413 floods from attributed verified activity", async () => {
    const t0 = 1_893_456_000_000 + 5_000;
    const founder = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const init = await makeTreeWithBlobs({ "refunds.json": REFUND_200 });
    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: t0,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter"],
          },
          "agent-1": {
            id: "agent-1",
            algorithm: "ed25519",
            public_key: agent.publicKeyBase64Url,
            roles: ["stage"],
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
      },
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

    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`w4-preauth-${crypto.randomUUID()}`),
    );
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(t0 + 10_000));
    });

    const rwToken = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { nowMs: t0, ttlMs: 3_600_000 },
    );
    const telemetryToken = await mintTestToken(bedstoneId, ["telemetry"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });
    // Expired token -> 401 KeyExpired
    const expiredTokenRes = await issueCapabilityTokenHs256(
      {
        bedstoneId,
        scopes: ["stage"],
        keyId: "expired-caller",
        nowMs: t0,
        expiresAt: t0 + 1_000, // already expired at t0 + 10_000
      },
      TEST_HMAC_SECRET,
    );
    expect(expiredTokenRes.ok).toBe(true);
    if (!expiredTokenRes.ok) return;
    const expiredToken = expiredTokenRes.value;

    // Wrong-secret forged token -> 403 BindingMismatch
    const forgedTokenRes = await issueCapabilityTokenHs256(
      {
        bedstoneId,
        scopes: ["stage"],
        keyId: "forged-caller",
        nowMs: t0,
        ttlMs: 3_600_000,
      },
      "wrong-hmac-secret-not-configured",
    );
    expect(forgedTokenRes.ok).toBe(true);
    if (!forgedTokenRes.ok) return;
    const forgedToken = forgedTokenRes.value;

    expect(
      (
        await stub.inception({
          artifact: inc,
          blobs: init.blobs,
          token: rwToken,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);

    const staged = await buildStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "st-preauth-1",
      signerId: "agent-1",
      signerKey: agent,
      signedAt: t0 + 10_000,
    });
    const stageBody = JSON.stringify({
      artifact: staged.artifact,
      blobs: encodeBlobsMap(staged.blobs),
    });

    // 12 expired-token 401 requests
    for (let i = 0; i < 12; i++) {
      const resp = await stub.fetch("https://bedstone.do/artifacts", {
        method: "POST",
        headers: {
          authorization: `Bearer ${expiredToken}`,
          "content-type": "application/json",
        },
        body: stageBody,
      });
      const body = (await resp.json()) as { ok: boolean; error: { code: string } };
      expect(resp.status).toBe(401);
      expect(body.error.code).toBe("KeyExpired");
    }

    // 8 missing-token 403 requests
    for (let i = 0; i < 8; i++) {
      const resp = await stub.fetch("https://bedstone.do/artifacts", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: stageBody,
      });
      await resp.json();
      expect(resp.status).toBe(403);
    }

    // 5 forged-token 403 requests
    for (let i = 0; i < 5; i++) {
      const resp = await stub.fetch("https://bedstone.do/artifacts", {
        method: "POST",
        headers: {
          authorization: `Bearer ${forgedToken}`,
          "content-type": "application/json",
        },
        body: stageBody,
      });
      await resp.json();
      expect(resp.status).toBe(403);
    }

    // 3 pre-auth oversize Content-Length 413 requests
    await stub.setResourceLimits({ maxJsonRequestBytes: 2_048 });
    for (let i = 0; i < 3; i++) {
      const resp = await stub.fetch("https://bedstone.do/artifacts", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": "9999999",
        },
        body: "{}",
      });
      await resp.json();
      expect(resp.status).toBe(413);
    }
    await stub.setResourceLimits(null);

    const beforeAuthWrite = await stub.getProposalActivity({
      token: telemetryToken,
      nowMs: t0 + 10_000,
    });
    expect(beforeAuthWrite.ok).toBe(true);
    if (!beforeAuthWrite.ok) return;
    expect(beforeAuthWrite.value.preAuthRefusals).toBe(28);
    expect(beforeAuthWrite.value.refusalsByCategory).toEqual({
      AuthFailed: 25,
      PayloadTooLarge: 3,
    });
    expect(beforeAuthWrite.value.verifiedSubmissions).toBe(0);
    expect(beforeAuthWrite.value.distinctSigners).toBe(0);
    expect(beforeAuthWrite.value.distinctIssuers).toBe(0);
    expect(beforeAuthWrite.value.admittedStages).toBe(0);
    expect(beforeAuthWrite.value.distinctProposedTrees).toBe(0);
    expect(beforeAuthWrite.value.proposalGroups).toEqual([]);

    // Now submit 1 genuine authenticated stage and verify clean separation
    const okResp = await stub.fetch("https://bedstone.do/artifacts", {
      method: "POST",
      headers: {
        authorization: `Bearer ${rwToken}`,
        "content-type": "application/json",
      },
      body: stageBody,
    });
    const okJson = (await okResp.json()) as { ok: boolean };
    expect(okResp.status).toBe(201);
    expect(okJson.ok).toBe(true);

    const afterAuthWrite = await stub.getProposalActivity({
      token: telemetryToken,
      nowMs: t0 + 10_000,
    });
    expect(afterAuthWrite.ok).toBe(true);
    if (!afterAuthWrite.ok) return;
    expect(afterAuthWrite.value.preAuthRefusals).toBe(28);
    expect(afterAuthWrite.value.verifiedSubmissions).toBe(1);
    expect(afterAuthWrite.value.distinctSigners).toBe(1);
    expect(afterAuthWrite.value.admittedStages).toBe(1);
    expect(afterAuthWrite.value.distinctProposedTrees).toBe(1);
  });

  it("tracks exact retries, delegated issuer counts, cardinality overflow (partial=true), bounded window retention, query params, and threshold hooks", async () => {
    const window0 = 1_893_456_000_000;
    const t0 = window0 + 1_000;
    const founder = await generateEd25519KeyPair();
    const issuerA = await generateEd25519KeyPair();
    const issuerB = await generateEd25519KeyPair();
    const issuerC = await generateEd25519KeyPair();
    const approver = await generateEd25519KeyPair();

    const delegates = await Promise.all(
      Array.from({ length: 6 }, () => generateEd25519KeyPair()),
    );

    const init = await makeTreeWithBlobs({ "refunds.json": REFUND_200 });
    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "steward"],
        },
        approver: {
          id: "approver",
          algorithm: "ed25519",
          public_key: approver.publicKeyBase64Url,
          roles: ["approver"],
          approvalScopes: ["finance"],
        },
        "issuer-a": {
          id: "issuer-a",
          algorithm: "ed25519",
          public_key: issuerA.publicKeyBase64Url,
          roles: ["stage"],
          delegation: { allowedKinds: ["stage"], maxTtlMs: 3_600_000 },
        },
        "issuer-b": {
          id: "issuer-b",
          algorithm: "ed25519",
          public_key: issuerB.publicKeyBase64Url,
          roles: ["stage"],
          delegation: { allowedKinds: ["stage"], maxTtlMs: 3_600_000 },
        },
        "issuer-c": {
          id: "issuer-c",
          algorithm: "ed25519",
          public_key: issuerC.publicKeyBase64Url,
          roles: ["stage"],
          delegation: { allowedKinds: ["stage"], maxTtlMs: 3_600_000 },
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
      policyQuorum: { k: 1, roles: ["promoter"] },
      approvalGates: [
        {
          scope: "finance",
          k: 1,
          roles: ["approver"],
          refs: ["main"],
          distinctFromAuthor: true,
        },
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

    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`w4-delegates-overflow-${crypto.randomUUID()}`),
    );
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(t0 + 2_000));
    });
    const rwToken = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { nowMs: t0, ttlMs: 86_400_000 },
    );
    const telemetryToken = await mintTestToken(bedstoneId, ["telemetry"], {
      nowMs: t0,
      ttlMs: 86_400_000,
    });
    expect(
      (
        await stub.inception({
          artifact: inc,
          blobs: init.blobs,
          token: rwToken,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);

    // Helper to build a delegated stage
    const makeDelegatedStage = async (params: {
      issuerId: string;
      issuerKey: Awaited<ReturnType<typeof generateEd25519KeyPair>>;
      delegateId: string;
      delegateKey: Awaited<ReturnType<typeof generateEd25519KeyPair>>;
      stageId: string;
      signedAt: number;
      treeFiles: Record<string, string>;
    }) => {
      const certU: DelegationCertificateUnsigned = {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: bedstoneId,
        issuer_id: params.issuerId,
        policy_ref: incDigest,
        delegate_id: params.delegateId,
        delegate_algorithm: "ed25519",
        delegate_public_key: params.delegateKey.publicKeyBase64Url,
        allowed_kinds: ["stage"],
        issued_at: t0,
        not_before: t0,
        not_after: t0 + 3_600_000,
      };
      const certRes = await signDelegationCertificate(
        params.issuerKey.privateKey,
        certU,
      );
      if (!certRes.ok) throw new Error(certRes.error.message);
      const { tree, treeDigest, blobs } = await makeTreeWithBlobs(
        params.treeFiles,
      );
      const stU: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        stage_id: params.stageId,
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: params.signedAt,
        tree,
        tree_digest: treeDigest,
        summary: `Delegated stage ${params.stageId}`,
        target_ref: "main",
      };
      const sigRes = await signArtifactWithDelegation(
        params.delegateKey.privateKey,
        certRes.value,
        stU,
      );
      if (!sigRes.ok) throw new Error(sigRes.error.message);
      return {
        artifact: { ...stU, signatures: [sigRes.value] },
        blobs,
        treeDigest,
      };
    };

    // --- 1. Exact retries + delegated issuer counts + approval non-transfer ---
    const d0 = await makeDelegatedStage({
      issuerId: "issuer-a",
      issuerKey: issuerA,
      delegateId: "del-0",
      delegateKey: delegates[0]!,
      stageId: "del-stage-0",
      signedAt: t0 + 1_000,
      treeFiles: { "refunds.json": REFUND_500 },
    });
    const d1 = await makeDelegatedStage({
      issuerId: "issuer-b",
      issuerKey: issuerB,
      delegateId: "del-1",
      delegateKey: delegates[1]!,
      stageId: "del-stage-1",
      signedAt: t0 + 1_100,
      treeFiles: { "refunds.json": REFUND_500 },
    });

    const r0 = await stub.submitArtifact({
      artifact: d0.artifact,
      blobs: d0.blobs,
      token: rwToken,
      nowMs: t0 + 1_000,
    });
    expect(r0.ok).toBe(true);
    if (!r0.ok) return;
    const r1 = await stub.submitArtifact({
      artifact: d1.artifact,
      blobs: d1.blobs,
      token: rwToken,
      nowMs: t0 + 1_100,
    });
    expect(r1.ok).toBe(true);
    if (!r1.ok) return;

    // Re-submit exact identical signed stage d0 TWICE -> increments exactRetries (not ProtocolRejected!)
    for (let retry = 0; retry < 2; retry++) {
      const retryRes = await stub.submitArtifact({
        artifact: d0.artifact,
        blobs: d0.blobs,
        token: rwToken,
        nowMs: t0 + 1_200 + retry,
      });
      expect(retryRes.ok).toBe(false);
      if (!retryRes.ok) {
        expect(retryRes.error.code).toBe("BindingMismatch");
      }
    }

    // Re-submit same unsigned manifest as d0 with a FORGED signature -> ProtocolRejected, NOT exactRetries
    const forgedDup = {
      ...d0.artifact,
      signatures: [
        {
          ...d0.artifact.signatures[0]!,
          signature: bytesToBase64Url(new Uint8Array(64).fill(7)),
        },
      ],
    };
    const forgedRes = await stub.submitArtifact({
      artifact: forgedDup,
      blobs: d0.blobs,
      token: rwToken,
      nowMs: t0 + 1_300,
    });
    expect(forgedRes.ok).toBe(false);

    // Grouping identical trees NEVER transfers approvals across stage digests:
    // approve d0, verify d0 is satisfied while d1 (identical treeDigest!) is still blocked!
    const approveD0U: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      target_digest: r0.value.digest,
      decision: "approved",
      scope: "finance",
      comment: "confidential-review-rationale-must-never-appear-in-telemetry",
      signed_at: t0 + 1_400,
    };
    const approveD0 = {
      ...approveD0U,
      signatures: [await mustSignEd25519(approver, "approver", approveD0U)],
    };
    expect(
      (
        await stub.submitArtifact({
          artifact: approveD0,
          token: rwToken,
          nowMs: t0 + 1_400,
        })
      ).ok,
    ).toBe(true);

    const gatesD0 = await stub.getStageGates({
      stageDigest: r0.value.digest,
      ref: "main",
      token: rwToken,
    });
    const gatesD1 = await stub.getStageGates({
      stageDigest: r1.value.digest,
      ref: "main",
      token: rwToken,
    });
    expect(gatesD0.ok && gatesD0.value.ready).toBe(true);
    expect(gatesD1.ok && !gatesD1.value.ready).toBe(true);
    if (gatesD1.ok) {
      expect(gatesD1.value.missingScopes).toEqual(["finance"]);
    }

    const act1 = await stub.getProposalActivity({
      token: telemetryToken,
      nowMs: t0 + 2_000,
    });
    expect(act1.ok).toBe(true);
    if (!act1.ok) return;
    expect(act1.value.admittedStages).toBe(2);
    expect(act1.value.exactRetries).toBe(2);
    expect(act1.value.verifiedSubmissions).toBe(4);
    expect(act1.value.distinctSigners).toBe(2);
    expect(act1.value.distinctIssuers).toBe(2);
    expect(act1.value.distinctProposedTrees).toBe(1);
    expect(act1.value.refusalsByCategory).toEqual({ ProtocolRejected: 1 });
    expect(act1.value.partial).toBe(false);
    expect(act1.value.proposalGroups).toHaveLength(1);
    expect(act1.value.proposalGroups[0]).toMatchObject({
      admittedStages: 2,
      distinctSigners: 2,
      distinctIssuers: 2,
      exactRetries: 2,
      treeDigest: d0.treeDigest,
      partial: false,
    });

    // --- 2. Cardinality overflow, bounded SQLite row counts, multi-window expiry & threshold hook ---
    const notifications: TelemetryThresholdNotification[] = [];
    let shouldThrowNext = true;
    await runInDurableObject(stub, async (inst) => {
      inst.setResourceLimits({
        telemetryWindowSeconds: 60,
        maxTelemetryWindows: 3,
        maxTelemetrySignersPerWindow: 3,
        maxTelemetryIssuersPerWindow: 2,
        maxTelemetryProposalGroupsPerWindow: 2,
      });
      inst.onTelemetryThreshold({
        thresholds: {
          minAdmittedStages: 2,
          maxNotificationsPerWindow: 1,
        },
        onTelemetryThreshold(n) {
          notifications.push(n);
          if (shouldThrowNext) {
            shouldThrowNext = false;
            throw new Error("Simulated observer hook failure must not fail write");
          }
        },
      });
    });

    // Jump to a fresh 60-second window and submit 6 distinct delegates across 3 issuers and 4 distinct trees
    const wBase = window0 + 900_000; // clean boundary divisible by 60_000
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(wBase + 1_000));
    });
    const outboxCountBefore = (
      await stub.getResourceStatus({ token: telemetryToken, nowMs: wBase + 1_000 })
    );
    expect(outboxCountBefore.ok).toBe(true);
    const outboxBefore = outboxCountBefore.ok
      ? outboxCountBefore.value.pendingOutboxCount
      : 0;

    const issuerList = [
      { id: "issuer-a", key: issuerA },
      { id: "issuer-b", key: issuerB },
      { id: "issuer-c", key: issuerC },
    ];
    for (let i = 0; i < 6; i++) {
      const iss = issuerList[i % 3]!;
      const st = await makeDelegatedStage({
        issuerId: iss.id,
        issuerKey: iss.key,
        delegateId: `del-ovf-${i}`,
        delegateKey: delegates[i]!,
        stageId: `ovf-stage-${i}`,
        signedAt: wBase + 1_000 + i * 100,
        treeFiles: {
          "refunds.json": JSON.stringify({
            automatic_refund_limit_usd: 500 + (i % 4),
          }),
        },
      });
      const res = await stub.submitArtifact({
        artifact: st.artifact,
        blobs: st.blobs,
        token: rwToken,
        nowMs: wBase + 1_000 + i * 100,
      });
      // Even when the threshold callback threw on stage #2, the stage admission MUST succeed!
      expect(res.ok).toBe(true);
    }

    // Threshold hook fired EXACTLY ONCE in this window (deduplicated) and wrote ZERO telemetry rows into event_outbox
    expect(notifications).toHaveLength(1);
    expect(notifications[0]!.trigger).toBe("admitted_stages");
    expect(notifications[0]!.activity.admittedStages).toBe(2);

    const outboxAfter = await stub.getResourceStatus({
      token: telemetryToken,
      nowMs: wBase + 5_000,
    });
    expect(outboxAfter.ok).toBe(true);
    if (outboxAfter.ok) {
      // Exactly +6 stage artifact events, zero telemetry events in event_outbox!
      expect(outboxAfter.value.pendingOutboxCount - outboxBefore).toBe(6);
    }

    // Verify partial=true and capped cardinality in the overflow window
    const ovfAct = await stub.getProposalActivity({
      token: telemetryToken,
      nowMs: wBase + 5_000,
    });
    expect(ovfAct.ok).toBe(true);
    if (!ovfAct.ok) return;
    expect(ovfAct.value.partial).toBe(true);
    expect(ovfAct.value.admittedStages).toBe(6);
    expect(ovfAct.value.verifiedSubmissions).toBe(6);
    expect(ovfAct.value.distinctSigners).toBe(3); // capped at maxTelemetrySignersPerWindow=3
    expect(ovfAct.value.distinctIssuers).toBe(2); // capped at maxTelemetryIssuersPerWindow=2
    expect(ovfAct.value.proposalGroups.length).toBe(2); // capped at maxTelemetryProposalGroupsPerWindow=2

    // Query with ?limit=1 truncates proposalGroups and marks partial=true while keeping distinctProposedTrees=2
    const limitedResp = await stub.fetch(
      "https://bedstone.do/telemetry/proposal-activity?limit=1",
      { headers: { authorization: `Bearer ${telemetryToken}` } },
    );
    const limitedJson = (await limitedResp.json()) as {
      ok: boolean;
      value: ProposalActivityResponse;
    };
    expect(limitedResp.status).toBe(200);
    expect(limitedJson.value.proposalGroups).toHaveLength(1);
    expect(limitedJson.value.distinctProposedTrees).toBe(2);
    expect(limitedJson.value.partial).toBe(true);

    // Advance across 4 more 60-second windows (5 total new windows > maxTelemetryWindows=3)
    for (let w = 1; w <= 4; w++) {
      const wt = wBase + w * 60_000 + 500;
      await runInDurableObject(stub, async (inst) => {
        inst.setClock(createFixedClock(wt));
      });
      for (let j = 0; j < 2; j++) {
        const st = await makeDelegatedStage({
          issuerId: "issuer-a",
          issuerKey: issuerA,
          delegateId: `del-win-${w}-${j}`,
          delegateKey: delegates[j]!,
          stageId: `win-${w}-st-${j}`,
          signedAt: wt + j * 10,
          treeFiles: {
            "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 700 + w }),
          },
        });
        expect(
          (
            await stub.submitArtifact({
              artifact: st.artifact,
              blobs: st.blobs,
              token: rwToken,
              nowMs: wt + j * 10,
            })
          ).ok,
        ).toBe(true);
      }
    }

    // Threshold hook fired once per window (1 in wBase + 4 in w=1..4 = 5 total)
    expect(notifications).toHaveLength(5);

    // Inspect raw SQLite telemetry tables directly inside DO: strictly bounded row counts & zero orphaned child rows
    const rowCounts = await runInDurableObject(stub, async (_inst, state) => {
      const sql = state.storage.sql;
      const count = (tbl: string) =>
        sql.exec<{ cnt: number }>(`SELECT COUNT(*) AS cnt FROM ${tbl}`).toArray()[0]
          ?.cnt ?? 0;
      const maxPerWin = (tbl: string) =>
        sql
          .exec<{ mx: number }>(
            `SELECT COALESCE(MAX(c), 0) AS mx FROM (SELECT COUNT(*) AS c FROM ${tbl} GROUP BY window_start_ms)`,
          )
          .toArray()[0]?.mx ?? 0;
      const orphanChildRows =
        sql
          .exec<{ cnt: number }>(
            "SELECT COUNT(*) AS cnt FROM telemetry_window_signers WHERE window_start_ms NOT IN (SELECT window_start_ms FROM telemetry_windows)",
          )
          .toArray()[0]?.cnt ?? 0;
      return {
        windows: count("telemetry_windows"),
        maxSignersPerWindow: maxPerWin("telemetry_window_signers"),
        maxIssuersPerWindow: maxPerWin("telemetry_window_issuers"),
        maxGroupsPerWindow: maxPerWin("telemetry_proposal_groups"),
        orphanChildRows,
      };
    });
    expect(rowCounts.windows).toBeLessThanOrEqual(3);
    expect(rowCounts.maxSignersPerWindow).toBeLessThanOrEqual(3);
    expect(rowCounts.maxIssuersPerWindow).toBeLessThanOrEqual(2);
    expect(rowCounts.maxGroupsPerWindow).toBeLessThanOrEqual(2);
    expect(rowCounts.orphanChildRows).toBe(0);

    // Multi-window rollup query (?windowSeconds=180 across the 3 retained 60s windows = 6 stages)
    const lastWinTime = wBase + 4 * 60_000 + 500;
    const rollupResp = await stub.fetch(
      `https://bedstone.do/telemetry/proposal-activity?windowSeconds=180&sinceMs=${wBase + 2 * 60_000}`,
      { headers: { authorization: `Bearer ${telemetryToken}` } },
    );
    const rollupJson = (await rollupResp.json()) as {
      ok: boolean;
      value: ProposalActivityResponse;
    };
    expect(rollupResp.status).toBe(200);
    expect(rollupJson.value.admittedStages).toBe(6);
    expect(rollupJson.value.distinctProposedTrees).toBe(3);

    // Advance far past retention horizon and run gcStages() -> expired telemetry windows pruned automatically
    const farFuture = lastWinTime + 600_000;
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(farFuture));
    });
    expect(
      (await stub.gcStages({ token: rwToken, nowMs: farFuture })).ok,
    ).toBe(true);
    const afterGcCount = await runInDurableObject(stub, async (_inst, state) => {
      return (
        state.storage.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM telemetry_windows")
          .toArray()[0]?.cnt ?? 0
      );
    });
    expect(afterGcCount).toBe(0);
  });

  it("Boundary Invariant & Purge: mutating or purging telemetry leaves GET /bundle, verifyRepository, verifyCheckpoint, and explainArtifact 100% byte-identical and verifyAndRebuild divergenceDetected=false, with zero sensitive content stored", async () => {
    const t0 = 1_893_456_000_000 + 10_000;
    const founder = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const approver = await generateEd25519KeyPair();
    const witness = await generateEd25519KeyPair();

    const SECRET_FILE_CONTENT = "secret-file-payload-never-in-telemetry";
    const SECRET_COMMENT = "private-reviewer-comment-never-in-telemetry";
    const SECRET_SUMMARY = "private-proposal-summary-never-in-telemetry";

    const init = await makeTreeWithBlobs({ "refunds.json": REFUND_200 });
    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "steward"],
        },
        agent: {
          id: "agent",
          algorithm: "ed25519",
          public_key: agent.publicKeyBase64Url,
          roles: ["stage"],
        },
        approver: {
          id: "approver",
          algorithm: "ed25519",
          public_key: approver.publicKeyBase64Url,
          roles: ["approver"],
          approvalScopes: ["finance"],
        },
        witness: {
          id: "witness",
          algorithm: "ed25519",
          public_key: witness.publicKeyBase64Url,
          roles: ["observer"],
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
      policyQuorum: { k: 1, roles: ["promoter"] },
      approvalGates: [
        {
          scope: "finance",
          k: 1,
          roles: ["approver"],
          refs: ["main"],
          distinctFromAuthor: true,
        },
      ],
      checkpointPolicy: {
        k: 1,
        signerIds: ["witness"],
      },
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

    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`w4-boundary-${crypto.randomUUID()}`),
    );
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(t0 + 20_000));
      inst.setCheckpointSigner({
        signerId: "witness",
        privateKey: witness.privateKey,
      });
    });

    const rwToken = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { nowMs: t0, ttlMs: 3_600_000 },
    );
    const telemetryToken = await mintTestToken(bedstoneId, ["telemetry"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });

    expect(
      (
        await stub.inception({
          artifact: inc,
          blobs: init.blobs,
          token: rwToken,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);

    // Stage 1 (will be approved and promoted)
    const s1 = await buildStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "st-promote",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 1_000,
      summary: SECRET_SUMMARY,
      treeFiles: {
        "refunds.json": REFUND_500,
        "notes.txt": SECRET_FILE_CONTENT,
      },
    });
    const s1Res = await stub.submitArtifact({
      artifact: s1.artifact,
      blobs: s1.blobs,
      token: rwToken,
      nowMs: t0 + 1_000,
    });
    expect(s1Res.ok).toBe(true);
    if (!s1Res.ok) return;

    const appU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      target_digest: s1Res.value.digest,
      decision: "approved",
      scope: "finance",
      comment: SECRET_COMMENT,
      signed_at: t0 + 2_000,
    };
    const appRes = await stub.submitArtifact({
      artifact: {
        ...appU,
        signatures: [await mustSignEd25519(approver, "approver", appU)],
      },
      token: rwToken,
      nowMs: t0 + 2_000,
    });
    expect(appRes.ok).toBe(true);
    if (!appRes.ok) return;

    const promU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      ref: "main",
      stage_digest: s1Res.value.digest,
      parents: [incDigest],
      tree_digest: s1.treeDigest,
      approval_digests: [appRes.value.digest],
      signed_at: t0 + 3_000,
      message: "Promote refund limit update",
    };
    const promRes = await stub.submitArtifact({
      artifact: {
        ...promU,
        signatures: [await mustSignEd25519(founder, "founder", promU)],
      },
      token: rwToken,
      nowMs: t0 + 3_000,
    });
    expect(promRes.ok).toBe(true);
    if (!promRes.ok) return;

    // Stage 2 (remains open for open_stage explain check)
    const s2 = await buildStage({
      bedstoneId,
      baseCommit: promRes.value.digest,
      policyRef: incDigest,
      stageId: "st-open",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 4_000,
      summary: SECRET_SUMMARY,
      treeFiles: {
        "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 750 }),
        "notes.txt": SECRET_FILE_CONTENT,
      },
    });
    const s2Res = await stub.submitArtifact({
      artifact: s2.artifact,
      blobs: s2.blobs,
      token: rwToken,
      nowMs: t0 + 4_000,
    });
    expect(s2Res.ok).toBe(true);
    if (!s2Res.ok) return;

    // Confirm ZERO sensitive strings appear anywhere in any telemetry_* SQLite table
    const telemetryDump = await runInDurableObject(stub, async (_inst, state) => {
      const sql = state.storage.sql;
      const tables = [
        "telemetry_windows",
        "telemetry_window_signers",
        "telemetry_window_issuers",
        "telemetry_proposal_groups",
        "telemetry_group_actors",
      ];
      return JSON.stringify(
        tables.map((tbl) => sql.exec(`SELECT * FROM ${tbl}`).toArray()),
      );
    });
    expect(telemetryDump).not.toContain(SECRET_FILE_CONTENT);
    expect(telemetryDump).not.toContain(SECRET_COMMENT);
    expect(telemetryDump).not.toContain(SECRET_SUMMARY);
    expect(telemetryDump).not.toContain("automatic_refund_limit_usd");

    const captureSnapshot = async () => {
      const bundleResp = await stub.fetch("https://bedstone.do/bundle", {
        headers: { authorization: `Bearer ${rwToken}` },
      });
      const bundleNdjson = await bundleResp.text();
      expect(bundleResp.status).toBe(200);

      const decoded = await decodeBundle(bundleNdjson);
      expect(decoded.ok).toBe(true);
      if (!decoded.ok) throw new Error(decoded.error.message);

      const blobPort = {
        async get(sha: string) {
          return decoded.value.blobs.get(sha) ?? null;
        },
        async put() {},
        async has(sha: string) {
          return decoded.value.blobs.has(sha);
        },
      };

      const verified = await verifyRepository(
        {
          expectedBedstoneId: bedstoneId,
          artifacts: decoded.value.artifacts,
        },
        { mode: "offline", verifyBlobs: true, ports: { blobs: blobPort } },
      );
      expect(verified.ok).toBe(true);
      if (!verified.ok) throw new Error(verified.error.message);

      expect(decoded.value.checkpoint).toBeDefined();
      const cpVerified = await verifyCheckpoint(
        {
          state: verified.value,
          checkpoint: decoded.value.checkpoint!,
        },
        { mode: "offline" },
      );
      expect(cpVerified.ok).toBe(true);
      if (!cpVerified.ok) throw new Error(cpVerified.error.message);

      const explainMain = await explainArtifact(
        {
          state: verified.value,
          subject: "main",
          source: "bundle",
          expectedBedstoneId: bedstoneId,
          asOfMs: t0 + 10_000,
          checkpoint: {
            status: "verified",
            digest: cpVerified.value.checkpointDigest,
            version: cpVerified.value.checkpoint.checkpoint_version,
            freshness: "current",
          },
        },
        { blobs: blobPort },
      );
      expect(explainMain.ok).toBe(true);

      const explainOpen = await explainArtifact(
        {
          state: verified.value,
          subject: s2Res.value.digest,
          source: "bundle",
          expectedBedstoneId: bedstoneId,
          asOfMs: t0 + 10_000,
          checkpoint: {
            status: "verified",
            digest: cpVerified.value.checkpointDigest,
            version: cpVerified.value.checkpoint.checkpoint_version,
            freshness: "current",
          },
        },
        { blobs: blobPort },
      );
      expect(explainOpen.ok).toBe(true);

      return {
        bundleNdjson,
        verifiedJson: JSON.stringify(verified.value),
        checkpointJson: JSON.stringify(cpVerified.value),
        explainMainJson: JSON.stringify(explainMain),
        explainOpenJson: JSON.stringify(explainOpen),
      };
    };

    const snapBefore = await captureSnapshot();

    // Generate heavy telemetry changes (unauth floods + exact retries)
    for (let i = 0; i < 10; i++) {
      const r = await stub.fetch("https://bedstone.do/artifacts", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{}",
      });
      await r.json();
      expect(r.status).toBe(403);
    }
    const dupRes = await stub.submitArtifact({
      artifact: s2.artifact,
      blobs: s2.blobs,
      token: rwToken,
      nowMs: t0 + 20_000,
    });
    expect(dupRes.ok).toBe(false);

    const rebuildWithTelemetry = await stub.fetch(
      "https://bedstone.do/verify-and-rebuild",
      {
        method: "POST",
        headers: { authorization: `Bearer ${rwToken}` },
      },
    );
    const rebuildWithBody = (await rebuildWithTelemetry.json()) as {
      ok: boolean;
      value: { divergenceDetected: boolean; divergentFields: string[] };
    };
    expect(rebuildWithTelemetry.status).toBe(200);
    expect(rebuildWithBody.value.divergenceDetected).toBe(false);
    expect(rebuildWithBody.value.divergentFields).toEqual([]);

    const snapAfterMutation = await captureSnapshot();
    expect(snapAfterMutation).toEqual(snapBefore);

    // Purge telemetry via HTTP DELETE /telemetry/proposal-activity
    const purgeResp = await stub.fetch(
      "https://bedstone.do/telemetry/proposal-activity",
      {
        method: "DELETE",
        headers: { authorization: `Bearer ${telemetryToken}` },
      },
    );
    const purgeJson = (await purgeResp.json()) as {
      ok: boolean;
      value: { purgedWindows: number };
    };
    expect(purgeResp.status).toBe(200);
    expect(purgeJson.ok).toBe(true);
    expect(purgeJson.value.purgedWindows).toBeGreaterThanOrEqual(1);

    const emptyAfterPurge = await stub.getProposalActivity({
      token: telemetryToken,
      nowMs: t0 + 20_000,
    });
    expect(emptyAfterPurge.ok).toBe(true);
    if (emptyAfterPurge.ok) {
      expect(emptyAfterPurge.value.verifiedSubmissions).toBe(0);
      expect(emptyAfterPurge.value.admittedStages).toBe(0);
      expect(emptyAfterPurge.value.preAuthRefusals).toBe(0);
      expect(emptyAfterPurge.value.exactRetries).toBe(0);
      expect(emptyAfterPurge.value.refusalsByCategory).toEqual({});
      expect(emptyAfterPurge.value.proposalGroups).toEqual([]);
    }

    const rebuildAfterPurge = await stub.fetch(
      "https://bedstone.do/verify-and-rebuild",
      {
        method: "POST",
        headers: { authorization: `Bearer ${rwToken}` },
      },
    );
    const rebuildAfterBody = (await rebuildAfterPurge.json()) as {
      ok: boolean;
      value: { divergenceDetected: boolean; divergentFields: string[] };
    };
    expect(rebuildAfterPurge.status).toBe(200);
    expect(rebuildAfterBody.value.divergenceDetected).toBe(false);
    expect(rebuildAfterBody.value.divergentFields).toEqual([]);

    const snapAfterPurge = await captureSnapshot();
    expect(snapAfterPurge).toEqual(snapBefore);
  });

  it("handles post-verification signer rate limits, critical-band overload protection, cooldownMs threshold throttling, and strict query validation", async () => {
    const windowStart = 1_893_456_000_000;
    const t0 = windowStart + 5_000;
    const founder = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const init = await makeTreeWithBlobs({ "refunds.json": REFUND_200 });
    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: t0,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter", "approver"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyBase64Url,
            roles: ["stage"],
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
      },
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

    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`w4-edge-cases-${crypto.randomUUID()}`),
    );
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(t0 + 1_000));
    });
    const rwToken = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { nowMs: t0, ttlMs: 3_600_000 },
    );
    const telemetryToken = await mintTestToken(bedstoneId, ["telemetry"], {
      nowMs: t0,
      ttlMs: 3_600_000,
    });
    expect(
      (
        await stub.inception({
          artifact: inc,
          blobs: init.blobs,
          token: rwToken,
          nowMs: t0,
        })
      ).ok,
    ).toBe(true);

    // 1. Strict query param validation -> 400 InvalidManifest
    for (const qs of [
      "?windowSeconds=0",
      "?windowSeconds=abc",
      "?sinceMs=-5",
      "?limit=0",
    ]) {
      const resp = await stub.fetch(
        `https://bedstone.do/telemetry/proposal-activity${qs}`,
        { headers: { authorization: `Bearer ${telemetryToken}` } },
      );
      const body = (await resp.json()) as {
        ok: boolean;
        error: { code: string };
      };
      expect(resp.status, `query ${qs} must return 400`).toBe(400);
      expect(body.error.code).toBe("InvalidManifest");
    }

    // 2. Post-verification signer rate limit + cooldownMs threshold throttling
    const thresholdHits: TelemetryThresholdNotification[] = [];
    await runInDurableObject(stub, async (inst) => {
      inst.setResourceLimits({
        signerMaxWritesPerWindow: 1,
        repoMaxWritesPerWindow: 100,
      });
      inst.setTelemetryThresholdHook({
        thresholds: {
          minRateLimited: 1,
          cooldownMs: 5_000,
          maxNotificationsPerWindow: 2,
        },
        onTelemetryThreshold(n) {
          thresholdHits.push(n);
        },
      });
    });

    const st1 = await buildStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "rl-1",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 1_000,
    });
    const st2 = await buildStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "rl-2",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 2_000,
    });
    const st3 = await buildStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "rl-3",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 3_000,
    });
    const st4 = await buildStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "rl-4",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 8_000,
    });

    expect(
      (
        await stub.submitArtifact({
          artifact: st1.artifact,
          blobs: st1.blobs,
          token: rwToken,
          nowMs: t0 + 1_000,
        })
      ).ok,
    ).toBe(true);
    // st2 (t0+2s) hits signerMaxWritesPerWindow -> verified, refused RateLimited, fires hook #1
    const r2 = await stub.submitArtifact({
      artifact: st2.artifact,
      blobs: st2.blobs,
      token: rwToken,
      nowMs: t0 + 2_000,
    });
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.error.code).toBe("RateLimited");
    // st3 (t0+3s) within 5s cooldown -> does NOT fire hook
    const r3 = await stub.submitArtifact({
      artifact: st3.artifact,
      blobs: st3.blobs,
      token: rwToken,
      nowMs: t0 + 3_000,
    });
    expect(r3.ok).toBe(false);
    // st4 (t0+8s) past 5s cooldown -> fires hook #2 (reaching maxNotificationsPerWindow=2)
    const r4 = await stub.submitArtifact({
      artifact: st4.artifact,
      blobs: st4.blobs,
      token: rwToken,
      nowMs: t0 + 8_000,
    });
    expect(r4.ok).toBe(false);

    expect(thresholdHits).toHaveLength(2);
    expect(thresholdHits[0]!.trigger).toBe("rate_limited");
    expect(thresholdHits[1]!.trigger).toBe("rate_limited");

    const act = await stub.getProposalActivity({
      token: telemetryToken,
      nowMs: t0 + 9_000,
    });
    expect(act.ok).toBe(true);
    if (!act.ok) return;
    expect(act.value.verifiedSubmissions).toBe(4);
    expect(act.value.distinctSigners).toBe(1);
    expect(act.value.admittedStages).toBe(1);
    expect(act.value.rateLimited).toBe(3);
    expect(act.value.refusalsByCategory).toEqual({ RateLimited: 3 });

    // 3. Critical storage band: telemetry never creates new windows or fails refusals/reads
    const status = await stub.getResourceStatus({
      token: telemetryToken,
      nowMs: t0 + 9_000,
    });
    expect(status.ok).toBe(true);
    if (!status.ok) return;
    // Tighten operatingStorageBudgetBytes below current DB size -> critical band
    const tinyBudget = Math.max(4_096, Math.floor(status.value.databaseSizeBytes * 0.9));
    await stub.setResourceLimits({
      operatingStorageBudgetBytes: tinyBudget,
      telemetryWindowSeconds: 60,
    });
    const critWindowTime = windowStart + 900_000 + 1_000;
    await runInDurableObject(stub, async (inst) => {
      inst.setClock(createFixedClock(critWindowTime));
    });
    const stCrit = await buildStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "crit-1",
      signerId: "agent",
      signerKey: agent,
      signedAt: critWindowTime,
    });
    const critRes = await stub.submitArtifact({
      artifact: stCrit.artifact,
      blobs: stCrit.blobs,
      token: rwToken,
      nowMs: critWindowTime,
    });
    expect(critRes.ok).toBe(false);
    if (!critRes.ok) expect(critRes.error.code).toBe("CapacityExceeded");

    // In critical band, no new window row was inserted AND getProposalActivity reports capacityBand="critical" & partial=true!
    const critAct = await stub.getProposalActivity({
      token: telemetryToken,
      nowMs: critWindowTime,
    });
    expect(critAct.ok).toBe(true);
    if (critAct.ok) {
      expect(critAct.value.capacityBand).toBe("critical");
      expect(critAct.value.partial).toBe(true);
    }
    const critWindowRows = await runInDurableObject(
      stub,
      async (_inst, state) => {
        return (
          state.storage.sql
            .exec<{ cnt: number }>(
              "SELECT COUNT(*) AS cnt FROM telemetry_windows WHERE window_start_ms = ?",
              windowStart + 900_000,
            )
            .toArray()[0]?.cnt ?? 0
        );
      },
    );
    expect(critWindowRows).toBe(0);
  });
});
