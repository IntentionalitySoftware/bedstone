import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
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
  type PromoteManifestUnsigned,
  type SignerEntry,
  type StageManifestUnsigned,
} from "@bedstone/core";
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

const REFUND_200 = JSON.stringify({ automatic_refund_limit_usd: 200 });
const REFUND_500 = JSON.stringify({ automatic_refund_limit_usd: 500 });

async function buildRefundStage(params: {
  readonly bedstoneId: string;
  readonly baseCommit: string;
  readonly policyRef: string;
  readonly stageId: string;
  readonly signerId: string;
  readonly signerKey: Awaited<ReturnType<typeof generateEd25519KeyPair>>;
  readonly signedAt: number;
  readonly ttlMs?: number;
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
    summary: `Raise refund limit (${params.stageId})`,
    target_ref: "main",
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

describe("Wave 3 (@bedstone/cloudflare workerd): 100-Agent Scenario, Fair Quotas & Boundary Invariant", () => {
  it("reproduces the 100-agent $200 -> $500 scenario with controls OFF (exact row counts + replay tombstones + zero drift)", async () => {
    const t0 = FUTURE_T0;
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
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName(`w3-100-agents-off-${crypto.randomUUID()}`),
    );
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

    const baseStatus = await stub.getResourceStatus({ token, nowMs: t0 });
    expect(baseStatus.ok).toBe(true);
    if (!baseStatus.ok) return;
    expect(baseStatus.value.inlineBlobCount).toBe(1); // $200 blob
    expect(baseStatus.value.pendingOutboxCount).toBe(1); // inception event

    // 100 distinct authorized signers stage the exact same $200 -> $500 edit (2-minute TTL)
    const ttlMs = 120_000;
    const submittedDigests: string[] = [];
    const submittedArtifacts: Array<{
      artifact: Record<string, unknown>;
      blobs: Record<string, Uint8Array>;
    }> = [];

    for (let i = 0; i < agents.length; i++) {
      const signerId = `agent-${String(i + 1).padStart(3, "0")}`;
      const staged = await buildRefundStage({
        bedstoneId,
        baseCommit: incDigest,
        policyRef: incDigest,
        stageId: `refund-500-${i + 1}`,
        signerId,
        signerKey: agents[i]!,
        signedAt: t0 + 1_000 + i,
        ttlMs,
      });
      const res = await stub.submitArtifact({
        artifact: staged.artifact,
        blobs: staged.blobs,
        token,
        nowMs: t0 + 1_000 + i,
      });
      expect(res.ok).toBe(true);
      if (res.ok) {
        submittedDigests.push(res.value.digest);
        submittedArtifacts.push({
          artifact: staged.artifact as unknown as Record<string, unknown>,
          blobs: staged.blobs,
        });
      }
    }
    expect(submittedDigests).toHaveLength(100);

    const afterSubmit = await stub.getResourceStatus({
      token,
      nowMs: t0 + 2_000,
    });
    expect(afterSubmit.ok).toBe(true);
    if (!afterSubmit.ok) return;
    // Exact additional counts excluding initial inception repository:
    expect(afterSubmit.value.openStagesCount).toBe(100);
    expect(afterSubmit.value.inlineBlobCount - baseStatus.value.inlineBlobCount).toBe(
      1,
    );
    expect(
      afterSubmit.value.pendingOutboxCount - baseStatus.value.pendingOutboxCount,
    ).toBe(100);
    expect(afterSubmit.value.tombstoneCount).toBe(0);

    // Advance clock past 2-minute TTL and run gcStages WITHOUT draining outbox
    const gcNow = t0 + 180_000;
    const gcRes = await stub.gcStages({ token, nowMs: gcNow });
    expect(gcRes.ok).toBe(true);
    if (!gcRes.ok) return;
    expect(gcRes.value.deletedStages).toHaveLength(100);
    expect(gcRes.value.deletedInlineBlobs).toHaveLength(1);
    expect(gcRes.value.nextAlarmAt).toBeNull();

    const afterGc = await stub.getResourceStatus({ token, nowMs: gcNow });
    expect(afterGc.ok).toBe(true);
    if (!afterGc.ok) return;
    expect(afterGc.value.openStagesCount).toBe(0);
    expect(afterGc.value.totalStagesCount).toBe(0);
    expect(afterGc.value.inlineBlobCount - baseStatus.value.inlineBlobCount).toBe(
      0,
    ); // $500 blob deleted, $200 blob preserved
    expect(
      afterGc.value.pendingOutboxCount - baseStatus.value.pendingOutboxCount,
    ).toBe(100); // Undelivered outbox rows untouched!
    expect(afterGc.value.tombstoneCount).toBe(100);

    // Replay of any collected stage MUST fail closed with BindingMismatch (tombstone intact)
    const replayRes = await stub.submitArtifact({
      artifact: submittedArtifacts[0]!.artifact,
      blobs: submittedArtifacts[0]!.blobs,
      token,
      nowMs: gcNow + 1_000,
    });
    expect(replayRes.ok).toBe(false);
    if (!replayRes.ok) expect(replayRes.error.code).toBe("BindingMismatch");

    // verifyAndRebuild confirms zero projection drift after 100-stage GC
    const rebuild = await stub.verifyAndRebuild({ token, nowMs: gcNow + 2_000 });
    expect(rebuild.ok).toBe(true);
    if (rebuild.ok) {
      expect(rebuild.value.divergenceDetected).toBe(false);
      expect(rebuild.value.artifactCount).toBe(1);
    }

    await runInDurableObject(stub, async (_inst, state) => {
      await state.storage.deleteAlarm();
    });
  }, 30_000);

  it("enforces atomic concurrency quotas, fair per-signer access, issuer isolation across delegates, and unverified-attribution immunity", async () => {
    const t0 = FUTURE_T0;
    const founder = await generateEd25519KeyPair();
    const issuerA = await generateEd25519KeyPair();
    const issuerB = await generateEd25519KeyPair();
    const honestSigner = await generateEd25519KeyPair();
    const noisySigner = await generateEd25519KeyPair();
    const fakeKey = await generateEd25519KeyPair();

    const poolAgents = await Promise.all(
      Array.from({ length: 30 }, () => generateEd25519KeyPair()),
    );

    const signers: Record<string, SignerEntry> = {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: founder.publicKeyBase64Url,
        roles: ["promoter", "steward"],
      },
      "issuer-a": {
        id: "issuer-a",
        algorithm: "ed25519",
        public_key: issuerA.publicKeyBase64Url,
        roles: ["stage"],
        delegation: {
          allowedKinds: ["stage"],
          maxTtlMs: 3_600_000,
        },
      },
      "issuer-b": {
        id: "issuer-b",
        algorithm: "ed25519",
        public_key: issuerB.publicKeyBase64Url,
        roles: ["stage"],
        delegation: {
          allowedKinds: ["stage"],
          maxTtlMs: 3_600_000,
        },
      },
      "honest-signer": {
        id: "honest-signer",
        algorithm: "ed25519",
        public_key: honestSigner.publicKeyBase64Url,
        roles: ["stage"],
      },
      "noisy-signer": {
        id: "noisy-signer",
        algorithm: "ed25519",
        public_key: noisySigner.publicKeyBase64Url,
        roles: ["stage"],
      },
    };
    for (let i = 0; i < poolAgents.length; i++) {
      const id = `pool-${i}`;
      signers[id] = {
        id,
        algorithm: "ed25519",
        public_key: poolAgents[i]!.publicKeyBase64Url,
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
      env.BEDSTONE_DO.idFromName(`w3-100-agents-on-${crypto.randomUUID()}`),
    );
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

    // 1. Configure tight per-repo, per-signer, and per-issuer quotas
    await runInDurableObject(stub, (instance) => {
      instance.setResourceLimits({
        maxConcurrentOperations: 40,
        maxOpenStagesPerRepo: 20,
        maxOpenStagesPerSigner: 2,
        maxOpenStagesPerIssuer: 5,
        signerMaxWritesPerWindow: 3,
        issuerMaxWritesPerWindow: 10,
      });
    });

    // 2. Unverified forged submissions claiming "honest-signer" MUST NOT charge honest-signer's quota!
    for (let i = 0; i < 6; i++) {
      const forged = await buildRefundStage({
        bedstoneId,
        baseCommit: incDigest,
        policyRef: incDigest,
        stageId: `forged-${i}`,
        signerId: "honest-signer",
        signerKey: fakeKey, // wrong key!
        signedAt: t0 + 100 + i,
      });
      const res = await stub.submitArtifact({
        artifact: forged.artifact,
        blobs: forged.blobs,
        token,
        nowMs: t0 + 100 + i,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        // Must be cryptographic rejection, NOT RateLimited/CapacityExceeded!
        expect(res.error.code).not.toBe("RateLimited");
        expect(res.error.code).not.toBe("CapacityExceeded");
      }
    }
    // honest-signer still has 100% of its quota (2 open stages allowed)
    for (let i = 0; i < 2; i++) {
      const legit = await buildRefundStage({
        bedstoneId,
        baseCommit: incDigest,
        policyRef: incDigest,
        stageId: `honest-${i}`,
        signerId: "honest-signer",
        signerKey: honestSigner,
        signedAt: t0 + 200 + i,
      });
      expect(
        (
          await stub.submitArtifact({
            artifact: legit.artifact,
            blobs: legit.blobs,
            token,
            nowMs: t0 + 200 + i,
          })
        ).ok,
      ).toBe(true);
    }

    // 3. Noisy signer hits maxOpenStagesPerSigner = 2 without starving independent signers
    for (let i = 0; i < 2; i++) {
      const s = await buildRefundStage({
        bedstoneId,
        baseCommit: incDigest,
        policyRef: incDigest,
        stageId: `noisy-${i}`,
        signerId: "noisy-signer",
        signerKey: noisySigner,
        signedAt: t0 + 300 + i,
      });
      expect(
        (
          await stub.submitArtifact({
            artifact: s.artifact,
            blobs: s.blobs,
            token,
            nowMs: t0 + 300 + i,
          })
        ).ok,
      ).toBe(true);
    }
    const noisy3 = await buildRefundStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "noisy-2",
      signerId: "noisy-signer",
      signerKey: noisySigner,
      signedAt: t0 + 305,
    });
    const noisy3Res = await stub.submitArtifact({
      artifact: noisy3.artifact,
      blobs: noisy3.blobs,
      token,
      nowMs: t0 + 305,
    });
    expect(noisy3Res.ok).toBe(false);
    if (!noisy3Res.ok) {
      expect(noisy3Res.error.code).toBe("CapacityExceeded");
      if (noisy3Res.error.code === "CapacityExceeded") {
        expect(noisy3Res.error.resource).toBe("open_stages_signer");
        expect(noisy3Res.error.retryable).toBe(true);
      }
    }

    // 4. One issuer (issuer-a) with 8 distinct delegate keys hits maxOpenStagesPerIssuer = 5
    //    WITHOUT starving issuer-b or independent direct signers!
    const submitDelegated = async (
      issuerId: string,
      issuerKey: Awaited<ReturnType<typeof generateEd25519KeyPair>>,
      delegateId: string,
      stageId: string,
      at: number,
    ) => {
      const delKey = await generateEd25519KeyPair();
      const certU: DelegationCertificateUnsigned = {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: bedstoneId,
        issuer_id: issuerId,
        policy_ref: incDigest,
        delegate_id: delegateId,
        delegate_algorithm: "ed25519",
        delegate_public_key: delKey.publicKeyBase64Url,
        allowed_kinds: ["stage"],
        issued_at: t0,
        not_before: t0,
        not_after: t0 + 600_000,
      };
      const certRes = await signDelegationCertificate(issuerKey.privateKey, certU);
      if (!certRes.ok) throw new Error(certRes.error.message);

      const { tree, treeDigest, blobs } = await makeTreeWithBlobs({
        "refunds.json": REFUND_500,
      });
      const stageU: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        stage_id: stageId,
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: at,
        tree,
        tree_digest: treeDigest,
        summary: `Delegated ${stageId}`,
        target_ref: "main",
      };
      const sigRes = await signArtifactWithDelegation(
        delKey.privateKey,
        certRes.value,
        stageU,
      );
      if (!sigRes.ok) throw new Error(sigRes.error.message);
      return stub.submitArtifact({
        artifact: { ...stageU, signatures: [sigRes.value] },
        blobs,
        token,
        nowMs: at,
      });
    };

    const issuerAResults = [];
    for (let i = 0; i < 8; i++) {
      issuerAResults.push(
        await submitDelegated(
          "issuer-a",
          issuerA,
          `del-a-${i}`,
          `del-a-stage-${i}`,
          t0 + 400 + i,
        ),
      );
    }
    expect(issuerAResults.filter((r) => r.ok)).toHaveLength(5);
    const issuerARefused = issuerAResults.filter((r) => !r.ok);
    expect(issuerARefused).toHaveLength(3);
    for (const r of issuerARefused) {
      if (!r.ok) {
        expect(r.error.code).toBe("CapacityExceeded");
        if (r.error.code === "CapacityExceeded") {
          expect(r.error.resource).toBe("open_stages_issuer");
        }
      }
    }

    // issuer-b's delegate STILL succeeds cleanly!
    const issuerBRes = await submitDelegated(
      "issuer-b",
      issuerB,
      "del-b-0",
      "del-b-stage-0",
      t0 + 500,
    );
    expect(issuerBRes.ok).toBe(true);

    // 5. Concurrent race: currently 2 (honest) + 2 (noisy) + 5 (issuer-a) + 1 (issuer-b) = 10 open stages.
    //    maxOpenStagesPerRepo = 20 -> exactly 10 slots left!
    //    Fire 25 simultaneous submissions via Promise.all from 25 distinct pool signers!
    const preRaceStatus = await stub.getResourceStatus({ token, nowMs: t0 + 600 });
    expect(preRaceStatus.ok).toBe(true);
    if (!preRaceStatus.ok) return;
    expect(preRaceStatus.value.openStagesCount).toBe(10);
    const preRaceOutbox = preRaceStatus.value.pendingOutboxCount;

    const preparedRace = await Promise.all(
      Array.from({ length: 25 }, (_, i) =>
        buildRefundStage({
          bedstoneId,
          baseCommit: incDigest,
          policyRef: incDigest,
          stageId: `race-${i}`,
          signerId: `pool-${i}`,
          signerKey: poolAgents[i]!,
          signedAt: t0 + 700 + i,
        }),
      ),
    );
    const raceOutcomes = await Promise.all(
      preparedRace.map((p, i) =>
        stub.submitArtifact({
          artifact: p.artifact,
          blobs: p.blobs,
          token,
          nowMs: t0 + 700 + i,
        }),
      ),
    );
    const raceSucceeded = raceOutcomes.filter((r) => r.ok);
    const raceRefused = raceOutcomes.filter((r) => !r.ok);
    // Atomic transactionSync recheck MUST admit EXACTLY 10 and refuse EXACTLY 15 — never 11!
    expect(raceSucceeded).toHaveLength(10);
    expect(raceRefused).toHaveLength(15);
    for (const r of raceRefused) {
      if (!r.ok) {
        expect(r.error.code).toBe("CapacityExceeded");
        if (r.error.code === "CapacityExceeded") {
          expect(r.error.resource).toBe("open_stages_repo");
        }
      }
    }

    const postRaceStatus = await stub.getResourceStatus({
      token,
      nowMs: t0 + 800,
    });
    expect(postRaceStatus.ok).toBe(true);
    if (!postRaceStatus.ok) return;
    expect(postRaceStatus.value.openStagesCount).toBe(20);
    // Refused submissions emitted ZERO artifact outbox events!
    expect(postRaceStatus.value.pendingOutboxCount).toBe(preRaceOutbox + 10);
  });

  it("handles retries of a single signed artifact vs. unique trees cleanly", async () => {
    const t0 = FUTURE_T0;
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
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyBase64Url,
            roles: ["stage"],
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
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
      env.BEDSTONE_DO.idFromName(`w3-retries-vs-unique-${crypto.randomUUID()}`),
    );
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

    await runInDurableObject(stub, (inst) => {
      inst.setResourceLimits({
        rateWindowMs: 10_000,
        repoMaxWritesPerWindow: 6,
        maxOpenStagesPerRepo: 50,
        maxOpenStagesPerSigner: 50,
      });
    });

    // Single signed artifact submitted 1 time + retried 7 times
    const singleStage = await buildRefundStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "retry-once",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 100,
      ttlMs: 30_000,
    });
    const first = await stub.submitArtifact({
      artifact: singleStage.artifact,
      blobs: singleStage.blobs,
      token,
      nowMs: t0 + 100,
    });
    expect(first.ok).toBe(true);

    // Next 4 retries are within repo write rate (6 total incl. inception? Wait: inception happened BEFORE setResourceLimits? No, same window!)
    let dupCount = 0;
    let rateLimitedCount = 0;
    for (let i = 0; i < 7; i++) {
      const retry = await stub.submitArtifact({
        artifact: singleStage.artifact,
        blobs: singleStage.blobs,
        token,
        nowMs: t0 + 110 + i,
      });
      expect(retry.ok).toBe(false);
      if (!retry.ok) {
        if (retry.error.code === "BindingMismatch") dupCount++;
        else if (retry.error.code === "RateLimited") rateLimitedCount++;
      }
    }
    expect(dupCount).toBeGreaterThanOrEqual(1);
    expect(rateLimitedCount).toBeGreaterThanOrEqual(1);

    const statusAfterRetries = await stub.getResourceStatus({
      token,
      nowMs: t0 + 200,
    });
    expect(statusAfterRetries.ok).toBe(true);
    if (!statusAfterRetries.ok) return;
    expect(statusAfterRetries.value.openStagesCount).toBe(1);
    expect(statusAfterRetries.value.pendingOutboxCount).toBe(2); // inception + 1 stage

    // Now advance window past rateWindowMs and submit 15 stages with UNIQUE trees (distinct inline blobs)
    await runInDurableObject(stub, (inst) => {
      inst.setResourceLimits({
        rateWindowMs: 10_000,
        repoMaxWritesPerWindow: 100,
        maxOpenStagesPerRepo: 50,
        maxOpenStagesPerSigner: 50,
      });
    });
    const uniqueStart = t0 + 15_000;
    for (let i = 0; i < 15; i++) {
      const uStage = await buildRefundStage({
        bedstoneId,
        baseCommit: incDigest,
        policyRef: incDigest,
        stageId: `unique-tree-${i}`,
        signerId: "agent",
        signerKey: agent,
        signedAt: uniqueStart + i,
        ttlMs: 20_000,
        treeFiles: {
          "refunds.json": JSON.stringify({
            automatic_refund_limit_usd: 501 + i,
          }),
        },
      });
      expect(
        (
          await stub.submitArtifact({
            artifact: uStage.artifact,
            blobs: uStage.blobs,
            token,
            nowMs: uniqueStart + i,
          })
        ).ok,
      ).toBe(true);
    }

    const beforeUniqueGc = await stub.getResourceStatus({
      token,
      nowMs: uniqueStart + 50,
    });
    expect(beforeUniqueGc.ok).toBe(true);
    if (!beforeUniqueGc.ok) return;
    expect(beforeUniqueGc.value.openStagesCount).toBe(16);
    expect(beforeUniqueGc.value.inlineBlobCount).toBe(17); // 1 base + 1 ($500) + 15 unique

    const gcUnique = await stub.gcStages({
      token,
      nowMs: uniqueStart + 60_000,
    });
    expect(gcUnique.ok).toBe(true);
    if (!gcUnique.ok) return;
    expect(gcUnique.value.deletedStages).toHaveLength(16);
    expect(gcUnique.value.deletedInlineBlobs).toHaveLength(16);

    const afterUniqueGc = await stub.getResourceStatus({
      token,
      nowMs: uniqueStart + 60_000,
    });
    expect(afterUniqueGc.ok).toBe(true);
    if (!afterUniqueGc.ok) return;
    expect(afterUniqueGc.value.openStagesCount).toBe(0);
    expect(afterUniqueGc.value.inlineBlobCount).toBe(1); // Only base $200 blob survives
    expect(afterUniqueGc.value.tombstoneCount).toBe(16);

    await runInDurableObject(stub, async (_inst, state) => {
      await state.storage.deleteAlarm();
    });
  });

  it("Boundary Invariant: host quotas and capacity refusals leave offline verifyRepository, verifyCheckpoint, and explainArtifact 100% identical", async () => {
    const t0 = FUTURE_T0;
    const founder = await generateEd25519KeyPair();
    const finance = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const hostCp = await generateEd25519KeyPair();
    const hostCpPkcs8 = bytesToBase64Url(
      new Uint8Array(await crypto.subtle.exportKey("pkcs8", hostCp.privateKey)),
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
          roles: ["stage"],
        },
        "host-cp": {
          id: "host-cp",
          algorithm: "ed25519",
          public_key: hostCp.publicKeyBase64Url,
          roles: ["observer"],
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
      policyQuorum: { k: 1, roles: ["promoter"] },
      approvalGates: [
        { scope: "finance", k: 1, refs: ["main"], distinctFromAuthor: true },
      ],
      checkpointPolicy: { signerIds: ["host-cp"], k: 1 },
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
    const token = await mintTestToken(bedstoneId, [
      "read",
      "stage",
      "append",
      "promote",
    ]);

    // Build identical signed artifacts for Repo A (tight quotas + refused extra stage) and Repo B (default quotas)
    const stage1 = await buildRefundStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "refund-proposal-1",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 1_000,
    });
    const stage1Digest = (
      (await digestManifest(
        stage1.artifact as unknown as Record<string, unknown>,
      )) as { ok: true; value: string }
    ).value;

    const refusedExtraStage = await buildRefundStage({
      bedstoneId,
      baseCommit: incDigest,
      policyRef: incDigest,
      stageId: "refund-proposal-refused",
      signerId: "agent",
      signerKey: agent,
      signedAt: t0 + 1_500,
    });

    const approveU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: t0 + 2_000,
      target_digest: stage1Digest,
      decision: "approved",
      scope: "finance",
    };
    const approveArt = {
      ...approveU,
      signatures: [await mustSignEd25519(finance, "finance", approveU)],
    };
    const approveDigest = (
      (await digestManifest(
        approveArt as unknown as Record<string, unknown>,
      )) as { ok: true; value: string }
    ).value;

    const promoteU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: t0 + 3_000,
      stage_digest: stage1Digest,
      tree_digest: stage1.treeDigest,
      approval_digests: [approveDigest],
    };
    const promoteArt = {
      ...promoteU,
      signatures: [await mustSignEd25519(founder, "founder", promoteU)],
    };

    const runScenario = async (name: string, tightQuotas: boolean) => {
      const stub = env.BEDSTONE_DO.get(
        env.BEDSTONE_DO.idFromName(`w3-boundary-${name}-${crypto.randomUUID()}`),
      );
      await runInDurableObject(stub, (inst) => {
        inst.setCheckpointSigner({ signerId: "host-cp", privateKey: hostCpPkcs8 });
        if (tightQuotas) {
          inst.setResourceLimits({
            maxOpenStagesPerRepo: 1,
            maxOpenStagesPerSigner: 1,
          });
        }
      });

      expect(
        (
          await stub.inception({
            artifact: inc,
            blobs: init.blobs,
            token,
            nowMs: t0,
          })
        ).ok,
      ).toBe(true);
      expect(
        (
          await stub.submitArtifact({
            artifact: stage1.artifact,
            blobs: stage1.blobs,
            token,
            nowMs: t0 + 1_000,
          })
        ).ok,
      ).toBe(true);

      if (tightQuotas) {
        // Refused stage MUST NEVER become a signed decision, advance checkpoint, or emit outbox event!
        const refused = await stub.submitArtifact({
          artifact: refusedExtraStage.artifact,
          blobs: refusedExtraStage.blobs,
          token,
          nowMs: t0 + 1_500,
        });
        expect(refused.ok).toBe(false);
        if (!refused.ok) expect(refused.error.code).toBe("CapacityExceeded");
      }

      expect(
        (
          await stub.submitArtifact({
            artifact: approveArt,
            token,
            nowMs: t0 + 2_000,
          })
        ).ok,
      ).toBe(true);
      const promoRes = await stub.submitArtifact({
        artifact: promoteArt,
        token,
        nowMs: t0 + 3_000,
      });
      expect(promoRes.ok).toBe(true);
      if (!promoRes.ok) throw new Error(promoRes.error.message);

      const exported = await stub.exportBundle({ token, nowMs: t0 + 4_000 });
      expect(exported.ok).toBe(true);
      if (!exported.ok) throw new Error(exported.error.message);
      return {
        ndjson: exported.value.ndjson,
        promoteDigest: promoRes.value.digest,
      };
    };

    const tight = await runScenario("tight", true);
    const relaxed = await runScenario("relaxed", false);

    // Offline decode, verifyRepository, verifyCheckpoint, and explainArtifact MUST match 100%!
    const decTight = await decodeBundle(tight.ndjson);
    const decRelaxed = await decodeBundle(relaxed.ndjson);
    expect(decTight.ok).toBe(true);
    expect(decRelaxed.ok).toBe(true);
    if (!decTight.ok || !decRelaxed.ok) return;

    const verTight = await verifyRepository(
      {
        expectedBedstoneId: bedstoneId,
        artifacts: decTight.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      { mode: "offline", verifyBlobs: true, ports: { blobs: decTight.value.blobStore } },
    );
    const verRelaxed = await verifyRepository(
      {
        expectedBedstoneId: bedstoneId,
        artifacts: decRelaxed.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      { mode: "offline", verifyBlobs: true, ports: { blobs: decRelaxed.value.blobStore } },
    );
    expect(verTight.ok).toBe(true);
    expect(verRelaxed.ok).toBe(true);
    if (!verTight.ok || !verRelaxed.ok) return;

    expect(verTight.value.refs).toEqual(verRelaxed.value.refs);
    expect(verTight.value.trees).toEqual(verRelaxed.value.trees);
    expect(verTight.value.artifacts.map((a) => a.digest)).toEqual(
      verRelaxed.value.artifacts.map((a) => a.digest),
    );

    expect(decTight.value.checkpoint).toBeDefined();
    expect(decRelaxed.value.checkpoint).toBeDefined();
    const cpTight = await verifyCheckpoint(
      { state: verTight.value, checkpoint: decTight.value.checkpoint! },
      { mode: "offline" },
    );
    const cpRelaxed = await verifyCheckpoint(
      { state: verRelaxed.value, checkpoint: decRelaxed.value.checkpoint! },
      { mode: "offline" },
    );
    expect(cpTight.ok).toBe(true);
    expect(cpRelaxed.ok).toBe(true);
    if (!cpTight.ok || !cpRelaxed.ok) return;
    expect(cpTight.value.checkpoint.checkpoint_version).toBe(
      cpRelaxed.value.checkpoint.checkpoint_version,
    );
    expect(cpTight.value.checkpoint.permanent_non_branch_digest).toBe(
      cpRelaxed.value.checkpoint.permanent_non_branch_digest,
    );
    expect(cpTight.value.checkpoint.refs).toEqual(cpRelaxed.value.checkpoint.refs);

    const expTight = await explainArtifact({
      state: verTight.value,
      subject: tight.promoteDigest,
      asOfMs: t0 + 10_000,
      source: "bundle",
      expectedBedstoneId: bedstoneId,
      checkpoint: {
        status: "verified",
        digest: cpTight.value.checkpointDigest,
        version: cpTight.value.checkpoint.checkpoint_version,
      },
      blobs: decTight.value.blobStore,
    });
    const expRelaxed = await explainArtifact({
      state: verRelaxed.value,
      subject: relaxed.promoteDigest,
      asOfMs: t0 + 10_000,
      source: "bundle",
      expectedBedstoneId: bedstoneId,
      checkpoint: {
        status: "verified",
        digest: cpRelaxed.value.checkpointDigest,
        version: cpRelaxed.value.checkpoint.checkpoint_version,
      },
      blobs: decRelaxed.value.blobStore,
    });
    expect(expTight.ok).toBe(true);
    expect(expRelaxed.ok).toBe(true);
    if (!expTight.ok || !expRelaxed.ok) return;
    expect(JSON.stringify(expTight.value)).toBe(JSON.stringify(expRelaxed.value));
    // Also confirm refund $200 -> $500 explained identically
    expect(expTight.value.changes[0]?.before).toBe(200);
    expect(expTight.value.changes[0]?.after).toBe(500);
  });
});
