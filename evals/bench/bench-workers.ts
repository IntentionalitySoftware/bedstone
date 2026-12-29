import os from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeTreeDigest,
  digestManifest,
  formatBedstoneId,
  sha256Hex,
  utf8Encode,
  type BedstoneError,
  type FileEntry,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PromoteManifestUnsigned,
  type Result,
  type SignedArtifact,
  type StageManifestUnsigned,
} from "../../packages/core/dist/index.js";
import { issueCapabilityTokenHs256 } from "../../packages/cloudflare/dist/tokens.js";
import {
  encodeBlobMapBase64Url,
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "../shared/crypto-fixtures.js";
import { hasCliFlag, parseCliFlagInt, SeededPrng } from "../shared/prng.js";
import {
  computeLatencyStats,
  formatMarkdownTable,
  formatNum,
  round2,
  round3,
  round4,
  type LatencyStats,
} from "../shared/stats.js";
import {
  EVAL_HMAC_SECRET,
  postEvalJson,
  startEvalWorker,
  type EvalWorkerHandle,
} from "../shared/wrangler-host.js";

export interface RepoSizeBenchEntry {
  readonly targetArtifacts: number;
  readonly actualArtifacts: number;
  readonly stage: LatencyStats;
  readonly promote: LatencyStats;
  readonly getFile: LatencyStats;
  readonly getFileInWorkerMeanMs: number;
  readonly searchFts: LatencyStats;
  readonly searchFtsInWorkerMeanMs: number;
}

export interface VerifyRebuildPoint {
  readonly artifactCount: number;
  readonly hostWallMs: number;
  readonly workerdMs: number;
  readonly msPerArtifact: number;
  readonly divergenceDetected: boolean;
}

export interface SpilloverBenchEntry {
  readonly label: string;
  readonly sizeBytes: number;
  readonly storage: string;
  readonly put: LatencyStats;
  readonly putMBs: number;
  readonly get: LatencyStats;
  readonly getMBs: number;
  readonly getInWorkerMeanMs: number;
}

export interface GcStagesBenchResult {
  readonly expiredStagesSeeded: number;
  readonly expiredR2Stages: number;
  readonly promotedStagesSeeded: number;
  readonly deletedStages: number;
  readonly deletedInlineBlobs: number;
  readonly deletedR2Blobs: number;
  readonly promotedPreserved: boolean;
  readonly postGcZeroDrift: boolean;
  readonly hostWallMs: number;
  readonly workerdMs: number;
  readonly msPerDeletedStage: number;
}

export interface CasContentionEntry {
  readonly concurrency: number;
  readonly stageConcurrentAllOk: boolean;
  readonly stageOkCount: number;
  readonly stageErrorCount: number;
  readonly stageElapsedMs: number;
  readonly promoteWinners: number;
  readonly promoteHeadMismatches: number;
  readonly promoteOtherErrors: number;
  readonly promoteUncaught: number;
  readonly promoteElapsedMs: number;
  readonly postCasZeroDrift: boolean;
  readonly invariantPassed: boolean;
}

export interface WorkersBenchReport {
  readonly metadata: {
    readonly timestamp: string;
    readonly hostname: string;
    readonly platform: string;
    readonly arch: string;
    readonly cpuModel: string;
    readonly cpuCores: number;
    readonly nodeVersion: string;
    readonly healthLoopbackP50Ms: number;
  };
  readonly repoScale: readonly RepoSizeBenchEntry[];
  readonly verifyAndRebuildCurve: {
    readonly points: readonly VerifyRebuildPoint[];
    readonly slopeMsPerArtifact: number;
    readonly interceptMs: number;
    readonly estimatedMaxArtifactsAt50msCpu: number;
    readonly estimatedMaxArtifactsAt30sCpu: number;
  };
  readonly spilloverCliff: readonly SpilloverBenchEntry[];
  readonly gcStages: GcStagesBenchResult;
  readonly casContention: readonly CasContentionEntry[];
  readonly elapsedMs: number;
}

async function mintToken(bedstoneId: string, nowMs: number): Promise<string> {
  const res = await issueCapabilityTokenHs256(
    {
      bedstoneId,
      scopes: ["read", "stage", "append", "promote"],
      keyId: "bench-admin",
      ttlMs: 86_400_000,
      nowMs,
    },
    EVAL_HMAC_SECRET,
  );
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

async function setupBenchRepo(
  worker: EvalWorkerHandle,
  repoKey: string,
  nowMs: number,
  extraFiles?: Record<string, string | Uint8Array>,
) {
  const founder = await generateP256KeyPair();
  const agent = await generateEd25519KeyPair();
  const steward = await generateEd25519KeyPair();

  const initFiles = await makeTreeWithBlobs({
    "canon/readme.md": "# Bedstone Workers Benchmark\nSigned cryptographic DAG truth marker_alpha.\n",
    "specs/governance.md": "# Governance Spec\nQuorum invariant check marker_beta.\n",
    ...extraFiles,
  });

  const incU: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: nowMs,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        founder: {
          id: "founder",
          algorithm: "webauthn-es256",
          public_key: founder.publicKeyJwk,
          roles: ["promoter", "steward", "contributor"],
        },
        agent: {
          id: "agent",
          algorithm: "ed25519",
          public_key: agent.publicKeyJwk,
          roles: ["stage"],
        },
        steward: {
          id: "steward",
          algorithm: "ed25519",
          public_key: steward.publicKeyJwk,
          roles: ["steward", "contributor"],
        },
      },
      promotionQuorum: { k: 1, distinctFromAuthor: true },
      deviceBoundOnly: true,
    },
    initial_tree: initFiles.tree,
    tree_digest: initFiles.treeDigest,
  };
  const incSig = await signArtifactWebAuthn(founder.privateKey, incU, {
    rpId: "bedstone.dev",
    signerId: "founder",
    signCount: 1,
  });
  const incArt: SignedArtifact = { ...incU, signatures: [incSig] };
  const incDigestRes = await digestManifest(incArt as unknown as Record<string, unknown>);
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const incDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(incDigest);
  const token = await mintToken(bedstoneId, nowMs);

  const res = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
    worker,
    "/eval/do-rpc",
    {
      repoKey,
      action: "inception",
      artifact: incArt,
      blobs: encodeBlobMapBase64Url(initFiles.blobs),
      token,
      nowMs,
    },
  );
  if (!res.data.ok) {
    throw new Error("Bench repo inception failed: " + JSON.stringify(res.data.error));
  }

  return {
    repoKey,
    bedstoneId,
    incDigest,
    token,
    founder,
    agent,
    steward,
    mainHead: incDigest,
    mainTree: { ...initFiles.tree } as Record<string, FileEntry>,
    signCount: 2,
    nowMs,
  };
}

async function seedNotesToCount(
  worker: EvalWorkerHandle,
  ctx: Awaited<ReturnType<typeof setupBenchRepo>>,
  currentCount: number,
  targetCount: number,
): Promise<number> {
  let count = currentCount;
  const BATCH = 25;
  while (count < targetCount) {
    const batchSize = Math.min(BATCH, targetCount - count);
    const items: Array<{ artifact: SignedArtifact; nowMs: number }> = [];
    for (let i = 0; i < batchSize; i++) {
      ctx.nowMs += 10;
      const idx = count + i;
      const nU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: ctx.bedstoneId,
        policy_ref: ctx.incDigest,
        parents: [ctx.mainHead],
        signed_at: ctx.nowMs,
        title: `Benchmark Note #${idx}`,
        body: `Bedstone benchmark corpus item ${idx} quorum invariant searchable_token_${idx % 10}`,
        tags: ["bench", `bucket${idx % 10}`],
      };
      const nArt: SignedArtifact = {
        ...nU,
        signatures: [await mustSignEd25519(ctx.steward, "steward", nU)],
      };
      items.push({ artifact: nArt, nowMs: ctx.nowMs });
    }
    const res = await postEvalJson<{ ok: boolean; results: Array<{ ok: boolean; code?: string }> }>(
      worker,
      "/eval/do-rpc",
      {
        repoKey: ctx.repoKey,
        action: "submitBatchSeq",
        items,
        token: ctx.token,
      },
    );
    const failed = res.data.results.find((r) => !r.ok);
    if (failed) {
      throw new Error("seedNotesToCount batch failed: " + JSON.stringify(failed));
    }
    count += batchSize;
  }
  return count;
}

function linearRegression(points: readonly { x: number; y: number }[]) {
  const n = points.length;
  if (n < 2) return { slope: 0, intercept: points[0]?.y ?? 0 };
  let sumX = 0;
  let sumY = 0;
  let sumXY = 0;
  let sumXX = 0;
  for (const p of points) {
    sumX += p.x;
    sumY += p.y;
    sumXY += p.x * p.y;
    sumXX += p.x * p.x;
  }
  const denom = n * sumXX - sumX * sumX;
  const slope = denom === 0 ? 0 : (n * sumXY - sumX * sumY) / denom;
  const intercept = (sumY - slope * sumX) / n;
  return { slope, intercept };
}

export async function runWorkersBench(opts?: {
  readonly samplesPerOp?: number;
  readonly quick?: boolean;
}): Promise<WorkersBenchReport> {
  const tStart = performance.now();
  const quick = opts?.quick ?? false;
  const samplesPerOp = opts?.samplesPerOp ?? (quick ? 10 : 20);
  const worker = await startEvalWorker({ requireTokens: true });

  try {
    // 0. Measure /health local loopback baseline
    const healthSamples: number[] = [];
    for (let i = 0; i < 5; i++) await worker.fetch("http://localhost/health");
    for (let i = 0; i < 30; i++) {
      const t0 = performance.now();
      const r = await worker.fetch("http://localhost/health");
      await r.json();
      healthSamples.push(performance.now() - t0);
    }
    const healthP50 = computeLatencyStats(healthSamples).p50Ms;

    // ── 1 & 2. Repo scale benchmarks (50, 250, 500, 1,000 artifacts) + verifyAndRebuild() scaling curve ──
    const scaleSizes = quick ? [50, 200] : [50, 250, 500, 1000];
    const opMeasureSizes = new Set(quick ? [50, 200] : [50, 250, 1000]);

    const baseClock = Date.now() + 3_600_000;
    const scaleCtx = await setupBenchRepo(
      worker,
      `bench-scale-${Date.now()}`,
      baseClock,
    );
    let currentArtifactCount = 1;
    const repoScale: RepoSizeBenchEntry[] = [];
    const rebuildPoints: VerifyRebuildPoint[] = [];

    for (const targetSize of scaleSizes) {
      // Reserve space for stage+promote samples if measuring ops at this size,
      // or measure verifyAndRebuild right at targetSize!
      currentArtifactCount = await seedNotesToCount(
        worker,
        scaleCtx,
        currentArtifactCount,
        targetSize,
      );

      // Measure verifyAndRebuild() right at exact targetSize (50, 250, 500, 1,000)
      const rebuildT0 = performance.now();
      const rebuildRes = await postEvalJson<{
        ok: boolean;
        workerdMs: number;
        error?: BedstoneError;
        value?: { artifactCount: number; divergenceDetected: boolean };
      }>(worker, "/eval/do-rpc", {
        repoKey: scaleCtx.repoKey,
        action: "verifyAndRebuild",
        token: scaleCtx.token,
        nowMs: scaleCtx.nowMs,
      });
      const rebuildWallMs = performance.now() - rebuildT0;
      if (!rebuildRes.data.ok || !rebuildRes.data.value) {
        throw new Error("verifyAndRebuild failed: " + JSON.stringify(rebuildRes.data.error));
      }
      rebuildPoints.push({
        artifactCount: rebuildRes.data.value.artifactCount,
        hostWallMs: round2(rebuildWallMs),
        workerdMs: round2(rebuildRes.data.workerdMs),
        msPerArtifact: round4(rebuildWallMs / rebuildRes.data.value.artifactCount),
        divergenceDetected: rebuildRes.data.value.divergenceDetected,
      });

      if (!opMeasureSizes.has(targetSize)) {
        continue;
      }

      // Measure stage() + promote() paired latency
      const stageSamples: number[] = [];
      const promoteSamples: number[] = [];
      const opPairs = targetSize >= 1000 ? Math.min(samplesPerOp, 15) : samplesPerOp;

      for (let i = 0; i < opPairs; i++) {
        scaleCtx.nowMs += 10;
        const content = utf8Encode(`# Scaled File ${targetSize}-${i}\nsearchable_token_${i % 10} payload=${i}\n`);
        const sha = await sha256Hex(content);
        const nextTree: Record<string, FileEntry> = {
          ...scaleCtx.mainTree,
          [`docs/f-${targetSize}-${i}.md`]: {
            sha256: sha,
            size: content.byteLength,
            mode: "100644",
          },
        };
        const td = (await computeTreeDigest(nextTree)) as { ok: true; value: string };
        const stU: StageManifestUnsigned = {
          format: 1,
          kind: "stage",
          bedstone_id: scaleCtx.bedstoneId,
          policy_ref: scaleCtx.incDigest,
          stage_id: `stg-${targetSize}-${i}`,
          base_commit: scaleCtx.mainHead,
          parents: [scaleCtx.mainHead],
          signed_at: scaleCtx.nowMs,
          tree: nextTree,
          tree_digest: td.value,
          summary: `Scale bench stage ${targetSize}-${i}`,
        };
        const stArt: SignedArtifact = {
          ...stU,
          signatures: [await mustSignEd25519(scaleCtx.agent, "agent", stU)],
        };
        const encodedBlobs = encodeBlobMapBase64Url({ [sha]: content });

        const stRes = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
          worker,
          "/eval/do-rpc",
          {
            repoKey: scaleCtx.repoKey,
            action: "submitArtifact",
            artifact: stArt,
            blobs: encodedBlobs,
            token: scaleCtx.token,
            nowMs: scaleCtx.nowMs,
          },
        );
        if (!stRes.data.ok) {
          throw new Error("Scale stage failed: " + JSON.stringify(stRes.data.error));
        }
        stageSamples.push(stRes.elapsedMs);
        currentArtifactCount++;

        scaleCtx.nowMs += 10;
        const prU: PromoteManifestUnsigned = {
          format: 1,
          kind: "promote",
          bedstone_id: scaleCtx.bedstoneId,
          ref: "main",
          parents: [scaleCtx.mainHead],
          policy_ref: scaleCtx.incDigest,
          signed_at: scaleCtx.nowMs,
          stage_digest: stRes.data.value.digest,
          tree_digest: td.value,
          message: `Promote scale ${targetSize}-${i}`,
        };
        const prArt: SignedArtifact = {
          ...prU,
          signatures: [
            await signArtifactWebAuthn(scaleCtx.founder.privateKey, prU, {
              rpId: "bedstone.dev",
              signerId: "founder",
              signCount: scaleCtx.signCount++,
            }),
          ],
        };
        const prRes = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
          worker,
          "/eval/do-rpc",
          {
            repoKey: scaleCtx.repoKey,
            action: "submitArtifact",
            artifact: prArt,
            token: scaleCtx.token,
            nowMs: scaleCtx.nowMs,
          },
        );
        if (!prRes.data.ok) {
          throw new Error("Scale promote failed: " + JSON.stringify(prRes.data.error));
        }
        promoteSamples.push(prRes.elapsedMs);
        scaleCtx.mainHead = prRes.data.value.digest;
        scaleCtx.mainTree = nextTree;
        currentArtifactCount++;
      }

      // Measure getFile() latency (per-request + in-workerd batch mean)
      const getFileSamples: number[] = [];
      for (let i = 0; i < samplesPerOp; i++) {
        const gfRes = await postEvalJson<{ ok: boolean }>(worker, "/eval/do-rpc", {
          repoKey: scaleCtx.repoKey,
          action: "getFile",
          path: "canon/readme.md",
          ref: "main",
          includeContent: true,
          token: scaleCtx.token,
          nowMs: scaleCtx.nowMs,
        });
        if (!gfRes.data.ok) throw new Error("getFile failed");
        getFileSamples.push(gfRes.elapsedMs);
      }
      const gfBatch = await postEvalJson<{ ok: boolean; workerdMs: number; repeat: number }>(
        worker,
        "/eval/do-rpc",
        {
          repoKey: scaleCtx.repoKey,
          action: "getFile",
          path: "canon/readme.md",
          ref: "main",
          includeContent: true,
          repeat: 100,
          token: scaleCtx.token,
          nowMs: scaleCtx.nowMs,
        },
      );

      // Measure search_fts latency (per-request + in-workerd batch mean)
      const searchSamples: number[] = [];
      for (let i = 0; i < samplesPerOp; i++) {
        const sRes = await postEvalJson<{ ok: boolean; hitCount: number }>(
          worker,
          "/eval/do-rpc",
          {
            repoKey: scaleCtx.repoKey,
            action: "search",
            query: `searchable_token_${i % 10}`,
            limit: 20,
            token: scaleCtx.token,
            nowMs: scaleCtx.nowMs,
          },
        );
        if (!sRes.data.ok) throw new Error("search failed");
        searchSamples.push(sRes.elapsedMs);
      }
      const sBatch = await postEvalJson<{ ok: boolean; workerdMs: number; repeat: number }>(
        worker,
        "/eval/do-rpc",
        {
          repoKey: scaleCtx.repoKey,
          action: "search",
          query: "searchable_token_3",
          limit: 20,
          repeat: 100,
          token: scaleCtx.token,
          nowMs: scaleCtx.nowMs,
        },
      );

      repoScale.push({
        targetArtifacts: targetSize,
        actualArtifacts: currentArtifactCount,
        stage: computeLatencyStats(stageSamples),
        promote: computeLatencyStats(promoteSamples),
        getFile: computeLatencyStats(getFileSamples),
        getFileInWorkerMeanMs: round4(gfBatch.data.workerdMs / gfBatch.data.repeat),
        searchFts: computeLatencyStats(searchSamples),
        searchFtsInWorkerMeanMs: round4(sBatch.data.workerdMs / sBatch.data.repeat),
      });
    }

    const reg = linearRegression(
      rebuildPoints.map((p) => ({ x: p.artifactCount, y: p.hostWallMs })),
    );
    const est50ms =
      reg.slope > 0 ? Math.max(0, Math.floor((50 - Math.max(0, reg.intercept)) / reg.slope)) : 0;
    const est30s =
      reg.slope > 0 ? Math.max(0, Math.floor((30_000 - Math.max(0, reg.intercept)) / reg.slope)) : 0;

    // ── 3. 64 KiB Spillover Cliff (63 KiB inline SQLite vs 65 KiB R2 vs 1 MiB R2) ──
    const spillCtx = await setupBenchRepo(
      worker,
      `bench-spill-${Date.now()}`,
      baseClock + 10_000_000,
    );
    const spillSpecs = [
      { label: "63 KiB (inline SQLite)", sizeBytes: 63 * 1024 },
      { label: "65 KiB (R2 spillover)", sizeBytes: 65 * 1024 },
      { label: "1 MiB (R2 spillover)", sizeBytes: 1024 * 1024 },
    ];
    const spilloverCliff: SpilloverBenchEntry[] = [];
    const blobSamples = quick ? 8 : 20;

    for (const spec of spillSpecs) {
      const putSamples: number[] = [];
      const getSamples: number[] = [];
      let storage = "";
      let lastSha = "";

      for (let i = 0; i < blobSamples; i++) {
        spillCtx.nowMs += 1;
        const putRes = await postEvalJson<{
          ok: boolean;
          value?: { sha256: string; storage: string; size: number };
          error?: BedstoneError;
        }>(worker, "/eval/do-rpc", {
          repoKey: spillCtx.repoKey,
          action: "putBlobSized",
          sizeBytes: spec.sizeBytes,
          bedstoneId: spillCtx.bedstoneId,
          token: spillCtx.token,
          nowMs: spillCtx.nowMs,
        });
        if (!putRes.data.ok || !putRes.data.value) {
          throw new Error("putBlobSized failed: " + JSON.stringify(putRes.data.error));
        }
        putSamples.push(putRes.elapsedMs);
        storage = putRes.data.value.storage;
        lastSha = putRes.data.value.sha256;

        const getRes = await postEvalJson<{ ok: boolean; storage?: string; error?: BedstoneError }>(
          worker,
          "/eval/do-rpc",
          {
            repoKey: spillCtx.repoKey,
            action: "getBlob",
            sha256: lastSha,
            token: spillCtx.token,
            nowMs: spillCtx.nowMs,
          },
        );
        if (!getRes.data.ok) {
          throw new Error("getBlob failed: " + JSON.stringify(getRes.data.error));
        }
        getSamples.push(getRes.elapsedMs);
      }

      const getBatchRepeat = spec.sizeBytes >= 1024 * 1024 ? 15 : 40;
      const getBatch = await postEvalJson<{ ok: boolean; workerdMs: number; repeat: number }>(
        worker,
        "/eval/do-rpc",
        {
          repoKey: spillCtx.repoKey,
          action: "getBlob",
          sha256: lastSha,
          repeat: getBatchRepeat,
          token: spillCtx.token,
          nowMs: spillCtx.nowMs,
        },
      );

      const putStats = computeLatencyStats(putSamples);
      const getStats = computeLatencyStats(getSamples);
      const sizeMiB = spec.sizeBytes / (1024 * 1024);

      spilloverCliff.push({
        label: spec.label,
        sizeBytes: spec.sizeBytes,
        storage,
        put: putStats,
        putMBs: putStats.meanMs > 0 ? round2(sizeMiB / (putStats.meanMs / 1000)) : 0,
        get: getStats,
        getMBs: getStats.meanMs > 0 ? round2(sizeMiB / (getStats.meanMs / 1000)) : 0,
        getInWorkerMeanMs: round4(getBatch.data.workerdMs / getBatch.data.repeat),
      });
    }

    // ── 4. gcStages() cleaning 250 expired unpromoted stages while preserving promoted stages ──
    const gcCtx = await setupBenchRepo(
      worker,
      `bench-gc-${Date.now()}`,
      baseClock + 20_000_000,
    );
    const expiredTarget = quick ? 50 : 250;
    const promotedTarget = 5;
    const promotedDigests: string[] = [];

    // Create 5 promoted stages (with short ttl_ms so we prove GC preserves them PAST ttl_ms!)
    for (let i = 0; i < promotedTarget; i++) {
      gcCtx.nowMs += 10;
      const content = utf8Encode(`# Promoted Stage ${i}\nMust survive GC forever.
`);
      const sha = await sha256Hex(content);
      const nextTree: Record<string, FileEntry> = {
        ...gcCtx.mainTree,
        [`promoted/p-${i}.md`]: { sha256: sha, size: content.byteLength, mode: "100644" },
      };
      const td = (await computeTreeDigest(nextTree)) as { ok: true; value: string };
      const stU: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: gcCtx.bedstoneId,
        policy_ref: gcCtx.incDigest,
        stage_id: `promo-stg-${i}`,
        base_commit: gcCtx.mainHead,
        parents: [gcCtx.mainHead],
        signed_at: gcCtx.nowMs,
        tree: nextTree,
        tree_digest: td.value,
        summary: `Promoted stage ${i}`,
        ttl_ms: 5_000,
      };
      const stArt: SignedArtifact = {
        ...stU,
        signatures: [await mustSignEd25519(gcCtx.agent, "agent", stU)],
      };
      const stRes = await postEvalJson<Result<{ digest: string }, BedstoneError>>(
        worker,
        "/eval/do-rpc",
        {
          repoKey: gcCtx.repoKey,
          action: "submitArtifact",
          artifact: stArt,
          blobs: encodeBlobMapBase64Url({ [sha]: content }),
          token: gcCtx.token,
          nowMs: gcCtx.nowMs,
        },
      );
      if (!stRes.data.ok) throw new Error("GC setup promoted stage failed");
      promotedDigests.push(stRes.data.value.digest);

      gcCtx.nowMs += 10;
      const prU: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: gcCtx.bedstoneId,
        ref: "main",
        parents: [gcCtx.mainHead],
        policy_ref: gcCtx.incDigest,
        signed_at: gcCtx.nowMs,
        stage_digest: stRes.data.value.digest,
        tree_digest: td.value,
        message: `Promote stage ${i}`,
      };
      const prArt: SignedArtifact = {
        ...prU,
        signatures: [
          await signArtifactWebAuthn(gcCtx.founder.privateKey, prU, {
            rpId: "bedstone.dev",
            signerId: "founder",
            signCount: gcCtx.signCount++,
          }),
        ],
      };
      const prRes = await postEvalJson<Result<{ digest: string }, BedstoneError>>(
        worker,
        "/eval/do-rpc",
        {
          repoKey: gcCtx.repoKey,
          action: "submitArtifact",
          artifact: prArt,
          token: gcCtx.token,
          nowMs: gcCtx.nowMs,
        },
      );
      if (!prRes.data.ok) throw new Error("GC setup promote failed");
      gcCtx.mainHead = prRes.data.value.digest;
      gcCtx.mainTree = nextTree;
    }

    // Seed 250 unpromoted stages (10% with >64 KiB R2 spillover blobs, 90% inline blobs)
    let expiredR2Count = 0;
    const GC_BATCH = 25;
    for (let start = 0; start < expiredTarget; start += GC_BATCH) {
      const batchItems: Array<{
        artifact: SignedArtifact;
        blobs: Record<string, string>;
        nowMs: number;
      }> = [];
      const end = Math.min(expiredTarget, start + GC_BATCH);
      for (let i = start; i < end; i++) {
        gcCtx.nowMs += 5;
        const isR2 = i % 10 === 0;
        if (isR2) expiredR2Count++;
        const content = isR2
          ? makeLargeTextBlob(`gc-r2-${i}`, 68_000)
          : utf8Encode(`# Expired Stage ${i}\nEphemeral unpromoted proposal ${i}.
`);
        const sha = await sha256Hex(content);
        const nextTree: Record<string, FileEntry> = {
          ...gcCtx.mainTree,
          [`ephemeral/e-${i}.md`]: { sha256: sha, size: content.byteLength, mode: "100644" },
        };
        const td = (await computeTreeDigest(nextTree)) as { ok: true; value: string };
        const stU: StageManifestUnsigned = {
          format: 1,
          kind: "stage",
          bedstone_id: gcCtx.bedstoneId,
          policy_ref: gcCtx.incDigest,
          stage_id: `exp-stg-${i}`,
          base_commit: gcCtx.mainHead,
          parents: [gcCtx.mainHead],
          signed_at: gcCtx.nowMs,
          tree: nextTree,
          tree_digest: td.value,
          summary: `Expired stage ${i}`,
          ttl_ms: 10_000,
        };
        const stArt: SignedArtifact = {
          ...stU,
          signatures: [await mustSignEd25519(gcCtx.agent, "agent", stU)],
        };
        batchItems.push({
          artifact: stArt,
          blobs: encodeBlobMapBase64Url({ [sha]: content }),
          nowMs: gcCtx.nowMs,
        });
      }
      const batchRes = await postEvalJson<{ ok: boolean; results: Array<{ ok: boolean; code?: string }> }>(
        worker,
        "/eval/do-rpc",
        {
          repoKey: gcCtx.repoKey,
          action: "submitBatchSeq",
          items: batchItems,
          token: gcCtx.token,
        },
      );
      const bad = batchRes.data.results.find((r) => !r.ok);
      if (bad) throw new Error("GC seed stage failed: " + JSON.stringify(bad));
    }

    // Advance clock past all TTLs and time gcStages()
    const gcNowMs = gcCtx.nowMs + 60_000;
    const gcT0 = performance.now();
    const gcRes = await postEvalJson<{
      ok: boolean;
      workerdMs: number;
      value?: {
        deletedStages: string[];
        deletedInlineBlobs: string[];
        deletedR2Blobs: string[];
      };
      error?: BedstoneError;
    }>(worker, "/eval/do-rpc", {
      repoKey: gcCtx.repoKey,
      action: "gcStages",
      token: gcCtx.token,
      nowMs: gcNowMs,
    });
    const gcHostWallMs = performance.now() - gcT0;
    if (!gcRes.data.ok || !gcRes.data.value) {
      throw new Error("gcStages failed: " + JSON.stringify(gcRes.data.error));
    }
    const deletedSet = new Set(gcRes.data.value.deletedStages);
    const promotedPreserved = promotedDigests.every((d) => !deletedSet.has(d));

    const postGcVerify = await postEvalJson<{
      ok: boolean;
      value?: { divergenceDetected: boolean };
    }>(worker, "/eval/do-rpc", {
      repoKey: gcCtx.repoKey,
      action: "verifyAndRebuild",
      token: gcCtx.token,
      nowMs: gcNowMs,
    });
    const postGcZeroDrift =
      postGcVerify.data.ok && postGcVerify.data.value?.divergenceDetected === false;

    const gcStages: GcStagesBenchResult = {
      expiredStagesSeeded: expiredTarget,
      expiredR2Stages: expiredR2Count,
      promotedStagesSeeded: promotedTarget,
      deletedStages: gcRes.data.value.deletedStages.length,
      deletedInlineBlobs: gcRes.data.value.deletedInlineBlobs.length,
      deletedR2Blobs: gcRes.data.value.deletedR2Blobs.length,
      promotedPreserved,
      postGcZeroDrift,
      hostWallMs: round2(gcHostWallMs),
      workerdMs: round2(gcRes.data.workerdMs),
      msPerDeletedStage: round4(
        gcHostWallMs / Math.max(1, gcRes.data.value.deletedStages.length),
      ),
    };

    // ── 5. Concurrent CAS Contention (N parallel stage() and competing promote() requests) ──
    const casLevels = quick ? [8, 16] : [16, 32];
    const casContention: CasContentionEntry[] = [];
    const prng = new SeededPrng(0xca5001);

    for (const N of casLevels) {
      const casCtx = await setupBenchRepo(
        worker,
        `bench-cas-${N}-${Date.now()}`,
        baseClock + 30_000_000 + N * 1_000_000,
      );
      casCtx.nowMs += 100;

      // Build N distinct parallel stage() requests against the same base_commit
      const stageItems: Array<{
        artifact: SignedArtifact;
        blobs: Record<string, string>;
        nowMs: number;
        treeDigest: string;
      }> = [];
      for (let i = 0; i < N; i++) {
        const content = utf8Encode(`# CAS Stage ${i} (N=${N}) nonce=${prng.hex(8)}
`);
        const sha = await sha256Hex(content);
        const nextTree: Record<string, FileEntry> = {
          ...casCtx.mainTree,
          [`cas/attempt-${i}.md`]: { sha256: sha, size: content.byteLength, mode: "100644" },
        };
        const td = (await computeTreeDigest(nextTree)) as { ok: true; value: string };
        const stU: StageManifestUnsigned = {
          format: 1,
          kind: "stage",
          bedstone_id: casCtx.bedstoneId,
          policy_ref: casCtx.incDigest,
          stage_id: `cas-stg-${N}-${i}`,
          base_commit: casCtx.mainHead,
          parents: [casCtx.mainHead],
          signed_at: casCtx.nowMs + i,
          tree: nextTree,
          tree_digest: td.value,
          summary: `Concurrent stage ${i}`,
        };
        const stArt: SignedArtifact = {
          ...stU,
          signatures: [await mustSignEd25519(casCtx.agent, "agent", stU)],
        };
        stageItems.push({
          artifact: stArt,
          blobs: encodeBlobMapBase64Url({ [sha]: content }),
          nowMs: casCtx.nowMs + i,
          treeDigest: td.value,
        });
      }

      const stConcurrent = await postEvalJson<{
        ok: boolean;
        elapsedMs: number;
        outcomes: Array<{ status: string; digest?: string; code?: string }>;
      }>(worker, "/eval/do-rpc", {
        repoKey: casCtx.repoKey,
        action: "concurrentSubmit",
        items: stageItems.map(({ artifact, blobs, nowMs }) => ({ artifact, blobs, nowMs })),
        token: casCtx.token,
      });

      const stageOk = stConcurrent.data.outcomes.filter((o) => o.status === "ok");
      const stageErr = stConcurrent.data.outcomes.filter((o) => o.status !== "ok");

      // Build N competing promote() requests all trying to advance main from the SAME head!
      casCtx.nowMs += 1000;
      const promoItems: Array<{ artifact: SignedArtifact; nowMs: number }> = [];
      for (let i = 0; i < stageOk.length; i++) {
        const stDigest = stageOk[i]!.digest!;
        const td = stageItems[i]!.treeDigest;
        const prU: PromoteManifestUnsigned = {
          format: 1,
          kind: "promote",
          bedstone_id: casCtx.bedstoneId,
          ref: "main",
          parents: [casCtx.mainHead],
          policy_ref: casCtx.incDigest,
          signed_at: casCtx.nowMs + i,
          stage_digest: stDigest,
          tree_digest: td,
          message: `Competing promote ${i} of ${N}`,
        };
        const prArt: SignedArtifact = {
          ...prU,
          signatures: [
            await signArtifactWebAuthn(casCtx.founder.privateKey, prU, {
              rpId: "bedstone.dev",
              signerId: "founder",
              signCount: casCtx.signCount++,
            }),
          ],
        };
        promoItems.push({ artifact: prArt, nowMs: casCtx.nowMs + i });
      }

      const prConcurrent = await postEvalJson<{
        ok: boolean;
        elapsedMs: number;
        outcomes: Array<{ status: string; digest?: string; code?: string }>;
      }>(worker, "/eval/do-rpc", {
        repoKey: casCtx.repoKey,
        action: "concurrentSubmit",
        items: promoItems,
        token: casCtx.token,
      });

      const winners = prConcurrent.data.outcomes.filter((o) => o.status === "ok").length;
      const headMismatches = prConcurrent.data.outcomes.filter(
        (o) => o.status === "err" && o.code === "HeadMismatch",
      ).length;
      const otherErrors = prConcurrent.data.outcomes.filter(
        (o) => o.status === "err" && o.code !== "HeadMismatch",
      ).length;
      const uncaught = prConcurrent.data.outcomes.filter((o) => o.status === "threw").length;

      const postCasVerify = await postEvalJson<{
        ok: boolean;
        value?: { divergenceDetected: boolean };
      }>(worker, "/eval/do-rpc", {
        repoKey: casCtx.repoKey,
        action: "verifyAndRebuild",
        token: casCtx.token,
        nowMs: casCtx.nowMs + 2000,
      });
      const postCasZeroDrift =
        postCasVerify.data.ok && postCasVerify.data.value?.divergenceDetected === false;

      casContention.push({
        concurrency: N,
        stageConcurrentAllOk: stageOk.length === N && stageErr.length === 0,
        stageOkCount: stageOk.length,
        stageErrorCount: stageErr.length,
        stageElapsedMs: round2(stConcurrent.elapsedMs),
        promoteWinners: winners,
        promoteHeadMismatches: headMismatches,
        promoteOtherErrors: otherErrors,
        promoteUncaught: uncaught,
        promoteElapsedMs: round2(prConcurrent.elapsedMs),
        postCasZeroDrift,
        invariantPassed:
          stageOk.length === N &&
          winners === 1 &&
          headMismatches === N - 1 &&
          otherErrors === 0 &&
          uncaught === 0 &&
          postCasZeroDrift,
      });
    }

    const cpus = os.cpus();
    return {
      metadata: {
        timestamp: new Date().toISOString(),
        hostname: os.hostname(),
        platform: `${os.platform()} ${os.release()}`,
        arch: os.arch(),
        cpuModel: cpus[0]?.model ?? "unknown",
        cpuCores: cpus.length,
        nodeVersion: process.version,
        healthLoopbackP50Ms: round3(healthP50),
      },
      repoScale,
      verifyAndRebuildCurve: {
        points: rebuildPoints,
        slopeMsPerArtifact: round4(reg.slope),
        interceptMs: round2(reg.intercept),
        estimatedMaxArtifactsAt50msCpu: est50ms,
        estimatedMaxArtifactsAt30sCpu: est30s,
      },
      spilloverCliff,
      gcStages,
      casContention,
      elapsedMs: round2(performance.now() - tStart),
    };
  } finally {
    await worker.dispose();
  }
}

export function formatWorkersBenchMarkdown(report: WorkersBenchReport): string {
  const scaleRows: string[][] = [];
  for (const r of report.repoScale) {
    scaleRows.push(
      [
        `${r.targetArtifacts} artifacts`,
        "stage()",
        `${formatNum(r.stage.p50Ms, 2)} ms`,
        `${formatNum(r.stage.p95Ms, 2)} ms`,
        `${formatNum(r.stage.p99Ms, 2)} ms`,
        `${formatNum(r.stage.meanMs, 2)} ms`,
      ],
      [
        `${r.targetArtifacts} artifacts`,
        "promote()",
        `${formatNum(r.promote.p50Ms, 2)} ms`,
        `${formatNum(r.promote.p95Ms, 2)} ms`,
        `${formatNum(r.promote.p99Ms, 2)} ms`,
        `${formatNum(r.promote.meanMs, 2)} ms`,
      ],
      [
        `${r.targetArtifacts} artifacts`,
        "getFile()",
        `${formatNum(r.getFile.p50Ms, 2)} ms`,
        `${formatNum(r.getFile.p95Ms, 2)} ms`,
        `${formatNum(r.getFile.p99Ms, 2)} ms`,
        `${formatNum(r.getFile.meanMs, 2)} ms (RPC ${formatNum(r.getFileInWorkerMeanMs, 3)} ms)`,
      ],
      [
        `${r.targetArtifacts} artifacts`,
        "search_fts",
        `${formatNum(r.searchFts.p50Ms, 2)} ms`,
        `${formatNum(r.searchFts.p95Ms, 2)} ms`,
        `${formatNum(r.searchFts.p99Ms, 2)} ms`,
        `${formatNum(r.searchFts.meanMs, 2)} ms (RPC ${formatNum(r.searchFtsInWorkerMeanMs, 3)} ms)`,
      ],
    );
  }

  const curveRows = report.verifyAndRebuildCurve.points.map((p) => [
    String(p.artifactCount),
    `${formatNum(p.hostWallMs, 2)} ms`,
    `${formatNum(p.workerdMs, 2)} ms`,
    `${formatNum(p.msPerArtifact, 4)} ms/art`,
    p.divergenceDetected ? "DRIFT" : "0 drift",
  ]);

  const spillRows = report.spilloverCliff.map((s) => [
    s.label,
    s.storage,
    `${formatNum(s.put.p50Ms, 2)} / ${formatNum(s.put.p95Ms, 2)} / ${formatNum(s.put.p99Ms, 2)} ms (${formatNum(s.putMBs, 1)} MB/s)`,
    `${formatNum(s.get.p50Ms, 2)} / ${formatNum(s.get.p95Ms, 2)} / ${formatNum(s.get.p99Ms, 2)} ms (${formatNum(s.getMBs, 1)} MB/s, RPC ${formatNum(s.getInWorkerMeanMs, 3)} ms)`,
  ]);

  const casRows = report.casContention.map((c) => [
    `N = ${c.concurrency}`,
    `${c.stageOkCount}/${c.concurrency} ok (${formatNum(c.stageElapsedMs, 1)} ms)`,
    `${c.promoteWinners} win / ${c.promoteHeadMismatches} HeadMismatch / ${c.promoteOtherErrors + c.promoteUncaught} err (${formatNum(c.promoteElapsedMs, 1)} ms)`,
    c.invariantPassed ? "PASS" : "FAIL",
  ]);

  return [
    "# Bedstone Cloudflare BedstoneDO SQLite + R2 Scale Benchmarks (workerd)",
    `Host: ${report.metadata.hostname} | CPU: ${report.metadata.cpuModel} | /health loopback p50: ${report.metadata.healthLoopbackP50Ms} ms`,
    "",
    "### 1. Operation Latency vs. Repo Size (p50 / p95 / p99)",
    formatMarkdownTable(
      ["Repo Size", "Operation", "p50", "p95", "p99", "Mean (in-DO RPC)"],
      scaleRows,
      ["left", "left", "right", "right", "right", "right"],
    ),
    "",
    "### 2. verifyAndRebuild() Scaling Curve",
    formatMarkdownTable(
      ["Artifacts", "Total Wall (ms)", "workerd (ms)", "ms / Artifact", "Integrity"],
      curveRows,
    ),
    `Linear slope: **${report.verifyAndRebuildCurve.slopeMsPerArtifact} ms/artifact** (intercept ${report.verifyAndRebuildCurve.interceptMs} ms) -> ~**${report.verifyAndRebuildCurve.estimatedMaxArtifactsAt50msCpu}** artifacts @ 50 ms Workers CPU, ~**${report.verifyAndRebuildCurve.estimatedMaxArtifactsAt30sCpu.toLocaleString("en-US")}** artifacts @ 30 s Workers Paid max CPU.`,
    "",
    "### 3. 64 KiB Blob Spillover Cliff (SQLite Inline vs. R2)",
    formatMarkdownTable(
      ["Blob Size", "Tier", "putBlob p50/p95/p99 (MB/s)", "getBlob p50/p95/p99 (MB/s)"],
      spillRows,
      ["left", "left", "right", "right"],
    ),
    "",
    "### 4. gcStages() Expired Stage Cleanup",
    `Cleaned **${report.gcStages.deletedStages}/${report.gcStages.expiredStagesSeeded}** expired unpromoted stages (${report.gcStages.deletedInlineBlobs} inline + ${report.gcStages.deletedR2Blobs} R2 blobs) in **${report.gcStages.hostWallMs} ms** (workerd: ${report.gcStages.workerdMs} ms, ${report.gcStages.msPerDeletedStage} ms/stage). Promoted preserved (${report.gcStages.promotedStagesSeeded}/${report.gcStages.promotedStagesSeeded}): **${report.gcStages.promotedPreserved}** | Post-GC zero drift: **${report.gcStages.postGcZeroDrift}**.`,
    "",
    "### 5. Concurrent CAS Contention (Same BedstoneDO)",
    formatMarkdownTable(
      ["Concurrency", "Parallel stage()", "Competing promote() CAS", "Status"],
      casRows,
      ["left", "right", "right", "right"],
    ),
  ].join("\n");
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const samples = parseCliFlagInt(process.argv, "samples", 20);
  const quick = hasCliFlag(process.argv, "quick");
  const asJson = hasCliFlag(process.argv, "json");
  const report = await runWorkersBench({ samplesPerOp: samples, quick });
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatWorkersBenchMarkdown(report));
  }
  const casFailed = report.casContention.some((c) => !c.invariantPassed);
  if (casFailed || !report.gcStages.promotedPreserved || !report.gcStages.postGcZeroDrift) {
    process.exit(1);
  }
}
