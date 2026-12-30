import os from "node:os";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  bytesToBase64Url,
  computeTreeDigest,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  sha256Hex,
  utf8Encode,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type BedstoneError,
  type FileEntry,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type Result,
  type SignedArtifact,
  type SignedCheckpoint,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "../../packages/core/dist/index.js";
import { issueCapabilityTokenHs256 } from "../../packages/cloudflare/dist/tokens.js";
import {
  encodeBlobMapBase64Url,
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
} from "../shared/crypto-fixtures.js";
import { hasCliFlag, parseCliFlagInt } from "../shared/prng.js";
import {
  computeLatencyStats,
  formatMarkdownTable,
  formatNum,
  round2,
  type LatencyStats,
} from "../shared/stats.js";
import {
  EVAL_HMAC_SECRET,
  postEvalJson,
  startEvalWorker,
  type EvalWorkerHandle,
} from "../shared/wrangler-host.js";
import type { SqlCallMetrics, SqlQueryBreakdown } from "../workers/eval-worker.js";

export interface OpScaleMeasurement {
  readonly workerd: LatencyStats;
  readonly hostWall: LatencyStats;
  readonly sqlQueryCount: number;
  readonly sqlRowsReadP50: number;
  readonly sqlRowsReadMax: number;
  readonly sqlRowsWrittenP50: number;
  readonly topQueriesByRowsRead: readonly SqlQueryBreakdown[];
}

export interface CheckpointScalePoint {
  readonly priorPermanentNonBranchCount: number;
  readonly totalArtifactsBeforeMeasure: number;
  readonly checkpointSigning: "off" | "on";
  readonly fixedTreeFileCount: number;
  readonly verifiedCheckpointVersion: number | null;
  readonly verifiedCheckpointPermCount: number | null;
  readonly stage: OpScaleMeasurement;
  readonly promote: OpScaleMeasurement;
}

export interface CheckpointScaleBenchReport {
  readonly metadata: {
    readonly timestamp: string;
    readonly runtime: "workerd";
    readonly hostname: string;
    readonly platform: string;
    readonly arch: string;
    readonly cpuModel: string;
    readonly cpuCores: number;
    readonly nodeVersion: string;
    readonly warmupPairs: number;
    readonly samplePairs: number;
    readonly fixedTreeFileCount: number;
  };
  readonly points: readonly CheckpointScalePoint[];
  readonly elapsedMs: number;
}

async function mintToken(bedstoneId: string, nowMs: number): Promise<string> {
  const res = await issueCapabilityTokenHs256(
    {
      bedstoneId,
      scopes: ["read", "stage", "append", "promote"],
      keyId: "bench-cp-admin",
      ttlMs: 86_400_000,
      nowMs,
    },
    EVAL_HMAC_SECRET,
  );
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

async function setupFixedTreeRepo(
  worker: EvalWorkerHandle,
  repoKey: string,
  baseClock: number,
) {
  const founder = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();
  const steward = await generateEd25519KeyPair();
  const hostCp = await generateEd25519KeyPair();
  const hostCpPkcs8 = bytesToBase64Url(
    new Uint8Array(await crypto.subtle.exportKey("pkcs8", hostCp.privateKey)),
  );

  // Fixed 10-file tree (~16 KiB total)
  const initialFiles: Record<string, string> = {
    "config/limits.json": JSON.stringify({ iteration: 0, threshold: 200 }) + "\n",
    "config/service.json": JSON.stringify({ name: "fixed-tree-bench", version: 1 }) + "\n",
  };
  for (let i = 0; i < 8; i++) {
    initialFiles[`docs/section-${i}.md`] =
      `# Section ${i}\n` + `Fixed benchmark corpus line for section ${i}.\n`.repeat(40);
  }
  const initTree = await makeTreeWithBlobs(initialFiles);

  const baseSigners: Policy["signers"] = {
    founder: {
      id: "founder",
      algorithm: "ed25519",
      public_key: founder.publicKeyBase64Url,
      roles: ["promoter", "steward", "contributor", "approver"],
    },
    agent: {
      id: "agent",
      algorithm: "ed25519",
      public_key: agent.publicKeyBase64Url,
      roles: ["stage"],
    },
    steward: {
      id: "steward",
      algorithm: "ed25519",
      public_key: steward.publicKeyBase64Url,
      roles: ["steward", "contributor", "approver"],
    },
    "host-cp": {
      id: "host-cp",
      algorithm: "ed25519",
      public_key: hostCp.publicKeyBase64Url,
      roles: ["observer"],
    },
  };

  const basePolicy: Policy = {
    signers: baseSigners,
    promotionQuorum: { k: 1, roles: ["promoter"] },
    policyQuorum: { k: 1, roles: ["promoter"] },
  };

  let nowMs = baseClock;
  const incU: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: nowMs,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: basePolicy,
    initial_tree: initTree.tree,
    tree_digest: initTree.treeDigest,
  };
  const incArt: SignedArtifact = {
    ...incU,
    signatures: [await mustSignEd25519(founder, "founder", incU)],
  };
  const incDigestRes = await digestManifest(incArt as unknown as Record<string, unknown>);
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const incDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(incDigest);
  const token = await mintToken(bedstoneId, nowMs);

  const incRes = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
    worker,
    "/eval/do-rpc",
    {
      repoKey,
      instrumented: true,
      action: "inception",
      artifact: incArt,
      blobs: encodeBlobMapBase64Url(initTree.blobs),
      token,
      nowMs,
    },
  );
  if (!incRes.data.ok) {
    throw new Error("Inception failed: " + JSON.stringify(incRes.data.error));
  }

  // Create 1 seed stage as a stable approval/alert target (excluded from permanent non-branch count)
  nowMs += 10;
  const seedStageU: StageManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "stage",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    stage_id: "seed-target-stage",
    base_commit: incDigest,
    parents: [incDigest],
    signed_at: nowMs,
    tree: initTree.tree,
    tree_digest: initTree.treeDigest,
    summary: "Seed stage target for approval artifacts",
  };
  const seedStageArt: SignedArtifact = {
    ...seedStageU,
    signatures: [await mustSignEd25519(agent, "agent", seedStageU)],
  };
  const seedStageRes = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
    worker,
    "/eval/do-rpc",
    {
      repoKey,
      instrumented: true,
      action: "submitArtifact",
      artifact: seedStageArt,
      token,
      nowMs,
    },
  );
  if (!seedStageRes.data.ok) {
    throw new Error("Seed stage failed: " + JSON.stringify(seedStageRes.data.error));
  }

  return {
    repoKey,
    bedstoneId,
    incDigest,
    activePolicyDigest: incDigest,
    mainHead: incDigest,
    mainTree: { ...initTree.tree } as Record<string, FileEntry>,
    seedStageDigest: seedStageRes.data.value.digest,
    basePolicy,
    token,
    founder,
    agent,
    steward,
    hostCpPkcs8,
    nowMs,
  };
}

async function seedPermanentNonBranchArtifacts(
  worker: EvalWorkerHandle,
  ctx: Awaited<ReturnType<typeof setupFixedTreeRepo>>,
  targetCount: number,
): Promise<void> {
  const BATCH = 100;
  let seeded = 0;
  while (seeded < targetCount) {
    const batchSize = Math.min(BATCH, targetCount - seeded);
    const items: Array<{ artifact: SignedArtifact; nowMs: number }> = [];
    for (let i = 0; i < batchSize; i++) {
      ctx.nowMs += 5;
      const idx = seeded + i;
      const kindBucket = idx % 4;
      let unsigned:
        | NoteManifestUnsigned
        | ApprovalManifestUnsigned
        | AlertManifestUnsigned
        | TicketDeltaManifestUnsigned;
      if (kindBucket === 0) {
        unsigned = {
          format: FORMAT_VERSION,
          kind: "note",
          bedstone_id: ctx.bedstoneId,
          policy_ref: ctx.activePolicyDigest,
          parents: [ctx.mainHead],
          signed_at: ctx.nowMs,
          title: `Note ${idx}`,
          body: `Permanent non-branch note #${idx}`,
          tags: ["bench"],
        };
      } else if (kindBucket === 1) {
        unsigned = {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: ctx.bedstoneId,
          policy_ref: ctx.activePolicyDigest,
          parents: [ctx.mainHead],
          signed_at: ctx.nowMs,
          target_digest: ctx.seedStageDigest,
          decision: "approved",
          comment: `Approval #${idx}`,
        };
      } else if (kindBucket === 2) {
        unsigned = {
          format: FORMAT_VERSION,
          kind: "alert",
          bedstone_id: ctx.bedstoneId,
          policy_ref: ctx.activePolicyDigest,
          parents: [ctx.mainHead],
          signed_at: ctx.nowMs,
          severity: "info",
          code: "bench-audit",
          message: `Alert #${idx}`,
          target_digests: [ctx.mainHead],
        };
      } else {
        unsigned = {
          format: FORMAT_VERSION,
          kind: "ticket_delta",
          bedstone_id: ctx.bedstoneId,
          policy_ref: ctx.activePolicyDigest,
          parents: [ctx.mainHead],
          signed_at: ctx.nowMs,
          ticket_id: `T-${idx % 50}`,
          ...(idx < 200 ? { title: `Bench Ticket ${idx % 50}`, status: "open" as const } : {}),
          comment: `Delta #${idx}`,
        };
      }
      const sig = await mustSignEd25519(ctx.steward, "steward", unsigned);
      items.push({
        artifact: { ...unsigned, signatures: [sig] } as SignedArtifact,
        nowMs: ctx.nowMs,
      });
    }

    const batchRes = await postEvalJson<{
      ok: boolean;
      results: Array<{ ok: boolean; code?: string }>;
    }>(worker, "/eval/do-rpc", {
      repoKey: ctx.repoKey,
      instrumented: true,
      action: "submitBatchSeq",
      items,
      token: ctx.token,
    });
    const failed = batchRes.data.results.find((r) => !r.ok);
    if (failed) {
      throw new Error(`Seed permanent batch failed at ${seeded}: ${JSON.stringify(failed)}`);
    }
    seeded += batchSize;
  }
}

async function applyModePolicy(
  worker: EvalWorkerHandle,
  ctx: Awaited<ReturnType<typeof setupFixedTreeRepo>>,
  checkpointSigning: "off" | "on",
): Promise<void> {
  if (checkpointSigning === "on") {
    await postEvalJson(worker, "/eval/do-rpc", {
      repoKey: ctx.repoKey,
      instrumented: true,
      action: "setCheckpointSigner",
      checkpointSigner: {
        signerId: "host-cp",
        privateKey: ctx.hostCpPkcs8,
      },
    });
  } else {
    await postEvalJson(worker, "/eval/do-rpc", {
      repoKey: ctx.repoKey,
      instrumented: true,
      action: "setCheckpointSigner",
      checkpointSigner: null,
    });
  }

  ctx.nowMs += 10;
  const nextPolicy: Policy =
    checkpointSigning === "on"
      ? {
          ...ctx.basePolicy,
          checkpointPolicy: { signerIds: ["host-cp"], k: 1 },
        }
      : { ...ctx.basePolicy };

  const polU: PolicyManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "policy",
    bedstone_id: ctx.bedstoneId,
    ref: "policy",
    parents: [ctx.activePolicyDigest],
    policy_ref: ctx.activePolicyDigest,
    signed_at: ctx.nowMs,
    policy: nextPolicy,
    reason: checkpointSigning === "on" ? "Enable host 1-of-1 checkpoint signing" : "Baseline policy without checkpointPolicy",
  };
  const polArt: SignedArtifact = {
    ...polU,
    signatures: [await mustSignEd25519(ctx.founder, "founder", polU)],
  };
  const polRes = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
    worker,
    "/eval/do-rpc",
    {
      repoKey: ctx.repoKey,
      instrumented: true,
      action: "submitArtifact",
      artifact: polArt,
      token: ctx.token,
      nowMs: ctx.nowMs,
    },
  );
  if (!polRes.data.ok) {
    throw new Error("Policy update failed: " + JSON.stringify(polRes.data.error));
  }
  ctx.activePolicyDigest = polRes.data.value.digest;
}

function summarizeOpMeasurements(
  workerdSamples: readonly number[],
  hostWallSamples: readonly number[],
  sqlSamples: readonly SqlCallMetrics[],
): OpScaleMeasurement {
  const rowsRead = sqlSamples.map((s) => s.totalRowsRead);
  const rowsWritten = sqlSamples.map((s) => s.totalRowsWritten);
  const rowsReadStats = computeLatencyStats(rowsRead);
  const rowsWrittenStats = computeLatencyStats(rowsWritten);
  const lastSql = sqlSamples[sqlSamples.length - 1]!;
  return {
    workerd: computeLatencyStats(workerdSamples),
    hostWall: computeLatencyStats(hostWallSamples),
    sqlQueryCount: lastSql.queryCount,
    sqlRowsReadP50: Math.round(rowsReadStats.p50Ms),
    sqlRowsReadMax: Math.round(rowsReadStats.maxMs),
    sqlRowsWrittenP50: Math.round(rowsWrittenStats.p50Ms),
    topQueriesByRowsRead: lastSql.byQuery.slice(0, 6),
  };
}

export async function runCheckpointScaleBench(opts?: {
  readonly scales?: readonly number[];
  readonly warmupPairs?: number;
  readonly samplePairs?: number;
}): Promise<CheckpointScaleBenchReport> {
  const tStart = performance.now();
  const scales = opts?.scales ?? [0, 1000, 10_000];
  const warmupPairs = opts?.warmupPairs ?? 3;
  const samplePairs = opts?.samplePairs ?? 20;

  const worker = await startEvalWorker({ requireTokens: true });
  const points: CheckpointScalePoint[] = [];

  try {
    for (const priorCount of scales) {
      for (const mode of ["off", "on"] as const) {
        const repoKey = `cp-scale-${priorCount}-${mode}-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
        const ctx = await setupFixedTreeRepo(worker, repoKey, Date.now());
        await seedPermanentNonBranchArtifacts(worker, ctx, priorCount);
        await applyModePolicy(worker, ctx, mode);

        const totalBeforeMeasure = 1 + 1 + priorCount + 1;
        const stageWorkerdMs: number[] = [];
        const stageHostMs: number[] = [];
        const stageSql: SqlCallMetrics[] = [];
        const promoteWorkerdMs: number[] = [];
        const promoteHostMs: number[] = [];
        const promoteSql: SqlCallMetrics[] = [];

        const totalPairs = warmupPairs + samplePairs;
        for (let iter = 0; iter < totalPairs; iter++) {
          ctx.nowMs += 10;
          const payload = utf8Encode(
            JSON.stringify({
              iteration: iter + 1,
              threshold: 200 + iter,
              scale: priorCount,
              mode,
            }) + "\n",
          );
          const payloadSha = await sha256Hex(payload);
          const nextTree: Record<string, FileEntry> = {
            ...ctx.mainTree,
            "config/limits.json": {
              sha256: payloadSha,
              size: payload.byteLength,
              mode: "100644",
            },
          };
          const tdRes = await computeTreeDigest(nextTree);
          if (!tdRes.ok) throw new Error(tdRes.error.message);

          const stU: StageManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "stage",
            bedstone_id: ctx.bedstoneId,
            policy_ref: ctx.activePolicyDigest,
            stage_id: `fixed-${priorCount}-${mode}-${iter}`,
            base_commit: ctx.mainHead,
            parents: [ctx.mainHead],
            signed_at: ctx.nowMs,
            tree: nextTree,
            tree_digest: tdRes.value,
            summary: `Fixed-tree stage ${iter}`,
          };
          const stArt: SignedArtifact = {
            ...stU,
            signatures: [await mustSignEd25519(ctx.agent, "agent", stU)],
          };

          const stResp = await postEvalJson<{
            result: Result<{ seq: number; digest: string }, BedstoneError>;
            workerdMs: number;
            sql: SqlCallMetrics;
          }>(worker, "/eval/do-rpc", {
            repoKey: ctx.repoKey,
            instrumented: true,
            action: "submitArtifactMeasured",
            artifact: stArt,
            blobs: encodeBlobMapBase64Url({ [payloadSha]: payload }),
            token: ctx.token,
            nowMs: ctx.nowMs,
          });
          if (!stResp.data.result.ok) {
            throw new Error("Measured stage failed: " + JSON.stringify(stResp.data.result.error));
          }
          const stageDigest = stResp.data.result.value.digest;

          ctx.nowMs += 10;
          const prU: PromoteManifestUnsigned = {
            format: FORMAT_VERSION,
            kind: "promote",
            bedstone_id: ctx.bedstoneId,
            ref: "main",
            parents: [ctx.mainHead],
            policy_ref: ctx.activePolicyDigest,
            signed_at: ctx.nowMs,
            stage_digest: stageDigest,
            tree_digest: tdRes.value,
            message: `Fixed-tree promote ${iter}`,
          };
          const prArt: SignedArtifact = {
            ...prU,
            signatures: [await mustSignEd25519(ctx.founder, "founder", prU)],
          };

          const prResp = await postEvalJson<{
            result: Result<{ seq: number; digest: string }, BedstoneError>;
            workerdMs: number;
            sql: SqlCallMetrics;
          }>(worker, "/eval/do-rpc", {
            repoKey: ctx.repoKey,
            instrumented: true,
            action: "submitArtifactMeasured",
            artifact: prArt,
            token: ctx.token,
            nowMs: ctx.nowMs,
          });
          if (!prResp.data.result.ok) {
            throw new Error("Measured promote failed: " + JSON.stringify(prResp.data.result.error));
          }
          ctx.mainHead = prResp.data.result.value.digest;
          ctx.mainTree = nextTree;

          if (iter >= warmupPairs) {
            stageWorkerdMs.push(stResp.data.workerdMs);
            stageHostMs.push(stResp.elapsedMs);
            stageSql.push(stResp.data.sql);
            promoteWorkerdMs.push(prResp.data.workerdMs);
            promoteHostMs.push(prResp.elapsedMs);
            promoteSql.push(prResp.data.sql);
          }
        }

        // Verify checkpoint state matches mode
        const cpResp = await postEvalJson<
          Result<{ digest: string; checkpoint: SignedCheckpoint } | null, BedstoneError>
        >(worker, "/eval/do-rpc", {
          repoKey: ctx.repoKey,
          instrumented: true,
          action: "getCheckpoint",
          token: ctx.token,
          nowMs: ctx.nowMs,
        });
        let verifiedCheckpointVersion: number | null = null;
        let verifiedCheckpointPermCount: number | null = null;
        if (mode === "on") {
          if (!cpResp.data.ok || cpResp.data.value === null) {
            throw new Error(
              `Expected signed checkpoint for mode=on at N=${priorCount}: ${JSON.stringify(cpResp.data)}`,
            );
          }
          verifiedCheckpointVersion = cpResp.data.value.checkpoint.checkpoint_version;
          verifiedCheckpointPermCount = cpResp.data.value.checkpoint.permanent_non_branch_count;
          if (verifiedCheckpointPermCount !== priorCount) {
            throw new Error(
              `Expected permanent_non_branch_count=${priorCount}, got ${verifiedCheckpointPermCount}`,
            );
          }
          if (verifiedCheckpointVersion !== 1 + totalPairs) {
            throw new Error(
              `Expected checkpoint_version=${1 + totalPairs}, got ${verifiedCheckpointVersion}`,
            );
          }
        } else if (cpResp.data.ok && cpResp.data.value !== null) {
          throw new Error(`Unexpected checkpoint emitted for mode=off at N=${priorCount}`);
        }

        points.push({
          priorPermanentNonBranchCount: priorCount,
          totalArtifactsBeforeMeasure: totalBeforeMeasure,
          checkpointSigning: mode,
          fixedTreeFileCount: Object.keys(ctx.mainTree).length,
          verifiedCheckpointVersion,
          verifiedCheckpointPermCount,
          stage: summarizeOpMeasurements(stageWorkerdMs, stageHostMs, stageSql),
          promote: summarizeOpMeasurements(promoteWorkerdMs, promoteHostMs, promoteSql),
        });
      }
    }
  } finally {
    await worker.dispose();
  }

  return {
    metadata: {
      timestamp: new Date().toISOString(),
      runtime: "workerd",
      hostname: os.hostname(),
      platform: process.platform,
      arch: process.arch,
      cpuModel: os.cpus()[0]?.model ?? "unknown",
      cpuCores: os.cpus().length,
      nodeVersion: process.version,
      warmupPairs,
      samplePairs,
      fixedTreeFileCount: 10,
    },
    points,
    elapsedMs: round2(performance.now() - tStart),
  };
}

export function formatCheckpointScaleMarkdown(
  report: CheckpointScaleBenchReport,
): string {
  const lines: string[] = [];
  lines.push("# Bedstone Fixed-Tree Host Checkpoint Scaling Benchmark (workerd)");
  lines.push("");
  lines.push(
    `- **Target runtime:** Cloudflare \`workerd\` (local Wrangler dev runtime, SQLite-backed \`BedstoneDO\`, real WebCrypto Ed25519 + SHA-256)`,
  );
  lines.push(`- **Timestamp:** ${report.metadata.timestamp}`);
  lines.push(
    `- **Host:** ${report.metadata.hostname} (${report.metadata.platform}/${report.metadata.arch}, ${report.metadata.cpuModel}, ${report.metadata.cpuCores} cores, Node ${report.metadata.nodeVersion})`,
  );
  lines.push(
    `- **Workload:** Fixed ${report.metadata.fixedTreeFileCount}-file tree (~16 KiB; modifying 1 file per cycle), seeded with equal 25% mix of permanent non-branch artifacts (\`note\`, \`approval\`, \`alert\`, \`ticket_delta\`), ${report.metadata.warmupPairs} warmup + ${report.metadata.samplePairs} measured (\`stage\`, \`promote\`) pairs per cell. Option A (signed checkpoint format unchanged).`,
  );
  lines.push("");

  lines.push("## Stage Performance (Fixed Tree, Target Runtime: workerd)");
  lines.push("");
  lines.push(
    formatMarkdownTable(
      [
        "Prior Permanent Non-Branch",
        "Checkpoint Signing",
        "SQLite Rows Read (p50)",
        "SQLite Queries",
        "workerd p50 (ms)",
        "workerd p95 (ms)",
        "Host RPC p50 (ms)",
        "Host RPC p95 (ms)",
      ],
      report.points.map((p) => [
        String(p.priorPermanentNonBranchCount),
        p.checkpointSigning.toUpperCase(),
        String(p.stage.sqlRowsReadP50),
        String(p.stage.sqlQueryCount),
        formatNum(p.stage.workerd.p50Ms, 2),
        formatNum(p.stage.workerd.p95Ms, 2),
        formatNum(p.stage.hostWall.p50Ms, 2),
        formatNum(p.stage.hostWall.p95Ms, 2),
      ]),
    ),
  );
  lines.push("");

  lines.push("## Promote Performance (Fixed Tree, Target Runtime: workerd)");
  lines.push("");
  lines.push(
    formatMarkdownTable(
      [
        "Prior Permanent Non-Branch",
        "Checkpoint Signing",
        "SQLite Rows Read (p50)",
        "SQLite Queries",
        "workerd p50 (ms)",
        "workerd p95 (ms)",
        "Host RPC p50 (ms)",
        "Host RPC p95 (ms)",
        "Verified CP Ver",
      ],
      report.points.map((p) => [
        String(p.priorPermanentNonBranchCount),
        p.checkpointSigning.toUpperCase(),
        String(p.promote.sqlRowsReadP50),
        String(p.promote.sqlQueryCount),
        formatNum(p.promote.workerd.p50Ms, 2),
        formatNum(p.promote.workerd.p95Ms, 2),
        formatNum(p.promote.hostWall.p50Ms, 2),
        formatNum(p.promote.hostWall.p95Ms, 2),
        p.verifiedCheckpointVersion !== null ? `v${p.verifiedCheckpointVersion}` : "—",
      ]),
    ),
  );
  lines.push("");

  const on10k = report.points.find(
    (p) => p.priorPermanentNonBranchCount === 10_000 && p.checkpointSigning === "on",
  );
  const off10k = report.points.find(
    (p) => p.priorPermanentNonBranchCount === 10_000 && p.checkpointSigning === "off",
  );
  if (on10k && off10k) {
    lines.push("## Top SQLite Queries by Rows Read at N = 10,000 (promote)");
    lines.push("");
    lines.push("### Checkpoint Signing ON");
    lines.push("");
    lines.push(
      formatMarkdownTable(
        ["Calls", "Rows Read", "Rows Written", "SQL Query"],
        on10k.promote.topQueriesByRowsRead.map((q) => [
          String(q.calls),
          String(q.rowsRead),
          String(q.rowsWritten),
          `\`${q.query}\``,
        ]),
      ),
    );
    lines.push("");
    lines.push("### Checkpoint Signing OFF");
    lines.push("");
    lines.push(
      formatMarkdownTable(
        ["Calls", "Rows Read", "Rows Written", "SQL Query"],
        off10k.promote.topQueriesByRowsRead.map((q) => [
          String(q.calls),
          String(q.rowsRead),
          String(q.rowsWritten),
          `\`${q.query}\``,
        ]),
      ),
    );
    lines.push("");
  }

  return lines.join("\n");
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const samplePairs = parseCliFlagInt(process.argv, "samples", 20);
  const warmupPairs = parseCliFlagInt(process.argv, "warmup", 3);
  const jsonMode = hasCliFlag(process.argv, "json");
  const scalesFlagIdx = process.argv.indexOf("--scales");
  const scales =
    scalesFlagIdx >= 0 && process.argv[scalesFlagIdx + 1]
      ? process.argv[scalesFlagIdx + 1]!.split(",").map((s) => Number.parseInt(s.trim(), 10))
      : [0, 1000, 10_000];

  const report = await runCheckpointScaleBench({
    scales,
    warmupPairs,
    samplePairs,
  });

  if (jsonMode) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatCheckpointScaleMarkdown(report));
  }
}
