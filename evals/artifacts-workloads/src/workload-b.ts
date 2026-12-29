import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  decodeBundle,
  type SignedArtifact,
} from "../../../packages/core/dist/index.js";
import type {
  ListFilesResponse,
  SearchResponse,
} from "../../../packages/cloudflare/dist/types.js";
import {
  generateSeedSpecRepo,
  type TierId,
} from "../../seedspec-scale/src/generator.ts";
import {
  bootstrapSeedSpecRepo,
  buildRealZipArchive,
  round2,
  runWithConcurrency,
  startBedstoneWorker,
  summarizeLatencies,
  unpackRealZipArchive,
  type LatencyStats,
  type WorkerHandle,
} from "./helpers.ts";

export interface HydrationScenarioResult {
  readonly label: string;
  readonly filesFetched: number;
  readonly httpRequests: number;
  readonly bytesTransferred: number;
  readonly coldLatencyMs: number;
  readonly warmLatency: LatencyStats;
  readonly vsFullBundleByteRatio: number;
  readonly vsFullZipByteRatio: number;
  readonly byteSavingsVsFullBundlePct: number;
  readonly byteSavingsVsFullZipPct: number;
  readonly notes?: string;
}

export interface HydrationTierResult {
  readonly tierId: "l" | "xl";
  readonly tierLabel: string;
  readonly corpus: {
    readonly fileCount: number;
    readonly rawBytes: number;
    readonly inlineCount: number;
    readonly r2Count: number;
  };
  readonly ingestMs: number;
  readonly baselines: {
    readonly fullBundleDownloadBytes: number;
    readonly fullBundleColdDownloadMs: number;
    readonly fullBundleDecodeMs: number;
    readonly fullBundleTotalMs: number;
    readonly fullZipArchiveBytes: number;
    readonly fullZipCompressMs: number;
    readonly fullZipUnpackMs: number;
    readonly stateEndpointBytes: number;
    readonly stateEndpointColdMs: number;
    readonly refsEndpointBytes: number;
    readonly refsEndpointColdMs: number;
  };
  readonly scenarios: {
    readonly rootPlusState: HydrationScenarioResult;
    readonly rootPlusRefs: HydrationScenarioResult;
    readonly rootDirectOnly: HydrationScenarioResult;
    readonly nestedChildPkgSequential: HydrationScenarioResult;
    readonly nestedChildPkgConcurrent: HydrationScenarioResult;
    readonly nestedChildPkgBatchInline: HydrationScenarioResult;
    readonly r2ChildPkgConcurrent: HydrationScenarioResult;
    readonly searchFtsPlusTop5: HydrationScenarioResult;
  };
  readonly passed: boolean;
}

export interface WorkloadBResult {
  readonly name: "workload_b_partial_hydration";
  readonly passed: boolean;
  readonly tiers: readonly HydrationTierResult[];
  readonly ergonomicsGaps: readonly string[];
  readonly collectedManifestCount: number;
}

function makeScenarioResult(opts: {
  readonly label: string;
  readonly filesFetched: number;
  readonly httpRequests: number;
  readonly bytesTransferred: number;
  readonly coldLatencyMs: number;
  readonly warmSamples: readonly number[];
  readonly fullBundleBytes: number;
  readonly fullZipBytes: number;
  readonly notes?: string;
}): HydrationScenarioResult {
  const vsBundle = opts.bytesTransferred / opts.fullBundleBytes;
  const vsZip = opts.bytesTransferred / opts.fullZipBytes;
  return {
    label: opts.label,
    filesFetched: opts.filesFetched,
    httpRequests: opts.httpRequests,
    bytesTransferred: opts.bytesTransferred,
    coldLatencyMs: round2(opts.coldLatencyMs),
    warmLatency: summarizeLatencies(opts.warmSamples),
    vsFullBundleByteRatio: Math.round(vsBundle * 10000) / 10000,
    vsFullZipByteRatio: Math.round(vsZip * 10000) / 10000,
    byteSavingsVsFullBundlePct: round2((1 - vsBundle) * 100),
    byteSavingsVsFullZipPct: round2((1 - vsZip) * 100),
    ...(opts.notes ? { notes: opts.notes } : {}),
  };
}

async function runSingleHydrationTier(opts: {
  readonly tierId: "l" | "xl";
  readonly seed: number;
  readonly manifestsOut: SignedArtifact[];
}): Promise<HydrationTierResult> {
  const persistDir = await mkdtemp(
    join(tmpdir(), "bedstone-workload-b-" + opts.tierId + "-"),
  );
  const repo = generateSeedSpecRepo(opts.tierId as TierId, opts.seed);
  const zipArchive = buildRealZipArchive(repo.files, 6);
  const zipUnpack = unpackRealZipArchive(zipArchive.zipBytes);

  const nestedPrefix =
    "bundled-packages/commerce-mod-01/bundled-packages/commerce-mod-01-sub/";
  const nestedPaths = Array.from(repo.files.keys())
    .filter((p) => p.startsWith(nestedPrefix))
    .sort();
  if (nestedPaths.length === 0) {
    throw new Error("Expected nested child package paths under " + nestedPrefix);
  }

  const r2ChildPrefix = "bundled-packages/billing-mod-02/";
  const r2ChildPaths = Array.from(repo.files.keys())
    .filter((p) => p.startsWith(r2ChildPrefix))
    .sort();

  let worker: WorkerHandle | null = null;
  try {
    // Phase 1: Ingest corpus into persisted BedstoneDO
    worker = await startBedstoneWorker({ persistDir, requireTokens: true });
    const bootstrapped = await bootstrapSeedSpecRepo({
      worker,
      repo,
      uploadConcurrency: 16,
    });
    for (const a of bootstrapped.artifacts) {
      opts.manifestsOut.push(a);
    }
    const { repoPath, readToken } = bootstrapped;
    const baseUrl = "http://bedstone.local/repos/" + repoPath;
    const authHeaders = { authorization: "Bearer " + readToken };

    // Close worker #1 and restart fresh workerd against persisted SQLite+R2 for genuine cold DO reads
    await worker.dispose();
    worker = null;

    const restartColdWorker = async (): Promise<WorkerHandle> => {
      if (worker) {
        await worker.dispose();
        worker = null;
      }
      worker = await startBedstoneWorker({ persistDir, requireTokens: true });
      return worker;
    };

    const fetchBytes = async (
      w: WorkerHandle,
      url: string,
    ): Promise<{ bytes: Uint8Array; elapsedMs: number }> => {
      const t0 = performance.now();
      const res = await w.fetch(url, { headers: authHeaders });
      const buf = new Uint8Array(await res.arrayBuffer());
      const elapsedMs = performance.now() - t0;
      if (res.status !== 200) {
        throw new Error(
          "GET " + url + " failed (" + res.status + "): " + new TextDecoder().decode(buf),
        );
      }
      return { bytes: buf, elapsedMs };
    };

    // Baseline 1: Full GET /bundle cold download + decode
    const wBundle = await restartColdWorker();
    const fullBundleDownload = await fetchBytes(wBundle, baseUrl + "/bundle");
    const bundleText = new TextDecoder().decode(fullBundleDownload.bytes);
    const tDec = performance.now();
    const decoded = await decodeBundle(bundleText);
    const fullBundleDecodeMs = performance.now() - tDec;
    if (!decoded.ok) {
      throw new Error("decodeBundle failed: " + decoded.error.message);
    }
    const fullBundleBytes = fullBundleDownload.bytes.byteLength;
    const fullZipBytes = zipArchive.compressedBytes;

    // Scenario B1a: Cold root SPEC.md + seedspec.yaml + GET /state
    const wB1a = await restartColdWorker();
    const runB1a = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number; stateBytes: number; stateMs: number }> => {
      const tStart = performance.now();
      const st = await fetchBytes(w, baseUrl + "/state");
      const [spec, yaml] = await Promise.all([
        fetchBytes(w, baseUrl + "/files/" + encodeURIComponent("SPEC.md") + "?ref=main"),
        fetchBytes(w, baseUrl + "/files/" + encodeURIComponent("seedspec.yaml") + "?ref=main"),
      ]);
      return {
        totalMs: performance.now() - tStart,
        totalBytes: st.bytes.byteLength + spec.bytes.byteLength + yaml.bytes.byteLength,
        stateBytes: st.bytes.byteLength,
        stateMs: st.elapsedMs,
      };
    };
    const b1aCold = await runB1a(wB1a);
    const b1aWarm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b1aWarm.push((await runB1a(wB1a)).totalMs);
    }

    // Scenario B1c (v0.1): Cold root bootstrap via lightweight GET /refs + SPEC.md + seedspec.yaml
    const wB1c = await restartColdWorker();
    const runB1c = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number; refsBytes: number; refsMs: number }> => {
      const tStart = performance.now();
      const rf = await fetchBytes(w, baseUrl + "/refs");
      const [spec, yaml] = await Promise.all([
        fetchBytes(w, baseUrl + "/files/" + encodeURIComponent("SPEC.md") + "?ref=main"),
        fetchBytes(w, baseUrl + "/files/" + encodeURIComponent("seedspec.yaml") + "?ref=main"),
      ]);
      return {
        totalMs: performance.now() - tStart,
        totalBytes: rf.bytes.byteLength + spec.bytes.byteLength + yaml.bytes.byteLength,
        refsBytes: rf.bytes.byteLength,
        refsMs: rf.elapsedMs,
      };
    };
    const b1cCold = await runB1c(wB1c);
    const b1cWarm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b1cWarm.push((await runB1c(wB1c)).totalMs);
    }

    // Scenario B1b: Cold root SPEC.md + seedspec.yaml directly (without full /state tree payload)
    const wB1b = await restartColdWorker();
    const runB1b = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number }> => {
      const tStart = performance.now();
      const [spec, yaml] = await Promise.all([
        fetchBytes(w, baseUrl + "/files/" + encodeURIComponent("SPEC.md") + "?ref=main"),
        fetchBytes(w, baseUrl + "/files/" + encodeURIComponent("seedspec.yaml") + "?ref=main"),
      ]);
      return {
        totalMs: performance.now() - tStart,
        totalBytes: spec.bytes.byteLength + yaml.bytes.byteLength,
      };
    };
    const b1bCold = await runB1b(wB1b);
    const b1bWarm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b1bWarm.push((await runB1b(wB1b)).totalMs);
    }

    // Scenario B2a (Sequential): Single nested child SeedSpec package (~14 files)
    const wB2Seq = await restartColdWorker();
    const runNestedSeq = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number }> => {
      const tStart = performance.now();
      let totalBytes = 0;
      for (const p of nestedPaths) {
        const res = await fetchBytes(
          w,
          baseUrl + "/files/" + encodeURIComponent(p) + "?ref=main",
        );
        totalBytes += res.bytes.byteLength;
      }
      return { totalMs: performance.now() - tStart, totalBytes };
    };
    const b2SeqCold = await runNestedSeq(wB2Seq);
    const b2SeqWarm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b2SeqWarm.push((await runNestedSeq(wB2Seq)).totalMs);
    }

    // Scenario B2a (Concurrent c=8): Single nested child SeedSpec package (~14 files)
    const wB2Conc = await restartColdWorker();
    const runNestedConc = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number }> => {
      const tStart = performance.now();
      let totalBytes = 0;
      await runWithConcurrency(nestedPaths, 8, async (p) => {
        const res = await fetchBytes(
          w,
          baseUrl + "/files/" + encodeURIComponent(p) + "?ref=main",
        );
        totalBytes += res.bytes.byteLength;
      });
      return { totalMs: performance.now() - tStart, totalBytes };
    };
    const b2ConcCold = await runNestedConc(wB2Conc);
    const b2ConcWarm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b2ConcWarm.push((await runNestedConc(wB2Conc)).totalMs);
    }

    // Scenario B2a-batch (v0.1): Single-RTT prefix-filtered batch inline hydration (GET /files?ref=main&prefix=...&inline=true)
    const wB2Batch = await restartColdWorker();
    const batchUrl =
      baseUrl +
      "/files?ref=main&prefix=" +
      encodeURIComponent(nestedPrefix) +
      "&inline=true";
    const runNestedBatch = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number; inlineCount: number }> => {
      const tStart = performance.now();
      const res = await fetchBytes(w, batchUrl);
      const parsed = JSON.parse(new TextDecoder().decode(res.bytes)) as {
        ok: true;
        value: ListFilesResponse;
      };
      const inlineCount = parsed.value.entries.filter(
        (e) => e.inline === true && typeof e.content === "string",
      ).length;
      if (parsed.value.truncated || parsed.value.count !== nestedPaths.length || inlineCount !== nestedPaths.length) {
        throw new Error(
          "Batch inline hydration mismatch: expected " +
            nestedPaths.length +
            ", got count=" +
            parsed.value.count +
            " inline=" +
            inlineCount +
            " truncated=" +
            parsed.value.truncated,
        );
      }
      return {
        totalMs: performance.now() - tStart,
        totalBytes: res.bytes.byteLength,
        inlineCount,
      };
    };
    const b2BatchCold = await runNestedBatch(wB2Batch);
    const b2BatchWarm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b2BatchWarm.push((await runNestedBatch(wB2Batch)).totalMs);
    }

    // Scenario B2b (Concurrent c=8): Larger child package including R2 spillover fixtures
    const wB2R2 = await restartColdWorker();
    const runR2ChildConc = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number }> => {
      const tStart = performance.now();
      let totalBytes = 0;
      await runWithConcurrency(r2ChildPaths, 8, async (p) => {
        const res = await fetchBytes(
          w,
          baseUrl + "/files/" + encodeURIComponent(p) + "?ref=main",
        );
        totalBytes += res.bytes.byteLength;
      });
      return { totalMs: performance.now() - tStart, totalBytes };
    };
    const b2R2Cold = await runR2ChildConc(wB2R2);
    const b2R2Warm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b2R2Warm.push((await runR2ChildConc(wB2R2)).totalMs);
    }

    // Scenario B3: FTS5 search + fetch top 5 matching files
    const wB3 = await restartColdWorker();
    const runSearchTop5 = async (
      w: WorkerHandle,
    ): Promise<{ totalMs: number; totalBytes: number; hitFiles: number }> => {
      const tStart = performance.now();
      const sRes = await fetchBytes(
        w,
        baseUrl +
          "/search?q=" +
          encodeURIComponent('"loudness normalization"') +
          "&kind=file&ref=main&limit=5",
      );
      const parsed = JSON.parse(new TextDecoder().decode(sRes.bytes)) as {
        ok: true;
        value: SearchResponse;
      };
      const paths = parsed.value.hits
        .map((h) => {
          // entity_id for file hits is "ref:path" or path
          const idx = h.entityId.indexOf(":");
          return idx >= 0 && h.ref && h.entityId.startsWith(h.ref + ":")
            ? h.entityId.slice(h.ref.length + 1)
            : h.entityId;
        })
        .slice(0, 5);
      if (paths.length === 0) {
        throw new Error("FTS5 returned 0 hits for Workload B search scenario");
      }
      let totalBytes = sRes.bytes.byteLength;
      await Promise.all(
        paths.map(async (p) => {
          const f = await fetchBytes(
            w,
            baseUrl + "/files/" + encodeURIComponent(p) + "?ref=main",
          );
          totalBytes += f.bytes.byteLength;
        }),
      );
      return {
        totalMs: performance.now() - tStart,
        totalBytes,
        hitFiles: paths.length,
      };
    };
    const b3Cold = await runSearchTop5(wB3);
    const b3Warm: number[] = [];
    for (let r = 0; r < 5; r++) {
      b3Warm.push((await runSearchTop5(wB3)).totalMs);
    }

    const rootPlusState = makeScenarioResult({
      label: "B1a: GET /state + SPEC.md + seedspec.yaml",
      filesFetched: 2,
      httpRequests: 3,
      bytesTransferred: b1aCold.totalBytes,
      coldLatencyMs: b1aCold.totalMs,
      warmSamples: b1aWarm,
      fullBundleBytes,
      fullZipBytes,
      notes:
        "GET /state dominates (" +
        b1aCold.stateBytes +
        " B) because it serializes the entire FileTree map.",
    });

    const rootPlusRefs = makeScenarioResult({
      label: "B1c (v0.1): GET /refs + SPEC.md + seedspec.yaml",
      filesFetched: 2,
      httpRequests: 3,
      bytesTransferred: b1cCold.totalBytes,
      coldLatencyMs: b1cCold.totalMs,
      warmSamples: b1cWarm,
      fullBundleBytes,
      fullZipBytes,
      notes:
        "GET /refs is only " +
        b1cCold.refsBytes +
        " B vs. " +
        b1aCold.stateBytes +
        " B for GET /state (" +
        round2(b1aCold.stateBytes / b1cCold.refsBytes) +
        "x smaller metadata bootstrap).",
    });

    const rootDirectOnly = makeScenarioResult({
      label: "B1b: Direct SPEC.md + seedspec.yaml (no /state)",
      filesFetched: 2,
      httpRequests: 2,
      bytesTransferred: b1bCold.totalBytes,
      coldLatencyMs: b1bCold.totalMs,
      warmSamples: b1bWarm,
      fullBundleBytes,
      fullZipBytes,
    });

    const nestedChildPkgSequential = makeScenarioResult({
      label: "B2a-seq: Nested child SeedSpec (" + nestedPaths.length + " inline files, seq)",
      filesFetched: nestedPaths.length,
      httpRequests: nestedPaths.length,
      bytesTransferred: b2SeqCold.totalBytes,
      coldLatencyMs: b2SeqCold.totalMs,
      warmSamples: b2SeqWarm,
      fullBundleBytes,
      fullZipBytes,
    });

    const nestedChildPkgConcurrent = makeScenarioResult({
      label: "B2a-c8: Nested child SeedSpec (" + nestedPaths.length + " inline files, c=8)",
      filesFetched: nestedPaths.length,
      httpRequests: nestedPaths.length,
      bytesTransferred: b2ConcCold.totalBytes,
      coldLatencyMs: b2ConcCold.totalMs,
      warmSamples: b2ConcWarm,
      fullBundleBytes,
      fullZipBytes,
    });

    const nestedChildPkgBatchInline = makeScenarioResult({
      label:
        "B2a-batch (v0.1): Single-RTT GET /files?prefix=...&inline=true (" +
        nestedPaths.length +
        " inline files)",
      filesFetched: nestedPaths.length,
      httpRequests: 1,
      bytesTransferred: b2BatchCold.totalBytes,
      coldLatencyMs: b2BatchCold.totalMs,
      warmSamples: b2BatchWarm,
      fullBundleBytes,
      fullZipBytes,
      notes:
        "Hydrates all " +
        nestedPaths.length +
        " nested child package files in 1 HTTP request without needing prior path discovery.",
    });

    const r2ChildPkgConcurrent = makeScenarioResult({
      label:
        "B2b-c8: Child package w/ R2 fixtures (" + r2ChildPaths.length + " files, c=8)",
      filesFetched: r2ChildPaths.length,
      httpRequests: r2ChildPaths.length,
      bytesTransferred: b2R2Cold.totalBytes,
      coldLatencyMs: b2R2Cold.totalMs,
      warmSamples: b2R2Warm,
      fullBundleBytes,
      fullZipBytes,
    });

    const searchFtsPlusTop5 = makeScenarioResult({
      label: "B3: search_fts + fetch top " + b3Cold.hitFiles + " hits",
      filesFetched: b3Cold.hitFiles,
      httpRequests: 1 + b3Cold.hitFiles,
      bytesTransferred: b3Cold.totalBytes,
      coldLatencyMs: b3Cold.totalMs,
      warmSamples: b3Warm,
      fullBundleBytes,
      fullZipBytes,
    });

    return {
      tierId: opts.tierId,
      tierLabel: repo.tier.label,
      corpus: {
        fileCount: repo.stats.fileCount,
        rawBytes: repo.stats.totalBytes,
        inlineCount: repo.stats.inlineCount,
        r2Count: repo.stats.r2Count,
      },
      ingestMs: bootstrapped.ingestStats.totalIngestMs,
      baselines: {
        fullBundleDownloadBytes: fullBundleBytes,
        fullBundleColdDownloadMs: round2(fullBundleDownload.elapsedMs),
        fullBundleDecodeMs: round2(fullBundleDecodeMs),
        fullBundleTotalMs: round2(
          fullBundleDownload.elapsedMs + fullBundleDecodeMs,
        ),
        fullZipArchiveBytes: fullZipBytes,
        fullZipCompressMs: zipArchive.compressMs,
        fullZipUnpackMs: zipUnpack.unpackMs,
        stateEndpointBytes: b1aCold.stateBytes,
        stateEndpointColdMs: round2(b1aCold.stateMs),
        refsEndpointBytes: b1cCold.refsBytes,
        refsEndpointColdMs: round2(b1cCold.refsMs),
      },
      scenarios: {
        rootPlusState,
        rootPlusRefs,
        rootDirectOnly,
        nestedChildPkgSequential,
        nestedChildPkgConcurrent,
        nestedChildPkgBatchInline,
        r2ChildPkgConcurrent,
        searchFtsPlusTop5,
      },
      passed:
        b3Cold.hitFiles === 5 &&
        zipUnpack.fileCount === repo.stats.fileCount &&
        b1bCold.totalBytes < fullZipBytes &&
        b1cCold.totalBytes < b1aCold.totalBytes &&
        b2BatchCold.inlineCount === nestedPaths.length &&
        b2ConcCold.totalBytes < fullZipBytes,
    };
  } finally {
    if (worker) await worker.dispose();
    await rm(persistDir, { recursive: true, force: true });
  }
}

export async function runWorkloadB(opts: {
  readonly seed: number;
  readonly manifestsOut: SignedArtifact[];
}): Promise<WorkloadBResult> {
  const beforeCount = opts.manifestsOut.length;
  const tiers: HydrationTierResult[] = [];
  for (const tierId of ["l", "xl"] as const) {
    tiers.push(
      await runSingleHydrationTier({
        tierId,
        seed: opts.seed,
        manifestsOut: opts.manifestsOut,
      }),
    );
  }
  return {
    name: "workload_b_partial_hydration",
    passed: tiers.every((t) => t.passed),
    tiers,
    ergonomicsGaps: [],
    collectedManifestCount: opts.manifestsOut.length - beforeCount,
  };
}
