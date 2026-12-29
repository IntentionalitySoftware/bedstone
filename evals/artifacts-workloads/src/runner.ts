import { execFileSync } from "node:child_process";
import type { FileTree, SignedArtifact } from "../../../packages/core/dist/index.js";
import { round2 } from "./helpers.ts";
import { runWorkloadA, type WorkloadAResult } from "./workload-a.ts";
import { runWorkloadB, type WorkloadBResult } from "./workload-b.ts";
import { runWorkloadC, type WorkloadCResult } from "./workload-c.ts";
import { runWorkloadD, type WorkloadDResult } from "./workload-d.ts";

interface CliOptions {
  readonly json: boolean;
  readonly seed: number;
  readonly workloads: ReadonlySet<"a" | "b" | "c" | "d">;
}

function parseArgs(argv: readonly string[]): CliOptions {
  let json = false;
  let seed = 20261229;
  const workloads = new Set<"a" | "b" | "c" | "d">(["a", "b", "c", "d"]);

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") {
      json = true;
    } else if (arg === "--seed" && argv[i + 1]) {
      const parsed = Number.parseInt(argv[++i]!, 10);
      if (Number.isFinite(parsed)) seed = parsed;
    } else if (arg === "--workloads" && argv[i + 1]) {
      workloads.clear();
      for (const token of argv[++i]!.split(",")) {
        const lower = token.trim().toLowerCase();
        if (lower === "a" || lower === "b" || lower === "c" || lower === "d") {
          workloads.add(lower);
        }
      }
    }
  }
  return { json, seed, workloads };
}

function tryExec(cmd: string, args: readonly string[]): string {
  try {
    return execFileSync(cmd, args, { encoding: "utf8" }).trim();
  } catch {
    return "unknown";
  }
}

export interface ArtifactsWorkloadsReport {
  readonly suite: "cloudflare-artifacts-replacement-workloads";
  readonly passed: boolean;
  readonly seed: number;
  readonly startedAt: string;
  readonly totalDurationMs: number;
  readonly environment: {
    readonly node: string;
    readonly bun: string;
    readonly platform: string;
    readonly arch: string;
    readonly gitSha: string;
  };
  readonly workloadA?: WorkloadAResult;
  readonly workloadB?: WorkloadBResult;
  readonly workloadC?: WorkloadCResult;
  readonly workloadD?: WorkloadDResult;
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  const startedAt = new Date().toISOString();
  const tSuiteStart = performance.now();

  const allManifests: SignedArtifact[] = [];
  let workloadA: WorkloadAResult | undefined;
  let workloadB: WorkloadBResult | undefined;
  let workloadC: WorkloadCResult | undefined;
  let workloadD: WorkloadDResult | undefined;

  let sampleTreeV2: FileTree = {};
  let sampleTreeV10: FileTree = {};
  let sampleBundleNdjson = "{}";

  const log = (msg: string) => {
    if (!opts.json) process.stdout.write(msg + "\n");
  };

  if (opts.workloads.has("a")) {
    log("[Workload A] Running parallel agent swarm contention (10, 25, 50 clients)...");
    workloadA = await runWorkloadA({ seed: opts.seed, manifestsOut: allManifests });
    for (const t of workloadA.tiers) {
      log(
        "  N=" +
          t.concurrency +
          ": " +
          t.mixedBurst.throughputOpsPerSec +
          " ops/s | p50=" +
          t.mixedBurst.allOpsLatency.p50Ms +
          "ms p95=" +
          t.mixedBurst.allOpsLatency.p95Ms +
          "ms p99=" +
          t.mixedBurst.allOpsLatency.p99Ms +
          "ms | promote race: " +
          t.promoteRace.winners +
          " win / " +
          t.promoteRace.headMismatches +
          " HeadMismatch | GC deleted " +
          t.integrity.gcDeletedStages +
          " stages | drift=" +
          t.integrity.verifyDivergenceDetected +
          " | " +
          (t.integrity.passed ? "PASS" : "FAIL"),
      );
    }
  }

  if (opts.workloads.has("b")) {
    log("[Workload B] Running selective / partial hydration (Tier L & Tier XL)...");
    workloadB = await runWorkloadB({ seed: opts.seed, manifestsOut: allManifests });
    for (const t of workloadB.tiers) {
      log(
        "  Tier " +
          t.tierId.toUpperCase() +
          " (" +
          t.corpus.fileCount +
          " files, " +
          round2(t.corpus.rawBytes / (1024 * 1024)) +
          " MiB): bundle=" +
          round2(t.baselines.fullBundleDownloadBytes / (1024 * 1024)) +
          " MiB (" +
          t.baselines.fullBundleColdDownloadMs +
          "ms), zip=" +
          round2(t.baselines.fullZipArchiveBytes / (1024 * 1024)) +
          " MiB (unpack " +
          t.baselines.fullZipUnpackMs +
          "ms) | rootDirect=" +
          t.scenarios.rootDirectOnly.bytesTransferred +
          "B (" +
          t.scenarios.rootDirectOnly.coldLatencyMs +
          "ms cold) | root+refs=" +
          t.scenarios.rootPlusRefs.bytesTransferred +
          "B (" +
          t.scenarios.rootPlusRefs.warmLatency.p50Ms +
          "ms warm) | nestedBatch(1-RTT)=" +
          t.scenarios.nestedChildPkgBatchInline.bytesTransferred +
          "B (" +
          t.scenarios.nestedChildPkgBatchInline.warmLatency.p50Ms +
          "ms warm vs c8 " +
          t.scenarios.nestedChildPkgConcurrent.warmLatency.p50Ms +
          "ms) | fts+top5=" +
          t.scenarios.searchFtsPlusTop5.bytesTransferred +
          "B (" +
          t.scenarios.searchFtsPlusTop5.coldLatencyMs +
          "ms cold)",
      );
    }
  }

  if (opts.workloads.has("c")) {
    log("[Workload C] Running unified governance, time-travel, rollback & offline handoff...");
    const outC = await runWorkloadC({ seed: opts.seed, manifestsOut: allManifests });
    workloadC = outC.result;
    sampleTreeV2 = outC.sampleTreeV2;
    sampleTreeV10 = outC.sampleTreeV10;
    sampleBundleNdjson = outC.bundleNdjson;
    log(
      "  10v lifecycle=" +
        workloadC.timingsMs.lifecycle10VersionsMs +
        "ms | v2->v10 diff=" +
        workloadC.timingsMs.diffTreesV2ToV10Ms +
        "ms (+" +
        workloadC.timeTravelDiffV2ToV10.addedCount +
        "/~" +
        workloadC.timeTravelDiffV2ToV10.modifiedCount +
        "/-" +
        workloadC.timeTravelDiffV2ToV10.removedCount +
        ") | v6->v11 rollback=" +
        workloadC.timingsMs.rollbackV6ToV11Ms +
        "ms (digestMatch=" +
        workloadC.rollbackProof.v11MatchesV6TreeDigest +
        ") | stream bundle=" +
        workloadC.timingsMs.streamBundleExportMs +
        "ms | Node=" +
        workloadC.timingsMs.offlineCliVerifyNodeMs +
        "ms Bun=" +
        workloadC.timingsMs.offlineCliVerifyBunMs +
        "ms parity=" +
        workloadC.handoffBundle.nodeBunParityMatched +
        " | " +
        (workloadC.passed ? "PASS" : "FAIL"),
    );
  }

  if (opts.workloads.has("d")) {
    log("[Workload D] Running tool-catalog validation + 10-attack adversarial containment...");
    workloadD = await runWorkloadD({
      seed: opts.seed,
      allManifestsFromAtoC: allManifests,
      sampleTreeBefore: sampleTreeV2,
      sampleTreeAfter: sampleTreeV10,
      sampleBundleNdjson,
    });
    log(
      "  tools.json validation: " +
        workloadD.toolCatalogValidation.validatedManifestCount +
        " manifests (" +
        workloadD.toolCatalogValidation.failedManifestCount +
        " failed) | Containment: " +
        workloadD.containment.containedCount +
        "/" +
        workloadD.containment.totalAttacks +
        " contained (" +
        workloadD.containment.bypassCount +
        " bypasses) | " +
        (workloadD.passed ? "PASS" : "FAIL"),
    );
  }

  const results = [workloadA, workloadB, workloadC, workloadD].filter(
    (r): r is NonNullable<typeof r> => r !== undefined,
  );
  const passed = results.length > 0 && results.every((r) => r.passed);

  const report: ArtifactsWorkloadsReport = {
    suite: "cloudflare-artifacts-replacement-workloads",
    passed,
    seed: opts.seed,
    startedAt,
    totalDurationMs: round2(performance.now() - tSuiteStart),
    environment: {
      node: process.version,
      bun: tryExec("bun", ["--version"]),
      platform: process.platform,
      arch: process.arch,
      gitSha: tryExec("git", ["rev-parse", "--short", "HEAD"]),
    },
    ...(workloadA ? { workloadA } : {}),
    ...(workloadB ? { workloadB } : {}),
    ...(workloadC ? { workloadC } : {}),
    ...(workloadD ? { workloadD } : {}),
  };

  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
  } else {
    log(
      "\nSuite finished in " +
        report.totalDurationMs +
        "ms -> " +
        (report.passed ? "ALL WORKLOADS PASSED" : "FAILED"),
    );
  }

  if (!report.passed) {
    process.exitCode = 1;
  }
}

await main();
