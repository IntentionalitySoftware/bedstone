import { spawnSync } from "node:child_process";
import os from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hasCliFlag, parseCliFlagInt } from "../shared/prng.js";
import { formatMarkdownTable, formatNum, round2 } from "../shared/stats.js";
import { startEvalWorker } from "../shared/wrangler-host.js";
import type { CoreBenchResult, CoreBenchSuiteReport } from "./core-bench-suite.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const RUNTIME_RUNNER = resolve(__dirname, "./core-bench-runtime.js");

function runSubprocessBench(cmd: string, minBatchMs: number): CoreBenchSuiteReport {
  const proc = spawnSync(cmd, [RUNTIME_RUNNER, `--batch-ms=${minBatchMs}`], {
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
  });
  if (proc.status !== 0) {
    throw new Error(`[${cmd}] bench failed (exit ${proc.status}): ${proc.stderr}`);
  }
  return JSON.parse(proc.stdout) as CoreBenchSuiteReport;
}

export interface CrossRuntimeCoreBenchReport {
  readonly metadata: {
    readonly timestamp: string;
    readonly hostname: string;
    readonly platform: string;
    readonly arch: string;
    readonly cpuModel: string;
    readonly cpuCores: number;
    readonly totalMemGiB: number;
    readonly nodeVersion: string;
    readonly bunVersion: string;
    readonly minBatchMs: number;
  };
  readonly runtimes: {
    readonly node: CoreBenchSuiteReport;
    readonly bun: CoreBenchSuiteReport;
    readonly workerd: CoreBenchSuiteReport;
  };
  readonly elapsedMs: number;
}

export async function runCrossRuntimeCoreBench(
  minBatchMs = 200,
): Promise<CrossRuntimeCoreBenchReport> {
  const t0 = performance.now();
  const bunVerProc = spawnSync("bun", ["-v"], { encoding: "utf8" });
  const bunVersion = bunVerProc.status === 0 ? bunVerProc.stdout.trim() : "unknown";

  const nodeReport = runSubprocessBench(process.execPath, minBatchMs);
  const bunReport = runSubprocessBench("bun", minBatchMs);

  const worker = await startEvalWorker({ requireTokens: false });
  let workerdReport: CoreBenchSuiteReport;
  try {
    const res = await worker.fetch("http://localhost/eval/bench-core", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ minBatchMs }),
    });
    if (!res.ok) {
      throw new Error(`workerd /eval/bench-core failed (${res.status}): ${await res.text()}`);
    }
    workerdReport = (await res.json()) as CoreBenchSuiteReport;
  } finally {
    await worker.dispose();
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
      totalMemGiB: round2(os.totalmem() / (1024 ** 3)),
      nodeVersion: process.version,
      bunVersion,
      minBatchMs,
    },
    runtimes: {
      node: nodeReport,
      bun: bunReport,
      workerd: workerdReport,
    },
    elapsedMs: round2(performance.now() - t0),
  };
}

export function formatCoreBenchMarkdown(report: CrossRuntimeCoreBenchReport): string {
  const byId = (r: CoreBenchSuiteReport) => {
    const m = new Map<string, CoreBenchResult>();
    for (const item of r.results) m.set(item.id, item);
    return m;
  };
  const nMap = byId(report.runtimes.node);
  const bMap = byId(report.runtimes.bun);
  const wMap = byId(report.runtimes.workerd);

  const opRows: string[][] = [];
  const bundleRows: string[][] = [];

  for (const item of report.runtimes.node.results) {
    const n = nMap.get(item.id)!;
    const b = bMap.get(item.id)!;
    const w = wMap.get(item.id)!;
    opRows.push([
      item.name,
      `${formatNum(n.opsPerSec, 1)} (${formatNum(n.msPerOp, 3)} ms)`,
      `${formatNum(b.opsPerSec, 1)} (${formatNum(b.msPerOp, 3)} ms)`,
      `${formatNum(w.opsPerSec, 1)} (${formatNum(w.msPerOp, 3)} ms)`,
    ]);
    if (n.throughputMBs !== undefined && n.artifactsPerSec !== undefined) {
      bundleRows.push([
        item.name,
        `${formatNum(n.throughputMBs, 2)} MB/s | ${formatNum(n.artifactsPerSec, 0)} art/s`,
        `${formatNum(b.throughputMBs ?? 0, 2)} MB/s | ${formatNum(b.artifactsPerSec ?? 0, 0)} art/s`,
        `${formatNum(w.throughputMBs ?? 0, 2)} MB/s | ${formatNum(w.artifactsPerSec ?? 0, 0)} art/s`,
      ]);
    }
  }

  return [
    "# Bedstone Core Microbenchmarks (Node 24 vs Bun 1.4.4 vs workerd)",
    `Host: ${report.metadata.hostname} | CPU: ${report.metadata.cpuModel} (${report.metadata.cpuCores} threads) | Node ${report.metadata.nodeVersion} | Bun ${report.metadata.bunVersion} | Batch >= ${report.metadata.minBatchMs} ms`,
    "",
    "### Operation Throughput — ops/sec (ms/op)",
    formatMarkdownTable(
      ["Benchmark", "Node 24", "Bun 1.4.4", "workerd"],
      opRows,
      ["left", "right", "right", "right"],
    ),
    "",
    "### Bundle Streaming Codec Throughput",
    formatMarkdownTable(
      ["Codec Operation", "Node 24", "Bun 1.4.4", "workerd"],
      bundleRows,
      ["left", "right", "right", "right"],
    ),
  ].join("\n");
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const minBatchMs = parseCliFlagInt(process.argv, "batch-ms", 200);
  const asJson = hasCliFlag(process.argv, "json");
  const report = await runCrossRuntimeCoreBench(minBatchMs);
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatCoreBenchMarkdown(report));
  }
}
