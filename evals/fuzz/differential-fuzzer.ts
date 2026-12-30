import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { hasCliFlag, parseCliFlagInt } from "../shared/prng.js";
import { formatMarkdownTable, round2 } from "../shared/stats.js";
import { startEvalWorker, type EvalWorkerHandle } from "../shared/wrangler-host.js";
import {
  generateDifferentialCases,
  type DifferentialCase,
  type DifferentialOutcome,
  type DifferentialSurface,
} from "./differential-cases.js";
import { generateV02DifferentialCases } from "./v02-differential-cases.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const RUNNER_PATH = resolve(__dirname, "./differential-worker-runner.js");

export interface DifferentialMismatch {
  readonly id: string;
  readonly surface: DifferentialSurface;
  readonly label: string;
  readonly node: DifferentialOutcome;
  readonly bun: DifferentialOutcome;
  readonly workerd: DifferentialOutcome;
}

export interface DifferentialFuzzReport {
  readonly seed: number;
  readonly totalCases: number;
  readonly bySurface: Record<DifferentialSurface, { total: number; accepted: number; rejected: number }>;
  readonly uncaughtExceptions: number;
  readonly mismatches: readonly DifferentialMismatch[];
  readonly elapsedMs: number;
  readonly passed: boolean;
}

function runSubprocess(cmd: string, args: string[], input: string): DifferentialOutcome[] {
  const proc = spawnSync(cmd, args, {
    input,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (proc.status !== 0) {
    throw new Error(`[${cmd}] exited ${proc.status}: ${proc.stderr}`);
  }
  return JSON.parse(proc.stdout) as DifferentialOutcome[];
}

export async function runDifferentialFuzz(opts?: {
  readonly seed?: number;
  readonly casesPerSurface?: number;
  readonly worker?: EvalWorkerHandle;
}): Promise<DifferentialFuzzReport> {
  const t0 = performance.now();
  const seed = opts?.seed ?? 1337;
  const casesPerSurface = opts?.casesPerSurface ?? 60;
  const v02RandomCount = Math.max(4, Math.min(40, Math.floor(casesPerSurface / 2)));
  const v0Cases: DifferentialCase[] = generateDifferentialCases(seed, casesPerSurface);
  const v02Cases: DifferentialCase[] = await generateV02DifferentialCases(seed, v02RandomCount);
  const cases: DifferentialCase[] = [...v0Cases, ...v02Cases];
  const inputJson = JSON.stringify({ cases });

  const ownWorker = opts?.worker === undefined;
  const worker = opts?.worker ?? (await startEvalWorker({ requireTokens: false }));

  let nodeOut: DifferentialOutcome[];
  let bunOut: DifferentialOutcome[];
  let workerdOut: DifferentialOutcome[];

  try {
    nodeOut = runSubprocess(process.execPath, [RUNNER_PATH], inputJson);
    bunOut = runSubprocess("bun", [RUNNER_PATH], inputJson);

    const res = await worker.fetch("http://localhost/eval/diff", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: inputJson,
    });
    if (!res.ok) {
      throw new Error(`workerd /eval/diff failed (${res.status}): ${await res.text()}`);
    }
    workerdOut = (await res.json()) as DifferentialOutcome[];
  } finally {
    if (ownWorker) {
      await worker.dispose();
    }
  }

  const bySurface: Record<DifferentialSurface, { total: number; accepted: number; rejected: number }> = {
    jcs: { total: 0, accepted: 0, rejected: 0 },
    parse_jcs: { total: 0, accepted: 0, rejected: 0 },
    der: { total: 0, accepted: 0, rejected: 0 },
    bundle: { total: 0, accepted: 0, rejected: 0 },
    v02_delegation: { total: 0, accepted: 0, rejected: 0 },
    v02_revocation: { total: 0, accepted: 0, rejected: 0 },
    v02_approval_gates: { total: 0, accepted: 0, rejected: 0 },
    v02_checkpoint_ticket: { total: 0, accepted: 0, rejected: 0 },
  };

  let uncaughtExceptions = 0;
  const mismatches: DifferentialMismatch[] = [];

  for (let i = 0; i < cases.length; i++) {
    const c = cases[i]!;
    const n = nodeOut[i]!;
    const b = bunOut[i]!;
    const w = workerdOut[i]!;

    bySurface[c.surface].total++;
    if (n.ok) bySurface[c.surface].accepted++;
    else bySurface[c.surface].rejected++;

    if (n.uncaught || b.uncaught || w.uncaught) {
      uncaughtExceptions++;
    }

    const eq = (a: DifferentialOutcome, d: DifferentialOutcome) =>
      a.ok === d.ok &&
      a.code === d.code &&
      a.digest === d.digest &&
      a.uncaught === d.uncaught;

    if (!eq(n, b) || !eq(n, w)) {
      mismatches.push({
        id: c.id,
        surface: c.surface,
        label: c.label,
        node: n,
        bun: b,
        workerd: w,
      });
    }
  }

  const elapsedMs = round2(performance.now() - t0);
  const passed = mismatches.length === 0 && uncaughtExceptions === 0;
  return {
    seed,
    totalCases: cases.length,
    bySurface,
    uncaughtExceptions,
    mismatches,
    elapsedMs,
    passed,
  };
}

export function formatDifferentialReport(report: DifferentialFuzzReport): string {
  const mismatchCountBySurface = new Map<DifferentialSurface, number>();
  for (const m of report.mismatches) {
    mismatchCountBySurface.set(m.surface, (mismatchCountBySurface.get(m.surface) ?? 0) + 1);
  }
  const rows = (Object.keys(report.bySurface) as DifferentialSurface[]).map((s) => {
    const b = report.bySurface[s];
    const mc = mismatchCountBySurface.get(s) ?? 0;
    return [
      s,
      String(b.total),
      String(b.accepted),
      String(b.rejected),
      mc === 0 ? "100% match" : String(mc) + " mismatch(es)",
    ];
  });
  const lines = [
    `### Cross-Runtime Differential Fuzzer (Node 24 vs Bun 1.4.4 vs workerd)`,
    `Seed: ${report.seed} | Cases: ${report.totalCases} | Mismatches: ${report.mismatches.length} | Uncaught: ${report.uncaughtExceptions} | Time: ${report.elapsedMs} ms | Status: ${report.passed ? "PASS" : "FAIL"}`,
    "",
    formatMarkdownTable(["Surface", "Cases", "Accepted", "Rejected", "Parity"], rows),
  ];
  if (report.mismatches.length > 0) {
    lines.push("", "Mismatches:");
    for (const m of report.mismatches.slice(0, 10)) {
      lines.push(`- ${m.id} (${m.label}): node=${JSON.stringify(m.node)} bun=${JSON.stringify(m.bun)} workerd=${JSON.stringify(m.workerd)}`);
    }
  }
  return lines.join("\n");
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const seed = parseCliFlagInt(process.argv, "seed", 1337);
  const cases = parseCliFlagInt(process.argv, "cases", 60);
  const asJson = hasCliFlag(process.argv, "json");
  const report = await runDifferentialFuzz({ seed, casesPerSurface: cases });
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatDifferentialReport(report));
  }
  if (!report.passed) {
    process.exit(1);
  }
}
