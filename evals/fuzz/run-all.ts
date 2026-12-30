import { hasCliFlag, parseCliFlagInt } from "../shared/prng.js";
import { round2 } from "../shared/stats.js";
import { startEvalWorker } from "../shared/wrangler-host.js";
import {
  formatDifferentialReport,
  runDifferentialFuzz,
} from "./differential-fuzzer.js";
import {
  formatMutationReport,
  runMutationFuzz,
} from "./mutation-fuzzer.js";
import {
  formatStatefulReport,
  runStatefulFuzz,
} from "./stateful-fuzzer.js";
import {
  formatV02StatefulReport,
  runV02StatefulFuzz,
} from "./v02-stateful-fuzzer.js";

const t0 = performance.now();
const smoke = hasCliFlag(process.argv, "smoke");
const asJson = hasCliFlag(process.argv, "json");
const seed = parseCliFlagInt(process.argv, "seed", 2026);
const runs = parseCliFlagInt(process.argv, "runs", smoke ? 1 : 3);
const steps = parseCliFlagInt(process.argv, "steps", smoke ? 16 : 45);
const v02Runs = parseCliFlagInt(process.argv, "v02-runs", smoke ? 1 : runs);
const v02Steps = parseCliFlagInt(process.argv, "v02-steps", smoke ? 20 : Math.max(steps, 60));
const mutations = parseCliFlagInt(process.argv, "mutations", smoke ? 200 : 800);
const cases = parseCliFlagInt(process.argv, "cases", smoke ? 20 : 80);

// Share a single workerd instance across differential + v0 stateful + v0.2 stateful suites
const worker = await startEvalWorker({ requireTokens: true });

try {
  const mutation = await runMutationFuzz({ seed, totalMutations: mutations });
  const differential = await runDifferentialFuzz({
    seed,
    casesPerSurface: cases,
    worker,
  });
  const stateful = await runStatefulFuzz({
    seed,
    runs,
    steps,
    checkpointEvery: smoke ? 16 : 15,
    worker,
  });
  const v02Stateful = await runV02StatefulFuzz({
    seed,
    runs: v02Runs,
    steps: v02Steps,
    checkpointEvery: smoke ? 20 : 15,
    worker,
  });

  const totalMs = round2(performance.now() - t0);
  const passed =
    mutation.passed &&
    differential.passed &&
    stateful.passed &&
    v02Stateful.passed;

  const combined = {
    mode: smoke ? "smoke" : "full",
    seed,
    passed,
    totalMs,
    stateful,
    v02Stateful,
    mutation,
    differential,
  };

  if (asJson) {
    console.log(JSON.stringify(combined, null, 2));
  } else {
    console.log(`# Bedstone Property-Based & Differential Fuzzing Suite (${combined.mode})\n`);
    console.log(formatStatefulReport(stateful));
    console.log("");
    console.log(formatV02StatefulReport(v02Stateful));
    console.log("");
    console.log(formatMutationReport(mutation));
    console.log("");
    console.log(formatDifferentialReport(differential));
    console.log(`\nOverall Fuzz Status: ${passed ? "PASS" : "FAIL"} (${totalMs} ms)`);
  }

  if (!passed) {
    process.exit(1);
  }
} finally {
  await worker.dispose();
}
