/** Times the operations of @bedstone/core in Node, in Bun, and in workerd. */
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { runIn } from "../shared/runtimes.js";
import { formatMarkdownTable, formatNum } from "../shared/stats.js";
import { post, startEvalWorker } from "../shared/wrangler-host.js";
import type { CoreBenchInput, CoreBenchResult } from "./core-suite.js";

const { values: flags } = parseArgs({ options: { "batch-ms": { type: "string", default: "200" } } });
const bundle = readFileSync(new URL("../../conformance/v0.3/fixtures/base.ndjson", import.meta.url), "utf8");
const input: CoreBenchInput = { bundle, batchMs: Number(flags["batch-ms"]) };

const node = runIn<CoreBenchResult>("node", "bench/core-runtime.js", input);
const bun = runIn<CoreBenchResult>("bun", "bench/core-runtime.js", input);
const worker = await startEvalWorker();
try {
  const workerd = await post<CoreBenchResult>(worker, "/eval/bench", input);
  const rows = Object.keys(node).map((name) => [name, ...[node, bun, workerd].map((result) => formatNum(result[name]!, 4))]);
  console.log(formatMarkdownTable(["Milliseconds for each operation", "Node", "Bun", "workerd"], rows));
} finally {
  await worker.dispose();
}
