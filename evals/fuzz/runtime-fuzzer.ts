/**
 * Mutates the valid bundles of conformance/v0.3 and verifies each one in Node, in Bun, and in workerd. The three must
 * give the same result, none may throw, and a change that is still accepted must not change the repository or its state.
 */
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { SeededPrng } from "../shared/prng.js";
import { runIn } from "../shared/runtimes.js";
import { formatMarkdownTable } from "../shared/stats.js";
import { post, startEvalWorker } from "../shared/wrangler-host.js";
import { evaluateCases, mutate, type FuzzCase, type Outcome } from "./cases.js";

const { values: flags } = parseArgs({
  options: { seed: { type: "string", default: "2027" }, cases: { type: "string" }, smoke: { type: "boolean", default: false } },
});
const seed = Number(flags.seed);
const count = Number(flags.cases ?? (flags.smoke ? 1_000 : 10_000));
if (!Number.isSafeInteger(seed) || !Number.isSafeInteger(count) || count < 1) throw new Error("--seed and --cases take integers");

const MAX_SOURCE_BYTES = 65_536;
const BATCH = 1_000;
const SUITE = new URL("../../conformance/v0.3/", import.meta.url);

interface Vector {
  readonly category: string;
  readonly fixture: string;
  readonly expected: { readonly ok: boolean };
}
const { vectors } = JSON.parse(readFileSync(new URL("vectors.json", SUITE), "utf8")) as { readonly vectors: readonly Vector[] };
const valid = new Set(vectors.filter(({ category, expected }) => category === "verify" && expected.ok).map(({ fixture }) => fixture));
const candidates = [...valid].sort().map((path) => new Uint8Array(readFileSync(new URL(path, SUITE)))).filter(({ length }) => length <= MAX_SOURCE_BYTES);
const encode = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64");
// Some vectors pass only with options that this fuzzer does not set.
const originals = await evaluateCases(candidates.map((bytes) => ({ id: "", mutation: "", bundle: encode(bytes) })));
const sources = candidates.flatMap((bytes, i) => (originals[i]!.fingerprint ? [{ bytes, fingerprint: originals[i]!.fingerprint }] : []));

const random = new SeededPrng(seed);
const cases: FuzzCase[] = [];
const expected: string[] = [];
for (let i = 0; i < count; i++) {
  const source = random.pick(sources);
  const { mutation, bytes } = mutate(source.bytes, random);
  cases.push({ id: `${seed}/${i}`, mutation, bundle: encode(bytes) });
  expected.push(source.fingerprint);
}

const failures: string[] = [];
const tally = new Map<string, { cases: number; accepted: number; codes: Set<string> }>();
const worker = await startEvalWorker();
try {
  for (let from = 0; from < cases.length; from += BATCH) {
    const batch = cases.slice(from, from + BATCH);
    const outcomes: Readonly<Record<string, readonly Outcome[]>> = {
      node: runIn("node", "fuzz/cases-runtime.js", batch),
      bun: runIn("bun", "fuzz/cases-runtime.js", batch),
      workerd: await post(worker, "/eval/fuzz", batch),
    };
    batch.forEach(({ id, mutation }, i) => {
      const [node, bun, workerd] = [outcomes["node"]![i]!, outcomes["bun"]![i]!, outcomes["workerd"]![i]!];
      const texts = [node, bun, workerd].map((outcome) => JSON.stringify(outcome));
      const changedState = node.fingerprint !== undefined && node.fingerprint !== expected[from + i];
      if (new Set(texts).size > 1 || node.threw !== undefined || changedState) {
        failures.push(`${id} (${mutation})\n  node    ${texts[0]}\n  bun     ${texts[1]}\n  workerd ${texts[2]}`);
      }
      const row = tally.get(mutation) ?? { cases: 0, accepted: 0, codes: new Set<string>() };
      tally.set(mutation, row);
      row.cases++;
      if (node.code === undefined) row.accepted++;
      else row.codes.add(node.code);
    });
  }
} finally {
  await worker.dispose();
}

const rows = [...tally].map(([mutation, row]) => [mutation, String(row.cases), String(row.accepted), String(row.codes.size)]);
console.log(`Seed ${seed}: ${cases.length} mutations of ${sources.length} bundles in Node, Bun, and workerd\n`);
console.log(formatMarkdownTable(["Mutation", "Cases", "Accepted", "Error codes"], rows));
console.log(`\n${failures.length === 0 ? "No disagreement" : `${failures.length} failures:\n${failures.slice(0, 10).join("\n")}`}`);
process.exitCode = failures.length === 0 ? 0 : 1;
