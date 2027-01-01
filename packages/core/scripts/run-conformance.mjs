#!/usr/bin/env node
/**
 * Runs conformance/v0.3 against the built package, on Node or Bun:
 *
 *   node packages/core/scripts/run-conformance.mjs
 *   bun packages/core/scripts/run-conformance.mjs
 *
 * With --results it prints every canonical result, one per line, and nothing about the runtime, so
 * that the output of two runtimes can be compared byte for byte.
 */
import { readFileSync } from "node:fs";
import * as core from "../dist/index.js";
import { comparable, createEvaluator } from "./evaluate-vector.mjs";

const SUITE = new URL("../../../conformance/v0.3/", import.meta.url);
const suite = JSON.parse(readFileSync(new URL("vectors.json", SUITE), "utf8"));
if (suite.schemaVersion !== 2 || suite.protocolVersion !== "0.3") throw new Error("This runner needs schemaVersion 2 of protocol 0.3");

const evaluate = createEvaluator(core, (path) => readFileSync(new URL(path, SUITE)));
const canonical = (value) => {
  const result = core.canonicalizeJcs(JSON.parse(JSON.stringify(value)));
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
};

const printResults = process.argv.includes("--results");
const counts = new Map();
let failures = 0;
for (const vector of suite.vectors) {
  const result = await evaluate(vector);
  const actual = canonical(result);
  if (printResults) console.log(`${vector.id} ${actual}`);
  const count = counts.get(vector.category) ?? { passed: 0, total: 0 };
  counts.set(vector.category, count);
  count.total++;
  if (canonical(comparable(result)) === canonical(comparable(vector.expected))) {
    count.passed++;
  } else {
    failures++;
    console.error(`FAIL ${vector.id}\n  expected ${canonical(vector.expected)}\n  actual   ${actual}`);
  }
}
if (!printResults) {
  console.log(globalThis.Bun ? `Bun ${globalThis.Bun.version}` : `Node ${process.version}`);
  for (const [category, { passed, total }] of counts) console.log(`${category}: ${passed}/${total}`);
  console.log(`total: ${suite.vectors.length - failures}/${suite.vectors.length}`);
}
process.exitCode = failures === 0 ? 0 : 1;
