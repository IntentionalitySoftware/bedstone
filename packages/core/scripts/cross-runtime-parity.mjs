#!/usr/bin/env node
/** Runs every conformance vector on Node and on Bun and compares the two outputs byte for byte. */
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const runner = fileURLToPath(new URL("./run-conformance.mjs", import.meta.url));
const run = (command, ...args) => {
  const { status, stdout, stderr, error } = spawnSync(command, [...args, runner, "--results"], { maxBuffer: 2 ** 30 });
  if (error) throw error;
  if (status !== 0) throw new Error(`${command} failed:\n${stderr}`);
  return stdout;
};

const node = run("node", "--no-warnings");
const bun = run("bun");
if (!node.equals(bun)) {
  const [a, b] = [node, bun].map((output) => output.toString().split("\n"));
  const at = a.findIndex((line, i) => line !== b[i]);
  console.error(`The runtimes differ at line ${at + 1}:\n  node ${a[at]}\n  bun  ${b[at]}`);
  process.exit(1);
}
console.log(`Node and Bun agree on ${node.toString().split("\n").length - 1} results (${node.length} bytes)`);
