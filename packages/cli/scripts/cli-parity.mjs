import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN_PATH = resolve(__dirname, "../dist/bin.js");

function exec(runtime, args, input) {
  const proc = spawnSync(runtime, [BIN_PATH, ...args], {
    input,
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
  });
  return proc;
}

const root = mkdtempSync(join(tmpdir(), "bedstone-cli-parity-"));
try {
  const repoDir = join(root, "repo");
  const seedDir = join(root, "seed");
  const stageDir = join(root, "stage");
  mkdirSync(repoDir, { recursive: true });
  mkdirSync(seedDir, { recursive: true });
  mkdirSync(stageDir, { recursive: true });
  writeFileSync(join(seedDir, "spec.md"), "# SeedSpec v0\n");
  writeFileSync(join(stageDir, "spec.md"), "# SeedSpec v1\n");

  const runMustPass = (args) => {
    const p = exec("node", args);
    if (p.status !== 0) {
      console.error(`Command failed: bedstone ${args.join(" ")}\n${p.stdout}\n${p.stderr}`);
      process.exit(1);
    }
    return JSON.parse(p.stdout);
  };

  runMustPass([
    "init",
    "--dir",
    repoDir,
    "--rp-id",
    "bedstone.dev",
    "--key-id",
    "founder",
    "--initial-dir",
    seedDir,
    "--signed-at",
    "1767000000000",
    "--json",
  ]);
  runMustPass([
    "policy",
    "admit",
    "--dir",
    repoDir,
    "--key-id",
    "agent-1",
    "--roles",
    "stage,contributor",
    "--generate",
    "--key",
    "founder",
    "--signed-at",
    "1767000001000",
    "--json",
  ]);
  const staged = runMustPass([
    "stage",
    "--dir",
    repoDir,
    "--from",
    stageDir,
    "--stage-id",
    "parity-1",
    "--key",
    "agent-1",
    "--signed-at",
    "1767000002000",
    "--json",
  ]);
  runMustPass([
    "promote",
    staged.stageDigest,
    "--dir",
    repoDir,
    "--key",
    "founder",
    "--signed-at",
    "1767000003000",
    "--json",
  ]);

  const bundlePath = join(root, "parity.ndjson");
  runMustPass(["export", "--dir", repoDir, "--out", bundlePath, "--json"]);

  for (const args of [
    ["verify", bundlePath, "--json"],
    ["inspect", bundlePath, "--json"],
    ["log", bundlePath, "--json"],
    ["explain", "main", "--bundle", bundlePath, "--as-of", "1767000004000", "--json"],
  ]) {
    const n = exec("node", args);
    const b = exec("bun", args);
    if (n.status !== 0 || b.status !== 0 || n.stdout !== b.stdout) {
      console.error(`CLI parity mismatch for: bedstone ${args.join(" ")}`);
      console.error("Node:", n.status, n.stdout, n.stderr);
      console.error("Bun: ", b.status, b.stdout, b.stderr);
      process.exit(1);
    }
  }

  const verified = JSON.parse(exec("node", ["verify", bundlePath, "--json"]).stdout);
  console.log("CLI cross-runtime parity PASSED (Node 24 === Bun byte-for-byte):");
  console.log(`  Bedstone ID:       ${verified.bedstoneId}`);
  console.log(`  Projection Digest: ${verified.projectionDigest}`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
