// Checks that the built CLI prints the same bytes in Node and in Bun.
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const BIN = fileURLToPath(new URL("../dist/bin.js", import.meta.url));
const root = mkdtempSync(join(tmpdir(), "bedstone-cli-parity-"));

function run(runtime, args) {
  const env = { ...process.env, NODE_NO_WARNINGS: "1" };
  const { status, stdout, stderr } = spawnSync(runtime, [BIN, ...args, "--json"], { cwd: root, encoding: "utf8", env });
  if (status !== 0) throw new Error(`${runtime} bedstone ${args.join(" ")} failed:\n${stdout}${stderr}`);
  return stdout;
}

try {
  for (const version of ["v0", "v1"]) {
    mkdirSync(join(root, version));
    writeFileSync(join(root, version, "spec.md"), `# ${version}\n`);
  }
  let clock = 1_798_700_000_000;
  const write = (runtime, ...args) => JSON.parse(run(runtime, [...args, "--signed-at", String((clock += 1000))]));
  write("node", "init", "--initial-dir", "v0");
  write("bun", "policy", "admit", "agent", "--roles", "stage", "--generate", "--hybrid-with", "ecdsa-p256");
  const { digest } = write("node", "stage", "--from", "v1", "--key", "agent");
  write("bun", "promote", digest);
  run("node", ["export", "--out", "log.ndjson"]);

  const source = ["--bundle", "log.ndjson"];
  for (const args of [
    ["verify", "log.ndjson"],
    ["inspect", ...source],
    ["timeline", ...source],
    ["fingerprint", ...source],
    ["explain", "--ref", "main", "--as-of-ms", String(clock), ...source],
  ]) {
    const [node, bun] = ["node", "bun"].map((runtime) => run(runtime, args));
    if (node !== bun) throw new Error(`bedstone ${args.join(" ")} differs:\nNode: ${node}\nBun:  ${bun}`);
  }
  const { repoId, fingerprint } = JSON.parse(run("node", ["verify", "log.ndjson"]));
  console.log(`The CLI prints the same bytes in Node and in Bun.\n  repoId:           ${repoId}\n  stateFingerprint: ${fingerprint.stateFingerprint}`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
