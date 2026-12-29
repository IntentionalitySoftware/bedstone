import { spawnSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const __dirname = dirname(fileURLToPath(import.meta.url));
const BIN_PATH = resolve(__dirname, "../dist/bin.js");

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function runBin(
  runtime: "node" | "bun",
  args: string[],
  options?: { cwd?: string; input?: string },
) {
  return spawnSync(runtime, [BIN_PATH, ...args], {
    cwd: options?.cwd,
    input: options?.input,
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
  });
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("@bedstone/cli subprocess smoke & Node 24 / Bun 1.4.4 parity", () => {
  it("invokes built dist/bin.js directly in Node 24 and Bun 1.4.4 with byte-identical --json output and digests", async () => {
    const root = await makeTempDir("bedstone-cli-subproc-");
    const repoDir = join(root, "repo");
    const seedDir = join(root, "seed");
    const stageDir = join(root, "stage");
    await mkdir(repoDir, { recursive: true });
    await mkdir(seedDir, { recursive: true });
    await mkdir(stageDir, { recursive: true });

    await writeFile(join(seedDir, "spec.md"), "# SeedSpec v0\n", "utf8");
    await writeFile(join(stageDir, "spec.md"), "# SeedSpec v1\n", "utf8");
    await writeFile(join(stageDir, "extra.txt"), "extra file\n", "utf8");

    // Build a full repo via the built Node 24 CLI binary
    const init = runBin("node", [
      "init",
      "--dir",
      repoDir,
      "--rp-id",
      "bedstone.dev",
      "--key-id",
      "founder",
      "--initial-dir",
      seedDir,
      "--created-at",
      "1767000000000",
      "--json",
    ]);
    expect(init.status).toBe(0);
    const inceptionDigest = JSON.parse(init.stdout).inceptionDigest as string;

    const admit = runBin("node", [
      "policy",
      "admit",
      "--dir",
      repoDir,
      "--key-id",
      "agent-1",
      "--roles",
      "stage,contributor,observer",
      "--generate",
      "--key",
      "founder",
      "--created-at",
      "1767000001000",
      "--json",
    ]);
    expect(admit.status).toBe(0);

    const stage = runBin("node", [
      "stage",
      "--dir",
      repoDir,
      "--from",
      stageDir,
      "--stage-id",
      "s1",
      "--summary",
      "Subprocess stage",
      "--key",
      "agent-1",
      "--created-at",
      "1767000002000",
      "--json",
    ]);
    expect(stage.status).toBe(0);
    const stageDigest = JSON.parse(stage.stdout).stageDigest as string;

    expect(
      runBin("node", [
        "tickets",
        "add",
        "--dir",
        repoDir,
        "--id",
        "T-1",
        "--title",
        "Check parity",
        "--key",
        "agent-1",
        "--created-at",
        "1767000003000",
        "--json",
      ]).status,
    ).toBe(0);

    expect(
      runBin("node", [
        "notes",
        "add",
        "--dir",
        repoDir,
        "--body",
        "Parity tech note",
        "--key",
        "agent-1",
        "--created-at",
        "1767000004000",
        "--json",
      ]).status,
    ).toBe(0);

    expect(
      runBin("node", [
        "alerts",
        "add",
        "--dir",
        repoDir,
        "--severity",
        "low",
        "--code",
        "PARITY_CHECK",
        "--message",
        "All good",
        "--key",
        "agent-1",
        "--created-at",
        "1767000005000",
        "--json",
      ]).status,
    ).toBe(0);

    const promote = runBin("node", [
      "promote",
      stageDigest,
      "--dir",
      repoDir,
      "--key",
      "founder",
      "--created-at",
      "1767000006000",
      "--json",
    ]);
    expect(promote.status).toBe(0);

    const bundlePath = join(root, "exported.ndjson");
    const exp = runBin("node", [
      "export",
      "--dir",
      repoDir,
      "--out",
      bundlePath,
      "--json",
    ]);
    expect(exp.status).toBe(0);

    // Compare Node 24 vs Bun 1.4.4 byte-for-byte across verify, inspect, log, diff, and stdin pipe
    const commands: string[][] = [
      ["verify", bundlePath, "--json"],
      ["inspect", bundlePath, "--json"],
      ["log", bundlePath, "--json"],
      ["diff", inceptionDigest, "main", "--bundle", bundlePath, "--json"],
      ["tickets", "list", "--bundle", bundlePath, "--json"],
      ["notes", "list", "--bundle", bundlePath, "--json"],
      ["alerts", "list", "--bundle", bundlePath, "--json"],
    ];

    for (const cmd of commands) {
      const nodeRes = runBin("node", cmd);
      const bunRes = runBin("bun", cmd);
      expect(nodeRes.status).toBe(0);
      expect(bunRes.status).toBe(0);
      expect(bunRes.stdout).toBe(nodeRes.stdout);
      expect(JSON.parse(nodeRes.stdout).ok).toBe(true);
    }

    // Stdin pipe: export raw -> verify - --json in both Node 24 and Bun
    const rawBundle = await readFile(bundlePath, "utf8");
    const nodePipe = runBin("node", ["verify", "-", "--json"], { input: rawBundle });
    const bunPipe = runBin("bun", ["verify", "-", "--json"], { input: rawBundle });
    expect(nodePipe.status).toBe(0);
    expect(bunPipe.status).toBe(0);
    expect(bunPipe.stdout).toBe(nodePipe.stdout);

    // Tampered bundle produces identical non-zero exit & DigestMismatch JSON in both Node 24 and Bun
    const tamperedPath = join(root, "tampered.ndjson");
    await writeFile(tamperedPath, rawBundle.replace('"type":"artifact"', '"type":"artifact" '), "utf8");
    const nodeBad = runBin("node", ["verify", tamperedPath, "--json"]);
    const bunBad = runBin("bun", ["verify", tamperedPath, "--json"]);
    expect(nodeBad.status).toBe(1);
    expect(bunBad.status).toBe(1);
    expect(bunBad.stdout).toBe(nodeBad.stdout);
    expect(JSON.parse(nodeBad.stdout).error.code).toBe("DigestMismatch");
  });
});
