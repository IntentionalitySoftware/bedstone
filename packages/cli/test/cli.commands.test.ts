import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli, type CliIo } from "../src/index.js";

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createOfflineIo(cwd: string, nowMs = 1767000000000): Partial<CliIo> {
  let tick = nowMs;
  return {
    cwd,
    env: {},
    now: () => {
      tick += 1000;
      return tick;
    },
    fetch: (async () => {
      throw new Error("UNEXPECTED NETWORK CALL");
    }) as typeof globalThis.fetch,
  };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("@bedstone/cli command edge cases & human output", () => {
  it("supports --help, --version, unknown command errors, and human-readable output", async () => {
    const root = await makeTempDir("bedstone-cli-human-");
    const io = createOfflineIo(root);

    const help = await runCli(["--help"], io);
    expect(help.exitCode).toBe(0);
    expect(help.stdout).toContain("bedstone v");
    expect(help.stdout).toContain("verify");

    const version = await runCli(["--version", "--json"], io);
    expect(version.exitCode).toBe(0);
    expect(JSON.parse(version.stdout)).toEqual({ ok: true, version: "0.0.1" });

    const unknownHuman = await runCli(["bogus-cmd"], io);
    expect(unknownHuman.exitCode).toBe(1);
    expect(unknownHuman.stderr).toContain("InvalidManifest");

    const unknownJson = await runCli(["bogus-cmd", "--json"], io);
    expect(unknownJson.exitCode).toBe(1);
    expect(JSON.parse(unknownJson.stdout).error.code).toBe("InvalidManifest");
  });

  it("handles working directory diff, --remove file staging, expected-id mismatch, double init, and missing stage promote", async () => {
    const root = await makeTempDir("bedstone-cli-edge-");
    const repoDir = join(root, "repo");
    await mkdir(repoDir, { recursive: true });
    await writeFile(join(repoDir, "keep.txt"), "keep\n", "utf8");
    await writeFile(join(repoDir, "drop.txt"), "drop\n", "utf8");

    const io = createOfflineIo(root);

    // Human-readable init using repoDir itself as initial-dir
    const init = await runCli(
      ["init", "--dir", repoDir, "--initial-dir", repoDir],
      io,
    );
    expect(init.exitCode).toBe(0);
    expect(init.stdout).toContain("Initialized Bedstone repository bedstone:");

    // Double init refused
    const init2 = await runCli(["init", "--dir", repoDir, "--json"], io);
    expect(init2.exitCode).toBe(1);
    expect(JSON.parse(init2.stdout).error.code).toBe("InvalidManifest");

    // Modify working directory and run bedstone diff (defaults to main -> workdir)
    await writeFile(join(repoDir, "keep.txt"), "keep v2\n", "utf8");
    await writeFile(join(repoDir, "added.txt"), "new\n", "utf8");
    const wdDiff = await runCli(["diff", "--dir", repoDir, "--json"], io);
    expect(wdDiff.exitCode).toBe(0);
    const wdJson = JSON.parse(wdDiff.stdout);
    expect(wdJson.diff.stats).toEqual({
      added: 1,
      removed: 0,
      modified: 1,
      unchanged: 1,
    });

    // Stage explicit removal of drop.txt
    const stageRem = await runCli(
      ["stage", "--dir", repoDir, "--remove", "drop.txt", "--stage-id", "rm-drop", "--json"],
      io,
    );
    expect(stageRem.exitCode).toBe(0);
    const remDigest: string = JSON.parse(stageRem.stdout).stageDigest;
    expect(JSON.parse(stageRem.stdout).diff.removed[0].path).toBe("drop.txt");

    // Single-argument stage diff: diff <stage_digest>
    const singleDiff = await runCli(["diff", remDigest, "--dir", repoDir], io);
    expect(singleDiff.exitCode).toBe(0);
    expect(singleDiff.stdout).toContain("- drop.txt");

    // Promote unknown stage digest -> BindingMismatch
    const badPromo = await runCli(
      ["promote", "0".repeat(64), "--dir", repoDir, "--json"],
      io,
    );
    expect(badPromo.exitCode).toBe(1);
    expect(JSON.parse(badPromo.stdout).error.code).toBe("BindingMismatch");

    // Verify with wrong --expected-id -> DigestMismatch
    const wrongId = await runCli(
      ["verify", repoDir, "--expected-id", "bedstone:" + "f".repeat(64), "--json"],
      io,
    );
    expect(wrongId.exitCode).toBe(1);
    expect(JSON.parse(wrongId.stdout).error.code).toBe("DigestMismatch");

    // Human-readable verify + inspect + log
    const vHuman = await runCli(["verify", repoDir], io);
    expect(vHuman.exitCode).toBe(0);
    expect(vHuman.stdout).toContain("VERIFIED bedstone:");

    const iHuman = await runCli(["inspect", repoDir], io);
    expect(iHuman.exitCode).toBe(0);
    expect(iHuman.stdout).toContain("Repository: bedstone:");

    const lHuman = await runCli(["log", repoDir], io);
    expect(lHuman.exitCode).toBe(0);
    expect(lHuman.stdout).toContain("[stage]");
    expect(lHuman.stdout).toContain("[inception]");
  });
});
