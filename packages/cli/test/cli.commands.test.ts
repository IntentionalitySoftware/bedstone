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

    // Offline files listing with prefix and --inline
    const fRes = await runCli(["files", "--dir", repoDir, "--prefix", "keep", "--inline", "--json"], io);
    expect(fRes.exitCode).toBe(0);
    const fJson = JSON.parse(fRes.stdout);
    expect(fJson.count).toBe(1);
    expect(fJson.entries[0].path).toBe("keep.txt");
    expect(fJson.entries[0].encoding).toBe("utf8");
    expect(fJson.entries[0].content).toBe("keep\n");
  });

  it("wires --remote inspect/log/diff/files/tickets/notes/alerts to lightweight v0.1 endpoints without fetching /bundle, while keeping verify strictly offline", async () => {
    const root = await makeTempDir("bedstone-cli-remote-v01-");
    const workdir = join(root, "workdir");
    await mkdir(workdir, { recursive: true });
    await writeFile(join(workdir, "SPEC.md"), "# Local modified\n", "utf8");
    await writeFile(join(workdir, "new.md"), "added\n", "utf8");

    const fakeDigestA = "a".repeat(64);
    const fakeDigestB = "b".repeat(64);
    const fakeBedstoneId = `bedstone:${fakeDigestA}`;
    const calledPaths: string[] = [];

    const mockFetch: typeof globalThis.fetch = (async (input, init) => {
      const url = new URL(typeof input === "string" ? input : input.toString());
      const headers = new Headers(init?.headers);
      expect(headers.get("Authorization")).toBe("Bearer tok-v01");
      calledPaths.push(`${url.pathname}${url.search}`);

      if (url.pathname === "/repo/bundle") {
        throw new Error("Should not download /bundle when v0.1 endpoints are available");
      }

      if (url.pathname === "/repo/refs") {
        return new Response(
          JSON.stringify({
            ok: true,
            value: {
              bedstoneId: fakeBedstoneId,
              inceptionDigest: fakeDigestA,
              rpId: "bedstone.dev",
              allowedOrigins: ["https://bedstone.dev"],
              refs: { main: fakeDigestB },
              activePolicyDigest: fakeDigestA,
              artifactCount: 4,
              filesCountByRef: { main: 2 },
              openStagesCount: 1,
              ticketsCount: 1,
              notesCount: 1,
              alertsCount: 1,
              approvalsCount: 0,
            },
          }),
          {
            status: 200,
            headers: {
              "content-type": "application/json",
              etag: `"${fakeDigestA}:${"c".repeat(64)}"`,
            },
          },
        );
      }

      if (url.pathname === "/repo/state" && url.searchParams.get("includeTrees") === "false") {
        return new Response(
          JSON.stringify({
            ok: true,
            value: {
              bedstoneId: fakeBedstoneId,
              inceptionDigest: fakeDigestA,
              rpId: "bedstone.dev",
              allowedOrigins: ["https://bedstone.dev"],
              refs: { main: fakeDigestB },
              activePolicy: {
                signers: {
                  founder: {
                    id: "founder",
                    algorithm: "ed25519",
                    public_key: "AAAA",
                    roles: ["promoter"],
                  },
                },
                promotionQuorum: { k: 1 },
              },
              activePolicyDigest: fakeDigestA,
              policyByRef: {},
              stages: {},
              tickets: {
                "T-1": {
                  ticketId: "T-1",
                  title: "Check ergonomics",
                  status: "open",
                  fields: {},
                  linkedDigests: [],
                  comments: [],
                  deltas: [fakeDigestB],
                  createdAt: 1000,
                  updatedAt: 1000,
                },
              },
              notes: [
                {
                  digest: fakeDigestB,
                  policyRef: fakeDigestA,
                  title: "Note 1",
                  body: "Lightweight note",
                  targetDigests: [],
                  tags: ["v01"],
                  authorIds: ["founder"],
                  signedAt: 1000,
                },
              ],
              alerts: {
                [fakeDigestB]: {
                  digest: fakeDigestB,
                  policyRef: fakeDigestA,
                  severity: "low",
                  code: "INFO_CHECK",
                  message: "All good",
                  targetDigests: [fakeDigestA],
                  resolved: false,
                  authorIds: ["founder"],
                  signedAt: 1000,
                },
              },
              approvals: [],
              artifactCount: 4,
              pendingOutboxCount: 0,
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      if (url.pathname === "/repo/history") {
        return new Response(
          JSON.stringify({
            ok: true,
            value: {
              bedstoneId: fakeBedstoneId,
              totalArtifacts: 4,
              count: 1,
              entries: [
                {
                  seq: 4,
                  digest: fakeDigestB,
                  kind: "promote",
                  ref: "main",
                  parents: [fakeDigestA],
                  policyRef: fakeDigestA,
                  signedAt: 2000,
                  summary: "promote v2",
                  message: "promote v2",
                  signers: ["founder"],
                },
              ],
              nextCursor: 4,
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      if (url.pathname === "/repo/diff") {
        return new Response(
          JSON.stringify({
            ok: true,
            value: {
              bedstoneId: fakeBedstoneId,
              from: { label: "inception", kind: "artifact", digest: fakeDigestA },
              to: { label: "main", kind: "ref", digest: fakeDigestB },
              diff: {
                added: [{ path: "docs/new.md", kind: "added", after: { sha256: "1".repeat(64), size: 12, mode: "100644" } }],
                removed: [],
                modified: [],
                entries: [{ path: "docs/new.md", kind: "added", after: { sha256: "1".repeat(64), size: 12, mode: "100644" } }],
                stats: { added: 1, removed: 0, modified: 0, unchanged: 1 },
              },
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      if (url.pathname === "/repo/files") {
        const inline = url.searchParams.get("inline") === "true";
        return new Response(
          JSON.stringify({
            ok: true,
            value: {
              bedstoneId: fakeBedstoneId,
              ref: url.searchParams.get("ref") ?? "main",
              prefix: url.searchParams.get("prefix") ?? "",
              entries: [
                {
                  path: "SPEC.md",
                  sha256: "2".repeat(64),
                  size: 10,
                  mode: "100644",
                  ...(inline ? { storage: "inline", inline: true, encoding: "utf8", content: "# Remote\n" } : {}),
                },
              ],
              count: 1,
              inline,
              inlineBytes: inline ? 9 : 0,
              truncated: false,
              nextCursor: null,
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }

      return new Response("not found", { status: 404 });
    }) as typeof globalThis.fetch;

    const remoteIo: Partial<CliIo> = {
      cwd: root,
      env: {},
      now: () => 1767000000000,
      fetch: mockFetch,
    };
    const remoteArgs = ["--remote", "https://do.bedstone.dev/repo", "--token", "tok-v01", "--json"];

    const inspectRes = await runCli(["inspect", ...remoteArgs], remoteIo);
    expect(inspectRes.exitCode).toBe(0);
    expect(JSON.parse(inspectRes.stdout).counts.files).toBe(2);

    const logRes = await runCli(["log", "--ref", "main", "--kind", "promote", "--limit", "1", ...remoteArgs], remoteIo);
    expect(logRes.exitCode).toBe(0);
    expect(JSON.parse(logRes.stdout).entries[0].digest).toBe(fakeDigestB);

    const diffRes = await runCli(["diff", fakeDigestA, "main", ...remoteArgs], remoteIo);
    expect(diffRes.exitCode).toBe(0);
    expect(JSON.parse(diffRes.stdout).diff.stats.added).toBe(1);

    const wdDiffRes = await runCli(["diff", "--dir", workdir, ...remoteArgs], remoteIo);
    expect(wdDiffRes.exitCode).toBe(0);
    expect(JSON.parse(wdDiffRes.stdout).diff.stats).toEqual({ added: 1, removed: 0, modified: 1, unchanged: 0 });

    const filesRes = await runCli(["files", "--prefix", "SPEC", "--inline", ...remoteArgs], remoteIo);
    expect(filesRes.exitCode).toBe(0);
    expect(JSON.parse(filesRes.stdout).entries[0].content).toBe("# Remote\n");

    const ticketsRes = await runCli(["tickets", "list", ...remoteArgs], remoteIo);
    expect(ticketsRes.exitCode).toBe(0);
    expect(JSON.parse(ticketsRes.stdout).count).toBe(1);

    const notesRes = await runCli(["notes", "list", ...remoteArgs], remoteIo);
    expect(notesRes.exitCode).toBe(0);
    expect(JSON.parse(notesRes.stdout).count).toBe(1);

    const alertsRes = await runCli(["alerts", "list", "--open", ...remoteArgs], remoteIo);
    expect(alertsRes.exitCode).toBe(0);
    expect(JSON.parse(alertsRes.stdout).count).toBe(1);

    // verify MUST still refuse --remote with zero network calls
    const beforeVerifyCount = calledPaths.length;
    const verifyRes = await runCli(["verify", ...remoteArgs], remoteIo);
    expect(verifyRes.exitCode).toBe(1);
    expect(calledPaths.length).toBe(beforeVerifyCount);
    expect(calledPaths.some((p) => p.includes("/bundle"))).toBe(false);
    expect(calledPaths.some((p) => p === "/repo/refs")).toBe(true);
    expect(calledPaths.some((p) => p.startsWith("/repo/history?"))).toBe(true);
    expect(calledPaths.some((p) => p.startsWith("/repo/diff?"))).toBe(true);
    expect(calledPaths.some((p) => p.startsWith("/repo/files?"))).toBe(true);
  });
});
