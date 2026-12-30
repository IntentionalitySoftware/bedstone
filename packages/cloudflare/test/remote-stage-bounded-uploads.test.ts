import { mkdtemp, mkdir, open, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { unstable_startWorker } from "wrangler";
import {
  computeTreeDigest,
  type FileEntry,
} from "@bedstone/core";
import { runCli, scanDirectoryTree, type CliIo } from "../../cli/src/index.js";
import {
  MAX_BLOB_REQUEST_BYTES,
  MAX_JSON_REQUEST_BYTES,
} from "../src/types.js";
import { mintTestToken, TEST_HMAC_SECRET } from "./helpers.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WRANGLER_CONFIG = resolve(__dirname, "../wrangler.toml");

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

/**
 * Generates a deterministic 2,773-file (~38.3 MiB) directory tree mixing inline
 * (<= 64 KiB) blobs, R2 spillover (> 64 KiB) blobs, and duplicated shared blobs
 * so an inline base64url POST would exceed 51 MiB (> 16 MiB Worker JSON cap).
 */
async function populateXlFixtureDir(rootDir: string): Promise<{
  readonly fileCount: number;
  readonly rawBytes: number;
  readonly uniqueExpectedCount: number;
}> {
  const totalFiles = 2773;
  const sharedGroupCount = 150;
  let rawBytes = 0;

  const makePayload = (seed: number, targetLen: number): Buffer => {
    const header = `# Synthetic XL Artifact ${seed}\nrecord=${seed}\n`;
    const chunk = `line-${seed}-0123456789abcdef-abcdefghijklmnopqrstuvwxyz\n`;
    const repeats = Math.max(1, Math.ceil((targetLen - header.length) / chunk.length));
    return Buffer.from((header + chunk.repeat(repeats)).slice(0, targetLen), "utf8");
  };

  for (let i = 0; i < totalFiles; i++) {
    const bucket = `dir-${String(i % 40).padStart(2, "0")}`;
    const relPath = `${bucket}/file-${String(i).padStart(4, "0")}.md`;
    const absPath = join(rootDir, relPath);
    await mkdir(dirname(absPath), { recursive: true });

    let content: Buffer;
    if (i < sharedGroupCount * 2) {
      // 150 pairs of identical files (300 files -> 150 unique blobs)
      const group = i % sharedGroupCount;
      content = makePayload(100_000 + group, 10_240);
    } else if (i % 25 === 0) {
      // R2 spillover files (> 64 KiB)
      content = makePayload(i, 96 * 1024 + (i % 7) * 4096);
    } else {
      // Inline blobs (~11 KiB average)
      content = makePayload(i, 10_800 + (i % 13) * 256);
    }
    rawBytes += content.byteLength;
    await writeFile(absPath, content);
  }

  return {
    fileCount: totalFiles,
    rawBytes,
    uniqueExpectedCount: totalFiles - sharedGroupCount,
  };
}

describe("Finding #2 (@bedstone/cli + real BedstoneDO workerd): bounded PUT /blobs remote staging", () => {
  it(
    "stages a 2,773-file (~38.3 MiB) XL tree within the 16 MiB cap, matches local tree digest, uploads only 1 blob on 1-file edit, deduplicates shared blobs, recovers from transient PUT failures, and rejects > 32 MiB files cleanly",
    async () => {
      const worker = await unstable_startWorker({
        config: WRANGLER_CONFIG,
        dev: {
          server: { hostname: "127.0.0.1", port: 0 },
          persist: false,
          inspector: false,
          logLevel: "error",
        },
        bindings: {
          BEDSTONE_TOKEN_HMAC_SECRET: {
            type: "plain_text",
            value: TEST_HMAC_SECRET,
          },
          BEDSTONE_REQUIRE_TOKENS: {
            type: "plain_text",
            value: "true",
          },
        },
      });

      try {
        const root = await makeTempDir("bedstone-xl-remote-");
        const localRepoDir = join(root, "bootstrap");
        await mkdir(localRepoDir, { recursive: true });

        // 1. Initialize local founding repo and bootstrap remote BedstoneDO via POST /inception
        const initRes = await runCli(
          ["init", "--dir", localRepoDir, "--rp-id", "bedstone.dev", "--key-id", "founder", "--json"],
          { cwd: root, env: {}, writeStdout() {}, writeStderr() {} },
        );
        expect(initRes.exitCode).toBe(0);
        const initData = initRes.json as {
          bedstoneId: string;
          keyPath: string;
        };
        const bedstoneId = initData.bedstoneId;
        const founderKeyPath = initData.keyPath;

        const token = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote"]);
        const repoKey = `xl-remote-${crypto.randomUUID()}`;
        const remoteBase = `http://127.0.0.1/repos/${repoKey}`;

        const inceptionRaw = (
          await readFile(join(localRepoDir, ".bedstone", "artifacts.ndjson"), "utf8")
        ).trim();
        const incResp = await worker.fetch(`${remoteBase}/inception`, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
          },
          body: JSON.stringify({ rawJson: inceptionRaw }),
        });
        expect(incResp.status).toBe(201);

        // Metrics + fault injection wrapper around real workerd fetch
        let activePuts = 0;
        let peakPutConcurrency = 0;
        let putSizes: number[] = [];
        let postSizes: number[] = [];
        let bundleDownloadBytes: number[] = [];
        let injectTransientFailuresRemaining = 0;
        let injectedFailureMode: "http503" | "network" = "http503";

        const resetMetrics = () => {
          activePuts = 0;
          peakPutConcurrency = 0;
          putSizes = [];
          postSizes = [];
          bundleDownloadBytes = [];
        };

        const workerFetch: typeof globalThis.fetch = (async (input, init) => {
          const urlStr = typeof input === "string" ? input : input.toString();
          const url = new URL(urlStr);
          const method = (init?.method ?? "GET").toUpperCase();

          if (url.pathname.endsWith("/blobs") && method === "PUT") {
            if (injectTransientFailuresRemaining > 0) {
              injectTransientFailuresRemaining--;
              if (injectedFailureMode === "network") {
                throw new Error("Simulated transient network interruption during PUT /blobs");
              }
              return new Response(
                JSON.stringify({ ok: false, error: { code: "InvalidManifest", message: "Simulated 503" } }),
                { status: 503, headers: { "content-type": "application/json" } },
              );
            }
            activePuts++;
            if (activePuts > peakPutConcurrency) peakPutConcurrency = activePuts;
            const bodyLen =
              init?.body instanceof Uint8Array
                ? init.body.byteLength
                : typeof init?.body === "string"
                  ? Buffer.byteLength(init.body)
                  : 0;
            putSizes.push(bodyLen);
            try {
              return (await worker.fetch(urlStr, init as RequestInit)) as unknown as Response;
            } finally {
              activePuts--;
            }
          }

          if (url.pathname.endsWith("/artifacts") && method === "POST") {
            const bodyLen =
              typeof init?.body === "string"
                ? Buffer.byteLength(init.body, "utf8")
                : 0;
            postSizes.push(bodyLen);
            return (await worker.fetch(urlStr, init as RequestInit)) as unknown as Response;
          }

          const resp = (await worker.fetch(urlStr, init as RequestInit)) as unknown as Response;
          if (url.pathname.endsWith("/bundle") && method === "GET" && resp.ok) {
            const text = await resp.text();
            bundleDownloadBytes.push(Buffer.byteLength(text, "utf8"));
            return new Response(text, {
              status: resp.status,
              headers: resp.headers,
            });
          }
          return resp;
        }) as typeof globalThis.fetch;

        const remoteIo: Partial<CliIo> = {
          cwd: root,
          env: { BEDSTONE_TOKEN: token },
          writeStdout() {},
          writeStderr() {},
          fetch: workerFetch,
        };

        // 2. Shared blobs (two files with identical content) upload ONCE + transient retry recovery
        const sharedDir = join(root, "shared-check");
        await mkdir(sharedDir, { recursive: true });
        const sharedBody = "Identical content across two files\n".repeat(40);
        await writeFile(join(sharedDir, "copy-a.txt"), sharedBody, "utf8");
        await writeFile(join(sharedDir, "copy-b.txt"), sharedBody, "utf8");

        resetMetrics();
        injectTransientFailuresRemaining = 1;
        injectedFailureMode = "http503";
        const sharedStage = await runCli(
          [
            "stage",
            "--remote",
            remoteBase,
            "--from",
            sharedDir,
            "--key",
            founderKeyPath,
            "--summary",
            "Shared blobs with transient 503 retry",
            "--json",
          ],
          remoteIo,
        );
        expect(sharedStage.exitCode).toBe(0);
        expect(injectTransientFailuresRemaining).toBe(0);
        // Two identical files -> only 1 successful PUT /blobs (after 1 retried 503)
        expect(putSizes).toHaveLength(1);
        expect(postSizes).toHaveLength(1);
        expect(postSizes[0]!).toBeLessThan(8192);

        // Also verify network-error retry recovery on PUT /blobs
        await writeFile(join(sharedDir, "copy-c.txt"), "Network retry test blob\n", "utf8");
        resetMetrics();
        injectTransientFailuresRemaining = 1;
        injectedFailureMode = "network";
        const netRetryStage = await runCli(
          [
            "stage",
            "--remote",
            remoteBase,
            "--from",
            sharedDir,
            "--key",
            founderKeyPath,
            "--summary",
            "Network interruption retry",
            "--json",
          ],
          remoteIo,
        );
        expect(netRetryStage.exitCode).toBe(0);
        expect(injectTransientFailuresRemaining).toBe(0);
        // copy-a & copy-b already on remote -> only copy-c uploaded!
        expect(putSizes).toHaveLength(1);

        // Verify mid-stage interrupted upload recovers cleanly on subsequent retry (idempotent PUT /blobs)
        await writeFile(join(sharedDir, "part-1.txt"), "Interrupted upload part 1\n", "utf8");
        await writeFile(join(sharedDir, "part-2.txt"), "Interrupted upload part 2\n", "utf8");
        resetMetrics();
        // Exhaust all 3 retry attempts on the second blob after the first blob succeeds
        let successfulPutsBeforeInterrupt = 0;
        const interruptingIo: Partial<CliIo> = {
          ...remoteIo,
          fetch: (async (input, init) => {
            const urlStr = typeof input === "string" ? input : input.toString();
            const url = new URL(urlStr);
            const method = (init?.method ?? "GET").toUpperCase();
            if (url.pathname.endsWith("/blobs") && method === "PUT") {
              if (successfulPutsBeforeInterrupt >= 1) {
                throw new Error("Simulated hard connection drop mid-upload");
              }
              successfulPutsBeforeInterrupt++;
            }
            return workerFetch(input, init);
          }) as typeof globalThis.fetch,
        };
        const abortedStage = await runCli(
          [
            "stage",
            "--remote",
            remoteBase,
            "--from",
            sharedDir,
            "--key",
            founderKeyPath,
            "--summary",
            "Aborted mid-upload",
            "--json",
          ],
          interruptingIo,
        );
        expect(abortedStage.exitCode).toBe(1);
        expect(successfulPutsBeforeInterrupt).toBe(1);
        expect(postSizes).toHaveLength(0);

        // Re-running stage --from --remote succeeds cleanly even though part-1 was already uploaded
        resetMetrics();
        const recoveredStage = await runCli(
          [
            "stage",
            "--remote",
            remoteBase,
            "--from",
            sharedDir,
            "--key",
            founderKeyPath,
            "--summary",
            "Recovered after interrupted upload",
            "--json",
          ],
          remoteIo,
        );
        expect(recoveredStage.exitCode).toBe(0);
        expect(putSizes).toHaveLength(2);
        expect(postSizes).toHaveLength(1);

        // 3. Single file > 32 MiB fails cleanly with typed limit error BEFORE uploading or blowing memory
        const oversizeDir = join(root, "oversize");
        await mkdir(oversizeDir, { recursive: true });
        const oversizeFile = join(oversizeDir, "too-big.bin");
        const fh = await open(oversizeFile, "w");
        try {
          await fh.truncate(MAX_BLOB_REQUEST_BYTES + 1);
        } finally {
          await fh.close();
        }
        resetMetrics();
        const oversizeRes = await runCli(
          [
            "stage",
            "--remote",
            remoteBase,
            "--from",
            oversizeDir,
            "--key",
            founderKeyPath,
            "--json",
          ],
          remoteIo,
        );
        expect(oversizeRes.exitCode).toBe(1);
        const oversizeErr = (oversizeRes.json as { error: { code: string; message: string } }).error;
        expect(oversizeErr.code).toBe("InvalidManifest");
        expect(oversizeErr.message).toContain(String(MAX_BLOB_REQUEST_BYTES));
        expect(putSizes).toHaveLength(0);
        expect(postSizes).toHaveLength(0);

        // 4. Full Tier XL tree (2,773 files / ~38.3 MiB raw) through real BedstoneDO + R2
        const xlDir = join(root, "xl-tree");
        await mkdir(xlDir, { recursive: true });
        const xlStats = await populateXlFixtureDir(xlDir);
        expect(xlStats.fileCount).toBe(2773);
        expect(xlStats.rawBytes).toBeGreaterThan(36 * 1024 * 1024);

        const localScan = await scanDirectoryTree(xlDir);
        expect(localScan.ok).toBe(true);
        if (!localScan.ok) return;
        const localTreeDigestRes = await computeTreeDigest(localScan.value.tree);
        expect(localTreeDigestRes.ok).toBe(true);
        if (!localTreeDigestRes.ok) return;
        const expectedXlTreeDigest = localTreeDigestRes.value;

        resetMetrics();
        const xlStage = await runCli(
          [
            "stage",
            "--remote",
            remoteBase,
            "--from",
            xlDir,
            "--key",
            founderKeyPath,
            "--summary",
            "Full XL tree stage",
            "--json",
          ],
          remoteIo,
        );
        expect(xlStage.exitCode).toBe(0);
        const xlStageData = xlStage.json as { stageDigest: string; treeDigest: string };
        expect(xlStageData.treeDigest).toBe(expectedXlTreeDigest);
        expect(putSizes).toHaveLength(xlStats.uniqueExpectedCount);
        expect(peakPutConcurrency).toBeGreaterThan(1);
        expect(peakPutConcurrency).toBeLessThanOrEqual(6);
        expect(postSizes).toHaveLength(1);
        expect(postSizes[0]!).toBeLessThan(1024 * 1024); // ~500 KiB manifest vs 16 MiB cap
        expect(postSizes[0]!).toBeLessThanOrEqual(MAX_JSON_REQUEST_BYTES);
        expect(putSizes.every((s) => s <= MAX_BLOB_REQUEST_BYTES)).toBe(true);

        // Promote XL stage to main and verify remote committed tree digest matches local byte-for-byte
        const promoteRes = await runCli(
          [
            "promote",
            xlStageData.stageDigest,
            "--remote",
            remoteBase,
            "--ref",
            "main",
            "--key",
            founderKeyPath,
            "--json",
          ],
          remoteIo,
        );
        expect(promoteRes.exitCode).toBe(0);

        // Reconstruct remote main tree via GET /files and compare digest to local tree
        const remoteTree: Record<string, FileEntry> = {};
        let cursor: string | null = null;
        do {
          const qs = new URLSearchParams({ ref: "main", inline: "false", limit: "1000" });
          if (cursor) qs.set("cursor", cursor);
          const pageResp = await worker.fetch(`${remoteBase}/files?${qs.toString()}`, {
            headers: { authorization: `Bearer ${token}` },
          });
          expect(pageResp.status).toBe(200);
          const pageJson = (await pageResp.json()) as {
            ok: true;
            value: { entries: Array<{ path: string; sha256: string; size: number; mode: string }>; nextCursor: string | null };
          };
          for (const e of pageJson.value.entries) {
            remoteTree[e.path] = { sha256: e.sha256, size: e.size, mode: e.mode };
          }
          cursor = pageJson.value.nextCursor;
        } while (cursor !== null);

        expect(Object.keys(remoteTree)).toHaveLength(2773);
        const remoteTreeDigest = await computeTreeDigest(remoteTree);
        expect(remoteTreeDigest.ok).toBe(true);
        if (remoteTreeDigest.ok) {
          expect(remoteTreeDigest.value).toBe(expectedXlTreeDigest);
        }

        // 5. Repeat stage --from --remote after editing 1 file -> transfers ONLY 1 blob (putCount === 1)!
        await writeFile(
          join(xlDir, "dir-00", "file-0000.md"),
          "# Edited single file in XL tree\nupdated=true\n",
          "utf8",
        );
        resetMetrics();
        const editStage = await runCli(
          [
            "stage",
            "--remote",
            remoteBase,
            "--from",
            xlDir,
            "--key",
            founderKeyPath,
            "--summary",
            "Single file edit on XL tree",
            "--json",
          ],
          remoteIo,
        );
        expect(editStage.exitCode).toBe(0);
        expect(putSizes).toHaveLength(1);
        expect(postSizes).toHaveLength(1);
        expect(postSizes[0]!).toBeLessThan(1024 * 1024);
        // Record pre-write GET /bundle download cost for report assessment
        expect(bundleDownloadBytes).toHaveLength(1);
        expect(bundleDownloadBytes[0]!).toBeGreaterThan(xlStats.rawBytes);
      } finally {
        await worker.dispose();
      }
    },
    180_000,
  );
});
