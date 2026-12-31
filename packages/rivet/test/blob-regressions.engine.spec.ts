import { spawn, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, type TestContext } from "vitest";
import { FsBlobStore } from "../src/fs-blob-store.js";
import {
  ControlledBlobStore,
  count,
  createGate,
  createRepo,
  execSql,
  makeCommit,
  makeStage,
  makeTree,
  MINUTE_MS,
  must,
  randomBytes,
  refusal,
  request,
  sleep,
  startHarness,
  submit,
  ungated,
  waitFor,
} from "./fixtures.js";

const LARGE = 300_000;
const SHA = "a".repeat(64);
const OTHER_SHA = "b".repeat(64);
// Node runs the source itself, so these tests need no build.
const STORE_MODULE = new URL("../src/fs-blob-store.ts", import.meta.url).href;
const text = (value: string) => new TextEncoder().encode(value);

async function freshDirectory(t: TestContext): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), "bedstone-fs-"));
  t.onTestFinished(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

describe("blobs and garbage collection", () => {
  it("RIV-01: keeps an expired stage's blob that a new stage pinned while GC was deciding on it", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "large.bin": randomBytes(LARGE) });
    const sha = tree.tree["large.bin"]!.sha256;
    must(await submit(repo, await makeStage(repo, "first", tree, { extra: { ttl_ms: MINUTE_MS } }), tree.blobs));
    harness.clock.advance(2 * MINUTE_MS);

    const gate = createGate();
    let heads = 0;
    blobStore.handlers = { head: async () => (heads++ === 0 ? gate.pass() : undefined) };
    const collecting = repo.handle.gcStages({ token: repo.token });
    await gate.waitUntilEntered();
    const submitting = submit(repo, await makeStage(repo, "second", tree));
    await sleep(300);
    gate.open();
    expect(must(await collecting)).toMatchObject({ deletedStages: [expect.any(String)], deletedExternalBlobs: [] });
    must(await submitting);
    expect(blobStore.has(sha)).toBe(true);
    expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
  });

  it("RIV-01: keeps an uploaded blob without a grace period that a stage pinned while GC was deciding on it", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore, orphanBlobGraceMs: 0 });
    const repo = await createRepo(harness, { policy: ungated });
    const bytes = randomBytes(LARGE);
    const tree = await makeTree({ "large.bin": bytes });
    const gate = createGate();
    let heads = 0;
    blobStore.handlers = { head: async () => (heads++ === 0 ? gate.pass() : undefined) };
    must(await repo.handle.putBlob({ bytes, token: repo.token }));
    harness.clock.advance(10);
    const collecting = repo.handle.gcStages({ token: repo.token });
    await gate.waitUntilEntered();
    const submitting = submit(repo, await makeStage(repo, "s", tree));
    await sleep(300);
    gate.open();
    must(await collecting);
    must(await submitting);
    expect(blobStore.has(tree.tree["large.bin"]!.sha256)).toBe(true);
  });

  it("holds: concurrent PUT /blobs cannot overshoot the inline orphan budget", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { maxInlineOrphanBytes: 100_000 } });
    const repo = await createRepo(harness, { policy: ungated });
    const statuses = await Promise.all(
      Array.from({ length: 12 }, async () => {
        const response = await request(repo, "/blobs", { method: "PUT", body: new Uint8Array(randomBytes(40_000)) });
        await response.arrayBuffer();
        return response.status;
      }),
    );
    expect(statuses.filter((status) => status === 201)).toHaveLength(2);
    expect(statuses.filter((status) => status === 507)).toHaveLength(10);
    const [orphans] = await execSql<{ bytes: number }>(repo, "SELECT COALESCE(SUM(size), 0) AS bytes FROM uploaded_blobs");
    expect(orphans!.bytes).toBe(80_000);
  });

  it("holds: an external blob uploaded for a refused commit is tracked and collected", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore, resourceLimits: { inlineBlobMaxBytes: 4096 } });
    const repo = await createRepo(harness, { policy: ungated });
    const small = await makeTree({ "a.txt": "a\n" });
    const big = await makeTree({ "big.bin": randomBytes(8192) });
    const sha = big.tree["big.bin"]!.sha256;
    const winner = await makeCommit(repo, small, repo.incDigest, "winner");
    let raced = false;
    blobStore.handlers.put = async () => {
      if (raced) return;
      raced = true;
      must(await submit(repo, winner, small.blobs));
    };
    const loser = await makeCommit(repo, big, repo.incDigest, "loser");
    expect(refusal(await submit(repo, loser, big.blobs))).toMatchObject({ code: "HeadMismatch" });
    expect(await execSql(repo, "SELECT uploaded_at FROM uploaded_blobs WHERE sha256 = ?", sha)).toEqual([{ uploaded_at: 0 }]);
    expect(must(await repo.handle.gcStages({ token: repo.token })).deletedExternalBlobs).toEqual([sha]);
    expect(blobStore.has(sha)).toBe(false);
    expect(await count(repo, "uploaded_blobs")).toBe(0);
  });

  it("holds: scheduled cleanup collects an expired stage although the database is full", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree, { extra: { ttl_ms: 3_000 } }), tree.blobs));
    const [pages] = await execSql<{ page_count: number }>(repo, "PRAGMA page_count");
    await execSql(repo, `PRAGMA max_page_count = ${pages!.page_count}`);
    await waitFor("the scheduled cleanup", async () => (await count(repo, "stages")) === 0);
    expect(await count(repo, "gc_stage_tombstones")).toBe(1);
  });
});

describe("FsBlobStore", () => {
  it("refuses keys that leave its directory or do not name a blob", async (t) => {
    const store = new FsBlobStore(await freshDirectory(t));
    for (const key of ["../x", "a/../../x", "/etc/passwd", "a//b", "a/./b", "a\\b", "a\0b", "", "a/%2e%2e/b", "a/.tmp"]) {
      for (const call of [() => store.put(key, text("x")), () => store.get(key), () => store.delete(key)]) {
        await expect(call(), key).rejects.toThrow("unsafe");
      }
    }
    for (const name of ["blob", SHA.slice(1), SHA.toUpperCase(), `${SHA}0`]) {
      await expect(store.put(`blobs/actor/${name}`, text("x")), name).rejects.toThrow("SHA-256");
    }
  });

  it("RIVET-10a: gives every key its own file", async (t) => {
    const store = new FsBlobStore(await freshDirectory(t));
    const keys = ["actor:1", "actor_1", "actor3a1", "ACTOR_1"].map((actor) => `blobs/${actor}/${SHA}`);
    for (const key of keys) await store.put(key, text(key));
    for (const key of keys) expect(new TextDecoder().decode((await store.get(key))!.bytes)).toBe(key);
    await store.delete(keys[1]!);
    expect(await Promise.all(keys.map(async (key) => (await store.head(key)) !== null))).toEqual([true, false, true, true]);
  });

  it("RIVET-10b: never follows a symbolic link", async (t) => {
    const root = await freshDirectory(t);
    const outside = await freshDirectory(t);
    await writeFile(join(outside, SHA), "outside");
    await mkdir(join(root, "blobs", "real"), { recursive: true });
    await symlink(outside, join(root, "blobs", "linked"));
    await symlink(join(outside, SHA), join(root, "blobs", "real", SHA));
    const store = new FsBlobStore(root);
    await expect(store.put(`blobs/linked/${OTHER_SHA}`, text("x"))).rejects.toThrow("not a plain directory");
    await expect(store.get(`blobs/linked/${SHA}`)).rejects.toThrow("not a plain directory");
    await expect(store.delete(`blobs/linked/${SHA}`)).rejects.toThrow("not a plain directory");
    await expect(store.get(`blobs/real/${SHA}`)).rejects.toMatchObject({ code: "ELOOP" });
    await store.put(`blobs/real/${SHA}`, text("inside"));
    expect(await readdir(outside)).toEqual([SHA]);
    expect(await readFile(join(outside, SHA), "utf8")).toBe("outside");
  });

  it("RIVET-10c: keeps files and directories private to the user, whatever the umask", async (t) => {
    const root = join(await freshDirectory(t), "store");
    const run = spawnSync(process.execPath, ["--input-type=module", "-e", `
      process.umask(0);
      const { FsBlobStore } = await import(${JSON.stringify(STORE_MODULE)});
      await new FsBlobStore(${JSON.stringify(root)}).put("blobs/actor/${SHA}", new Uint8Array(1));
    `]);
    expect(run.status, String(run.stderr)).toBe(0);
    const mode = async (...path: string[]) => (await stat(join(root, ...path))).mode & 0o777;
    expect(await mode("blobs", "actor", SHA)).toBe(0o600);
    for (const path of [[], [".tmp"], ["blobs"], ["blobs", "actor"]]) expect(await mode(...path)).toBe(0o700);
  });

  it("RIVET-10d: removes what a killed put() left behind, but not what may still be in use", async (t) => {
    const root = await freshDirectory(t);
    const temporary = join(root, ".tmp");
    const script = `
      const { FsBlobStore } = await import(${JSON.stringify(STORE_MODULE)});
      const store = new FsBlobStore(${JSON.stringify(root)});
      for (let i = 0; ; i++) await store.put("blobs/a/" + String(i % 4).padStart(64, "0"), new Uint8Array(32 << 20));
    `;
    let leftovers: string[] = [];
    for (let attempt = 0; attempt < 20 && leftovers.length === 0; attempt++) {
      const child = spawn(process.execPath, ["--input-type=module", "-e", script], { stdio: "ignore" });
      const exited = new Promise((resolve) => child.once("exit", resolve));
      await sleep(350 + attempt * 41);
      child.kill("SIGKILL");
      await exited;
      leftovers = await readdir(temporary).catch(() => []);
    }
    expect(leftovers).not.toEqual([]);
    const twoHoursAgo = new Date(Date.now() - 2 * 60 * MINUTE_MS);
    for (const name of leftovers) await utimes(join(temporary, name), twoHoursAgo, twoHoursAgo);
    await writeFile(join(temporary, "in-use"), "x");
    await new FsBlobStore(root).put(`blobs/a/${SHA}`, text("x"));
    expect(await readdir(temporary)).toEqual(["in-use"]);
  });

  it.skipIf(spawnSync("strace", ["-V"]).status !== 0)("RIVET-10e: syncs every directory that a put() creates an entry in", async (t) => {
    const parent = await freshDirectory(t);
    const root = join(parent, "store");
    const log = join(await freshDirectory(t), "strace.log");
    const run = spawnSync("strace", ["-f", "-y", "-e", "trace=fsync,fdatasync", "-o", log, process.execPath, "--input-type=module", "-e", `
      const { FsBlobStore } = await import(${JSON.stringify(STORE_MODULE)});
      await new FsBlobStore(${JSON.stringify(root)}).put("blobs/actor/${SHA}", new Uint8Array(1024));
    `]);
    expect(run.status, String(run.stderr)).toBe(0);
    const synced = Array.from((await readFile(log, "utf8")).matchAll(/<([^>]+)>/g), (match) => match[1]!);
    for (const path of [parent, root, join(root, "blobs"), join(root, "blobs", "actor")]) expect(synced).toContain(path);
    expect(synced.some((path) => path.startsWith(join(root, ".tmp") + "/"))).toBe(true);
  });
});
