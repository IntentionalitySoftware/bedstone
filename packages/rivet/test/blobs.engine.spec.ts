import { spawn, spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readdir, readFile, rm, stat, symlink, utimes, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, type TestContext } from "vitest";
import { FsBlobStore } from "../src/fs-blob-store.js";
import type { TokenScope } from "../src/index.js";
import {
  ControlledBlobStore,
  core,
  count,
  createGate,
  createRepo,
  execSql,
  expectIntactLog,
  HOUR_MS,
  json,
  kit,
  MINUTE_MS,
  mint,
  must,
  now,
  post,
  push,
  randomBytes,
  refusal,
  request,
  sleep,
  startHarness,
  sync,
  waitFor,
  type Repo,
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
    const repo = await createRepo(harness);
    const { log } = repo;
    const files = { "large.bin": randomBytes(LARGE) };
    const first = await log.stage({ files, ttlMs: MINUTE_MS });
    const { sha256 } = log.get(first).tree["large.bin"];
    await sync(repo);
    harness.clock.advance(2 * HOUR_MS);

    const gate = createGate();
    let heads = 0;
    blobStore.handlers = { head: async () => (heads++ === 0 ? gate.pass() : undefined) };
    const collecting = repo.admin.gcStages();
    await gate.waitUntilEntered();
    const second = await log.make("stage", await log.stageBody({ files }), { by: "builder", ...now(repo) });
    const submitting = repo.actions.submitArtifact(second.artifact);
    await sleep(300);
    gate.open();
    expect(must(await collecting)).toEqual({ collectedStages: 1, deletedBlobs: 0 });
    must(await submitting);
    expect(blobStore.has(sha256)).toBe(true);
    await expectIntactLog(repo);
  });

  it("RIV-01: keeps an uploaded blob without a grace period that a stage pinned while GC was deciding on it", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore, resourceLimits: { orphanBlobGraceMs: 0 } });
    const repo = await createRepo(harness);
    const { log } = repo;
    const bytes = randomBytes(LARGE);
    const gate = createGate();
    let heads = 0;
    const { sha256 } = must(await repo.actions.putBlob(bytes));
    blobStore.handlers = { head: async () => (heads++ === 0 ? gate.pass() : undefined) };
    harness.clock.advance(10);
    const collecting = repo.admin.gcStages();
    await gate.waitUntilEntered();
    const stage = await log.make("stage", await log.stageBody({ files: { "large.bin": bytes } }), { by: "builder" });
    const submitting = repo.actions.submitArtifact(stage.artifact);
    await sleep(300);
    gate.open();
    must(await collecting);
    must(await submitting);
    expect(blobStore.has(sha256)).toBe(true);
  });

  it("GC-1: keeps the blobs of a bundle that is being exported, and collects them afterwards", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const repo = await createRepo(harness);
    const { log } = repo;
    const stage = await log.stage({ files: { "large.bin": randomBytes(LARGE), "small.txt": "only here\n" }, ttlMs: MINUTE_MS });
    const { sha256 } = log.get(stage).tree["large.bin"];
    await sync(repo);

    const gate = createGate();
    blobStore.handlers = { get: gate.pass };
    const exporting = request(repo, "/bundle").then((response) => response.text());
    await gate.waitUntilEntered();
    harness.clock.advance(2 * HOUR_MS);
    expect(must(await repo.admin.gcStages())).toEqual({ collectedStages: 1, deletedBlobs: 0 });
    gate.open();
    const bundle = await exporting;
    expect(must(await core.verifyBundle(bundle, { expectedId: repo.repoId, verifyBlobs: true })).result.artifactCount).toBe(2);

    blobStore.handlers = { delete: async () => Promise.reject(new Error("store is down")) };
    expect(must(await repo.admin.gcStages()).deletedBlobs).toBe(1);
    expect(await count(repo, "blobs WHERE sha256 = ?", sha256)).toBe(1);
    blobStore.handlers = {};
    expect(must(await repo.admin.gcStages()).deletedBlobs).toBe(1);
    expect([blobStore.has(sha256), await count(repo, "blobs WHERE named = 0")]).toEqual([false, 0]);

    // The stage stays collected, whoever submits it again, and nothing can refer to it.
    expect(refusal(await repo.actions.submitArtifact(log.get(stage)))).toMatchObject({ code: "StageCollected", digest: stage });
    expect(refusal(await push(repo, await log.make("approval", log.approvalBody(stage), { by: "reviewer", ...now(repo) })))).toMatchObject({ code: "StageCollected", digest: stage });
    expect((await json(repo, `/artifacts/${stage}`)).status).toBe(410);
    expect(await count(repo, "gc_stage_tombstones")).toBe(1);
    await expectIntactLog(repo);
  });

  it("records an upload before the store sees it and forgets it only once it is gone", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const repo = await createRepo(harness);
    const bytes = randomBytes(LARGE);
    let trackedAtPut = -1;
    blobStore.handlers = {
      put: async () => {
        trackedAtPut = await count(repo, "blobs WHERE named = 0");
        throw new Error("store is down");
      },
    };
    expect(refusal(await repo.actions.putBlob(bytes)).code).toBe("CapacityExceeded");
    expect(trackedAtPut).toBe(1);
    const stage = await repo.log.make("stage", await repo.log.stageBody({ files: { "large.bin": bytes } }), { by: "builder" });
    const { sha256 } = stage.artifact.tree["large.bin"];
    expect(refusal(await repo.actions.submitArtifact(stage.artifact))).toMatchObject({ code: "BlobUnavailable", sha256 });
    blobStore.handlers = {};
    must(await push(repo, stage));

    const orphan = must(await repo.actions.putBlob(randomBytes(LARGE)));
    expect(must(await repo.admin.gcStages()).deletedBlobs).toBe(0);
    harness.clock.advance(HOUR_MS + 1);
    expect(must(await repo.admin.gcStages())).toEqual({ collectedStages: 0, deletedBlobs: 1 });
    expect([blobStore.has(orphan.sha256), blobStore.has(sha256)]).toEqual([false, true]);
  });

  it("holds: concurrent PUT /blobs cannot overshoot the orphan budget", async (t) => {
    const repo = await createRepo(await startHarness(t, { resourceLimits: { maxOrphanBytes: 100_000 } }));
    const statuses = await Promise.all(
      Array.from({ length: 12 }, async () => (await json(repo, "/blobs", { method: "PUT", body: new Uint8Array(randomBytes(40_000)) })).status),
    );
    expect(statuses.filter((status) => status === 200)).toHaveLength(2);
    expect(statuses.filter((status) => status === 507)).toHaveLength(10);
    const [orphans] = await execSql<{ bytes: number }>(repo, "SELECT SUM(size) AS bytes FROM blobs WHERE named = 0");
    expect(orphans!.bytes).toBe(80_000);
  });

  it("holds: scheduled cleanup collects an expired stage although the database is full", async (t) => {
    const repo = await createRepo(await startHarness(t, { now: Date.now }));
    await repo.log.stage({ ttlMs: 3_000 });
    await sync(repo);
    const [pages] = await execSql<{ page_count: number }>(repo, "PRAGMA page_count");
    await execSql(repo, `PRAGMA max_page_count = ${pages!.page_count}`);
    await waitFor("the scheduled cleanup", async () => (await count(repo, "gc_stage_tombstones")) === 1);
    expect(await count(repo, "artifacts")).toBe(1);
  });

  it("keeps repositories in one blob store apart", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const bytes = randomBytes(LARGE);
    for (let i = 0; i < 2; i++) {
      const repo = await createRepo(harness);
      await repo.log.commit({ files: { "large.bin": bytes } });
      await sync(repo);
    }
    expect(blobStore.inner.keys()).toHaveLength(2);
  });

  it("takes the files of an inception before the repository exists, from a token for its key alone", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const other = await createRepo(harness);
    const key = `new-${crypto.randomUUID()}`;
    const log = await kit.start({ keys: { founder: ["promoter"] }, files: { "small.txt": "small\n", "large.bin": randomBytes(LARGE) } }, { at: harness.clock.now() });
    const at = (token: string | null) => ({ ...other, key, actions: harness.client.bedstone.getOrCreate([key]), token: token ?? "" }) as Repo;
    const upload = (bytes: Uint8Array, token: string | null) => json(at(token), "/blobs", { method: "PUT", body: new Uint8Array(bytes) }, token);
    const [first] = log.blobs.values();
    const mine = (scopes: TokenScope[], claims = {}) => mint({ repoKey: key, scopes, ...claims }, harness.clock.now());
    for (const [token, status] of [
      [null, 401],
      ["nonsense", 401],
      [other.token, 401],
      [await mint({ repoId: log.repoId, scopes: ["promote"] }, harness.clock.now()), 401],
      [await mine(["promote"], { issuedAt: harness.clock.now() - 2 * HOUR_MS, ttlMs: HOUR_MS }), 401],
      [await mine(["read"]), 403],
      [await mine(["admin"]), 403],
    ] as const) {
      expect([token, (await upload(first, token)).status]).toEqual([token, status]);
    }
    const token = await mine(["promote", "read"]);
    expect(await count(at(token), "blobs")).toBe(0);
    for (const [sha256, bytes] of log.blobs) {
      expect(await upload(bytes, token)).toMatchObject({ status: 200, body: { ok: true, value: { sha256, size: bytes.length } } });
      const named = (digest: string) => json(at(token), `/blobs/${digest}`, { method: "PUT", body: new Uint8Array(bytes) }, token);
      expect((await named(sha256)).status).toBe(200);
      expect((await named(SHA)).body.error).toMatchObject({ code: "DigestMismatch", expected: SHA, actual: sha256 });
    }
    expect((await json(at(token), "/state", {}, token)).status).toBe(404);
    expect((await post(at(token), log.entries[0].artifact, token, "/inception")).status).toBe(200);
    const files = await json(at(token), "/files?ref=main", {}, token);
    expect(files.body.value.files.map(({ path }: { path: string }) => path)).toEqual(["large.bin", "small.txt"]);
  });

  it("deletes uploads for a repository that is never created", async (t) => {
    const harness = await startHarness(t, { now: Date.now, resourceLimits: { orphanBlobGraceMs: 1_000 } });
    const key = `never-${crypto.randomUUID()}`;
    const actions = harness.client.bedstone.getOrCreate([key], { params: { token: await mint({ repoKey: key, scopes: ["promote"] }, Date.now()) } });
    must(await actions.putBlob(randomBytes(100)));
    expect(await count({ actions }, "blobs")).toBe(1);
    await waitFor("the scheduled cleanup", async () => (await count({ actions }, "blobs")) === 0);
  });

  it("tells an outage of the blob store apart from a missing or damaged blob", async (t) => {
    const blobStore = new ControlledBlobStore();
    const repo = await createRepo(await startHarness(t, { blobStore }));
    const { log } = repo;
    const commit = await log.commit({ files: { "large.bin": randomBytes(LARGE) } });
    await sync(repo);
    const { sha256 } = log.get(commit).tree["large.bin"];
    blobStore.handlers = { get: async () => Promise.reject(new Error("store is down")) };
    expect(await json(repo, `/blobs/${sha256}`)).toMatchObject({ status: 424, body: { error: { code: "BlobUnavailable", sha256 } } });
    const cut = await (await request(repo, "/bundle")).text();
    expect(refusal(await core.verifyBundle(cut)).code).toBe("BundleTruncated");
    blobStore.handlers = {};
    must(await repo.admin.verifyAndRebuild());
    const [key] = blobStore.inner.keys();
    await blobStore.inner.put(key!, randomBytes(LARGE));
    expect(refusal(await repo.actions.getBlob({ sha256 })).code).toBe("BlobUnavailable");
    expect((await repo.admin.verifyAndRebuild()).ok).toBe(false);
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
