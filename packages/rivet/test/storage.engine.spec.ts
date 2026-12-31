import { mkdtemp, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FsBlobStore } from "../src/fs-blob-store.js";
import type { ClaimCheckEvent } from "../src/index.js";
import {
  count,
  createRepo,
  execSql,
  makeCommit,
  makeStage,
  makeTree,
  MINUTE_MS,
  must,
  postArtifact,
  randomBytes,
  request,
  requestJson,
  startHarness,
  submit,
  ungated,
} from "./fixtures.js";

describe("storage", () => {
  it("keeps large blobs in FsBlobStore and removes them with their stage", async (t) => {
    const directory = await mkdtemp(join(tmpdir(), "bedstone-rivet-fs-"));
    t.onTestFinished(() => rm(directory, { recursive: true, force: true }));
    const files = async () =>
      (await readdir(directory, { recursive: true, withFileTypes: true })).filter((entry) => entry.isFile()).map((entry) => entry.name);
    const blobStore = new FsBlobStore(directory);
    const harness = await startHarness(t, { blobStore });
    const repo = await createRepo(harness, { policy: ungated });
    const bytes = randomBytes(300_000);
    const tree = await makeTree({ "large.bin": bytes });
    const sha = tree.tree["large.bin"]!.sha256;
    must(await submit(repo, await makeStage(repo, "s", tree, { extra: { ttl_ms: MINUTE_MS } }), tree.blobs));
    expect(await files()).toEqual([sha]);
    const read = await request(repo, `/blobs/${sha}`);
    expect(Buffer.from(await read.arrayBuffer()).equals(Buffer.from(bytes))).toBe(true);
    harness.clock.advance(2 * MINUTE_MS);
    expect(must(await repo.handle.gcStages({ token: repo.token })).deletedExternalBlobs).toEqual([sha]);
    expect(await files()).toEqual([]);
    await expect(blobStore.get("../escape")).rejects.toThrow("unsafe");
  });

  it("answers 507 and changes nothing when SQLite is full, then recovers", async (t) => {
    const repo = await createRepo(await startHarness(t, { outbox: "enabled" }), { policy: ungated });
    const tree = await makeTree({ "a.bin": randomBytes(200_000) });
    const commit = await makeCommit(repo, tree);
    const [pages] = await execSql<{ page_count: number }>(repo, "PRAGMA page_count");
    await execSql(repo, `PRAGMA max_page_count = ${pages!.page_count + 1}`);
    const refused = await postArtifact(repo, commit, tree.blobs);
    expect([refused.status, refused.body.error.code]).toEqual([507, "CapacityExceeded"]);
    expect([await count(repo, "artifacts"), await count(repo, "event_outbox")]).toEqual([1, 1]);
    await execSql(repo, "PRAGMA max_page_count = 4294967294");
    expect((await postArtifact(repo, commit, tree.blobs)).status).toBe(201);
  });

  it("delivers outbox events at least once", async (t) => {
    const delivered: ClaimCheckEvent[] = [];
    let failures = 1;
    const outboxEmitter = {
      emit(event: ClaimCheckEvent) {
        if (failures-- > 0) throw new Error("queue is down");
        delivered.push(event);
      },
    };
    const repo = await createRepo(await startHarness(t, { outboxEmitter }));
    const drain = async () => (await requestJson(repo, "/drain-outbox", { method: "POST" })).body.value;
    expect(await drain()).toMatchObject({ deliveredCount: 0, failedCount: 1, remainingCount: 1 });
    expect(await drain()).toMatchObject({ deliveredCount: 1, remainingCount: 0 });
    expect(delivered).toMatchObject([{ kind: "inception", digest: repo.incDigest }]);
    expect(await drain()).toMatchObject({ deliveredCount: 0 });
  });
});
