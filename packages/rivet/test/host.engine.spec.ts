import { mkdtemp, readdir, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { describe, expect, it } from "vitest";
import { FsBlobStore } from "../src/fs-blob-store.js";
import { createBedstoneActor, ResourceLimitsConfigError, type BedstoneEvent, type ResourceLimits } from "../src/index.js";
import {
  ControlledBlobStore,
  codeOf,
  collected,
  core,
  count,
  createRepo,
  DAY_MS,
  execSql,
  expectIntactLog,
  HMAC_SECRET,
  HOUR_MS,
  json,
  kit,
  makeRevocation,
  MINUTE_MS,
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

describe("budgets", () => {
  it("refuses a misspelled or mistyped limit when the actor is defined", () => {
    const limits = [{ maxOpenStages: 5 }, { maxTreeFiles: "5" }, { maxTreeFiles: 0 }, { inlineBlobMaxBytes: 2_000_000 }, { maxManifestBytesByKind: { ticket: 1 } }];
    for (const resourceLimits of limits) {
      expect(() => createBedstoneActor({ tokens: { hmacSecret: HMAC_SECRET }, resourceLimits: resourceLimits as ResourceLimits })).toThrow(ResourceLimitsConfigError);
    }
    expect(() => createBedstoneActor({ tokens: {} })).toThrow("authenticate");
  });

  it("reports every budget of the specification with its default", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { budgets, capabilities, usage } = must(await repo.actions.getResources());
    const MIB = 1_048_576;
    expect(budgets).toEqual({
      maxManifestBytesByKind: {
        inception: 4 * MIB, policy: 4 * MIB, commit: 4 * MIB, stage: 4 * MIB, promote: 4 * MIB,
        revocation: MIB, record: MIB, approval: 65_536, delegation: 65_536, checkpoint: MIB,
      },
      maxJsonRequestBytes: 16_777_216, maxBlobRequestBytes: 33_554_432, inlineBlobMaxBytes: 262_144,
      maxTreeFiles: 10_000, maxPathMetadataBytes: 2_097_152,
      maxOpenStagesPerRepo: 1_000, maxOpenStagesPerSigner: 500, maxOpenStagesPerIssuer: 500, maxEphemeralRecordsPerStage: 1_000,
      defaultStageRetentionMs: 2_592_000_000, orphanBlobGraceMs: 3_600_000, rateWindowMs: 60_000,
      repoMaxRequestsPerWindow: 20_000, repoMaxWritesPerWindow: 10_000, repoMaxIngressBytesPerWindow: 268_435_456,
      signerMaxWritesPerWindow: 5_000, issuerMaxWritesPerWindow: 5_000, maxExternalUploadBytesPerWindow: 268_435_456,
      maxOrphanBytes: 536_870_912, maxConcurrentOperations: 32, maxInFlightBytes: 50_331_648,
      maxDiffChanges: 10_000, maxDiffJsonBytes: 1_048_576, maxDiffPatchBytes: 1_048_576,
      operatingStorageBudgetBytes: 8_000_000_000, recoveryReserveBytes: 67_108_864,
      maxPendingOutboxEvents: 50_000, deliveredOutboxRetentionMs: 604_800_000, checkpointIntervalMs: 1_000,
    });
    expect(capabilities).toEqual({ search: true, tokens: true, multiRepo: false, edgeBlobCache: false });
    expect(usage).toMatchObject({ openStages: 0, pendingOutboxEvents: 0, capacityBand: "normal" });
  });

  it("answers 413 and 429 with typed errors", async (t) => {
    const limits = { maxBlobRequestBytes: 10_000, maxTreeFiles: 3, signerMaxWritesPerWindow: 2, maxManifestBytesByKind: { record: 1_000 } };
    const repo = await createRepo(await startHarness(t, { resourceLimits: limits }));
    const { log } = repo;
    const large = await json(repo, "/blobs", { method: "PUT", body: new Uint8Array(randomBytes(20_000)) });
    expect([large.status, large.body.error.code]).toEqual([413, "PayloadTooLarge"]);
    expect(codeOf(await push(repo, await log.make("record", log.recordBody({ payload: { text: "x".repeat(1_000) } }))))).toBe("PayloadTooLarge");
    await log.stage({ files: { a: "a", b: "b", c: "c" } });
    await log.stage();
    await sync(repo);
    // The limit is on the complete tree, however the artifact writes it.
    const wide = await log.make("commit", await log.commitBody({ delta: { set: { a: "a", b: "b", c: "c" } } }));
    expect(codeOf(await push(repo, wide))).toBe("PayloadTooLarge");
    const third = await post(repo, (await log.make("stage", await log.stageBody(), { by: "builder" })).artifact);
    expect([third.status, third.body.error.code]).toEqual([429, "RateLimited"]);
    expect(Number(third.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(third.body.error.retryAfterMs).toBeGreaterThan(0);
  });

  it("counts open stages by repository, signer, and issuer, and never durable ones", async (t) => {
    const limits = { maxOpenStagesPerRepo: 3, maxOpenStagesPerSigner: 2, maxOpenStagesPerIssuer: 1, maxEphemeralRecordsPerStage: 1 };
    const repo = await createRepo(await startHarness(t, { resourceLimits: limits }), { keys: { other: ["stage"] } });
    const { log } = repo;
    const delegation = await log.delegate({ id: "agent" });
    const agent = { keyId: "agent", delegation, key: kit.key("agent") };
    const first = await log.stage();
    const second = await log.stage();
    await sync(repo);
    const attempt = async (by: unknown) => codeOf(await push(repo, await log.make("stage", await log.stageBody({ summary: crypto.randomUUID() }), { by })));
    expect(await attempt("builder")).toBe("CapacityExceeded");
    // A promotion and a pin make a stage durable, and so give its place back.
    await log.promote(first);
    await log.record({ targets: [second] });
    await sync(repo);
    expect(must(await repo.actions.getResources()).usage.openStages).toBe(0);
    await log.stage({}, { by: [agent] });
    await sync(repo);
    expect(await attempt([agent])).toBe("CapacityExceeded");
    const last = await log.stage();
    await log.stage({}, { by: "other" });
    await log.record({ targets: [last], ephemeral: true });
    await sync(repo);
    expect(await attempt("other")).toBe("CapacityExceeded");
    expect(codeOf(await push(repo, await log.make("record", log.recordBody({ targets: [last], ephemeral: true, payload: { n: 2 } }))))).toBe("CapacityExceeded");
  });

  it("keeps a reserve for promotions and governance as storage fills", async (t) => {
    const roomy = await startHarness(t);
    const repo = await createRepo(roomy);
    const { log } = repo;
    const stage = await log.stage();
    await sync(repo);
    const { storageBytes } = must(await repo.actions.getResources()).usage;
    await roomy.registry.shutdown();
    const reserve = Math.ceil(storageBytes * 1.1);
    const harness = await startHarness(t, { resourceLimits: { operatingStorageBudgetBytes: storageBytes * 2, recoveryReserveBytes: reserve } });
    const full = { ...repo, actions: harness.client.bedstone.getOrCreate([repo.key], { params: { token: repo.token } }) } as Repo;
    expect(must(await full.actions.getResources()).usage.capacityBand).toBe("critical");
    const refused = await post(full, (await log.make("commit", await log.commitBody({ files: {} }))).artifact);
    expect([refused.status, refused.body.error.code]).toEqual([507, "CapacityExceeded"]);
    expect((await json(full, "/blobs", { method: "PUT", body: new Uint8Array(10) })).status).toBe(507);
    await log.promote(stage);
    await sync(full);
    must(await push(full, await makeRevocation(repo)));
    expect((await request(full, "/bundle")).status).toBe(200);
  });

  it("answers 507 and changes nothing when SQLite is full, then recovers", async (t) => {
    const repo = await createRepo(await startHarness(t, { outboxEmitter: { emit() {} } }));
    const { log } = repo;
    const record = await log.make("record", log.recordBody({ payload: { text: Buffer.from(randomBytes(25_000)).toString("hex") } }));
    const [pages] = await execSql<{ page_count: number }>(repo, "PRAGMA page_count");
    await execSql(repo, `PRAGMA max_page_count = ${pages!.page_count + 1}`);
    const refused = await post(repo, record.artifact);
    expect([refused.status, refused.body.error.code]).toEqual([507, "CapacityExceeded"]);
    expect([await count(repo, "artifacts"), await count(repo, "outbox")]).toEqual([1, 1]);
    expect(must(await repo.actions.getFingerprint()).atSeq).toBe(1);
    await execSql(repo, "PRAGMA max_page_count = 4294967294");
    expect((await post(repo, record.artifact)).status).toBe(200);
    await expectIntactLog(repo);
  });
});

describe("collection", () => {
  it("collects an expired stage with its approvals and ephemeral records, and changes no fingerprint", async (t) => {
    const repo = await createRepo(await startHarness(t), { approvalGates: [{ scope: "security", k: 1, refs: ["gated"] }] });
    const { log, clock } = repo;
    const ttlMs = MINUTE_MS;
    const expiring = await log.stage({ ttlMs });
    const approval = await log.approve(expiring, { scope: "security" });
    const ephemeral = await log.record({ topic: "ci", targets: [expiring], ephemeral: true });
    const pinned = await log.stage({ ttlMs, summary: "pinned" });
    await log.record({ targets: [pinned] });
    const promoted = await log.stage({ ttlMs, summary: "promoted" });
    await log.promote(promoted);
    const rejected = await log.stage({ ref: "gated" });
    await log.reject(rejected, { scope: "security" });
    await sync(repo);
    const before = { at: must(await repo.actions.getFingerprint()), state: must(await repo.actions.getState()) };
    expect(must(await repo.admin.gcStages())).toEqual({ collectedStages: 0, deletedBlobs: 0 });
    clock.advance(HOUR_MS);
    expect(must(await repo.admin.gcStages()).collectedStages).toBe(1);
    expect(await collected(repo)).toEqual([expiring]);
    expect({ at: must(await repo.actions.getFingerprint()), state: must(await repo.actions.getState()) }).toEqual(before);
    // The prefix that held the stage keeps its fingerprint, and its `seq` can still be named.
    const { seq } = log.entries.find(({ digest }: { digest: string }) => digest === ephemeral);
    expect(must(await repo.actions.getFingerprint({ atSeq: seq })).fingerprint).toEqual(must(core.stateFingerprintAt(await kit.stateOf(log), seq)));
    for (const path of [`/artifacts/${expiring}`, `/files?digest=${expiring}`, `/files/README.md?digest=${expiring}`, `/stages/${expiring}/gates`, `/diff?from=${promoted}&to=${expiring}`, `/blame?digest=${expiring}&path=README.md`, `/explain?digest=${expiring}`]) {
      expect([path, (await json(repo, path)).body.error]).toMatchObject([path, { code: "StageCollected", digest: expiring }]);
    }
    for (const digest of [approval, ephemeral]) expect((await json(repo, `/artifacts/${digest}`)).status).toBe(404);
    // A rejection stops a stage, and does not make the host forget it.
    expect(must(await repo.actions.getArtifact({ digest: rejected })).digest).toBe(rejected);
    await expectIntactLog(repo);

    clock.advance(31 * DAY_MS);
    const token = await repo.mint({ scopes: ["admin"] });
    expect(must(await repo.as(token).gcStages()).collectedStages).toBe(1);
    expect(await collected(repo)).toEqual([expiring, rejected].sort());
  });

  it("keeps a stage until every stage that integrates it has expired too", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log, clock } = repo;
    const source = await log.stage({ files: { "a.txt": "a\n" }, ttlMs: MINUTE_MS });
    const integration = await log.stage({ files: { "a.txt": "a\n", "b.txt": "b\n" }, sources: [source], ttlMs: HOUR_MS });
    await sync(repo);
    clock.advance(2 * MINUTE_MS);
    expect(must(await repo.admin.gcStages()).collectedStages).toBe(0);
    clock.advance(HOUR_MS);
    expect(must(await repo.admin.gcStages()).collectedStages).toBe(2);
    expect(await collected(repo)).toEqual([source, integration].sort());
  });

  it("expires a stage on schedule, without a request", async (t) => {
    const repo = await createRepo(await startHarness(t, { now: Date.now }));
    await repo.log.stage({ ttlMs: 4_000 });
    await sync(repo);
    expect(await count(repo, "artifacts")).toBe(2);
    await waitFor("the scheduled cleanup", async () => (await count(repo, "artifacts")) === 1);
    expect(await execSql(repo, "SELECT reason FROM gc_stage_tombstones")).toEqual([{ reason: "expired" }]);
  });

  it("gives a delta that applies after a collection to a replica that still has the stage", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log, clock } = repo;
    await log.stage({ ttlMs: MINUTE_MS });
    const { fingerprint, logId, atSeq } = (await sync(repo), must(await repo.actions.getFingerprint()));
    const { state } = must(await core.verifyBundle(must(await repo.actions.exportBundle()), { expectedId: repo.repoId }));
    clock.advance(HOUR_MS);
    must(await repo.admin.gcStages());
    await log.commit({}, now(repo));
    await sync(repo);
    const cursor = { sinceSeq: atSeq, logId, baseStateFingerprint: fingerprint.stateFingerprint };
    const delta = must(await repo.actions.exportBundle(cursor));
    const applied = must(await core.applyDelta({ state, cursor: { logId, seq: atSeq } } as never, delta));
    expect(core.computeStateFingerprint(applied.replica.state)).toEqual(must(await repo.actions.getFingerprint()).fingerprint);
    expect(refusal(await repo.actions.exportBundle({ ...cursor, logId: "0".repeat(32) })).code).toBe("CursorStale");
    expect((await json(repo, `/bundle?${new URLSearchParams({ ...cursor, sinceSeq: "99" } as never)}`)).body.error.code).toBe("CursorStale");
  });
});

describe("search", () => {
  it("finds files of one tree and records, literally, page by page", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log, actions } = repo;
    const files = Object.fromEntries(Array.from({ length: 5 }, (_, i) => [`docs/${i}.md`, `Needle number ${i} in C++ "quoted"\n`]));
    const first = await log.commit({ files: { ...files, "src/a.ts": "const needle = 1;\n", "bin.dat": new Uint8Array([0, 1, 2]) } });
    await log.commit({ files: { "only.md": "nothing here\n" } });
    const record = await log.record({ topic: "release", series: "stable", payload: { text: "a needle in a record" } });
    await sync(repo);

    const hits: any[] = [];
    let cursor: string | undefined;
    do {
      const page: any = must(await actions.search({ q: "needle", digest: first, limit: 2, ...(cursor ? { cursor } : {}) }));
      expect([page.digest, page.partial]).toEqual([first, true]);
      hits.push(...page.hits);
      cursor = page.nextCursor;
    } while (cursor);
    expect(hits.map((hit) => hit.path ?? hit.digest)).toEqual([...Object.keys(files), "src/a.ts", record]);
    expect(hits.at(-1)).toMatchObject({ kind: "record", topic: "release", series: "stable", snippet: expect.stringContaining("a needle in a record") });
    const paths = async (input: object) => must(await actions.search({ digest: first, kinds: ["file"], ...input } as never)).hits.map((hit: any) => hit.path);
    expect(await paths({ q: "needle 3" })).toEqual(["docs/3.md"]);
    expect(await paths({ q: "needle c++" })).toHaveLength(5);
    expect(await paths({ q: "needle c--" })).toEqual([]);
    expect(await paths({ q: 'needle "quoted"' })).toHaveLength(5);
    expect(await paths({ q: "needle OR nothing" })).toEqual([]);
    expect(await paths({ q: "needle", pathPrefix: "src" })).toEqual(["src/a.ts"]);
    expect(must(await actions.search({ q: "needle" })).hits.map(({ kind }) => kind)).toEqual(["record"]);
    const moved = must(await actions.search({ q: "needle", digest: first, limit: 1 })).nextCursor!;
    expect(refusal(await actions.search({ q: "needle", ref: "main", cursor: moved })).code).toBe("CursorStale");
  });
});

describe("repair and erasure", () => {
  it("rebuilds projections from the log, and never serves a log that does not verify", async (t) => {
    const harness = await startHarness(t, {}, { nap: (c) => c.sleep() });
    const repo = await createRepo(harness);
    const { log, actions, admin } = repo;
    await log.commit({ files: { "a.txt": "needle\n" } });
    await log.record({ payload: { text: "needle" } });
    await sync(repo);
    const found = must(await actions.search({ q: "needle" }));
    expect(found.hits).toHaveLength(2);
    const restart = async () => {
      await (actions as any).nap();
      await sleep(500);
    };
    for (const sql of [
      "INSERT INTO blob_search (blob_search) VALUES ('delete-all')",
      "INSERT INTO record_search (record_search) VALUES ('delete-all')",
      "DELETE FROM artifact_blobs",
      "UPDATE fingerprints SET fingerprint = replace(fingerprint, 'sha256:', 'sha256:0')",
    ]) await execSql(repo, sql);
    await restart();
    expect(refusal(await actions.getState()).code).toBe("CorruptProjection");
    const rebuilt = must(await admin.verifyAndRebuild());
    const { fingerprint } = must(await actions.getFingerprint());
    expect(rebuilt).toEqual({ fingerprint, lastSeq: 3, artifactCount: 3, repaired: ["artifact_blobs", "fingerprints"] });
    expect(must(await actions.search({ q: "needle" }))).toEqual(found);
    await expectIntactLog(repo);

    await execSql(repo, "UPDATE artifacts SET manifest = replace(manifest, 'needle', 'poodle') WHERE seq = 3");
    await restart();
    expect((await json(repo, "/state")).status).toBe(500);
    expect((await admin.verifyAndRebuild()).ok).toBe(false);
    expect(codeOf(await push(repo, await log.make("commit", await log.commitBody())))).toBe("CorruptProjection");
  });

  it("erases everything but the ID and the time, for good", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore, outboxEmitter: { emit() {} } }, { nap: (c) => c.sleep() });
    const repo = await createRepo(harness);
    const { log, actions, admin } = repo;
    await log.commit({ files: { "large.bin": randomBytes(300_000), "a.txt": "private words\n" } });
    await log.record({ payload: { text: "private words" } });
    await sync(repo);
    const bundle = must(await actions.exportBundle());
    expect(refusal(await admin.erase({ repoId: `bedstone:${"0".repeat(64)}` })).code).toBe("BindingMismatch");
    expect(refusal(await actions.erase({ repoId: repo.repoId })).code).toBe("Forbidden");
    const erased = await json(repo, "/erase", { method: "POST", body: JSON.stringify({ repoId: repo.repoId }) }, await repo.mint({ scopes: ["admin"] }));
    expect(erased).toMatchObject({ status: 200, body: { value: { repoId: repo.repoId, erasedAt: repo.clock.now() } } });

    const check = async () => {
      expect((await json(repo, "/state")).body.error.code).toBe("RepositoryErased");
      expect((await json(repo, "/blobs", { method: "PUT", body: new Uint8Array(3) })).status).toBe(410);
      expect((await post(repo, log.entries[0].artifact, repo.token, "/inception")).status).toBe(410);
      expect(refusal(await admin.erase({ repoId: repo.repoId })).code).toBe("RepositoryErased");
      expect(refusal(await admin.verifyAndRebuild()).code).toBe("RepositoryErased");
      for (const table of ["artifacts", "blobs", "inline_blobs", "artifact_blobs", "fingerprints", "outbox", "checkpoints", "telemetry"]) {
        expect([table, await count(repo, table)]).toEqual([table, 0]);
      }
      expect(await execSql(repo, "SELECT * FROM blob_search WHERE blob_search MATCH 'private'")).toEqual([]);
      expect(await execSql(repo, "SELECT * FROM record_search WHERE record_search MATCH 'private'")).toEqual([]);
      expect(blobStore.inner.keys()).toEqual([]);
    };
    await check();
    await (actions as any).nap();
    await sleep(500);
    await check();
    must(await core.verifyBundle(bundle, { expectedId: repo.repoId, verifyBlobs: true }));
  });
});

describe("checkpoints", () => {
  it("signs a chain that a client verifies, and never with a revoked key", async (t) => {
    const signer = async (id: string) => {
      const key = await kit.key(id);
      return async (digest: string) => core.ok(await key.signEntry(digest));
    };
    const checkpointSigners = { witness: await signer("witness"), auditor: await signer("auditor") };
    const repo = await createRepo(await startHarness(t, { checkpointSigners, resourceLimits: { checkpointIntervalMs: 0 } }), {
      checkpointPolicy: { keyIds: ["witness", "auditor"], k: 1 },
    });
    const { log, actions } = repo;
    await log.commit();
    await log.stage();
    await log.commit();
    await sync(repo);
    const { checkpoints: chain } = must(await actions.getCheckpoints({ afterVersion: 0 }));
    expect(must(await actions.getCheckpoints({ afterVersion: 0, limit: 2 }))).toEqual({ checkpoints: chain.slice(0, 2), nextAfterVersion: 2 });
    // A stage changes nothing durable, so it gets no checkpoint.
    expect(chain.map(({ atSeq, checkpoint }) => [checkpoint.checkpointVersion, atSeq])).toEqual([[1, 1], [2, 2], [3, 4]]);
    expect(must(await actions.getCheckpoint())).toEqual(chain[2]);
    const { state } = must(await core.verifyBundle(must(await actions.exportBundle({ checkpointsAfter: 0 })), { expectedId: repo.repoId }));
    must(await core.verifyCheckpoint(state, chain[2]!.checkpoint));
    expect(chain[2]!.checkpoint.signers).toEqual([{ keyId: "witness" }]);
    must(await push(repo, await makeRevocation(repo, "witness")));
    const { checkpoint, atSeq } = must(await actions.getCheckpoint());
    expect([checkpoint.checkpointVersion, atSeq, checkpoint.signers]).toEqual([4, 5, [{ keyId: "auditor" }]]);
  });
});

describe("realtime events", () => {
  it("tells readers what was accepted, without any content, and is silent unless enabled", async (t) => {
    for (const broadcastEvents of [true, false]) {
      const harness = await startHarness(t, { broadcastEvents });
      const repo = await createRepo(harness);
      const { log } = repo;
      const events: BedstoneEvent[] = [];
      const connection = repo.actions.connect();
      connection.on("bedstone:event", (event) => void events.push(event as BedstoneEvent));
      must(await connection.getState());
      await sleep(500);
      const stage = await log.stage({ files: { "a.txt": "private contents\n" }, summary: "private summary" });
      await log.promote(stage);
      await sync(repo);
      if (broadcastEvents) await waitFor("two events", () => events.length >= 2);
      await sleep(300);
      const { fingerprint, logId } = must(await repo.actions.getFingerprint());
      const at1 = must(await repo.actions.getFingerprint({ atSeq: 1 })).fingerprint;
      const common = { repoKey: repo.key, logId };
      expect(events).toEqual(broadcastEvents
        ? [
            { ...common, seq: 2, kind: "stage", digest: stage, changedRefs: [], stateFingerprint: at1.stateFingerprint },
            { ...common, seq: 3, kind: "promote", digest: log.heads.main, changedRefs: ["main"], stateFingerprint: fingerprint.stateFingerprint },
          ]
        : []);
      expect(JSON.stringify(events)).not.toContain("private");
      await connection.dispose();
      await harness.registry.shutdown();
    }
  });
});

describe("other interfaces", () => {
  it("keeps large blobs in FsBlobStore and removes them with their stage", async (t) => {
    const directory = await mkdtemp(join(tmpdir(), "bedstone-rivet-fs-"));
    t.onTestFinished(() => rm(directory, { recursive: true, force: true }));
    const files = async () =>
      (await readdir(directory, { recursive: true, withFileTypes: true })).filter((entry) => entry.isFile()).map((entry) => entry.name);
    const harness = await startHarness(t, { blobStore: new FsBlobStore(directory) });
    const repo = await createRepo(harness);
    const bytes = randomBytes(300_000);
    const stage = await repo.log.stage({ files: { "large.bin": bytes }, ttlMs: MINUTE_MS });
    const { sha256 } = repo.log.get(stage).tree["large.bin"];
    await sync(repo);
    expect(await files()).toEqual([sha256]);
    expect(Buffer.from(must(await repo.actions.getBlob({ sha256 }))).equals(Buffer.from(bytes))).toBe(true);
    harness.clock.advance(2 * HOUR_MS);
    expect(must(await repo.admin.gcStages()).collectedStages).toBe(1);
    expect(await files()).toEqual([]);
  });

  it("refuses unknown fields, wrong types, and test-only overrides in actions", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const call = (name: string, input: unknown) => (repo.actions as any)[name](input);
    for (const [name, input] of [
      ["getBlob", {}],
      ["getBlob", { sha256: "A".repeat(64) }],
      ["getTimeline", { limit: "5" }],
      ["getTimeline", { nowMs: 1 }],
      ["putBlob", "text"],
      ["getFingerprint", { atSeq: 0 }],
      ["getFile", { subject: { ref: "main" }, path: "../x" }],
      ["submitArtifact", "nonsense"],
      ["submitArtifact", { kind: "stage", version: "0.2" }],
    ] as const) {
      expect([name, codeOf(await call(name, input))]).toEqual([name, "InvalidManifest"]);
    }
  });

  it("works through an application route and streams large blobs both ways", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness);
    const server = createServer((incoming, outgoing) => {
      void (async () => {
        const match = /^\/repos\/([^/]+)(\/.*)$/.exec(incoming.url!)!;
        const chunks: Buffer[] = [];
        for await (const chunk of incoming) chunks.push(chunk as Buffer);
        const body = chunks.length > 0 ? { body: new Uint8Array(Buffer.concat(chunks)) } : {};
        const headers = { authorization: incoming.headers.authorization ?? "" };
        const response = await harness.client.bedstone.get([decodeURIComponent(match[1]!)]).fetch(match[2]!, { method: incoming.method!, headers, ...body });
        response.headers.forEach((value, name) => void outgoing.setHeader(name, value));
        outgoing.writeHead(response.status);
        Readable.fromWeb(response.body as never).pipe(outgoing);
      })();
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.onTestFinished(() => void server.close());
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}/repos/${repo.key}`;
    const call = (path: string, init: RequestInit = {}) => fetch(base + path, { ...init, headers: { authorization: `Bearer ${repo.token}` } });
    const bytes = randomBytes(31 * 1024 * 1024);
    const { value } = (await (await call("/blobs", { method: "PUT", body: new Uint8Array(bytes) })).json()) as any;
    expect(Buffer.from(await (await call(`/blobs/${value.sha256}`)).arrayBuffer()).equals(Buffer.from(bytes))).toBe(true);
    const commit = await repo.log.make("commit", await repo.log.commitBody({ files: { "large.bin": bytes } }));
    expect((await call("/artifacts", { method: "POST", body: kit.jcs(commit.artifact) })).status).toBe(200);
    const bundle = await (await call("/bundle")).text();
    const { result } = must(await core.verifyBundle(bundle, { expectedId: repo.repoId, verifyBlobs: true }));
    expect(result).toMatchObject({ artifactCount: 2 });
  });
});
