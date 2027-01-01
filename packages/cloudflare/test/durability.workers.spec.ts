import { env, runDurableObjectAlarm } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { checkpointKey, Client, core, fingerprintOf, kit, newLog, type Loose } from "./host.js";

const admin = (client: Client): Client => client.as({ scopes: ["admin"] });

async function bundleOf(client: Client, query = ""): Promise<string> {
  const response = await client.fetch(`/bundle${query}`);
  expect(response.status).toBe(200);
  expect(response.headers.get("content-type")).toBe("application/x-ndjson");
  const text = await response.text();
  expect(text.endsWith("\n")).toBe(true);
  return text;
}

describe("collection", () => {
  it("removes expired stages with what depends on them, and changes nothing durable", async () => {
    const log = await newLog({ pinRoles: ["observer"] });
    const due = await log.stage({ files: { "due.txt": "due\n" }, ttlMs: 1_000 });
    await log.approve(due);
    const note = await log.record({ topic: "check", targets: [due], ephemeral: true }, { by: "auditor" });
    const integrated = await log.stage({ files: { "both.txt": "both\n" }, sources: [due], ttlMs: 1_000 });
    const pinned = await log.stage({ files: { "pinned.txt": "p\n" }, ttlMs: 1_000 });
    await log.record({ topic: "pin", targets: [pinned] }, { by: "auditor" });
    const landed = await log.stage({ files: { "landed.txt": "l\n" }, ttlMs: 3_600_000 });
    await log.promote(landed);
    const rejected = await log.stage({ files: { "rejected.txt": "r\n" } });
    await log.reject(rejected);
    const client = new Client("collect");
    await client.follow(log);
    const before = await Promise.all(log.entries.map(({ seq }: Loose) => client.get(`/fingerprint?atSeq=${seq}`)));

    expect((await admin(client).post("/gc-stages")).value).toEqual({ collectedStages: 2, deletedBlobs: 0 });
    const gone = [due, integrated, note, log.entries[2].digest];
    const left = log.without(...gone);
    expect((await client.get("/stages")).value.stages.map(({ digest }: Loose) => digest)).toEqual([pinned, rejected]);
    const after = await Promise.all(log.entries.map(({ seq }: Loose) => client.get(`/fingerprint?atSeq=${seq}`)));
    expect(after.map(({ value }) => value)).toEqual(before.map(({ value }) => value));
    expect((await client.get("/fingerprint")).value.fingerprint.stateFingerprint).toBe(await fingerprintOf(left));
    const { result } = kit.must(await core.verifyBundle(await bundleOf(client), { verifyBlobs: true, expectedId: log.repoId }));
    expect(result.artifactCount).toBe(left.entries.length);

    // Reads and submissions name the collected stage, and never say that the artifact is invalid.
    for (const path of [`/artifacts/${due}`, `/files?digest=${due}`, `/files/due.txt?digest=${due}`, `/stages/${due}/gates`, `/explain?digest=${due}`,
      `/diff?from=${log.heads.main}&to=${due}`, `/blame?digest=${due}&path=due.txt`]) {
      const answer = await client.get(path);
      expect([path, answer.status, answer.code, answer.error.digest]).toEqual([path, 410, "StageCollected", due]);
    }
    expect((await client.get(`/artifacts/${note}`)).code).toBe("NotFound");
    const again = await client.submit(log.entries[1]);
    expect([again.status, again.code, again.error.digest]).toEqual([410, "StageCollected", due]);
    for (const at of [2, 3]) expect((await client.submit(log.entries[at])).error).toMatchObject({ code: "StageCollected", digest: due });
    const late = await log.make("approval", log.approvalBody(due), { by: "reviewer" });
    expect((await client.submit(late)).error).toMatchObject({ code: "StageCollected", digest: due });

    const rebuilt = await admin(client).post("/verify-and-rebuild");
    expect(rebuilt.value).toMatchObject({ repaired: [], artifactCount: left.entries.length, lastSeq: log.entries.length });
  });

  it("never counts durable stages against the quota, and frees a slot by collection", async () => {
    const log = await newLog({ pinRoles: ["observer"] });
    const client = new Client("quota");
    await client.follow(log);
    await client.setLimits({ maxOpenStagesPerRepo: 1 });
    const pinned = await log.stage({ files: { "1.txt": "1\n" } });
    await log.record({ topic: "pin", targets: [pinned] }, { by: "auditor" });
    await log.stage({ files: { "2.txt": "2\n" }, ttlMs: 1_000 });
    await client.follow(log, 1);
    const more = await log.make("stage", await log.stageBody({ files: { "3.txt": "3\n" } }), { by: "builder" });
    await client.uploadAll(log);
    const refused = await client.submit(more);
    expect([refused.status, refused.code]).toEqual([507, "CapacityExceeded"]);
    await admin(client).post("/gc-stages");
    expect((await client.submit(more)).code).toBe("ok");
  });

  it("collects by alarm, with the blobs that nothing names any more", async () => {
    const log = await newLog();
    const big = "z".repeat(300_000);
    await log.stage({ files: { "big.bin": big, "small.txt": "small\n" }, ttlMs: 1_000 });
    const client = new Client("alarm");
    await client.follow(log);
    await client.put("orphan");
    await client.setLimits({ orphanBlobGraceMs: 0 });
    expect((await env.BEDSTONE_BLOBS.list()).objects).toHaveLength(1);
    expect(await runDurableObjectAlarm(client.stub)).toBe(true);
    expect((await client.get("/stages")).value.stages).toEqual([]);
    expect((await env.BEDSTONE_BLOBS.list()).objects).toEqual([]);
    const held = await client.inside((_host, { storage }) => storage.sql.exec("SELECT sha256 FROM blobs").toArray());
    expect(held).toHaveLength(1);
  });

  it("keeps the stages and blobs of a bundle that is being read", async () => {
    const log = await newLog();
    await log.stage({ files: { "a.bin": "a".repeat(300_000), "b.txt": "b\n" }, ttlMs: 1_000 });
    const client = new Client("export");
    await client.follow(log);
    await client.setLimits({ orphanBlobGraceMs: 0 });
    const reading = await client.fetch("/bundle");
    expect((await admin(client).post("/gc-stages")).value.collectedStages).toBe(0);
    const { result } = kit.must(await core.verifyBundle(await reading.text(), { verifyBlobs: true }));
    expect(result.artifactCount).toBe(2);
    expect((await admin(client).post("/gc-stages")).value).toEqual({ collectedStages: 1, deletedBlobs: 2 });
  });

  it("does not bring a stage back that is collected during a rebuild", async () => {
    const log = await newLog();
    for (let i = 0; i < 20; i++) await log.stage({ files: { "a.txt": `${i}\n` }, ttlMs: 1_000 });
    const client = new Client("turns");
    await client.follow(log);
    // The rebuild has replayed every stage when collection is asked for.
    let isReplayed = false;
    await client.inside((host) => {
      const { check } = host.blobs;
      host.blobs.check = async (named: unknown) => {
        isReplayed = true;
        await scheduler.wait(100);
        return check.call(host.blobs, named);
      };
    });
    const rebuilding = admin(client).post("/verify-and-rebuild");
    while (!isReplayed) await scheduler.wait(2);
    const [collected, rebuilt] = await Promise.all([admin(client).post("/gc-stages"), rebuilding]);
    expect([rebuilt.code, collected.value.collectedStages]).toEqual(["ok", 20]);
    expect((await client.get("/stages")).value.stages).toEqual([]);
    expect((await admin(client).post("/verify-and-rebuild")).value).toMatchObject({ repaired: [], artifactCount: 1 });
  });
});

describe("sync", () => {
  it("feeds a replica by deltas whose prerequisites were collected or never durable", async () => {
    const log = await newLog({ approvalGates: [{ scope: "security", k: 1 }] });
    const stage = await log.stage({ files: { "a.txt": "a\n" } });
    const approval = await log.approve(stage, { scope: "security" });
    const client = new Client("sync");
    await client.follow(log);
    const full = kit.must(await core.verifyBundle(await bundleOf(client), { verifyBlobs: true }));
    const { logId, toSeq, fingerprint } = full.result;
    expect(logId).toMatch(/^[0-9a-f]{32}$/);
    let replica: core.Replica = { state: full.state, cursor: { logId, seq: toSeq } };

    await log.promote(stage, { approvals: [approval] });
    await log.stage({ files: { "b.txt": "b\n" } });
    await client.follow(log, 3);
    const query = `?sinceSeq=${toSeq}&logId=${logId}&baseStateFingerprint=${fingerprint.stateFingerprint}`;
    const delta = await bundleOf(client, query);
    const applied = kit.must(await core.applyDelta(replica, delta, { blobs: log.blobs }));
    replica = applied.replica;
    expect(core.computeStateFingerprint(replica.state).stateFingerprint).toBe(await fingerprintOf(log));
    // The stage was not durable at the cursor, so the delta carries it again for a replica that dropped it.
    expect(applied.bundle.artifacts.map(({ seq }) => seq)).toEqual([2, 3, 4, 5]);
    expect((await bundleOf(client, "?blobs=none")).includes('"type":"blob"')).toBe(false);

    for (const [stale, code] of [
      [`?sinceSeq=${toSeq}&logId=${"0".repeat(32)}&baseStateFingerprint=${fingerprint.stateFingerprint}`, "CursorStale"],
      [`?sinceSeq=${toSeq}&logId=${logId}&baseStateFingerprint=sha256:${"0".repeat(64)}`, "CursorStale"],
      [`?sinceSeq=99&logId=${logId}&baseStateFingerprint=${fingerprint.stateFingerprint}`, "CursorStale"],
    ]) expect((await client.get(`/bundle${stale}`)).code).toBe(code);
  });
});

describe("checkpoints", () => {
  for (const type of ["ed25519", "ml-dsa-65"] as const) {
    it(`signs a chain with an ${type} key, and the alarm signs the end of a burst`, async () => {
      const key = await checkpointKey("host", type);
      const log = await newLog({ keys: { host: { key: key.handle, roles: [] } }, checkpointPolicy: { keyIds: ["host"] } });
      const client = new Client("checkpoints");
      await client.inside((host) => void (host.checkpointer.config = JSON.stringify([key.config])));
      await client.follow(log);
      const first = (await client.get("/checkpoint")).value;
      expect([first.atSeq, first.checkpoint.checkpointVersion]).toEqual([1, 1]);
      await log.commit();
      await log.commit();
      await client.follow(log, 1);
      await client.inside((host) => void (host.checkpointer.intervalMs = 0));
      expect(await runDurableObjectAlarm(client.stub)).toBe(true);
      const { checkpoint, atSeq, digest } = (await client.get("/checkpoint")).value;
      expect([atSeq, checkpoint.prevCheckpointDigest]).toEqual([3, first.digest]);
      const pinnedCheckpoint = kit.pinOf({ digest: first.digest, artifact: first.checkpoint });
      const text = await bundleOf(client, "?checkpointsAfter=1");
      const { result } = kit.must(await core.verifyBundle(text, { requireCheckpoint: true, pinnedCheckpoint }));
      expect([result.checkpoint?.checkpointDigest, result.attestedThroughSeq]).toEqual([digest, 3]);
      const page = (await client.get("/checkpoints?afterVersion=0&limit=1")).value;
      expect([page.checkpoints.length, page.nextAfterVersion]).toEqual([1, 1]);
    });
  }

  it("signs with the keys that a verifier takes at the time of the checkpoint, and with no other", async () => {
    const signAt = (client: Client, nowMs: number): Promise<void> =>
      client.inside(async (host) => {
        host.checkpointer.retryAt = 0;
        await host.checkpointer.signIfDue(host.store, host.repository.lastSeq, host.repository.stateFingerprint, nowMs);
      });
    const config = (...keys: Loose[]): string => JSON.stringify(keys.map((key) => key.config));

    // A key is valid through both ends of its window, at the time that the checkpoint carries. That is the time of the
    // policy when the clock of the host is behind it.
    const windowed = await checkpointKey("windowed", "ed25519");
    const until = Date.now() + 60_000;
    const policyAt = Date.now() - 3_600_000;
    const keys = { windowed: { key: windowed.handle, roles: [], notBefore: policyAt, notAfter: until } };
    for (const [nowMs, signedAt] of [[policyAt - 10, policyAt], [policyAt, policyAt], [until, until], [until + 1, undefined]] as const) {
      const log = await newLog({ keys, checkpointPolicy: { keyIds: ["windowed"] }, metadata: { name: `window ${nowMs}` } }, { at: policyAt });
      const client = new Client(`window-${nowMs}`);
      await client.follow(log);
      await client.inside((host) => void (host.checkpointer.config = config(windowed)));
      await signAt(client, nowMs);
      const held = await client.get("/checkpoint");
      expect([nowMs - policyAt, held.value?.checkpoint.signedAt]).toEqual([nowMs - policyAt, signedAt]);
      if (signedAt !== undefined) kit.must(await core.verifyCheckpoint(await kit.stateOf(log), held.value.checkpoint));
    }

    // A key of a profile that the policy does not allow for checkpoints is passed over, and the next one signs.
    const [plain, lattice] = [await checkpointKey("plain", "ed25519"), await checkpointKey("lattice", "ml-dsa-65")];
    const strict = await newLog({
      keys: { plain: { key: plain.handle, roles: [] }, lattice: { key: lattice.handle, roles: [] } },
      allowedKeyTypesByKind: { checkpoint: ["ml-dsa-65"] },
      checkpointPolicy: { keyIds: ["plain", "lattice"] },
    });
    const client = new Client("profile");
    await client.inside((host) => void (host.checkpointer.config = config(plain, lattice)));
    await client.follow(strict);
    const { checkpoint } = (await client.get("/checkpoint")).value;
    expect(checkpoint.signers).toEqual([{ keyId: "lattice" }]);
    kit.must(await core.verifyCheckpoint(await kit.stateOf(strict), checkpoint));
  });

  it("signs nothing when the quorum needs a key from elsewhere, or its own key is revoked", async () => {
    const key = await checkpointKey("host", "ed25519");
    const keys = { host: { key: key.handle, roles: [] } };
    const log = await newLog({ keys, checkpointPolicy: { keyIds: ["host", "witness"], k: 2 } });
    const client = new Client("quorum");
    await client.inside((host) => void (host.checkpointer.config = JSON.stringify([key.config])));
    await client.follow(log);
    expect((await client.get("/checkpoint")).code).toBe("NotFound");
    await log.setPolicy({ checkpointPolicy: { keyIds: ["host", "witness"] } });
    await log.revoke({ keyIds: ["host"], reason: "leaked" });
    await client.inside((host) => void (host.checkpointer.retryAt = Number.MAX_SAFE_INTEGER));
    await client.follow(log, 1);
    await client.inside((host) => void (host.checkpointer.retryAt = 0));
    await runDurableObjectAlarm(client.stub);
    expect((await client.get("/checkpoint")).code).toBe("NotFound");
  });
});

describe("rebuilding", () => {
  it("repairs altered projections and the search index from the log", async () => {
    const log = await newLog();
    await log.promote(await log.stage({ files: { "a.txt": "needle\n" } }));
    const client = new Client("repair");
    await client.follow(log);
    await client.inside((_host, { storage }) => {
      storage.sql.exec("UPDATE p_refs SET head = ?", log.entries[0].digest);
      storage.sql.exec("DELETE FROM p_links");
      storage.sql.exec("DELETE FROM search_fts");
    });
    expect((await client.get("/search?q=needle")).value.hits).toEqual([]);
    expect((await admin(client).post("/verify-and-rebuild")).value.repaired).toEqual(["links", "refs"]);
    expect((await client.get("/search?q=needle")).value.hits).toHaveLength(1);
    expect((await client.get("/refs")).value.refs).toEqual([{ ref: "main", mode: "tree", head: log.heads.main }]);
  });

  it("fails closed when the log or a blob is altered or missing", async () => {
    const damage: [string, string][] = [
      ["UPDATE manifests SET bytes = CAST(replace(CAST(bytes AS TEXT), 'Update', 'Forged') AS BLOB) WHERE seq = 2", "DigestMismatch"],
      ["DELETE FROM log WHERE seq = 2", "CorruptProjection"],
      ["UPDATE inline_blobs SET bytes = x'00'", "DigestMismatch"],
      ["DELETE FROM blobs", "BlobUnavailable"],
    ];
    for (const [i, [statement, code]] of damage.entries()) {
      const log = await newLog();
      await log.commit({ files: { "a.txt": "text\n" } });
      const client = new Client(`damage-${i}`);
      await client.follow(log);
      await client.inside((_host, { storage }) => void storage.sql.exec(statement));
      const before = (await client.get("/refs")).value;
      const answer = await admin(client).post("/verify-and-rebuild");
      expect([statement, answer.code]).toEqual([statement, code]);
      expect((await client.get("/refs")).value).toEqual(before);
    }
  });
});

describe("erasure", () => {
  it("removes everything, for good", async () => {
    const log = await newLog();
    await log.commit({ files: { "big.bin": "e".repeat(300_000) } });
    const client = new Client("erase");
    await client.follow(log);
    expect((await admin(client).post("/erase", { repoId: `bedstone:${"0".repeat(64)}` })).code).toBe("BindingMismatch");
    expect((await admin(client).post("/erase", {})).code).toBe("InvalidManifest");
    expect((await client.get("/state")).code).toBe("ok");
    const { value } = await admin(client).post("/erase", { repoId: log.repoId });
    expect(value).toEqual({ repoId: log.repoId, erasedAt: expect.any(Number) });
    expect((await env.BEDSTONE_BLOBS.list()).objects).toEqual([]);
    const tables = await client.inside((_host, { storage }) =>
      storage.sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf%' ESCAPE '\\'").toArray(),
    );
    expect(tables).toEqual([{ name: "erased" }]);

    const answers = [
      await client.get("/state"), await client.get("/bundle"), await client.submit(log.entries[0]), await client.submit(log.entries[1]),
      await client.put("x"), await admin(client).post("/erase", { repoId: log.repoId }), await admin(client).post("/gc-stages"),
    ];
    for (const { status, code } of answers) expect([status, code]).toEqual([410, "RepositoryErased"]);
    expect((await client.as({ scopes: ["read"], repoKey: "other" }).get("/state")).code).toBe("Unauthorized");
    expect((await admin(new Client("never")).post("/erase", { repoId: log.repoId })).code).toBe("NotFound");
  });
});
