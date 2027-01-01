import { createExecutionContext, env, runDurableObjectAlarm, SELF, waitOnExecutionContext } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { edgeCacheUrl } from "../src/types.js";
import worker from "../src/worker.js";
import { answerOf, checkpointKey, Client, core, kit, newLog, ORIGIN, token, type Loose } from "./host.js";

const admin = (client: Client): Client => client.as({ scopes: ["admin"] });

describe("collection of an integrated stage", () => {
  it("waits for the stages that integrate it, directly or not", async () => {
    const log = await newLog({ approvalGates: [{ scope: "security", k: 1 }] });
    const source = await log.stage({ files: { "a.txt": "a\n" }, ttlMs: 1_000 });
    const middle = await log.stage({ files: { "b.txt": "b\n" }, sources: [source], ttlMs: 1_000 });
    const outer = await log.stage({ files: { "c.txt": "c\n" }, sources: [middle], ttlMs: 604_800_000 });
    const approval = await log.approve(outer, { scope: "security" });
    const alone = await log.stage({ files: { "d.txt": "d\n" }, ttlMs: 1_000 });
    const client = new Client("integrated");
    await client.follow(log);
    expect((await admin(client).post("/gc-stages")).value.collectedStages).toBe(1);
    expect((await client.get(`/artifacts/${alone}`)).code).toBe("StageCollected");
    const { value } = await client.get("/stages");
    expect(value.stages.map(({ digest, status }: Loose) => [digest, status])).toEqual([[source, "expired"], [middle, "expired"], [outer, "ready_to_promote"]]);
    // What waits does not keep the host awake.
    await runDurableObjectAlarm(client.stub);
    const next = await client.inside((_host, { storage }) => storage.getAlarm());
    expect(next === null || next > Date.now() + 1_800_000).toBe(true);
    const promote = await log.make("promote", await log.promoteBody(outer, { approvals: [approval] }));
    expect((await client.submit(promote)).code).toBe("ok");
    expect((await client.get("/refs")).value.refs).toEqual([{ ref: "main", mode: "tree", head: promote.digest }]);
  });
});

describe("a read", () => {
  it("of a bundle covers what arrived while it waited for its slot", async () => {
    const log = await newLog();
    const client = new Client("slots");
    await client.follow(log);
    const free = await client.inside(async (host) => {
      const held = await Promise.all(Array.from({ length: host.limits.maxConcurrentOperations }, () => host.slots.acquire("holder")));
      host.heldByTest = held;
    });
    expect(free).toBeUndefined();
    const waiting = client.fetch("/bundle");
    while (!(await client.inside((host) => host.slots.waiting.length))) await scheduler.wait(2);
    const revocation = await log.push("revocation", { keyIds: ["auditor"], reason: "lost" });
    expect((await client.submit(log.entries.at(-1))).value.digest).toBe(revocation);
    await client.inside((host) => host.heldByTest.forEach((slot: Loose) => slot.value()));
    const { result } = kit.must(await core.verifyBundle(await (await waiting).text(), { expectedId: log.repoId, verifyBlobs: true }));
    expect([result.toSeq, result.artifactCount]).toEqual([2, 2]);
  });

  it("explains with the checkpoint that the host signed", async () => {
    const key = await checkpointKey("host", "ed25519");
    const log = await newLog({ keys: { host: { key: key.handle, roles: [] } }, checkpointPolicy: { keyIds: ["host"] } });
    const client = new Client("checkpoint-explain");
    await client.inside((host) => void (host.checkpointer.config = JSON.stringify([key.config])));
    await client.follow(log);
    const { digest, checkpoint } = (await client.get("/checkpoint")).value;
    const { value } = await client.get("/explain?ref=main");
    expect(value.basis).toMatchObject({ checkpoint: "verified", freshness: "unpinned" });
    const state = await kit.stateOf(log);
    const expected = await core.explainArtifact({
      state, subject: { ref: "main" }, asOfMs: value.basis.asOfMs, source: "remote", blobs: log.blobs,
      checkpoint: { status: "verified", digest, version: checkpoint.checkpointVersion, pinned: false },
    });
    expect(value).toEqual(kit.must(expected));
  });

  it("counts its content and its answer against maxInFlightBytes", async () => {
    const log = await newLog();
    await log.commit({ files: { "a.txt": "a".repeat(200_000), "b.txt": "b".repeat(200_000) } });
    await log.stage({ files: { "a.txt": "stage\n" } });
    const client = new Client("budget");
    await client.follow(log);
    const [from, to] = [log.entries[0].digest, log.heads.main];
    const heavy = [`/diff?from=${from}&to=${to}&content=true&maxTextPatchBytes=1000000`, `/explain?digest=${to}&maxTextPatchBytes=1000000`];
    for (const path of heavy) expect([path, (await client.get(path)).code]).toEqual([path, "ok"]);
    await client.setLimits({ maxInFlightBytes: 300_000 });
    for (const path of heavy) expect([path, (await client.get(path)).code]).toEqual([path, "RateLimited"]);
    await client.setLimits({ maxInFlightBytes: 1 });
    for (const path of [...heavy, `/diff?from=${from}&to=${to}`, "/explain?ref=main", "/stages", "/stages?includeManifest=true", "/files?ref=main&inline=1000000",
      "/timeline", "/state", "/refs", "/blame?ref=main&path=a.txt", "/search?q=stage", `/artifacts/${to}`]) {
      const answer = await client.get(path);
      expect([path, answer.status, answer.code]).toEqual([path, 429, "RateLimited"]);
    }
    // Nothing that was refused stays on the books.
    expect(await client.inside((host) => host.bytes.used)).toBe(0);
  });

  it("is refused a change bound above what the host allows, and told the ceiling", async () => {
    const log = await newLog();
    const big = JSON.stringify("\n".repeat(4_000_000));
    await log.commit({ files: { "x.json": big } });
    const client = new Client("ceilings");
    await client.follow(log);
    const diff = `/diff?from=${log.entries[0].digest}&to=${log.heads.main}&content=true`;
    const { budgets } = (await client.get("/resources")).value;
    for (const [bound, key] of [["maxChanges", "maxDiffChanges"], ["maxJsonBytes", "maxDiffJsonBytes"], ["maxTextPatchBytes", "maxDiffPatchBytes"]]) {
      for (const path of [diff, "/explain?ref=main"]) {
        const over = await client.get(`${path}&${bound}=${budgets[key!] + 1}`);
        expect([bound, over.status, over.code]).toEqual([bound, 413, "PayloadTooLarge"]);
        expect((await client.get(`${path}&${bound}=${budgets[key!]}`)).code).toBe("ok");
      }
    }
    expect((await client.get(`${diff}&maxJsonBytes=9007199254740991`)).code).toBe("PayloadTooLarge");
    await client.setLimits({ maxDiffJsonBytes: 16_777_216 });
    const { changes } = (await client.get(`${diff}&maxJsonBytes=16777216`)).value;
    expect(changes.find(({ path }: Loose) => path === "x.json").after).toHaveLength(4_000_000);
    // A ceiling below the default of a bound lowers the default.
    await client.setLimits({ maxDiffJsonBytes: 10 });
    const lowered = (await client.get(diff)).value.changes.find(({ path }: Loose) => path === "x.json");
    expect(lowered.omittedReason).toBe("oversized");
  });

  it("of stages looks at a bounded number, and says where to go on", async () => {
    const log = await newLog();
    const client = new Client("many-stages");
    await client.follow(log);
    await client.setLimits({ maxOpenStagesPerRepo: 2_000, maxOpenStagesPerSigner: 2_000 });
    const files = log.treeAt(log.heads.main);
    for (let i = 0; i < 1_002; i++) await log.stage({ tree: files, summary: `s${i}`, ...(i === 1_001 ? { ttlMs: 86_400_000 } : {}) });
    await client.uploadAll(log);
    for (let at = 1; at < log.entries.length; at += 50) {
      const answers = await Promise.all(log.entries.slice(at, at + 50).map((entry: Loose) => client.submit(entry)));
      expect(new Set(answers.map(({ code }) => code))).toEqual(new Set(["ok"]));
    }
    const expired = `/stages?status=expired&asOfMs=${Date.now() + 86_400_000}`;
    const first = (await client.get(expired)).value;
    expect([first.stages, first.nextAfterSeq]).toEqual([[], 1_001]);
    const second = (await client.get(`${expired}&afterSeq=${first.nextAfterSeq}`)).value;
    expect([second.stages.length, second.nextAfterSeq]).toEqual([1, undefined]);
    const page = (await client.get("/stages?limit=2")).value;
    expect([page.stages.length, page.nextAfterSeq]).toEqual([2, 3]);
  }, 120_000);

  it("refuses malformed values, and searches for a NUL without failing", async () => {
    const log = await newLog();
    await log.commit({ files: { "a.txt": "alpha\n" } });
    const client = new Client("malformed");
    await client.follow(log);
    const print = (await client.get("/fingerprint")).value;
    for (const path of ["/stages?authorKeyId=not%20a%20valid%20key", "/stages?authorKeyId=", "/files/..%2Fa.txt?ref=main", "/files//a.txt?ref=main", "/bundle?blobs=some",
      "/bundle?sinceSeq=999&logId=x&baseStateFingerprint=sha256:00", `/bundle?sinceSeq=1&logId=${print.logId}&baseStateFingerprint=x`]) {
      const answer = await client.get(path);
      expect([path, answer.status, answer.code]).toEqual([path, 400, "InvalidManifest"]);
    }
    expect((await client.get("/stages?authorKeyId=builder")).code).toBe("ok");
    expect((await client.fetch("/bundle?blobs=all")).status).toBe(200);
    for (const q of ["a%00b", "%00alpha", "alpha%00", "%00", "%22%00", "!!"]) {
      const { status, value } = await client.get(`/search?q=${q}`);
      expect([q, status, value?.hits, value?.partial]).toEqual([q, 200, [], true]);
    }
    expect((await client.get("/search?q=alpha")).value.hits).toHaveLength(1);
  });
});

describe("the host", () => {
  it("serves health under every repository, and usage at the root", async () => {
    const log = await newLog();
    const client = new Client("contract");
    const ask = async (path: string, claims?: object) =>
      answerOf(await SELF.fetch(ORIGIN + path, claims ? { headers: { authorization: `Bearer ${await token(claims)}` } } : {}));
    const before = (await ask("/resources", { repoKey: "contract" })).value;
    expect(before.usage).toEqual({ storageBytes: 0, openStages: 0, pendingOutboxEvents: 0, capacityBand: "normal" });
    expect([(await ask("/resources", { repoKey: "contract", refs: ["main"] })).value, (await ask("/resources?x=1", { repoKey: "contract" })).code]).toEqual([before, "InvalidManifest"]);
    // Under its own name a repository that does not exist is NotFound on every route, this one included (§21.9), and
    // asking writes nothing into the object that would hold it.
    const tables = (): Promise<unknown[]> => client.inside((_, state) => state.storage.sql.exec("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE '\\_cf\\_%' ESCAPE '\\'").toArray());
    for (const path of ["/resources", "/resources?x=1", "/state", "/telemetry"]) {
      const early = await client.as({ scopes: ["read", "telemetry"] }).get(path);
      expect([path, early.status, early.code]).toEqual([path, 404, "NotFound"]);
    }
    expect((await client.as({ scopes: ["stage"] }).get("/resources")).code).toBe("Forbidden");
    expect(await tables()).toEqual([]);
    expect((await ask("/resources", { repoKey: "contract" })).value).toEqual(before);
    await client.follow(log);
    await log.stage();
    await client.follow(log, 1);
    for (const claims of [{ repoKey: "contract" }, { repoId: log.repoId }, { repoKey: "contract", refs: ["main"] }]) {
      const { value } = await ask("/resources", claims);
      expect(value).toEqual({ ...(await client.get("/resources")).value, usage: expect.objectContaining({ openStages: 1, capacityBand: "normal" }) });
      expect(Object.keys(value)).toEqual(Object.keys(before));
    }
    expect((await ask("/resources", { repoKey: "contract", scopes: ["stage"] })).code).toBe("Forbidden");
    const health = (await ask("/health")).value;
    for (const repo of ["contract", "nobody", log.repoId]) expect((await ask(`/repos/${repo}/health`)).value).toEqual(health);
    expect((await ask("/repos/contract/health?x=1")).code).toBe("InvalidManifest");
    expect((await ask("/repos/Not-A-Name/health")).code).toBe("NotFound");
  });

  it("evicts the blobs of an erased repository from the edge cache", async () => {
    const log = await newLog();
    const big = "z".repeat(300_000);
    await log.commit({ files: { "big.txt": big } });
    const client = new Client("edge-erase");
    await client.follow(log);
    await client.inside((host) => void (host.blobs.isEdgeCached = true));
    const { sha256 } = log.treeAt(log.heads.main)["big.txt"];
    const headers = { authorization: `Bearer ${await token({ repoKey: "edge-erase" })}` };
    const read = async (between = async (): Promise<void> => {}): Promise<number> => {
      const ctx = createExecutionContext();
      const bucket = new Proxy(env.BEDSTONE_BLOBS, {
        get: (target, name) => (name === "get" ? async (key: string) => { const object = await target.get(key); await between(); return object; } : Reflect.get(target, name)),
      });
      const response = await worker.fetch(new Request(`${ORIGIN}/repos/edge-erase/blobs/${sha256}`, { headers }), { ...env, BEDSTONE_EDGE_BLOB_CACHE: "true", BEDSTONE_BLOBS: bucket }, ctx);
      await response.arrayBuffer();
      await waitOnExecutionContext(ctx);
      return response.status;
    };
    const copy = edgeCacheUrl(`repositories/${env.BEDSTONE_DO.idFromName("edge-erase").toString()}/${sha256}`);
    const cached = async (): Promise<Response | undefined> => {
      const held = await caches.default.match(copy);
      await held?.arrayBuffer();
      return held;
    };
    expect(await read()).toBe(200);
    expect((await cached())?.headers.get("cache-control")).toBe("public, max-age=86400");
    await caches.default.delete(copy);
    const erase = async (): Promise<void> => void expect((await admin(client).post("/erase", { repoId: log.repoId })).code).toBe("ok");
    // This read was authorized before the erasure, and fills the cache after it.
    expect(await read(erase)).toBe(200);
    expect(await cached()).toBeUndefined();
    expect(await read()).toBe(410);
  });

  it("evicts a copy that was made before the erasure", async () => {
    const log = await newLog();
    await log.commit({ files: { "big.txt": "y".repeat(300_000) } });
    const client = new Client("edge-before");
    await client.follow(log);
    await client.inside((host) => void (host.blobs.isEdgeCached = true));
    const [object] = (await env.BEDSTONE_BLOBS.list()).objects;
    await caches.default.put(edgeCacheUrl(object!.key), new Response("y", { headers: { "cache-control": "public, max-age=60" } }));
    expect((await admin(client).post("/erase", { repoId: log.repoId })).code).toBe("ok");
    expect(await caches.default.match(edgeCacheUrl(object!.key))).toBeUndefined();
  });
});
