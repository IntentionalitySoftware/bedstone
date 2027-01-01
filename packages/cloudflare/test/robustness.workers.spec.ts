import { createExecutionContext, env, evictDurableObject, runDurableObjectAlarm, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { BodyIntake, ByteBudget } from "../src/ingress.js";
import { DEFAULT_LIMITS } from "../src/resources.js";
import worker from "../src/worker.js";
import { answerOf, Client, core, fingerprintOf, kit, newLog, ORIGIN, token, type Loose } from "./host.js";

const admin = (client: Client): Client => client.as({ scopes: ["admin"] });

/** Replaces methods of the bucket that the host uses. */
const patchBucket = (client: Client, methods: Loose): Promise<void> =>
  client.inside((host) => {
    const bucket = env.BEDSTONE_BLOBS;
    host.blobs.bucket = new Proxy(bucket, {
      get: (target, name) => methods[name] ?? (Reflect.get(target, name) as Loose).bind(target),
    });
  });

/** Waits for a flag without awaiting a promise of another request, which workerd does not allow. */
async function until(flag: () => boolean): Promise<void> {
  while (!flag()) await scheduler.wait(2);
}

describe("a host under attack or in trouble", () => {
  it("keeps everything across an eviction", async () => {
    const log = await newLog();
    await log.promote(await log.stage({ files: { "a.txt": "a\n" } }));
    const client = new Client("evicted");
    await client.follow(log);
    const before = (await client.get("/fingerprint")).value;
    await evictDurableObject(client.stub);
    expect((await client.get("/fingerprint")).value).toEqual(before);
    await log.commit();
    await client.follow(log, log.entries.length - 1);
    expect((await client.get("/fingerprint")).value.fingerprint.stateFingerprint).toBe(await fingerprintOf(log));
    await admin(client).post("/erase", { repoId: log.repoId });
    await evictDurableObject(client.stub);
    expect((await client.get("/state")).code).toBe("RepositoryErased");
  });

  it("drops stalled bodies so that a revocation still fits", async () => {
    const limits = { ...DEFAULT_LIMITS, maxInFlightBytes: 1_000 };
    const intake = new BodyIntake(new ByteBudget(), limits);
    const stalled = Array.from({ length: 5 }, () => {
      const body = new ReadableStream<Uint8Array>({ start: (controller) => controller.enqueue(new Uint8Array(200)) });
      return intake.read(new Request(ORIGIN, { method: "POST", body }), 1_000_000, { json: false });
    });
    await scheduler.wait(20);
    // A large upload may not push out bodies that are still making progress.
    const upload = await intake.read(new Request(ORIGIN, { method: "PUT", body: "x".repeat(500) }), 1_000, { json: false });
    expect(!upload.ok && upload.error.code).toBe("RateLimited");
    const size = 5 * 1_048_576;
    const urgent = await intake.read(new Request(ORIGIN, { method: "POST", body: "x".repeat(800_000) }), size, { json: true });
    expect(urgent.ok && urgent.value.bytes.length).toBe(800_000);
    const big = await intake.read(new Request(ORIGIN, { method: "POST", body: "x".repeat(1_048_576) }), size, { json: true });
    expect(big.ok).toBe(true);
    const more = Array.from({ length: 4 }, () => intake.read(new Request(ORIGIN, { method: "POST", body: "x".repeat(1_048_576) }), size, { json: true }));
    await Promise.all(more);
    const dropped = await Promise.all(stalled);
    expect(dropped.some((result) => !result.ok && result.error.code === "RateLimited")).toBe(true);
  });

  it("limits a chunked body by what arrives, not by what it declares", async () => {
    const client = new Client("chunked");
    await client.follow(await newLog());
    await client.setLimits({ maxBlobRequestBytes: 1_000 });
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (let i = 0; i < 4; i++) controller.enqueue(new Uint8Array(400));
        controller.close();
      },
    });
    const answer = await answerOf(await client.fetch("/blobs", { method: "PUT", body }));
    expect([answer.status, answer.code]).toEqual([413, "PayloadTooLarge"]);
    expect(await client.inside((host) => host.bytes.used)).toBe(0);
  });

  it("holds collection back from blobs that a submission names", async () => {
    const log = await newLog();
    const client = new Client("pinned");
    await client.follow(log);
    const commit = await log.make("commit", await log.commitBody({ files: { "a.bin": "a".repeat(300_000), "b.txt": "b" } }));
    await client.uploadAll(log);
    await client.setLimits({ orphanBlobGraceMs: 0 });
    let [isAsked, mayGo] = [false, false];
    await patchBucket(client, { head: async (key: string) => ((isAsked = true), await until(() => mayGo), env.BEDSTONE_BLOBS.head(key)) });
    const submitted = client.submit(commit);
    await until(() => isAsked);
    expect((await admin(client).post("/gc-stages")).value.deletedBlobs).toBe(0);
    mayGo = true;
    expect((await submitted).code).toBe("ok");
    expect((await client.get("/files/b.txt?ref=main")).status).toBe(200);
  });

  it("makes an upload wait for the deletion of the same blob", async () => {
    const client = new Client("race");
    await client.follow(await newLog());
    const bytes = "d".repeat(300_000);
    const { sha256 } = (await client.put(bytes)).value;
    await client.setLimits({ orphanBlobGraceMs: 0 });
    let isDeleting = false;
    await patchBucket(client, { delete: async (keys: string[]) => ((isDeleting = true), await scheduler.wait(30), env.BEDSTONE_BLOBS.delete(keys)) });
    const collecting = admin(client).post("/gc-stages");
    await until(() => isDeleting);
    const again = client.put(bytes);
    expect([(await collecting).value.deletedBlobs, (await again).code]).toEqual([1, "ok"]);
    expect((await client.get(`/blobs/${sha256}`)).status).toBe(200);
  });

  it("tries again after object storage refused a deletion or a purge", async () => {
    const log = await newLog();
    const client = new Client("retry");
    await client.follow(log);
    await client.put("r".repeat(300_000));
    await client.setLimits({ orphanBlobGraceMs: 0 });
    const away = async (): Promise<never> => Promise.reject(new Error("R2 is away"));
    await patchBucket(client, { delete: away, list: away });
    expect((await admin(client).post("/gc-stages")).value.deletedBlobs).toBe(0);
    expect((await admin(client).post("/erase", { repoId: log.repoId })).code).toBe("ok");
    expect((await env.BEDSTONE_BLOBS.list()).objects).toHaveLength(1);
    await patchBucket(client, {});
    expect(await runDurableObjectAlarm(client.stub)).toBe(true);
    expect((await env.BEDSTONE_BLOBS.list()).objects).toHaveLength(0);
  });

  it("rolls a write back when the database is full, and answers CapacityExceeded", async () => {
    const log = await newLog();
    const client = new Client("full");
    await client.follow(log);
    await log.commit();
    await client.uploadAll(log);
    const before = (await client.get("/fingerprint")).value;
    await client.inside((host) => {
      const { add } = host.outbox;
      host.outbox.add = () => {
        host.outbox.add = add;
        throw new Error("database or disk is full: SQLITE_FULL");
      };
    });
    const refused = await client.submit(log.entries[1]);
    expect([refused.status, refused.code]).toEqual([507, "CapacityExceeded"]);
    expect((await client.get("/fingerprint")).value).toEqual(before);
    await client.follow(log, 1);
  });

  it("stops ordinary writes at the recovery reserve, and lets promotions and governance use it", async () => {
    const log = await newLog();
    const stage = await log.stage();
    const client = new Client("reserve");
    await client.follow(log);
    const size = await client.inside((host) => host.sql.databaseSize);
    const commit = await log.make("commit", await log.commitBody());
    const delegation = await log.make("delegation", await log.delegationBody());
    await client.uploadAll(log);
    await client.setLimits({ operatingStorageBudgetBytes: size + 300_000, recoveryReserveBytes: 400_000 });
    expect((await client.put("more")).code).toBe("CapacityExceeded");
    expect((await client.submit(commit)).code).toBe("CapacityExceeded");
    // A delegation is an ordinary write (§21.6): the reserve is for governance, promotions, and collection.
    expect((await client.submit(delegation)).code).toBe("CapacityExceeded");
    expect((await client.get("/resources")).value.usage.capacityBand).toBe("normal");
    await log.promote(stage);
    expect((await client.submit(log.entries.at(-1))).code).toBe("ok");
    // Only the reserve is left, and the band says so with the first write that finds it so.
    expect((await client.get("/resources")).value.usage.capacityBand).toBe("critical");

    // A promotion uses three quarters of the reserve and no more, and no budget at all stops containment.
    const second = await log.make("stage", await log.stageBody(), { by: "builder" });
    await client.setLimits({ operatingStorageBudgetBytes: 8_000_000_000, recoveryReserveBytes: 400_000 });
    await client.uploadAll(log);
    expect((await client.submit(second)).code).toBe("ok");
    log.add(second);
    const landing = await log.make("promote", await log.promoteBody(second.digest));
    const quarter = Math.floor((await client.inside((host) => host.sql.databaseSize)) / 4);
    await client.setLimits({ operatingStorageBudgetBytes: 5 * quarter, recoveryReserveBytes: 4 * quarter });
    expect((await client.submit(landing)).code).toBe("CapacityExceeded");
    const policy = await log.make("policy", await log.policyBody({ reason: "Containment" }));
    expect((await client.submit(policy)).code).toBe("ok");
    log.add(policy);
    expect((await client.submit(await log.make("revocation", { keyIds: ["auditor"], reason: "lost" }))).code).toBe("ok");
  });

  it("finishes a rebuild while artifacts keep arriving, and loses none", async () => {
    const log = await newLog();
    for (let i = 0; i < 40; i++) await log.record({ payload: { i } }, { by: "auditor" });
    const client = new Client("busy");
    await client.uploadAll(log);
    for (const entry of log.entries.slice(0, 20)) await client.submit(entry);
    const rebuilding = admin(client).post("/verify-and-rebuild");
    for (const entry of log.entries.slice(20)) expect((await client.submit(entry)).code).toBe("ok");
    expect((await rebuilding).value.repaired).toEqual([]);
    expect((await client.get("/fingerprint")).value.fingerprint.stateFingerprint).toBe(await fingerprintOf(log));
  });

  it("frees a stalled reader of a bundle", async () => {
    const log = await newLog();
    for (let i = 0; i < 12; i++) await log.stage({ files: { [`${i}.bin`]: String(i).padEnd(200_000, "-") }, ttlMs: 1_000 });
    const client = new Client("stalled");
    await client.follow(log);
    const reading = await client.fetch("/bundle");
    const reader = reading.body!.getReader();
    await reader.read();
    expect(await client.inside((host) => host.pinnedStages.size)).toBe(12);
    await reader.cancel();
    await scheduler.wait(20);
    expect(await client.inside((host) => host.pinnedStages.size)).toBe(0);
  });

  it("never lets the Worker's rate limiter refuse a submission, and never asks it for strangers", async () => {
    const log = await newLog();
    const client = new Client("limited");
    await client.follow(log);
    let asked = 0;
    const limited = { ...env, BEDSTONE_RATE_LIMITER: { limit: async () => (asked++, { success: false }) } as RateLimit };
    const send = async (path: string, init: RequestInit, claims = {}) => {
      const authorization = `Bearer ${await token({ repoKey: "limited", ...claims })}`;
      return answerOf(await worker.fetch(new Request(`${ORIGIN}/repos/limited${path}`, { ...init, headers: { authorization } }), limited, createExecutionContext()));
    };
    expect((await send("/state", {})).code).toBe("RateLimited");
    expect((await send("/state", {}, { repoKey: "other" })).code).toBe("Unauthorized");
    expect(asked).toBe(1);
    const revocation = await log.make("revocation", { keyIds: ["builder"], reason: "x" });
    expect((await send("/artifacts", { method: "POST", body: kit.jcs(revocation.artifact) })).code).toBe("ok");
  });

  it("answers malformed paths with 400 or 404", async () => {
    const client = new Client("paths");
    await client.follow(await newLog());
    expect((await client.get("/files/%E0%A4%A?ref=main")).code).toBe("InvalidManifest");
    for (const path of ["/repos/%E0%A4%A/state", "/repos/UPPER/state", "/nothing", "/repos/paths"]) {
      const response = await SELF.fetch(ORIGIN + path, { headers: { authorization: `Bearer ${await token({ repoKey: "paths" })}` } });
      expect([400, 404]).toContain(response.status);
      await response.body?.cancel();
    }
    expect((await client.get("/artifacts/abc")).code).toBe("InvalidManifest");
  });

  it("converts ECDSA signatures between DER and raw in this runtime", async () => {
    for (const type of ["ecdsa-p256", "ecdsa-p384"] as const) {
      const key = await kit.key("der", type);
      const raw = kit.must(core.base64UrlToBytes(await key.signBytes(core.utf8Encode("message"))));
      const der = kit.must(core.ecdsaP1363ToDer(raw));
      expect(kit.must(core.ecdsaDerToP1363(der, type))).toEqual(raw);
      expect(core.ecdsaDerToP1363(der.slice(1), type).ok).toBe(false);
    }
  });
});
