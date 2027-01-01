import { env, runDurableObjectAlarm } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { capacityBand, DEFAULT_LIMITS, storageCeiling } from "../src/resources.js";
import { checkpointKey, Client, core, fingerprintOf, kit, newLog, type Loose } from "./host.js";

const HYBRID = "webauthn-es256+ml-dsa-65";

describe("many writers", () => {
  it("serializes 100 concurrent writers", async () => {
    const log = await newLog();
    const client = new Client("hundred");
    await client.follow(log);
    const writers = Array.from({ length: 100 }, (_, i) => i);
    const stages = await Promise.all(writers.map(async (i) => log.make("stage", await log.stageBody({ files: { [`${i}.txt`]: `${i}\n` } }), { by: "builder" })));
    const commits = await Promise.all(writers.map(async (i) => log.make("commit", await log.commitBody({ files: { "a.txt": `${i}\n` } }))));
    await client.uploadAll(log);
    const answers = await Promise.all([...stages, ...commits].map((entry) => client.submit(entry)));
    expect(answers.slice(0, 100).every(({ code }) => code === "ok")).toBe(true);
    const codes = answers.slice(100).map(({ code }) => code);
    expect([codes.filter((code) => code === "ok").length, codes.filter((code) => code === "HeadMismatch").length]).toEqual([1, 99]);
    const seqs = answers.flatMap(({ value }) => (value ? [value.seq] : [])).sort((a, b) => a - b);
    expect(seqs).toEqual(Array.from({ length: 101 }, (_, i) => i + 2));
    const { result } = kit.must(await core.verifyBundle(await (await client.fetch("/bundle")).text(), { verifyBlobs: true }));
    expect(result.fingerprint).toEqual((await client.get("/fingerprint")).value.fingerprint);
    expect((await client.as({ scopes: ["admin"] }).post("/verify-and-rebuild")).value.repaired).toEqual([]);
  });

  it("writes exactly one outbox event for each accepted artifact", async () => {
    const log = await newLog();
    const client = new Client("outbox");
    const events: Loose[] = [];
    let failures = 2;
    await client.inside((host) => {
      host.outbox.sink = async (event: object) => {
        if (failures-- > 0) throw new Error("The queue is away");
        events.push(event);
      };
    });
    await log.stage();
    await log.commit();
    await client.follow(log);
    await client.submit(log.entries[1]);
    await client.inside((_host, { storage }) => void storage.sql.exec("UPDATE outbox SET next_attempt_at = 0 WHERE settled_at IS NULL"));
    await runDurableObjectAlarm(client.stub);
    const { logId } = (await client.get("/fingerprint")).value;
    const state = await kit.stateOf(log);
    expect(events.sort((a, b) => a.seq - b.seq)).toEqual(
      log.entries.map(({ seq, digest, artifact }: Loose) => ({
        repoKey: "outbox",
        logId,
        seq,
        kind: artifact.kind,
        digest,
        changedRefs: artifact.kind === "stage" ? [] : ["main"],
        stateFingerprint: kit.must(core.stateFingerprintAt(state, seq)).stateFingerprint,
      })),
    );
    expect((await client.get("/resources")).value.usage.pendingOutboxEvents).toBe(0);
  });

  it("prunes delivered events only, and waits for nobody when there is nobody to notify", async () => {
    const log = await newLog();
    await log.commit();
    await log.commit();
    const client = new Client("retention");
    const left = (): Promise<Loose[]> =>
      client.inside((_host, { storage }) => storage.sql.exec("SELECT seq, settled_at IS NULL AS waits FROM outbox ORDER BY seq").toArray());
    await client.inside((host) => {
      host.outbox.sink = async (event: Loose) => {
        if (event.seq === 2) throw new Error("The queue is away");
      };
    });
    await client.follow(log);
    await client.inside((_host, { storage }) => void storage.sql.exec("UPDATE outbox SET next_attempt_at = 0 WHERE settled_at IS NULL"));
    await runDurableObjectAlarm(client.stub);
    expect(await left()).toEqual([{ seq: 1, waits: 0 }, { seq: 2, waits: 1 }, { seq: 3, waits: 0 }]);
    await client.setLimits({ deliveredOutboxRetentionMs: 0 });
    expect((await client.as({ scopes: ["admin"] }).post("/gc-stages")).code).toBe("ok");
    expect(await left()).toEqual([{ seq: 2, waits: 1 }]);

    const quiet = new Client("quiet");
    await quiet.inside((host) => void (host.outbox.sink = undefined));
    await quiet.follow(await newLog());
    expect((await quiet.get("/resources")).value.usage.pendingOutboxEvents).toBe(0);
  });

  it("keeps writing when reads have used up their rate", async () => {
    const log = await newLog();
    const client = new Client("read-rate");
    await client.follow(log);
    await log.record();
    await client.setLimits({ repoMaxRequestsPerWindow: 20 });
    const codes = [];
    for (let i = 0; i < 22; i++) codes.push((await client.get("/refs")).code);
    expect(codes.slice(18)).toEqual(["ok", "ok", "RateLimited", "RateLimited"]);
    expect((await client.submit(log.entries[1])).code).toBe("ok");
  });

  it("counts requests and refusals without content", async () => {
    const log = await newLog();
    const client = new Client("telemetry");
    await client.follow(log);
    await client.submit(log.entries[0]);
    const { value } = await client.get("/telemetry");
    expect(value).toMatchObject({ windowSeconds: 900, windows: [{ writes: 1, reads: 1, refusals: { DuplicateArtifact: 1 }, partial: false }] });
  });
});

describe("budgets", () => {
  it("takes a revocation signed by 64 hybrid keys when every rate, quota, slot, and byte is used up", async () => {
    const quorum = Array.from({ length: 64 }, (_, i) => `k${i}`);
    const keys = Object.fromEntries(quorum.map((id) => [id, { profile: HYBRID, roles: ["steward"] }]));
    const log = await newLog({ keys, policyQuorum: { k: 64, roles: ["steward"] } }, { by: quorum });
    const client = new Client("containment");
    await client.follow(log);
    const revocation = await log.make("revocation", { keyIds: ["builder"], reason: "leaked" }, { by: quorum });
    const size = kit.jcs(revocation.artifact).length;
    expect(size).toBeGreaterThan(300_000);
    expect(size).toBeLessThan(DEFAULT_LIMITS.maxManifestBytesByKind.revocation);

    await client.setLimits({
      repoMaxWritesPerWindow: 0, repoMaxRequestsPerWindow: 0, repoMaxIngressBytesPerWindow: 0, signerMaxWritesPerWindow: 0,
      maxPendingOutboxEvents: 0, operatingStorageBudgetBytes: 1, recoveryReserveBytes: 1,
    });
    const release = await client.inside(async (host) => {
      host.bytes.used = host.limits.maxInFlightBytes;
      const slots = [];
      for (let i = 0; i < 32; i++) slots.push((await host.slots.acquire("busy")).value);
      return () => slots.forEach((free) => free());
    });
    const other = await log.make("commit", await log.commitBody());
    expect(["RateLimited", "CapacityExceeded"]).toContain((await client.submit(other)).code);
    const forged = { artifact: { ...revocation.artifact, reason: "forged" } };
    for (let i = 0; i < 5; i++) expect((await client.submit(forged)).code).toBe("SignatureInvalid");
    expect((await client.submit(revocation)).code).toBe("ok");
    release();
  });

  it("signs a checkpoint of 1,024 refs with 64 hybrid keys inside its budget", async () => {
    const held = await Promise.all(
      Array.from({ length: 64 }, async (_, i) => {
        const [primary, companion] = [await checkpointKey(`w${i}`, "ed25519"), await checkpointKey(`w${i}`, "ml-dsa-65")];
        const material = { ...primary.handle.material, companion: companion.handle.material };
        return { material, config: { ...primary.config, companionPrivateKey: companion.config.privateKey } };
      }),
    );
    const keys = Object.fromEntries(held.map(({ material }, i) => [`w${i}`, { key: { material }, roles: [] }]));
    const log = await newLog({ keys, checkpointPolicy: { keyIds: held.map((_, i) => `w${i}`), k: 64 } });
    const client = new Client("wide");
    await client.follow(log);
    for (let i = 1; i < 1_024; i++) await log.commit({ ref: `ref-${i}`, files: { "a.txt": "a\n" } }, { at: log.now });
    await client.uploadAll(log);
    for (const entry of log.entries.slice(1)) expect((await client.submit(entry)).code).toBe("ok");
    await client.inside((host) => void (host.checkpointer.config = JSON.stringify(held.map(({ config }) => config))));
    await client.inside((host) => host.signCheckpoint());
    const { checkpoint, atSeq } = (await client.get("/checkpoint")).value;
    expect([atSeq, Object.keys(checkpoint.refs).length, checkpoint.signers.length]).toEqual([1_024, 1_024, 64]);
    expect(kit.jcs(checkpoint).length).toBeLessThan(DEFAULT_LIMITS.maxManifestBytesByKind.checkpoint);
  }, 60_000);

  it("charges forged and repeated artifacts to the token that sends them", async () => {
    const log = await newLog();
    const client = new Client("forged");
    await client.follow(log);
    const good = await log.make("record", log.recordBody(), { by: "auditor" });
    const forged = { artifact: { ...good.artifact, topic: "forged" } };
    await client.setLimits({ repoMaxWritesPerWindow: 5 });
    const attacker = client.as({ subject: "attacker" });
    const codes = await Promise.all(Array.from({ length: 12 }, (_, i) => attacker.submit(i % 2 ? forged : log.entries[0]).then(({ code }) => code)));
    expect(codes.filter((code) => code === "RateLimited")).toHaveLength(7);
    const limited = await attacker.submit(forged);
    expect([limited.status, Number(limited.headers.get("retry-after"))]).toEqual([429, Math.ceil(limited.error.retryAfterMs / 1_000)]);
    expect((await client.submit(good)).code).toBe("ok");
  });

  it("limits signers, issuers, sizes, and trees, and writes nothing when it refuses", async () => {
    const log = await newLog();
    const delegation = await log.delegate();
    const client = new Client("limits");
    await client.follow(log);
    const by = { keyId: "agent", delegation, key: await kit.key("agent") };
    const record = (signer: unknown, text: string): Promise<Loose> => log.make("record", log.recordBody({ payload: { text } }), { by: signer });
    const before = (await client.get("/fingerprint")).value;
    const refused = async (limits: object, entry: Loose, status: number): Promise<void> => {
      const held = await client.inside((host) => ({ ...host.limits }));
      await client.setLimits(limits);
      expect([limits, (await client.submit(entry)).status]).toEqual([limits, status]);
      await client.setLimits(held);
    };
    await refused({ signerMaxWritesPerWindow: 0 }, await record("auditor", "1"), 429);
    await refused({ issuerMaxWritesPerWindow: 0 }, await record(by, "2"), 429);
    await refused({ maxManifestBytesByKind: { ...DEFAULT_LIMITS.maxManifestBytesByKind, record: 100 } }, await record("auditor", "3"), 413);
    await refused({ maxJsonRequestBytes: 100 }, await record("auditor", "4"), 413);
    await refused({ maxPendingOutboxEvents: 0 }, await record("auditor", "5"), 507);
    const commit = await log.make("commit", await log.commitBody({ files: { a: "1", b: "2" } }));
    await client.uploadAll(log);
    await refused({ maxTreeFiles: 1 }, commit, 413);
    await refused({ maxPathMetadataBytes: 103 }, commit, 413);
    const stage = await log.make("stage", await log.stageBody({ files: { a: "1" } }), { by });
    await refused({ maxOpenStagesPerSigner: 0 }, stage, 507);
    await refused({ maxOpenStagesPerIssuer: 0 }, stage, 507);
    expect((await client.get("/fingerprint")).value).toEqual(before);
    expect((await client.submit(stage)).code).toBe("ok");
    const note = await log.make("record", log.recordBody({ targets: [stage.digest], ephemeral: true }), { by: "auditor" });
    await refused({ maxEphemeralRecordsPerStage: 0 }, note, 507);
    expect((await client.submit(note)).code).toBe("ok");
  });

  it("moves between capacity bands with hysteresis", () => {
    const at = (previous: Parameters<typeof capacityBand>[0], share: number, reserve = 0): string =>
      capacityBand(previous, share * 1_000, { operatingStorageBudgetBytes: 1_000, recoveryReserveBytes: reserve });
    expect([at("normal", 0.69), at("normal", 0.7), at("elevated", 0.66), at("elevated", 0.64)]).toEqual(["normal", "elevated", "elevated", "normal"]);
    expect([at("elevated", 0.86), at("constrained", 0.81), at("constrained", 0.96), at("critical", 0.91), at("critical", 0.89)]).toEqual([
      "constrained", "constrained", "critical", "critical", "constrained",
    ]);
    // Where only the reserve is left, ordinary writes are refused, and the band says so whatever the share.
    expect([at("normal", 0.49, 500), at("normal", 0.5, 500), at("critical", 0.5, 500), at("critical", 0.49, 500)]).toEqual([
      "normal", "critical", "critical", "normal",
    ]);
    expect([at("normal", 0.87, 128), at("normal", 0.88, 128), at("critical", 0.87, 128)]).toEqual(["constrained", "critical", "constrained"]);
  });

  it("keeps the reserve for promotions and containment, and holds containment to no budget", () => {
    const limits = { ...DEFAULT_LIMITS, operatingStorageBudgetBytes: 1_000, recoveryReserveBytes: 101 };
    const ceilings = ["stage", "commit", "approval", "record", "delegation", "blob", "promote", "policy", "revocation"].map((kind) => [kind, storageCeiling(kind, limits)]);
    expect(ceilings).toEqual([
      ["stage", 899], ["commit", 899], ["approval", 899], ["record", 899], ["delegation", 899], ["blob", 899],
      ["promote", 974], ["policy", Number.POSITIVE_INFINITY], ["revocation", Number.POSITIVE_INFINITY],
    ]);
  });
});

describe("blobs", () => {
  /** Counts the calls to object storage, and how many run at once. */
  async function watchBucket(client: Client): Promise<() => Promise<Loose>> {
    await client.inside((host) => {
      const counts: Loose = { get: 0, head: 0, put: 0, delete: 0, active: 0, most: 0 };
      const { bucket } = host.blobs;
      host.counts = counts;
      host.blobs.bucket = new Proxy(bucket, {
        get: (target, name) => {
          const member = Reflect.get(target, name);
          if (typeof member !== "function") return member;
          return async (...given: unknown[]) => {
            counts[name]++;
            counts.most = Math.max(counts.most, ++counts.active);
            try {
              await scheduler.wait(5);
              return await member.apply(target, given);
            } finally {
              counts.active--;
            }
          };
        },
      });
    });
    return () => client.inside((host) => ({ ...host.counts }));
  }

  it("keeps blobs up to the limit in SQLite and larger ones in object storage", async () => {
    const log = await newLog();
    const client = new Client("tiers");
    await client.follow(log);
    await client.put("i".repeat(262_144));
    expect((await env.BEDSTONE_BLOBS.list()).objects).toHaveLength(0);
    const { value } = await client.put("o".repeat(262_145));
    expect(value).toEqual({ sha256: await core.sha256Hex(core.utf8Encode("o".repeat(262_145))), size: 262_145 });
    expect((await env.BEDSTONE_BLOBS.list()).objects).toHaveLength(1);
    expect((await client.put("x", `/blobs/${value.sha256}`)).code).toBe("DigestMismatch");
  });

  it("reads every blob where it is after the limit changed", async () => {
    const log = await newLog();
    const client = new Client("moved-limit");
    const files = { "a.txt": "a".repeat(10_000), "b.txt": "b".repeat(100_000) };
    await log.commit({ files });
    await client.follow(log);
    await client.setLimits({ inlineBlobMaxBytes: 4_096 });
    await log.commit({ files: { ...files, "c.txt": "c".repeat(10_000) } });
    await client.follow(log, 2);
    await client.setLimits({ inlineBlobMaxBytes: 1_048_576 });
    await log.commit({ files: { "c.txt": "c".repeat(10_000), "d.txt": "d".repeat(300_000) } });
    await client.follow(log, 3);
    expect((await env.BEDSTONE_BLOBS.list()).objects).toHaveLength(1);
    for (const name of ["c", "d"]) expect(await (await client.fetch(`/files/${name}.txt?ref=main`)).text()).toMatch(new RegExp(`^${name}+$`));
    kit.must(await core.verifyBundle(await (await client.fetch("/bundle")).text(), { verifyBlobs: true }));
    expect((await client.as({ scopes: ["admin"] }).post("/verify-and-rebuild")).value).toMatchObject({ repaired: [], artifactCount: 4 });
  });

  it("checks many large blobs with one bounded head each and reads none of them", async () => {
    const log = await newLog();
    const client = new Client("heads");
    await client.follow(log);
    await log.commit({ files: Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`${i}.bin`, String(i).padEnd(300_000, "-")])) });
    await client.uploadAll(log);
    const counts = await watchBucket(client);
    await client.follow({ blobs: new Map(), entries: log.entries }, 1);
    expect(await counts()).toMatchObject({ head: 20, get: 0, put: 0, most: 6 });
  });

  it("refuses an artifact whose object was lost or altered, and takes it once the blob is back", async () => {
    const log = await newLog();
    const client = new Client("lost");
    await client.follow(log);
    await log.commit({ files: { "a.bin": "a".repeat(300_000) } });
    await client.uploadAll(log);
    const [object] = (await env.BEDSTONE_BLOBS.list()).objects;
    await env.BEDSTONE_BLOBS.put(object!.key, "b".repeat(300_000));
    expect((await client.submit(log.entries[1])).code).toBe("DigestMismatch");
    await env.BEDSTONE_BLOBS.delete(object!.key);
    expect((await client.submit(log.entries[1])).code).toBe("BlobUnavailable");
    await client.follow(log, 1);
  });

  it("lets a revocation pass while object storage is slow, and verifies the waiting write again", async () => {
    const log = await newLog();
    const client = new Client("slow");
    await client.follow(log);
    const commit = await log.make("commit", await log.commitBody({ files: { "a.bin": "a".repeat(300_000) } }), { by: "deputy" });
    await client.uploadAll(log);
    const gate = await client.inside((host) => {
      let open!: () => void;
      const opened = new Promise<void>((resolve) => (open = resolve));
      const { bucket } = host.blobs;
      host.asked = false;
      host.blobs.bucket = new Proxy(bucket, {
        get: (target, name) =>
          name === "head"
            ? async (key: string) => ((host.asked = true), await opened, target.head(key))
            : (Reflect.get(target, name) as Loose).bind(target),
      });
      return open;
    });
    const waiting = client.submit(commit);
    while (!(await client.inside((host) => host.asked))) await scheduler.wait(5);
    const revocation = await log.make("revocation", { keyIds: ["deputy"], reason: "leaked" });
    expect((await client.submit(revocation)).code).toBe("ok");
    await client.inside(() => gate());
    expect((await waiting).code).toBe("KeyRevoked");
  });

  it("never lets concurrent uploads pass the orphan budget or the upload window", async () => {
    const client = new Client("uploads");
    await client.follow(await newLog());
    await client.setLimits({ maxOrphanBytes: 1_000_000 });
    const upload = (i: number): Promise<string> => client.put(String(i).padEnd(300_000, "-")).then(({ code }) => code);
    const codes = await Promise.all([0, 1, 2, 3, 4, 5].map(upload));
    expect(codes.filter((code) => code === "ok")).toHaveLength(3);
    await client.setLimits({ maxOrphanBytes: 1e9, maxExternalUploadBytesPerWindow: 1_200_000 });
    expect([await upload(7), await upload(8)]).toEqual(["ok", "RateLimited"]);
  });
});

it("reads as many rows to accept an artifact into a long log as into a short one", async () => {
  const key = await checkpointKey("host", "ed25519");
  const log = await newLog({ keys: { host: { key: key.handle, roles: [] } }, checkpointPolicy: { keyIds: ["host"] } });
  const client = new Client("rows");
  await client.inside((host) => Object.assign(host.checkpointer, { config: JSON.stringify([key.config]), intervalMs: 0 }));
  await client.follow(log);
  let imports = 0;
  await client.inside((host) => {
    const { sql } = host;
    host.cursors = [];
    const watched = { exec: (...given: [string]) => (host.cursors.push(sql.exec(...given)), host.cursors.at(-1)), get databaseSize() { return sql.databaseSize; } };
    for (const holder of [host, host.store, host.blobs, host.outbox, host.telemetry]) holder.sql = watched;
    const { importKey } = crypto.subtle;
    crypto.subtle.importKey = ((...given: Parameters<typeof importKey>) => {
      if (given[0] === "pkcs8") imports++;
      return importKey.apply(crypto.subtle, given);
    }) as typeof importKey;
  });
  const measure = async (): Promise<number[]> => {
    const counts = [];
    const from = log.entries.length;
    await log.commit({ files: { "a.txt": "a\n" } });
    await log.record({ topic: "t" }, { by: "auditor" });
    await client.uploadAll(log);
    for (const entry of log.entries.slice(from)) {
      await client.inside((host) => void (host.cursors = []));
      expect((await client.submit(entry)).code).toBe("ok");
      counts.push(await client.inside((host) => host.cursors.reduce((total: number, { rowsRead }: Loose) => total + rowsRead, 0)));
    }
    return counts;
  };
  await measure();
  const short = await measure();
  for (let i = 0; i < 300; i++) await log.record({ topic: "fill" }, { by: "auditor" });
  for (const entry of log.entries.slice(-300)) expect((await client.submit(entry)).code).toBe("ok");
  const long = await measure();
  console.log(`Rows read for a commit and a record: ${short} in a short log, ${long} in a long one`);
  for (const [i, count] of long.entries()) expect(count).toBeLessThanOrEqual(short[i]! + 10);
  expect(imports).toBe(0);
});

it("keeps the same fingerprint as core after a long run of tree deltas", async () => {
  const log = await newLog();
  for (let i = 0; i < 70; i++) await log.commit({ delta: { set: { [`f${i % 7}.txt`]: `${i}\n` } } });
  const client = new Client("deltas");
  await client.follow(log);
  // A new instance holds no tree in memory.
  await client.inside((host) => void (host.cache.trees.items.clear(), host.cache.artifacts.items.clear()));
  const { files } = (await client.get("/files?ref=main")).value;
  expect(Object.fromEntries(files.map(({ path, ...file }: Loose) => [path, file]))).toEqual(log.treeAt(log.heads.main));
  expect((await client.get("/fingerprint")).value.fingerprint.stateFingerprint).toBe(await fingerprintOf(log));
  expect((await client.as({ scopes: ["admin"] }).post("/verify-and-rebuild")).value.repaired).toEqual([]);
});
