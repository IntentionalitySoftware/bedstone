import { describe, expect, it } from "vitest";
import type { BedstoneEvent } from "../src/index.js";
import {
  ControlledBlobStore,
  core,
  count,
  createGate,
  createRepo,
  execSql,
  json,
  kit,
  must,
  MINUTE_MS,
  now,
  push,
  randomBytes,
  refusal,
  request,
  startHarness,
  sync,
  waitFor,
} from "./fixtures.js";

type Loose = any;

describe("collection of an integrated stage", () => {
  it("waits for the stages that integrate it, directly or not", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, { approvalGates: [{ scope: "security", k: 1 }] });
    const { log, actions, admin } = repo;
    const source = await log.stage({ files: { "a.txt": "a\n" }, ttlMs: MINUTE_MS });
    const middle = await log.stage({ files: { "b.txt": "b\n" }, sources: [source], ttlMs: MINUTE_MS });
    const outer = await log.stage({ files: { "c.txt": "c\n" }, sources: [middle], ttlMs: 604_800_000 });
    const approval = await log.approve(outer, { scope: "security" });
    const alone = await log.stage({ files: { "d.txt": "d\n" }, ttlMs: MINUTE_MS });
    await sync(repo);
    harness.clock.advance(2 * MINUTE_MS);
    expect(must(await admin.gcStages()).collectedStages).toBe(1);
    expect(refusal(await actions.getArtifact({ digest: alone })).code).toBe("StageCollected");
    const { stages } = must(await actions.getStages({}));
    expect(stages.map(({ digest, status }) => [digest, status])).toEqual([[source, "expired"], [middle, "expired"], [outer, "ready_to_promote"]]);
    const promote = await log.make("promote", await log.promoteBody(outer, { approvals: [approval] }), now(repo));
    must(await push(repo, promote));
    expect(must(await actions.getRefs()).refs).toEqual([{ ref: "main", mode: "tree", head: promote.digest }]);
  });
});

describe("a read", () => {
  const limited = (budget: Record<string, number>) => ({ setLimits: (c: Loose, given = budget) => void Object.assign(c.vars.host.limits.budgets, given) });

  it("counts its content and its answer against maxInFlightBytes", async (t) => {
    const repo = await createRepo(
      await startHarness(t, {}, { fill: (c, free: number) => {
        const { inFlight } = c.vars.host;
        inFlight.held = inFlight.size - free;
      }, held: (c) => c.vars.host.inFlight.held - c.vars.host.inFlight.size }),
    );
    const { log, actions } = repo;
    await log.commit({ files: { "a.txt": "a".repeat(200_000), "b.txt": "b".repeat(200_000) } });
    await log.stage({ files: { "a.txt": "stage\n" } });
    await sync(repo);
    const [from, to] = [log.entries[0].digest, log.heads.main];
    const heavy = [`/diff?from=${from}&to=${to}&content=true&maxTextPatchBytes=1000000`, `/explain?digest=${to}&maxTextPatchBytes=1000000`];
    for (const path of heavy) expect([path, (await json(repo, path)).status]).toEqual([path, 200]);
    const bounds = { maxTextPatchBytes: 1_000_000 };
    await (actions as Loose).fill(300_000);
    for (const path of heavy) expect([path, (await json(repo, path)).body.error?.code]).toEqual([path, "RateLimited"]);
    expect(refusal(await actions.changes({ from, to, bounds })).code).toBe("RateLimited");
    expect(refusal(await actions.explainArtifact({ subject: { digest: to }, bounds })).code).toBe("RateLimited");
    await (actions as Loose).fill(1);
    for (const path of [...heavy, `/diff?from=${from}&to=${to}`, "/explain?ref=main", "/stages", "/stages?includeManifest=true", "/files?ref=main&inline=1000000",
      "/timeline", "/state", "/refs", "/blame?ref=main&path=a.txt", "/search?q=stage", `/artifacts/${to}`]) {
      const { status, body } = await json(repo, path);
      expect([path, status, body.error?.code]).toEqual([path, 429, "RateLimited"]);
    }
    // Nothing that was refused stays on the books.
    expect(await (actions as Loose).held()).toBe(-1);
  });

  it("is refused a change bound above what the host allows, and told the ceiling", async (t) => {
    const repo = await createRepo(await startHarness(t, {}, limited({})));
    const { log, actions } = repo;
    await log.commit({ files: { "x.json": JSON.stringify("\n".repeat(4_000_000)) } });
    await sync(repo);
    const diff = `/diff?from=${log.entries[0].digest}&to=${log.heads.main}&content=true`;
    const { budgets } = (await json(repo, "/resources")).body.value;
    expect(budgets).toMatchObject({ maxDiffChanges: 10_000, maxDiffJsonBytes: 1_048_576, maxDiffPatchBytes: 1_048_576 });
    for (const [bound, key] of [["maxChanges", "maxDiffChanges"], ["maxJsonBytes", "maxDiffJsonBytes"], ["maxTextPatchBytes", "maxDiffPatchBytes"]] as const) {
      for (const path of [diff, "/explain?ref=main"]) {
        const over = await json(repo, `${path}&${bound}=${budgets[key] + 1}`);
        expect([bound, over.status, over.body.error.code]).toEqual([bound, 413, "PayloadTooLarge"]);
        expect((await json(repo, `${path}&${bound}=${budgets[key]}`)).status).toBe(200);
      }
      const bounds = { [bound]: budgets[key] + 1 };
      expect(refusal(await actions.changes({ from: log.entries[0].digest, to: log.heads.main, bounds })).code).toBe("PayloadTooLarge");
      expect(refusal(await actions.explainArtifact({ subject: { ref: "main" }, bounds })).code).toBe("PayloadTooLarge");
    }
    expect((await json(repo, `${diff}&maxJsonBytes=9007199254740991`)).status).toBe(413);
    const fileIn = async (path: string) => (await json(repo, path)).body.value.changes.find((change: Loose) => change.path === "x.json");
    await (actions as Loose).setLimits({ maxDiffJsonBytes: 16_777_216 });
    expect((await fileIn(`${diff}&maxJsonBytes=16777216`)).after).toHaveLength(4_000_000);
    // A ceiling below the default of a bound lowers the default.
    await (actions as Loose).setLimits({ maxDiffJsonBytes: 10 });
    expect((await fileIn(diff)).omittedReason).toBe("oversized");
  });

  it("of stages looks at a bounded number, and says where to go on", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { maxOpenStagesPerRepo: 2_000, maxOpenStagesPerSigner: 2_000 } });
    const repo = await createRepo(harness);
    const { log, actions } = repo;
    const files = log.treeAt(log.heads.main);
    for (let i = 0; i < 1_002; i++) await log.stage({ tree: files, summary: `s${i}`, ...(i === 1_001 ? { ttlMs: MINUTE_MS } : {}) });
    harness.clock.at = log.now;
    for (const bytes of log.blobs.values()) must(await actions.putBlob(bytes));
    for (const { artifact } of log.entries.slice(1)) must(await actions.submitArtifact(artifact));
    const path = `/stages?status=expired&asOfMs=${repo.clock.now() + 2 * MINUTE_MS}`;
    const first = (await json(repo, path)).body.value;
    expect([first.stages, first.nextAfterSeq]).toEqual([[], 1_001]);
    const second = (await json(repo, `${path}&afterSeq=1001`)).body.value;
    expect([second.stages.length, second.nextAfterSeq]).toEqual([1, undefined]);
    const page = (await json(repo, "/stages?limit=2")).body.value;
    expect([page.stages.length, page.nextAfterSeq]).toEqual([2, 3]);
  }, 180_000);

  it("gets a typed error when the host fails in a way nobody expected", async (t) => {
    const repo = await createRepo(await startHarness(t, {}, { breakSearch: (c) => void (c.vars.host.treeOf = () => { throw new Error("secret detail"); }) }));
    await (repo.actions as Loose).breakSearch();
    const { status, body } = await json(repo, "/search?q=x");
    expect([status, body]).toEqual([500, { ok: false, error: { code: "CorruptProjection", message: "The host could not finish the request" } }]);
  });
});

describe("an event", () => {
  it("reaches the emitter although the broadcast fails, and is broadcast again later", async (t) => {
    let broken = true;
    let broadcasts = 0;
    const emitted: BedstoneEvent[] = [];
    const harness = await startHarness(
      t,
      { broadcastEvents: true, outboxEmitter: { emit: (event) => void emitted.push(event) } },
      {
        breakBroadcast: (c) => {
          c.vars.host.outbox.broadcast = async () => {
            broadcasts++;
            if (broken) throw new Error("no connection");
          };
        },
      },
    );
    const repo = await createRepo(harness);
    await waitFor("the inception", async () => (await count(repo, "outbox WHERE delivered_at IS NULL")) === 0);
    await (repo.actions as Loose).breakBroadcast();
    for (let i = 0; i < 6; i++) await repo.log.stage();
    await sync(repo);
    // More events than one run tries to broadcast, and the emitter still gets every one of them, once.
    await waitFor("the emitter", () => emitted.length === 7);
    expect(await count(repo, "outbox WHERE delivered_at IS NULL")).toBe(6);
    broken = false;
    await waitFor("the retry", async () => (await count(repo, "outbox WHERE delivered_at IS NULL")) === 0);
    expect(broadcasts).toBeGreaterThan(6);
    expect(emitted.map(({ seq }) => seq).sort((a, b) => a - b)).toEqual([1, 2, 3, 4, 5, 6, 7]);
  });
});

describe("an erasure", () => {
  it("deletes the blobs that an open bundle held as soon as the bundle ends", async (t) => {
    const blobStore = new ControlledBlobStore();
    const repo = await createRepo(await startHarness(t, { blobStore }));
    await repo.log.commit({ files: { "a.bin": randomBytes(300_000), "b.bin": randomBytes(300_000) } });
    await sync(repo);
    const gate = createGate();
    blobStore.handlers.get = gate.pass;
    const response = request(repo, "/bundle").then((answer) => answer.text());
    await gate.waitUntilEntered();
    must(await repo.admin.erase({ repoId: repo.repoId }));
    expect(blobStore.inner.keys()).toHaveLength(2);
    gate.open();
    const sent = await response.catch(() => "");
    expect((await core.decodeBundle(sent)).ok).toBe(false);
    await waitFor("the blobs to go", () => blobStore.inner.keys().length === 0);
    expect(await count(repo, "blobs")).toBe(0);
    expect(kit.jcs(await execSql(repo, "SELECT * FROM verified_log"))).toBe("[]");
  });
});
