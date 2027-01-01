import { describe, expect, it } from "vitest";
import type { BedstoneEvent } from "../src/index.js";
import { serve } from "../src/http.js";
import { BedstoneDatabase, DatabaseBusyError } from "../src/sql.js";
import {
  ControlledBlobStore,
  codeOf,
  count,
  createGate,
  createRepo,
  json,
  kit,
  makeRevocation,
  must,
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

/**
 * Under a flood Rivet's own gateway sometimes answers 503 `guard.service_unavailable` ("Retry after 100 ms") for a
 * request that it never passed to the actor. These tests are about what the actor answers, so such a call is repeated.
 */
async function pastGateway<T>(call: () => Promise<T>, isGatewayRefusal: (result: T) => boolean = () => false): Promise<T> {
  for (let i = 0; i < 50; i++) {
    try {
      const result = await call();
      if (!isGatewayRefusal(result)) return result;
    } catch (error) {
      if ((error as { group?: unknown }).group !== "guard") throw error;
    }
    await sleep(100);
  }
  throw new Error("Rivet's gateway refused the same request 50 times");
}

/** Calls `attempt` while 1,500 requests without a token are in flight, four times over. */
async function duringTokenlessFlood(repo: Repo, attempt: () => Promise<unknown>) {
  const outcomes: unknown[] = [];
  let refusedByActor = 0;
  for (let round = 0; round < 4; round++) {
    const flood = Array.from({ length: 1_500 }, async (_, i) => {
      const path = ["/refs", "/state", "/health"][i % 3]!;
      const response = await request(repo, path, {}, null);
      await response.arrayBuffer();
      if (response.headers.get("x-rivet-error") === "guard.service_unavailable") return "gateway";
      expect(response.status).toBe(path === "/health" ? 200 : 401);
      return path;
    });
    await sleep(20);
    outcomes.push(await attempt());
    refusedByActor += (await Promise.all(flood)).filter((answer) => answer !== "gateway" && answer !== "/health").length;
  }
  // Otherwise the flood never reached the host and proves nothing. RivetKit's queue holds 128, and this is 500 each round.
  // The gateway of engine 3.1.3 sheds more of it than later ones.
  expect(refusedByActor).toBeGreaterThan(2_000);
  return { outcomes, refusedByActor };
}

describe("transaction queue", () => {
  it("RIVET-00a: takes a revocation while requests without a token flood the actor", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const revocation = await makeRevocation(repo);
    const { outcomes, refusedByActor } = await duringTokenlessFlood(repo, async () => codeOf(await pastGateway(() => push(repo, revocation))));
    expect(outcomes).toEqual(["ok", "DuplicateArtifact", "DuplicateArtifact", "DuplicateArtifact"]);
    const { windows } = must(await repo.as(await repo.mint({ scopes: ["telemetry"] })).getTelemetry());
    expect(windows).toHaveLength(1);
    expect(windows[0]).toMatchObject({ refusals: { Unauthorized: refusedByActor, DuplicateArtifact: 3 }, partial: false });
  });

  it("RIVET-00b: takes it over HTTP as well", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { artifact } = await makeRevocation(repo);
    const { outcomes } = await duringTokenlessFlood(repo, async () =>
      (await pastGateway(() => post(repo, artifact), ({ body }) => body.group === "guard")).status);
    expect(outcomes).toEqual([200, 409, 409, 409]);
    must(await repo.admin.verifyAndRebuild());
  });

  it("RIVET-00c: answers 300 concurrent reads of every kind, and refuses what it cannot take with a typed error", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { actions } = repo;
    for (const read of [() => actions.getState(), () => actions.getFingerprint(), () => actions.getFile({ subject: { ref: "main" }, path: "README.md" })]) {
      const results = await Promise.all(Array.from({ length: 300 }, () => pastGateway<{ readonly ok: boolean }>(read)));
      expect(results.filter((result) => !result.ok)).toEqual([]);
    }
    const heavy = await Promise.all(Array.from({ length: 300 }, () => pastGateway(() => actions.search({ q: "repo" }))));
    expect(heavy.filter((result) => codeOf(result) === "ok").length).toBeGreaterThanOrEqual(32);
    expect(heavy.filter((result) => !["ok", "RateLimited"].includes(codeOf(result)))).toEqual([]);
  });

  it("RIVET-00: runs a priority transaction next and refuses ordinary ones past 64 with a typed error", async () => {
    const tx = { execute: async () => [] };
    const database = new BedstoneDatabase({ ...tx, transaction: (run: (tx: unknown) => Promise<unknown>) => run(tx) } as never);
    const gate = createGate();
    const order: string[] = [];
    const running = database.transaction("first", gate.pass);
    const waiting = Array.from({ length: 64 }, (_, i) => database.transaction("ordinary", async () => void order.push(`${i}`)));
    await expect(database.transaction("one too many", async () => {})).rejects.toBeInstanceOf(DatabaseBusyError);
    const urgent = database.transaction("urgent", async () => void order.push("urgent"), "priority");
    gate.open();
    await Promise.all([running, urgent, ...waiting]);
    expect(order).toEqual(["urgent", ...Array.from({ length: 64 }, (_, i) => `${i}`)]);

    const full = Object.assign(new Error("full"), { group: "sqlite", code: "transaction_queue_full" });
    const refusing = new BedstoneDatabase({ ...tx, transaction: () => Promise.reject(full) } as never);
    await expect(refusing.transaction("refused", async () => {})).rejects.toBeInstanceOf(DatabaseBusyError);
    await expect(refusing.transaction("refused", async () => {})).rejects.toBeInstanceOf(DatabaseBusyError);
  });

  it("RIVET-00: answers a full queue with a retryable refusal, and a revocation still gets in", async (t) => {
    let isFlooded = true;
    const repo = await createRepo(
      await startHarness(t, {}, {
        fillQueue: (c) => {
          const { host } = c.vars;
          const keepWaiting = async () => {
            // Another transaction can take the place of one of these, which then tries again.
            while (isFlooded) await host.sql.transaction("held", () => sleep(5)).catch(() => sleep(1));
          };
          for (let i = 0; i < 65; i++) void keepWaiting();
          // Statements outside transactions wait as well, so this asks for a transaction directly.
          return host.guard(() => host.sql.transaction("asked", async () => ({ ok: true })));
        },
      }),
    );
    const stage = await repo.log.make("stage", await repo.log.stageBody(), { by: "builder" });
    const revocation = await makeRevocation(repo);
    for (const bytes of repo.log.blobs.values()) must(await repo.actions.putBlob(bytes));
    expect(refusal(await (repo.actions as any).fillQueue())).toMatchObject({ code: "RateLimited", retryAfterMs: 1_000 });
    must(await push(repo, revocation));
    isFlooded = false;
    must(await push(repo, stage));
  });
});

describe("outbox", () => {
  it("RIVET-01: queues nothing without anyone to notify, and keeps accepting writes", async (t) => {
    const repo = await createRepo(await startHarness(t, { resourceLimits: { maxPendingOutboxEvents: 1 } }));
    for (let i = 0; i < 8; i++) await repo.log.stage();
    await sync(repo);
    expect(await count(repo, "outbox")).toBe(0);
  });

  it("writes exactly one event for each accepted artifact, and delivers it again until the emitter takes it", async (t) => {
    let healthy = false;
    const delivered: BedstoneEvent[] = [];
    const outboxEmitter = {
      async emit(event: BedstoneEvent) {
        if (!healthy) throw new Error("sink is down");
        delivered.push(event);
      },
    };
    const repo = await createRepo(await startHarness(t, { outboxEmitter, resourceLimits: { maxPendingOutboxEvents: 4 } }));
    const { log } = repo;
    await log.commit();
    await log.stage();
    await log.setPolicy({ refModes: { events: "log" } });
    await sync(repo);
    const waiting = await log.make("stage", await log.stageBody(), { by: "builder" });
    expect(await post(repo, waiting.artifact)).toMatchObject({ status: 507, body: { error: { code: "CapacityExceeded" } } });
    const revocation = await makeRevocation(repo);
    must(await push(repo, revocation));
    log.add(revocation);

    healthy = true;
    await waitFor("the retry", () => delivered.length === 5);
    const { logId } = must(await repo.actions.getFingerprint());
    const expected = [];
    for (const { seq, digest, artifact } of log.entries) {
      const { stateFingerprint } = must(await repo.actions.getFingerprint({ atSeq: seq })).fingerprint;
      const changedRefs = { inception: ["main"], commit: ["main"], policy: ["events"] }[artifact.kind as string] ?? [];
      expected.push({ repoKey: repo.key, logId, seq, kind: artifact.kind, digest, changedRefs, stateFingerprint });
    }
    expect(delivered.sort((a, b) => a.seq - b.seq)).toEqual(expected);
    must(await push(repo, waiting));
    expect(codeOf(await push(repo, waiting))).toBe("DuplicateArtifact");
    await waitFor("the last event", () => delivered.length === 6);
    expect(await count(repo, "outbox WHERE delivered_at IS NULL")).toBe(0);
  });

  it("RIVET-14: answers and keeps working although the emitter never settles", async (t) => {
    const gate = createGate();
    t.onTestFinished(gate.open);
    const harness = await startHarness(t, { outboxEmitter: { emit: gate.pass }, resourceLimits: { maxConcurrentOperations: 1 } });
    const repo = await createRepo(harness);
    for (let i = 0; i < 3; i++) await repo.log.stage();
    await sync(repo);
    gate.open();
    await waitFor("delivery", async () => (await count(repo, "outbox WHERE delivered_at IS NULL")) === 0);
  });
});

describe("slots and bodies", () => {
  it("RIVET-03: rebuilds while readers hold every slot of their own", async (t) => {
    const blobStore = new ControlledBlobStore();
    const repo = await createRepo(await startHarness(t, { blobStore, resourceLimits: { maxConcurrentOperations: 1 } }));
    const { log } = repo;
    await log.commit({ files: { "large.txt": "x".repeat(300_000) } });
    const stage = await log.stage({ files: { "large.txt": "y".repeat(300_000) } });
    await sync(repo);
    const gate = createGate();
    let gets = 0;
    blobStore.handlers.get = async () => (gets++ === 0 ? gate.pass() : undefined);
    const exporting = repo.actions.exportBundle();
    await gate.waitUntilEntered();
    expect(refusal(await repo.actions.explainArtifact({ subject: { digest: stage } })).code).toBe("RateLimited");
    must(await repo.admin.verifyAndRebuild());
    await log.stage();
    await sync(repo);
    gate.open();
    must(await exporting);
  });

  it("RIV-02: takes a revocation while requests in progress hold every byte of the budget", async (t) => {
    const repo = await createRepo(
      await startHarness(t, {}, { fillBytes: (c) => void c.vars.host.inFlight.add(c.vars.host.limits.budgets.maxInFlightBytes) }),
    );
    const { artifact } = await makeRevocation(repo);
    await (repo.actions as any).fillBytes();
    expect((await json(repo, "/blobs", { method: "PUT", body: new Uint8Array(10) })).status).toBe(429);
    expect((await post(repo, artifact)).status).toBe(200);
  });

  it("RIV-02: takes a revocation by a full post-quantum quorum while stalled bodies fill the byte budget", async (t) => {
    const timers: NodeJS.Timeout[] = [];
    t.onTestFinished(() => timers.forEach((timer) => clearInterval(timer)));
    const harness = await startHarness(t, {}, {
      heldBytes: (c) => c.vars.host.inFlight.held,
      stall: (c, token: string, size: number) => {
        const body = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array(size));
            timers.push(setInterval(() => {
              try {
                controller.enqueue(new Uint8Array(1));
              } catch {
                // The host dropped this body.
              }
            }, 100));
          },
        });
        const headers = { authorization: `Bearer ${token}` };
        void serve(c.vars.host, new Request("http://actor/artifacts", { method: "POST", headers, body, duplex: "half" } as RequestInit), c.vars.repoKey);
      },
    });
    const quorum = Array.from({ length: 64 }, (_, i) => `steward-${i}`);
    const keys = Object.fromEntries(quorum.map((id) => [id, { profile: "ecdsa-p384+ml-dsa-65", roles: ["steward"] }]));
    const repo = await createRepo(harness, { keys, emergencyRevocation: { k: 64, roles: ["steward"] } });
    const revocation = await repo.log.make("revocation", { keyIds: ["auditor"], reason: "r".repeat(16_384) }, { by: quorum });
    expect(kit.jcs(revocation.artifact).length).toBeGreaterThan(300_000);

    const size = 16 * 1024 * 1024 - 4_096;
    for (let i = 0; i < 3; i++) await (repo.actions as any).stall(repo.token, size);
    await waitFor("three stalled bodies", async () => (await (repo.actions as any).heldBytes()) >= 3 * size);
    expect((await json(repo, "/blobs", { method: "PUT", body: new Uint8Array(randomBytes(100_000)) })).status).toBe(429);
    expect((await post(repo, revocation.artifact)).status).toBe(200);
  });
});
