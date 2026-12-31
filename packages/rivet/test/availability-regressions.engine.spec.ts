import { describe, expect, it } from "vitest";
import type { ClaimCheckEvent } from "../src/index.js";
import { BedstoneDatabase, DatabaseBusyError } from "../src/sql.js";
import {
  ControlledBlobStore,
  count,
  createGate,
  createRepo,
  HOUR_MS,
  makeEmergencyRevocation,
  makeStage,
  makeTree,
  mint,
  must,
  postArtifact,
  randomBytes,
  refusal,
  request,
  requestJson,
  sleep,
  startHarness,
  submit,
  ungated,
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
async function duringTokenlessFlood(repo: Repo, attempt: (round: number) => Promise<unknown>) {
  const outcomes: unknown[] = [];
  let refusedByActor = 0;
  for (let round = 0; round < 4; round++) {
    const flood = Array.from({ length: 1_500 }, async () => {
      const response = await request(repo, "/refs", {}, null);
      await response.arrayBuffer();
      return response.headers.get("x-rivet-error") === "guard.service_unavailable" ? "gateway" : response.status;
    });
    await sleep(20);
    outcomes.push(await attempt(round));
    const answers = (await Promise.all(flood)).filter((answer) => answer !== "gateway");
    expect(new Set(answers)).toEqual(new Set([403]));
    refusedByActor += answers.length;
  }
  // Otherwise the flood never reached the host and proves nothing.
  expect(refusedByActor).toBeGreaterThan(4_500);
  return { outcomes, refusedByActor };
}

describe("transaction queue", () => {
  it("RIVET-00a: takes an emergency revocation while requests without a token flood the actor", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const revocation = await makeEmergencyRevocation(repo);
    const { outcomes, refusedByActor } = await duringTokenlessFlood(repo, async () => {
      const result = await pastGateway(() => submit(repo, revocation));
      return result.ok ? "accepted" : (result.error as { field?: string }).field;
    });
    expect(outcomes).toEqual(["accepted", "digest", "digest", "digest"]);
    const activity = must(await repo.handle.getProposalActivity({ token: repo.telemetryToken }));
    expect(activity).toMatchObject({ preAuthRefusals: refusedByActor, partial: false });
  });

  it("RIVET-00b: takes it over HTTP as well, and never reports corruption", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const revocation = await makeEmergencyRevocation(repo);
    const { outcomes } = await duringTokenlessFlood(repo, async () =>
      (await pastGateway(() => postArtifact(repo, revocation), ({ body }) => body.group === "guard")).status);
    expect(outcomes).toEqual([201, 403, 403, 403]);
    expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
  });

  it("RIVET-00c: answers 300 concurrent reads of every kind", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const { handle, readToken: token } = repo;
    const reads: ReadonlyArray<() => Promise<{ readonly ok: boolean }>> = [
      () => handle.getStages({ token }),
      () => handle.getState({ token }),
      () => handle.getHistory({ token }),
      () => handle.listFiles({ token }),
    ];
    for (const read of reads) {
      const results = await Promise.all(Array.from({ length: 300 }, () => pastGateway(read)));
      expect(results.filter((result) => !result.ok)).toEqual([]);
    }
  });

  it("RIVET-00: runs a priority transaction next and refuses ordinary ones past 64 with a typed error", async () => {
    const tx = { execute: async () => [] };
    const database = new BedstoneDatabase({
      ...tx,
      transaction: (run: (tx: unknown) => Promise<unknown>) => run(tx),
    } as never);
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

  it("RIVET-00: answers a full queue with a retryable 503", async (t) => {
    const repo = await createRepo(
      await startHarness(t, {}, {
        askWithFullQueue: async (c) => {
          const host = c.vars.host as {
            sql: BedstoneDatabase;
            withTypedHostErrors(run: () => Promise<unknown>): Promise<unknown>;
          };
          const gate = createGate();
          const held = Array.from({ length: 65 }, () => host.sql.transaction("held", gate.pass));
          const answer = await host.withTypedHostErrors(() => host.sql.transaction("asked", async () => ({ ok: true })));
          gate.open();
          await Promise.all(held);
          return answer;
        },
      }),
      { policy: ungated },
    );
    const answer = await (repo.handle as unknown as { askWithFullQueue(): Promise<{ ok: false; error: unknown }> }).askWithFullQueue();
    expect(refusal(answer)).toMatchObject({ code: "CapacityExceeded", resource: "database_busy", retryable: true, httpStatus: 503 });
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
  });
});

describe("outbox", () => {
  it("RIVET-01: keeps accepting writes without an outboxEmitter", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { maxPendingOutboxEvents: 4 } });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    for (let i = 0; i < 8; i++) must(await submit(repo, await makeStage(repo, `s-${i}`, tree), tree.blobs));
    expect(await count(repo, "event_outbox")).toBe(0);
  });

  it("RIVET-01: clears an outbox without a sink only when told to", async (t) => {
    const harness = await startHarness(t, { outbox: "enabled", resourceLimits: { maxPendingOutboxEvents: 4 } });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    for (let i = 0; i < 3; i++) must(await submit(repo, await makeStage(repo, `s-${i}`, tree), tree.blobs));
    const blocked = await makeStage(repo, "s-3", tree);
    expect(refusal(await submit(repo, blocked, tree.blobs))).toMatchObject({ code: "CapacityExceeded", resource: "outbox_pending" });
    const drain = (query: string) => requestJson(repo, `/drain-outbox${query}`, { method: "POST" });
    expect((await drain("")).status).toBe(400);
    expect((await drain("?acknowledgeWithoutSink=maybe")).status).toBe(400);
    expect((await drain("?acknowledgeWithoutSink=true")).body.value).toMatchObject({ deliveredCount: 4, remainingCount: 0 });
    must(await submit(repo, blocked, tree.blobs));
  });

  it("RIVET-11: delivers dead-lettered events after a retry, or discards them", async (t) => {
    let healthy = false;
    const delivered: ClaimCheckEvent[] = [];
    const outboxEmitter = {
      async emit(event: ClaimCheckEvent) {
        if (!healthy) throw new Error("sink is down");
        delivered.push(event);
      },
    };
    const repo = await createRepo(await startHarness(t, { outboxEmitter }), { policy: ungated });
    const drain = async (query = "") => (await requestJson(repo, `/drain-outbox${query}`, { method: "POST" })).body;
    const exhaust = async () => {
      healthy = false;
      for (let i = 0; i < 5; i++) await drain();
      expect(await count(repo, "event_outbox WHERE dead_lettered_at IS NOT NULL")).toBe(1);
      healthy = true;
      expect((await drain()).value).toMatchObject({ deliveredCount: 0, remainingCount: 0 });
    };
    await exhaust();
    expect((await drain("?deadLetters=retry")).value).toMatchObject({ redrivenCount: 1, deliveredCount: 1, remainingCount: 0 });
    expect(delivered).toMatchObject([{ digest: repo.incDigest }]);

    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    await exhaust();
    expect((await drain("?deadLetters=discard")).value).toMatchObject({ discardedCount: 1, deliveredCount: 0 });
    expect(await count(repo, "event_outbox WHERE delivered_at IS NULL")).toBe(0);
    expect((await drain("?deadLetters=lose")).error).toMatchObject({ code: "InvalidManifest", path: "deadLetters" });
  });
});

describe("slots and callbacks", () => {
  it("RIVET-03: rebuilds while explain calls hold every slot of their own", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore, resourceLimits: { maxConcurrentOperations: 8, inlineBlobMaxBytes: 4096 } });
    const repo = await createRepo(harness, { policy: ungated, files: { "big.bin": randomBytes(8192) } });
    const gate = createGate();
    let gets = 0;
    blobStore.handlers.get = async () => (gets++ === 0 ? gate.pass() : undefined);
    const explain = () => repo.handle.explainArtifact({ subject: repo.incDigest, token: repo.readToken });
    const explaining = explain();
    await gate.waitUntilEntered();
    expect(refusal(await explain())).toMatchObject({ code: "RateLimited", scope: "concurrency" });
    expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).rebuilt).toBe(true);
    gate.open();
    must(await explaining);
  });

  it("RIVET-04: finishes a rebuild although every pass sees a new write, and loses none of them", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore, resourceLimits: { inlineBlobMaxBytes: 4096 } });
    const repo = await createRepo(harness, { policy: ungated, files: { "big.bin": randomBytes(8192) } });
    const tree = await makeTree({ "a.txt": "a\n" });
    const stages = await Promise.all(Array.from({ length: 10 }, (_, i) => makeStage(repo, `during-${i}`, tree)));
    const writes: Array<ReturnType<typeof submit>> = [];
    blobStore.handlers.get = async () => {
      const stage = stages[writes.length];
      if (stage === undefined) return;
      writes.push(submit(repo, stage, tree.blobs));
      await sleep(400);
    };
    expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).rebuilt).toBe(true);
    blobStore.handlers = {};
    expect(writes.length).toBeGreaterThan(2);
    for (const result of await Promise.all(writes)) must(result);
    expect(await count(repo, "stages")).toBe(writes.length);
    expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
  });

  it("RIVET-14: answers and frees its slot although the telemetry hook never settles", async (t) => {
    let calls = 0;
    const harness = await startHarness(t, {
      resourceLimits: { maxConcurrentOperations: 1 },
      telemetryThreshold: {
        thresholds: { minAdmittedStages: 1 },
        onTelemetryThreshold: () => {
          calls++;
          return new Promise<void>(() => {});
        },
      },
    });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    for (let i = 0; i < 3; i++) {
      expect((await postArtifact(repo, await makeStage(repo, `s-${i}`, tree), tree.blobs)).status).toBe(201);
    }
    await waitFor("the hook", () => calls === 1);
  });

  it("RIV-02: takes a revocation over 64 KiB while stalled bodies fill the byte budget", async (t) => {
    const timers: NodeJS.Timeout[] = [];
    t.onTestFinished(() => timers.forEach((timer) => clearInterval(timer)));
    const repo = await createRepo(
      await startHarness(t, {}, {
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
          void c.vars.host.fetch(new Request("http://actor/artifacts", {
            method: "POST",
            headers: { authorization: `Bearer ${token}` },
            body,
            duplex: "half",
          } as RequestInit));
        },
      }),
      { policy: ungated },
    );
    const chunk = 16 * 1024 * 1024 - 4_096;
    const { stall } = repo.handle as unknown as { stall(token: string, size: number): Promise<void> };
    for (let i = 0; i < 3; i++) await stall(repo.stageToken, chunk);
    await waitFor("three stalled bodies", async () =>
      (await requestJson(repo, "/resources")).body.value.inFlightBytes >= 3 * chunk);

    const padding = Object.fromEntries(Array.from({ length: 1_200 }, (_, i) => [i.toString(16).padStart(64, "0"), new Uint8Array(1)]));
    const revocation = await makeEmergencyRevocation(repo);
    expect(JSON.stringify({ artifact: revocation, blobs: padding }).length).toBeGreaterThan(64 * 1024);
    expect((await postArtifact(repo, revocation, padding)).status).toBe(201);
  });
});

it("reads stay consistent while commits land between their statements", async (t) => {
  const repo = await createRepo(await startHarness(t), { policy: ungated });
  const tree = await makeTree({ "a.txt": "a\n" });
  const stages = await Promise.all(Array.from({ length: 25 }, (_, i) => makeStage(repo, `s-${i}`, tree)));
  let writing = true;
  const reading = (async () => {
    while (writing) {
      const state = must(await repo.handle.getState({ token: repo.readToken }));
      expect(Object.keys(state.stages)).toHaveLength(state.artifactCount - 1);
    }
  })();
  for (const stage of stages) must(await submit(repo, stage, tree.blobs));
  writing = false;
  await reading;
  const token = await mint(repo.bedstoneId, ["read"], { nowMs: repo.clock.now(), ttlMs: HOUR_MS });
  expect(must(await repo.handle.getState({ token })).artifactCount).toBe(26);
});
