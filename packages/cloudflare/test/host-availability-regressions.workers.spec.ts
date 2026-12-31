import {
  createExecutionContext,
  env,
  runDurableObjectAlarm,
  runInDurableObject,
} from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { FORMAT_VERSION, utf8Encode, type NoteManifestUnsigned, type Policy } from "@bedstone/core";
import { createBedstoneWorker } from "../src/index.js";
import type { BedstoneEnv } from "../src/types.js";
import {
  collectEverything,
  filled,
  HOUR_MS,
  makeEmergencyRevocation,
  makeFinanceDecision,
  makePolicy,
  makeStage,
  must,
  putBlobHttp,
  randomBytes,
  resourceStatus,
  setLimits,
  setupHostRepo,
  sign,
  sleep,
  sqlCount,
  ungated,
  YEAR_MS,
  type HostRepo,
} from "./host-fixtures.js";
import { makeTreeWithBlobs } from "./helpers.js";

/** Opens requests whose bodies send a few bytes and then go silent. */
function openStalledRequests(count: number, send: (body: ReadableStream<Uint8Array>) => Promise<Response>) {
  const controllers: ReadableStreamDefaultController<Uint8Array>[] = [];
  const responses = Array.from({ length: count }, () =>
    send(
      new ReadableStream<Uint8Array>({
        start(controller) {
          controllers.push(controller);
          controller.enqueue(utf8Encode('{"artifact":'));
        },
      }),
    ),
  );
  return {
    async close() {
      for (const controller of controllers) {
        try {
          controller.close();
        } catch {
          // The host already dropped this body.
        }
      }
      const statuses: number[] = [];
      for (const settled of await Promise.allSettled(responses)) {
        if (settled.status !== "fulfilled") continue;
        statuses.push(settled.value.status);
        await settled.value.arrayBuffer();
      }
      return statuses;
    },
  };
}

const stalledInit = (token: string, body: ReadableStream<Uint8Array>) =>
  ({
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body,
    duplex: "half",
  }) as RequestInit;

describe("RES-02: stalled request bodies cannot starve an emergency revocation", () => {
  it.each(["Durable Object", "Worker"] as const)(
    "admits the revocation while more uploads than there are slots stall (through the %s)",
    async (route) => {
      const repo = await setupHostRepo("res02-stalled");
      const worker = createBedstoneWorker();
      const send = (init: RequestInit) =>
        route === "Worker"
          ? worker.fetch(
              new Request(`https://bedstone.test/repos/${repo.repoName}/artifacts`, init),
              env as unknown as BedstoneEnv,
              createExecutionContext(),
            )
          : repo.stub.fetch("https://bedstone.do/artifacts", init);
      const stalled = openStalledRequests(40, (body) => send(stalledInit(repo.stageToken, body)));
      await sleep(500);
      expect((await resourceStatus(repo)).inFlightOperations).toBe(0);
      const revocation = await send({
        method: "POST",
        headers: { authorization: `Bearer ${repo.token}`, "content-type": "application/json" },
        body: JSON.stringify({ artifact: await makeEmergencyRevocation(repo) }),
      });
      expect(revocation.status).toBe(201);
      await revocation.arrayBuffer();
      await stalled.close();
      expect((await resourceStatus(repo)).inFlightBytes).toBe(0);
    },
  );

  it("drops a silent body with 408 once the idle timeout passes", async () => {
    const repo = await setupHostRepo("res02-timeout");
    await setLimits(repo, { bodyIdleTimeoutMs: 100 });
    const stalled = openStalledRequests(2, (body) =>
      repo.stub.fetch("https://bedstone.do/artifacts", stalledInit(repo.stageToken, body)),
    );
    await sleep(400);
    expect((await resourceStatus(repo)).inFlightBytes).toBe(0);
    expect(await stalled.close()).toEqual([408, 408]);
  });
});

describe("RES-03: only key containment may spend the last of the recovery reserve", () => {
  it("stops approvals where the reserve begins and still admits the revocation", async () => {
    const repo = await setupHostRepo("res03-reserve");
    const tree = await makeTreeWithBlobs({ "a.txt": "proposal" });
    const stage = must(
      await repo.stub.submitArtifact({ artifact: await makeStage(repo, "open", tree), blobs: tree.blobs, token: repo.token }),
    );
    const recoveryReserveBytes = 512 * 1024;
    const operatingStorageBudgetBytes = (await resourceStatus(repo)).databaseSizeBytes + 2 * recoveryReserveBytes;
    await setLimits(repo, { operatingStorageBudgetBytes, recoveryReserveBytes });

    let accepted = 0;
    let lastError: unknown = null;
    for (let i = 0, size = 100_000; i < 80 && size >= 64; i++) {
      const result = await repo.stub.submitArtifact({
        artifact: await makeFinanceDecision(repo, stage.digest, "approved", Date.now() + i, "x".repeat(size) + i),
        token: repo.token,
      });
      if (result.ok) {
        accepted++;
      } else {
        lastError = result.error;
        size = Math.floor(size / 2);
      }
    }
    expect(accepted).toBeGreaterThan(0);
    expect(lastError).toMatchObject({ code: "CapacityExceeded", resource: "storage" });
    expect((await resourceStatus(repo)).databaseSizeBytes).toBeLessThanOrEqual(
      operatingStorageBudgetBytes - recoveryReserveBytes,
    );
    must(await repo.stub.submitArtifact({ artifact: await makeEmergencyRevocation(repo), token: repo.token }));
  });
});

describe("RES-04: the critical band admits every form of key containment", () => {
  const withDelegation = (policy: Policy): Policy => ({
    ...policy,
    signers: {
      ...policy.signers,
      agent: { ...policy.signers["agent"]!, delegation: { allowedKinds: ["stage"], maxTtlMs: HOUR_MS }, revokedAt: Date.now() + YEAR_MS },
    },
  });
  const withSigner = (policy: Policy, id: string, change: object): Policy => ({
    ...policy,
    signers: { ...policy.signers, [id]: { ...policy.signers[id]!, ...change } },
  });
  const forms: Record<string, (policy: Policy) => Policy> = {
    "revoked: true in place of a scheduled revokedAt": (p) => {
      const { revokedAt: _revokedAt, ...agent } = p.signers["agent"]!;
      return { ...p, signers: { ...p.signers, agent: { ...agent, revoked: true } } };
    },
    "revoked: true": (p) => withSigner(p, "compromised", { revoked: true }),
    "revokedAt only": (p) => withSigner(p, "compromised", { revokedAt: Date.now() - 1_000 }),
    "notAfter in the past": (p) => withSigner(p, "compromised", { notAfter: Date.now() - 1_000 }),
    "signer removed": (p) => {
      const { compromised: _compromised, ...signers } = p.signers;
      return { ...p, signers };
    },
    "delegation withdrawn": (p) => {
      const { delegation: _delegation, ...agent } = p.signers["agent"]!;
      return { ...p, signers: { ...p.signers, agent } };
    },
  };

  async function setupCritical() {
    const repo = await setupHostRepo("res04-critical", { policy: withDelegation });
    const { databaseSizeBytes } = await resourceStatus(repo);
    await setLimits(repo, {
      operatingStorageBudgetBytes: databaseSizeBytes + 200_000,
      recoveryReserveBytes: 200_000,
    });
    expect((await resourceStatus(repo)).capacityBand).toBe("critical");
    return repo;
  }

  it.each(Object.keys(forms))("%s", async (name) => {
    const repo = await setupCritical();
    must(await repo.stub.submitArtifact({ artifact: await makePolicy(repo, forms[name]!(repo.policy)), token: repo.token }));
  });

  it("still refuses a policy that contains one key while granting another more authority", async () => {
    const repo = await setupCritical();
    const contained = forms["revoked: true"]!(repo.policy);
    const refused = await repo.stub.submitArtifact({
      artifact: await makePolicy(repo, withSigner(contained, "agent", { roles: ["stage", "contributor", "promoter"] })),
      token: repo.token,
    });
    expect(refused.ok ? null : refused.error).toMatchObject({ code: "CapacityExceeded", capacityBand: "critical" });
  });
});

describe("RES-05 / BEDS43-04: unsigned uploads cannot crowd out signed work", () => {
  it("caps inline orphans far below the band thresholds and arms an alarm to reclaim them", async () => {
    const repo = await setupHostRepo("res05-inline");
    const { databaseSizeBytes } = await resourceStatus(repo);
    await setLimits(repo, { operatingStorageBudgetBytes: databaseSizeBytes + 4_000_000 });
    let accepted = 0;
    let refusal: unknown = null;
    for (let i = 0; i < 30 && refusal === null; i++) {
      const response = await putBlobHttp(repo, repo.stageToken, randomBytes(200_000));
      const body = (await response.json()) as { error?: unknown };
      if (response.status === 201) accepted++;
      else refusal = body.error;
    }
    expect(accepted).toBeGreaterThan(0);
    expect(refusal).toMatchObject({ code: "CapacityExceeded", resource: "inline_orphans" });
    const status = await resourceStatus(repo);
    expect(status.capacityBand).toBe("normal");
    expect(status.nextAlarmAt).toBeGreaterThan(Date.now());

    const tree = await makeTreeWithBlobs({ "a.txt": "legit" });
    must(
      await repo.stub.submitArtifact({ artifact: await makeStage(repo, "legit", tree), blobs: tree.blobs, token: repo.token }),
    );
  });

  it("counts both tiers against maxR2OrphanBytes", async () => {
    const repo = await setupHostRepo("res05-both-tiers");
    await setLimits(repo, { maxR2OrphanBytes: 500_000 });
    must(await repo.stub.putBlob({ bytes: randomBytes(200_000), token: repo.stageToken }));
    const refused = await repo.stub.putBlob({ bytes: randomBytes(400_000), token: repo.stageToken });
    expect(refused.ok ? null : refused.error).toMatchObject({ code: "CapacityExceeded", resource: "r2_orphans" });
  });

  it("reclaims expired orphans of both tiers from the alarm alone", async () => {
    const repo = await setupHostRepo("res05-alarm", { t0: Date.now() - 3 * HOUR_MS });
    const inline = must(await repo.stub.putBlob({ bytes: filled(5_000, 1), token: repo.stageToken }));
    const r2 = must(await repo.stub.putBlob({ bytes: filled(300_000, 2), token: repo.stageToken }));
    expect([inline.storage, r2.storage]).toEqual(["inline", "r2"]);
    await runInDurableObject(repo.stub, (_instance, state) => {
      state.storage.sql.exec("UPDATE uploaded_blobs SET uploaded_at = ?", Date.now() - 2 * HOUR_MS);
    });
    expect(await runDurableObjectAlarm(repo.stub)).toBe(true);
    const status = await resourceStatus(repo);
    expect(status.orphanBlobCount).toBe(0);
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM inline_blobs WHERE sha256 = ?", inline.sha256)).toBe(0);
  });
});

describe("RES-08: GC blocked by a full database stays scheduled", () => {
  it("re-arms the alarm and finishes once space is available", async () => {
    const t0 = Date.now() - 600_000;
    const repo = await setupHostRepo("res08-full", { t0 });
    const tree = await makeTreeWithBlobs({ "x.txt": "x" });
    must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "expiring", tree, { signedAt: t0 + 100, ttlMs: 1_000 }),
        blobs: tree.blobs,
        token: repo.token,
        nowMs: t0 + 100,
      }),
    );
    await runInDurableObject(repo.stub, (instance, state) => {
      const sql = state.storage.sql;
      (instance as unknown as { sql: unknown }).sql = new Proxy(sql, {
        get(target, prop) {
          const value: unknown = Reflect.get(target, prop, target);
          if (prop !== "exec") return typeof value === "function" ? value.bind(target) : value;
          return (query: string, ...bindings: unknown[]) => {
            if (query.trim().startsWith("INSERT OR REPLACE INTO gc_stage_tombstones")) {
              throw new Error("database or disk is full: SQLITE_FULL");
            }
            return target.exec(query, ...bindings);
          };
        },
      });
    });
    const openStages = () => sqlCount(repo, "SELECT COUNT(*) AS c FROM stages WHERE status = 'open'");
    expect(await runDurableObjectAlarm(repo.stub)).toBe(true);
    expect(await openStages()).toBe(1);
    const nextAlarm = await runInDurableObject(repo.stub, async (instance, state) => {
      (instance as unknown as { sql: unknown }).sql = state.storage.sql;
      return state.storage.getAlarm();
    });
    expect(nextAlarm).toBeGreaterThan(Date.now());
    expect(await runDurableObjectAlarm(repo.stub)).toBe(true);
    expect(await openStages()).toBe(0);
  });
});

describe("RES-09: projected growth covers what a write really adds", () => {
  it("refuses a note that would land in the recovery reserve", async () => {
    const repo = await setupHostRepo("res09-projection");
    const makeNote = (i: number) =>
      sign<NoteManifestUnsigned>(repo.founder, "founder", {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: repo.bedstoneId,
        policy_ref: repo.incDigest,
        parents: [repo.incDigest],
        signed_at: Date.now() + i,
        title: `note ${i}`,
        body: "lorem ipsum ".repeat(41_000) + i,
      });
    const before = (await resourceStatus(repo)).databaseSizeBytes;
    must(await repo.stub.submitArtifact({ artifact: await makeNote(1), token: repo.token }));
    const after = (await resourceStatus(repo)).databaseSizeBytes;

    const recoveryReserveBytes = 100_000;
    const budget = after + (after - before) + recoveryReserveBytes - 8_192;
    await setLimits(repo, {
      operatingStorageBudgetBytes: budget,
      recoveryReserveBytes,
      bandThresholds: { elevatedEnter: 0.97, constrainedEnter: 0.98, criticalEnter: 0.99 },
    });
    const refused = await repo.stub.submitArtifact({ artifact: await makeNote(2), token: repo.token });
    expect(refused.ok ? null : refused.error).toMatchObject({ code: "CapacityExceeded", resource: "storage" });
    must(await repo.stub.submitArtifact({ artifact: await makeEmergencyRevocation(repo), token: repo.token }));
  });
});

describe("RES-11: reads and rebuilds are metered separately from writes", () => {
  const getState = (repo: HostRepo) =>
    repo.stub.fetch("https://bedstone.do/state", { headers: { authorization: `Bearer ${repo.readToken}` } });

  it("limits reads without spending the writers' budget", async () => {
    const repo = await setupHostRepo("res11-reads");
    await setLimits(repo, { repoMaxRequestsPerWindow: 2 });
    const statuses: number[] = [];
    for (let i = 0; i < 4; i++) {
      const response = await getState(repo);
      statuses.push(response.status);
      await response.arrayBuffer();
    }
    expect(statuses).toEqual([200, 200, 429, 429]);
    const tree = await makeTreeWithBlobs({ "a.txt": "x" });
    must(await repo.stub.submitArtifact({ artifact: await makeStage(repo, "s", tree), blobs: tree.blobs, token: repo.token }));
  });

  it("limits concurrent rebuilds", async () => {
    const repo = await setupHostRepo("res11-rebuilds");
    await setLimits(repo, { maxConcurrentOperations: 1 });
    const statuses = await runInDurableObject(repo.stub, async (instance) =>
      (await Promise.all(Array.from({ length: 6 }, () => instance.verifyAndRebuild({ token: repo.token })))).map((r) =>
        r.ok ? "ok" : r.error.code,
      ),
    );
    expect(statuses.filter((s) => s === "ok").length).toBeGreaterThanOrEqual(1);
    expect(statuses).toContain("RateLimited");
    must(await repo.stub.verifyAndRebuild({ token: repo.token }));
  });
});

describe("RES-12: a revoked signer's stages do not hold the open-stage quota", () => {
  it("collects them even without a TTL, and leaves other signers' stages alone", async () => {
    const repo = await setupHostRepo("res12-revoked");
    await setLimits(repo, { maxOpenStagesPerRepo: 3 });
    const tree = await makeTreeWithBlobs({ "a.txt": "x" });
    const submit = async (id: string, options: Parameters<typeof makeStage>[3] = {}) =>
      repo.stub.submitArtifact({ artifact: await makeStage(repo, id, tree, options), blobs: tree.blobs, token: repo.token });
    const kept = must(await submit("kept")).digest;
    const signer = { pair: repo.compromised, id: "compromised" };
    const junk = [must(await submit("junk-1", { signer })).digest, must(await submit("junk-2", { signer })).digest];
    const revocation = must(
      await repo.stub.submitArtifact({ artifact: await makeEmergencyRevocation(repo, "policy"), token: repo.token }),
    );
    must(await repo.stub.gcStages({ token: repo.token }));
    const remaining = await runInDurableObject(repo.stub, (_instance, state) =>
      state.storage.sql.exec<{ digest: string }>("SELECT digest FROM stages").toArray().map((row) => row.digest),
    );
    expect(remaining).toEqual([kept]);
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM gc_stage_tombstones")).toBe(junk.length);
    must(await submit("legit", { extra: { policy_ref: revocation.digest } }));
  });
});

describe("GC-1 consequence: a repository can always leave the constrained band", () => {
  it("returns to normal after orphan cleanup", async () => {
    const repo = await setupHostRepo("gc1-band", { policy: ungated });
    await setLimits(repo, { maxInlineOrphanBytes: 10_000_000 });
    for (let i = 0; i < 10; i++) must(await repo.stub.putBlob({ bytes: randomBytes(200_000), token: repo.stageToken }));
    const { databaseSizeBytes } = await resourceStatus(repo);
    await setLimits(repo, { operatingStorageBudgetBytes: Math.floor(databaseSizeBytes / 0.86), recoveryReserveBytes: 50_000 });
    expect((await resourceStatus(repo)).capacityBand).toBe("constrained");
    expect((await collectEverything(repo)).deletedInlineBlobs.length).toBe(10);
    expect((await resourceStatus(repo)).capacityBand).toBe("normal");
  });
});
