import { createExecutionContext, env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  FORMAT_VERSION,
  formatBedstoneId,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
} from "@bedstone/core";
import { createBedstoneWorker } from "../src/index.js";
import type { BedstoneEnv, ClaimCheckEvent } from "../src/types.js";
import {
  createGate,
  digestOf,
  makeEmergencyRevocation,
  makeStage,
  must,
  postArtifact,
  randomBytes,
  resourceStatus,
  setLimits,
  setupHostRepo,
  sign,
  sleep,
  sqlCount,
  ungated,
  withBucket,
  type HostRepo,
} from "./host-fixtures.js";
import { generateEd25519KeyPair, makeTreeWithBlobs, mintTestToken } from "./helpers.js";

interface Reply {
  readonly status: number;
  readonly error: Record<string, unknown> | undefined;
  readonly value: Record<string, unknown> | undefined;
}

const read = async (response: Response): Promise<Reply> => {
  const body = (await response.json()) as { error?: Record<string, unknown>; value?: Record<string, unknown> };
  return { status: response.status, error: body.error, value: body.value };
};

const call = async (repo: Pick<HostRepo, "stub">, path: string, method: string, token: string): Promise<Reply> =>
  read(await repo.stub.fetch(`https://bedstone.do${path}`, { method, headers: { authorization: `Bearer ${token}` } }));

const statuses = async (times: number, run: () => Promise<Reply>): Promise<number[]> => {
  const seen: number[] = [];
  for (let i = 0; i < times; i++) seen.push((await run()).status);
  return seen;
};

const refusal = (result: { readonly ok: boolean; readonly error?: unknown }): Record<string, unknown> => {
  if (result.ok) throw new Error("expected a refusal");
  return result.error as Record<string, unknown>;
};

const stubFor = (name: string) => env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(name));

/** Signed with the founder's key under the agent's name, so the signature does not verify. */
const forge = async (repo: HostRepo, id: string) =>
  makeStage(repo, id, await makeTreeWithBlobs({ "a.txt": "a\n" }), { signer: { pair: repo.founder, id: "agent" } });

async function makeInception() {
  const founder = await generateEd25519KeyPair();
  const init = await makeTreeWithBlobs({ "README.md": "repository A\n" });
  const artifact = await sign<InceptionManifestUnsigned>(founder, "founder", {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: Date.now() - 120_000,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter", "contributor"] },
      },
      promotionQuorum: { k: 1, roles: ["promoter"] },
    } as unknown as Policy,
    initial_tree: init.tree,
    tree_digest: init.treeDigest,
  });
  return { artifact, blobs: init.blobs, bedstoneId: formatBedstoneId(await digestOf(artifact)) };
}

describe("write allowances", () => {
  it("RIVET-02: replays spend their token's allowance and nothing that other writers share", async () => {
    const repo = await setupHostRepo("shared-replay", { policy: ungated });
    await setLimits(repo, { repoMaxWritesPerWindow: 6 });
    const tree = await makeTreeWithBlobs({ "a.txt": "a\n" });
    const victim = await makeStage(repo, "victim", tree);
    expect((await read(await postArtifact(repo, repo.token, victim, tree.blobs))).status).toBe(201);
    const attacker = await mintTestToken(repo.bedstoneId, ["stage"], { keyId: "attacker", ttlMs: 900_000 });
    const codes: unknown[] = [];
    for (let i = 0; i < 8; i++) codes.push((await read(await postArtifact(repo, attacker, victim))).error?.["code"]);
    expect(codes).toEqual([...Array(6).fill("BindingMismatch"), "RateLimited", "RateLimited"]);
    expect((await read(await postArtifact(repo, repo.token, await makeStage(repo, "honest", tree), tree.blobs))).status).toBe(201);
    expect((await read(await postArtifact(repo, repo.token, await makeEmergencyRevocation(repo)))).status).toBe(201);
  });

  it("RIVET-08: forged submissions do not affect another token with the same keyId", async () => {
    const repo = await setupHostRepo("shared-keyid", { policy: ungated });
    await setLimits(repo, { repoMaxWritesPerWindow: 5 });
    const nowMs = Date.now();
    const attacker = await mintTestToken(repo.bedstoneId, ["stage"], { keyId: "backend", ttlMs: 900_000, nowMs });
    const honest = await mintTestToken(repo.bedstoneId, ["stage"], { keyId: "backend", ttlMs: 900_000, nowMs: nowMs - 1 });
    for (let i = 0; i < 5; i++) {
      expect((await read(await postArtifact(repo, attacker, await forge(repo, `f-${i}`)))).error?.["code"]).toBe("BindingMismatch");
    }
    const tree = await makeTreeWithBlobs({ "a.txt": "a\n" });
    expect((await read(await postArtifact(repo, attacker, await makeStage(repo, "blocked", tree), tree.blobs))).status).toBe(429);
    expect((await read(await postArtifact(repo, honest, await makeStage(repo, "honest", tree), tree.blobs))).status).toBe(201);
  });

  it("RIVET-06: concurrent forged submissions cannot exceed the allowance", async () => {
    const repo = await setupHostRepo("shared-race", { policy: ungated });
    await setLimits(repo, { repoMaxWritesPerWindow: 5 });
    const forged = await Promise.all(Array.from({ length: 40 }, (_, i) => forge(repo, `f-${i}`)));
    const results = await runInDurableObject(repo.stub, (instance) =>
      Promise.all(forged.map((artifact) => instance.submitArtifact({ artifact, token: repo.stageToken }))));
    expect(results.filter((result) => refusal(result)["code"] !== "RateLimited")).toHaveLength(5);
  });

  it("RIV-04: limits forged policies, without letting forged stages stop a real one", async () => {
    const repo = await setupHostRepo("shared-policy", { policy: ungated });
    await setLimits(repo, { repoMaxWritesPerWindow: 2, rateWindowMs: 600_000 });
    const revocation = await makeEmergencyRevocation(repo);
    const attacker = await mintTestToken(repo.bedstoneId, ["stage", "promote"], { keyId: "attacker", ttlMs: 900_000 });
    const tampered = { ...revocation, reason: "changed after signing" };
    expect(await statuses(5, async () => read(await postArtifact(repo, attacker, tampered)))).toEqual([403, 403, 429, 429, 429]);
    for (let i = 0; i < 3; i++) await read(await postArtifact(repo, repo.token, await forge(repo, `f-${i}`)));
    expect((await read(await postArtifact(repo, repo.token, revocation))).status).toBe(201);
  });

  it.each([
    ["/resources", "GET"],
    ["/health", "GET"],
    ["/outbox", "GET"],
    ["/telemetry/proposal-activity", "GET"],
    ["/telemetry/proposal-activity", "DELETE"],
    ["/gc-stages", "POST"],
    ["/verify-and-rebuild", "POST"],
  ])("RIV-05, RIVET-05: meters %s (%s)", async (path, method) => {
    const repo = await setupHostRepo("shared-meter", { policy: ungated });
    await setLimits(repo, { repoMaxRequestsPerWindow: 2, rateWindowMs: 600_000 });
    const mintAll = (keyId: string) =>
      mintTestToken(repo.bedstoneId, method === "GET" && !path.startsWith("/telemetry") ? ["read"] : ["promote", "telemetry"], { keyId, ttlMs: 900_000 });
    const token = await mintAll("first");
    expect(await statuses(4, () => call(repo, path, method, token))).toEqual([200, 200, 429, 429]);
    // Readers share a window; everyone else has their own, so an operator is never locked out.
    const shared = method === "GET" && !path.startsWith("/telemetry");
    expect((await call(repo, path, method, await mintAll("operator"))).status).toBe(shared ? 429 : 200);
  });
});

describe("what a refusal reveals", () => {
  it("RIV-06: withholds the policy's roles from a token that may not read", async () => {
    const repo = await setupHostRepo("shared-roles", {
      policy: (base) => ({
        ...base,
        kindRoles: {
          stage: ["stage", "contributor", "steward", "promoter"],
          ticket_delta: ["contributor", "steward", "promoter"],
          note: ["steward"],
          alert: ["observer", "steward", "promoter"],
          approval: ["approver", "promoter"],
        },
      }) as Policy,
    });
    const note = await sign<NoteManifestUnsigned>(repo.compromised, "compromised", {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: Date.now(),
      body: "hello",
    });
    const append = await mintTestToken(repo.bedstoneId, ["append"], { keyId: "writer", ttlMs: 900_000 });
    const blind = await read(await postArtifact(repo, append, note));
    expect([blind.status, blind.error?.["code"]]).toEqual([403, "InsufficientRole"]);
    expect(blind.error).not.toHaveProperty("signerRoles");
    expect(blind.error).not.toHaveProperty("requiredRoles");
    expect(JSON.stringify(blind.error)).not.toContain("steward");
    expect((await read(await postArtifact(repo, repo.token, note))).error).toMatchObject({ signerRoles: ["stage"], requiredRoles: ["steward"] });
  });

  it("RIV-07, RIVET-13: every route refuses another repository's token before there is an inception", async () => {
    const { bedstoneId } = await makeInception();
    const token = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote", "telemetry"], { ttlMs: 900_000 });
    const fresh = { stub: stubFor(`fresh-${crypto.randomUUID()}`) };
    for (const [method, path] of [
      ["GET", "/resources"], ["GET", "/health"], ["GET", "/refs"], ["GET", "/state"], ["GET", "/files"],
      ["GET", "/files/a.txt"], ["GET", `/blobs/${"a".repeat(64)}`], ["GET", "/history"],
      ["GET", `/stages/${"a".repeat(64)}/gates`], ["GET", "/search?q=x"], ["GET", "/diff?from=main&to=main"],
      ["GET", "/bundle"], ["GET", "/outbox"], ["POST", "/drain-outbox"], ["POST", "/gc-stages"],
      ["POST", "/verify-and-rebuild"], ["GET", "/telemetry/proposal-activity"], ["DELETE", "/telemetry/proposal-activity"],
    ] as const) {
      const { status, error } = await call(fresh, path, method, token);
      expect([path, status, error?.["code"]]).toEqual([path, 400, "InvalidManifest"]);
    }
    expect((await call(fresh, "/checkpoint", "GET", token)).status).toBe(404);
    expect(refusal(await fresh.stub.gcStages({ token }))["code"]).toBe("InvalidManifest");
  });
});

describe("RIVET-07: repository keys in tokens", () => {
  it("a token bound to one key cannot create or use a repository under another, even over RPC", async () => {
    const { artifact, blobs, bedstoneId } = await makeInception();
    const [keyA, keyB] = [`a-${crypto.randomUUID()}`, `customer-${crypto.randomUUID()}`];
    const tokenA = await mintTestToken(bedstoneId, ["read", "promote"], { repoKey: keyA });
    const tokenB = await mintTestToken(bedstoneId, ["read", "promote"], { repoKey: keyB });
    must(await stubFor(keyA).inception({ artifact, blobs, token: tokenA }));
    expect(refusal(await stubFor(keyB).inception({ artifact, blobs, token: tokenA }))).toMatchObject({ code: "BindingMismatch", field: "repoKey" });
    expect(await call({ stub: stubFor(keyB) }, "/refs", "GET", tokenA)).toMatchObject({ status: 403, error: { field: "repoKey" } });
    must(await stubFor(keyB).inception({ artifact, blobs, token: tokenB }));
    expect((await call({ stub: stubFor(keyB) }, "/refs", "GET", tokenA)).status).toBe(403);
  });

  it("the Worker refuses a wrong or, on request, a missing key without opening a Durable Object", async () => {
    const { artifact, bedstoneId } = await makeInception();
    let opened = 0;
    const counting = new Proxy(env.BEDSTONE_DO, {
      get(target, prop) {
        if (prop === "get") opened++;
        const value: unknown = Reflect.get(target, prop, target);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const post = async (options: Parameters<typeof createBedstoneWorker>[0], vars: Partial<BedstoneEnv>, token: string) =>
      read(await createBedstoneWorker(options).fetch(
        new Request(`https://host.example/repos/${encodeURIComponent("tenant/b")}/inception`, {
          method: "POST",
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
          body: JSON.stringify({ artifact: { ...artifact, kind: "nonsense" } }),
        }),
        { ...env, ...vars, BEDSTONE_DO: counting } as unknown as BedstoneEnv,
        createExecutionContext(),
      ));
    const unbound = await mintTestToken(bedstoneId, ["promote"]);
    const wrong = await mintTestToken(bedstoneId, ["promote"], { repoKey: "tenant/a" });
    const right = await mintTestToken(bedstoneId, ["promote"], { repoKey: "tenant/b" });
    const mismatch = { status: 403, error: { code: "BindingMismatch", field: "repoKey" } };
    expect(await post(undefined, {}, wrong)).toMatchObject(mismatch);
    expect(await post({ requireRepoKeyBinding: true }, {}, unbound)).toMatchObject(mismatch);
    expect(await post(undefined, { BEDSTONE_REQUIRE_REPO_KEY_BINDING: "true" }, unbound)).toMatchObject(mismatch);
    expect(opened).toBe(0);
    expect(await post({ requireRepoKeyBinding: true }, {}, right)).toMatchObject({ status: 400 });
    expect(await post(undefined, {}, unbound)).toMatchObject({ status: 400 });
    expect(opened).toBe(2);
  });

  it("BEDSTONE_REQUIRE_REPO_KEY_BINDING also holds for direct RPC", async () => {
    const { artifact, blobs, bedstoneId } = await makeInception();
    const key = `strict-${crypto.randomUUID()}`;
    const stub = stubFor(key);
    await runInDurableObject(stub, (instance) => {
      const target = instance as unknown as { env: Record<string, unknown> };
      target.env = { ...target.env, BEDSTONE_REQUIRE_REPO_KEY_BINDING: "true" };
    });
    expect(refusal(await stub.inception({ artifact, blobs, token: await mintTestToken(bedstoneId, ["promote"]) }))).toMatchObject({ field: "repoKey" });
    must(await stub.inception({ artifact, blobs, token: await mintTestToken(bedstoneId, ["promote"], { repoKey: key }) }));
  });
});

describe("availability", () => {
  it("RIV-02: takes a revocation over 64 KiB while bodies that keep trickling fill the byte budget", async () => {
    const repo = await setupHostRepo("shared-bytes", { policy: ungated });
    await setLimits(repo, { maxInFlightBytes: 3 * 1024 * 1024 });
    const chunk = 1024 * 1024 - 1_024;
    const timers: ReturnType<typeof setInterval>[] = [];
    const stalled = Array.from({ length: 3 }, () =>
      repo.stub.fetch("https://bedstone.do/artifacts", {
        method: "POST",
        headers: { authorization: `Bearer ${repo.stageToken}`, "content-type": "application/json" },
        body: new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(new Uint8Array(chunk));
            timers.push(setInterval(() => {
              try {
                controller.enqueue(new Uint8Array(1));
              } catch {
                // The host dropped this body.
              }
            }, 100));
          },
        }),
      }).then((response) => response.arrayBuffer(), () => undefined));
    try {
      for (let i = 0; (await resourceStatus(repo)).inFlightBytes < 3 * chunk; i++) {
        if (i > 200) throw new Error("the bodies never filled the budget");
        await sleep(25);
      }
      const padding = Object.fromEntries(
        Array.from({ length: 1_200 }, (_, i) => [i.toString(16).padStart(64, "0"), new Uint8Array(1)]),
      );
      const revocation = await makeEmergencyRevocation(repo);
      expect(JSON.stringify({ artifact: revocation, blobs: padding }).length).toBeGreaterThan(64 * 1024);
      expect((await read(await postArtifact(repo, repo.token, revocation, padding))).status).toBe(201);
    } finally {
      timers.forEach((timer) => clearInterval(timer));
      await runInDurableObject(repo.stub, (instance) => {
        const intake = (instance as unknown as { bodyIntake: { arriving: Set<{ evict: () => void }> } }).bodyIntake;
        for (const body of intake.arriving) body.evict();
      });
      await Promise.all(stalled);
    }
  });

  it("RIVET-04: finishes a rebuild although every pass sees a new write, and loses none of them", async () => {
    const repo = await setupHostRepo("shared-rebuild", { policy: ungated });
    const big = await makeTreeWithBlobs({ "big.bin": randomBytes(300 * 1024) });
    must(await repo.stub.submitArtifact({ artifact: await makeStage(repo, "big", big), blobs: big.blobs, token: repo.token }));
    const tree = await makeTreeWithBlobs({ "a.txt": "a\n" });
    const stages = await Promise.all(Array.from({ length: 10 }, (_, i) => makeStage(repo, `during-${i}`, tree)));
    let written = 0;
    let submitNext: (() => Promise<void>) | undefined;
    await withBucket(repo, { get: async (forward) => (await submitNext?.(), forward()) }, () =>
      runInDurableObject(repo.stub, async (instance) => {
        const writes: Array<ReturnType<typeof instance.submitArtifact>> = [];
        submitNext = async () => {
          const artifact = stages[writes.length];
          if (artifact === undefined) return;
          writes.push(instance.submitArtifact({ artifact, blobs: tree.blobs, token: repo.token }));
          await sleep(150);
        };
        expect(must(await instance.verifyAndRebuild({ token: repo.token })).rebuilt).toBe(true);
        submitNext = undefined;
        for (const result of await Promise.all(writes)) must(result);
        written = writes.length;
      }));
    expect(written).toBeGreaterThan(2);
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM stages")).toBe(written + 1);
    expect(must(await repo.stub.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
  });

  it("RIVET-11: delivers dead-lettered events after a retry, or discards them", async () => {
    const repo = await setupHostRepo("shared-dead", { policy: ungated });
    const pending = "SELECT COUNT(*) AS c FROM event_outbox WHERE delivered_at IS NULL";
    await runInDurableObject(repo.stub, async (instance) => {
      let healthy = false;
      const delivered: ClaimCheckEvent[] = [];
      instance.setOutboxEmitter({
        async emit(event) {
          if (!healthy) throw new Error("sink is down");
          delivered.push(event);
        },
      });
      const drain = async (query = "") =>
        read(await instance.fetch(new Request(`https://bedstone.do/drain-outbox${query}`, {
          method: "POST",
          headers: { authorization: `Bearer ${repo.token}` },
        })));
      const exhaust = async () => {
        healthy = false;
        for (let i = 0; i < 5; i++) await drain();
        healthy = true;
        expect((await drain()).value).toMatchObject({ deliveredCount: 0, remainingCount: 0 });
      };
      await exhaust();
      expect((await drain("?deadLetters=retry")).value).toMatchObject({ redrivenCount: 1, deliveredCount: 1 });
      expect(delivered).toMatchObject([{ digest: repo.incDigest }]);
      const tree = await makeTreeWithBlobs({ "a.txt": "a\n" });
      must(await instance.submitArtifact({ artifact: await makeStage(repo, "s", tree), blobs: tree.blobs, token: repo.token }));
      await exhaust();
      expect((await drain("?deadLetters=discard")).value).toMatchObject({ discardedCount: 1, deliveredCount: 0 });
      expect(await drain("?deadLetters=lose")).toMatchObject({ status: 400, error: { path: "deadLetters" } });
    });
    expect(await sqlCount(repo, pending)).toBe(0);
  });

  it("RIVET-14: answers and frees its slot although the telemetry hook never settles", async () => {
    const repo = await setupHostRepo("shared-hook", { policy: ungated });
    await setLimits(repo, { maxConcurrentOperations: 1 });
    const gate = createGate();
    await runInDurableObject(repo.stub, (instance) => {
      instance.setTelemetryThresholdHook({ thresholds: { minAdmittedStages: 1 }, onTelemetryThreshold: () => gate.pass() });
    });
    const tree = await makeTreeWithBlobs({ "a.txt": "a\n" });
    for (let i = 0; i < 3; i++) {
      expect((await read(await postArtifact(repo, repo.token, await makeStage(repo, `s-${i}`, tree), tree.blobs))).status).toBe(201);
    }
    expect(gate.entered).toBe(1);
    gate.open();
  });
});
