import { FORMAT_VERSION, type NoteManifestUnsigned, type Policy, type PolicyManifestUnsigned } from "@bedstone/core";
import { describe, expect, it } from "vitest";
import { verifyArtifactAdmission } from "../src/admission.js";
import { repoKeyForActor, type BedstoneRealtimeEvent } from "../src/index.js";
import { VerificationSnapshot, type VerificationRows } from "../src/verification-snapshot.js";
import {
  count,
  createRepo,
  digestOf,
  HMAC_SECRET,
  HOUR_MS,
  makeEmergencyRevocation,
  makeStage,
  makeTree,
  mint,
  must,
  postArtifact,
  refusal,
  request,
  requestJson,
  sign,
  sleep,
  startHarness,
  submit,
  ungated,
  waitFor,
  type Repo,
} from "./fixtures.js";

const statuses = async (times: number, call: () => Promise<Response>): Promise<number[]> => {
  const seen: number[] = [];
  for (let i = 0; i < times; i++) {
    const response = await call();
    await response.arrayBuffer();
    seen.push(response.status);
  }
  return seen;
};

/** Signed with the founder's key under the agent's name, so the signature does not verify. */
const forge = async (repo: Repo, id: string) =>
  makeStage(repo, id, await makeTree({ "a.txt": "a\n" }), { signer: { pair: repo.founder, id: "agent" } });

const makeNote = (repo: Repo, signerId: string) =>
  sign<NoteManifestUnsigned>(repo.compromised, signerId, {
    format: FORMAT_VERSION,
    kind: "note",
    bedstone_id: repo.bedstoneId,
    policy_ref: repo.incDigest,
    parents: [repo.incDigest],
    signed_at: repo.clock.now(),
    body: "hello",
  });

describe("write allowances", () => {
  it("RIVET-02: replays spend their token's allowance and nothing that other writers share", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxWritesPerWindow: 6 } });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    const victim = await makeStage(repo, "victim", tree);
    must(await submit(repo, victim, tree.blobs));
    const attacker = await mint(repo.bedstoneId, ["stage"], { keyId: "attacker", nowMs: harness.clock.now() });
    const codes: unknown[] = [];
    for (let i = 0; i < 8; i++) codes.push(refusal(await submit(repo, victim, undefined, attacker)).code);
    expect(codes).toEqual([...Array(6).fill("BindingMismatch"), "RateLimited", "RateLimited"]);
    must(await submit(repo, await makeStage(repo, "honest", tree), tree.blobs));
    must(await submit(repo, await makeEmergencyRevocation(repo)));
  });

  it("RIVET-08: forged submissions do not affect another token with the same keyId", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxWritesPerWindow: 5 } });
    const repo = await createRepo(harness, { policy: ungated });
    const nowMs = harness.clock.now();
    const attacker = await mint(repo.bedstoneId, ["stage"], { keyId: "backend", nowMs });
    const honest = await mint(repo.bedstoneId, ["stage"], { keyId: "backend", nowMs: nowMs + 1 });
    for (let i = 0; i < 5; i++) {
      expect(refusal(await submit(repo, await forge(repo, `f-${i}`), {}, attacker)).code).toBe("BindingMismatch");
    }
    const tree = await makeTree({ "a.txt": "a\n" });
    expect(refusal(await submit(repo, await makeStage(repo, "blocked", tree), tree.blobs, attacker)).code).toBe("RateLimited");
    must(await submit(repo, await makeStage(repo, "honest", tree), tree.blobs, honest));
  });

  it("RIVET-06: concurrent forged submissions cannot exceed the allowance", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxWritesPerWindow: 5 } });
    const repo = await createRepo(harness, { policy: ungated });
    const forged = await Promise.all(Array.from({ length: 60 }, (_, i) => forge(repo, `f-${i}`)));
    const results = await Promise.all(forged.map((artifact) => submit(repo, artifact, {}, repo.stageToken)));
    expect(results.filter((result) => refusal(result).code !== "RateLimited")).toHaveLength(5);
  });

  it("RIVET-06: valid submissions give their allowance back", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxWritesPerWindow: 5 } });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    for (let i = 0; i < 4; i++) must(await submit(repo, await makeStage(repo, `s-${i}`, tree), tree.blobs, repo.stageToken));
    expect(refusal(await submit(repo, await forge(repo, "f"), {}, repo.stageToken)).code).toBe("BindingMismatch");
  });

  it("RIV-04: limits forged policies, without letting forged stages stop a real one", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxWritesPerWindow: 2, rateWindowMs: 600_000 } });
    const repo = await createRepo(harness, { policy: ungated });
    const revocation = await makeEmergencyRevocation(repo);
    const attacker = await mint(repo.bedstoneId, ["stage", "promote"], { keyId: "attacker", nowMs: harness.clock.now() });
    const tampered = { ...revocation, reason: "changed after signing" };
    const codes: number[] = [];
    for (let i = 0; i < 5; i++) codes.push((await postArtifact(repo, tampered, {}, attacker)).status);
    expect(codes).toEqual([403, 403, 429, 429, 429]);
    for (let i = 0; i < 3; i++) await postArtifact(repo, await forge(repo, `f-${i}`));
    expect((await postArtifact(repo, revocation)).status).toBe(201);
  });

  it("RIV-05, RIVET-05: meters status, telemetry, and maintenance calls", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxRequestsPerWindow: 2, rateWindowMs: 600_000 } });
    const limited = [200, 200, 429, 429];
    for (const path of ["/refs", "/resources", "/health", "/outbox"]) {
      const repo = await createRepo(harness, { policy: ungated });
      expect([path, await statuses(4, () => request(repo, path, {}, repo.readToken))]).toEqual([path, limited]);
      // A token without `read` pays from its own allowance, not from the one readers share.
      if (path === "/resources") expect(await statuses(4, () => request(repo, path, {}, repo.telemetryToken))).toEqual(limited);
    }
    for (const [path, method] of [
      ["/telemetry/proposal-activity", "GET"],
      ["/telemetry/proposal-activity", "DELETE"],
      ["/gc-stages", "POST"],
      ["/verify-and-rebuild", "POST"],
    ] as const) {
      const repo = await createRepo(harness, { policy: ungated });
      const token = path.startsWith("/telemetry") ? repo.telemetryToken : repo.token;
      expect([path, await statuses(4, () => request(repo, path, { method }, token))]).toEqual([path, limited]);
      const operator = await mint(repo.bedstoneId, ["read", "promote", "telemetry"], { keyId: "operator", nowMs: harness.clock.now() });
      expect([path, await statuses(1, () => request(repo, path, { method }, operator))]).toEqual([path, [200]]);
    }
  });
});

describe("order of checks", () => {
  it("RIVET-12: a typed submission without a valid token learns nothing about its artifact", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, { policy: ungated });
    const bogus = { format: "bedstone/v0.2", kind: "stage", nonsense: true };
    expect(refusal(await repo.handle.submitArtifact({ artifact: bogus as never }))).toMatchObject({ code: "InsufficientRole" });
    expect(refusal(await submit(repo, bogus, undefined, repo.readToken))).toMatchObject({ code: "InsufficientRole" });
    expect(refusal(await submit(repo, bogus))).toMatchObject({ code: "InvalidManifest" });
  });

  it("RIV-03: reads no parent of a forged artifact, and stops at the first one that is missing", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, { policy: ungated });
    const parents = Array.from({ length: 3_000 }, (_, i) => (i + 1).toString(16).padStart(64, "0"));
    const forged = await sign<PolicyManifestUnsigned>(repo.compromised, "not-a-signer", {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents,
      signed_at: harness.clock.now(),
      policy: repo.policy,
      reason: "probe",
    });
    expect((await postArtifact(repo, forged)).status).toBe(403);

    let reads = 0;
    const none = async () => {
      reads++;
      return undefined;
    };
    const rows: VerificationRows = {
      artifact: none, refHead: none, refTree: none, policyDigestAt: none, policy: none, stage: none, ticketHead: none,
      approvalDigestsFor: async () => [],
    };
    const snapshot = new VerificationSnapshot(
      {
        bedstoneId: repo.bedstoneId,
        rpId: "bedstone.dev",
        allowedOrigins: [],
        activePolicy: repo.policy,
        activePolicyDigest: repo.incDigest,
        inceptionDigest: repo.incDigest,
      },
      rows,
    );
    const artifactDigest = await digestOf(forged);
    const admitted = await snapshot.run((context) =>
      verifyArtifactAdmission({ artifact: forged, artifactDigest, context, requireActivePolicyHead: true, callerCanRead: true } as never));
    expect([admitted.ok, reads]).toEqual([false, 0]);
    await snapshot.preload(forged);
    expect(reads).toBeLessThan(6);
  });

  it("RIV-06: withholds the policy's roles from a token that may not read", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, {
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
    const note = await makeNote(repo, "compromised");
    const append = await mint(repo.bedstoneId, ["append"], { keyId: "writer", nowMs: harness.clock.now() });
    const blind = await postArtifact(repo, note, {}, append);
    expect([blind.status, blind.body.error.code]).toEqual([403, "InsufficientRole"]);
    expect(blind.body.error).not.toHaveProperty("signerRoles");
    expect(blind.body.error).not.toHaveProperty("requiredRoles");
    expect(JSON.stringify(blind.body)).not.toContain("steward");
    expect((await postArtifact(repo, note)).body.error).toMatchObject({ signerRoles: ["stage"], requiredRoles: ["steward"] });
    expect((await postArtifact(repo, await makeNote(repo, "nobody"), {}, append)).body.error.code).toBe("BindingMismatch");
  });

  it("RIV-07, RIVET-13: every route refuses another repository's token before there is an inception", async (t) => {
    const harness = await startHarness(t, { outboxEmitter: { emit() {} } });
    const other = await createRepo(harness, { policy: ungated });
    const token = await mint(other.bedstoneId, ["read", "stage", "append", "promote", "telemetry"], { nowMs: harness.clock.now() });
    const fresh = { ...other, handle: harness.client.bedstone.getOrCreate([`fresh-${crypto.randomUUID()}`]) } as Repo;
    for (const [method, path] of [
      ["GET", "/resources"], ["GET", "/health"], ["GET", "/refs"], ["GET", "/state"], ["GET", "/tree"], ["GET", "/files"],
      ["GET", "/files/a.txt"], ["GET", `/blobs/${"a".repeat(64)}`], ["GET", "/history"], ["GET", "/stages"],
      ["GET", `/stages/${"a".repeat(64)}/gates`], ["GET", "/search?q=x"], ["GET", "/diff?from=main&to=main"],
      ["GET", "/bundle"], ["GET", "/outbox"], ["POST", "/drain-outbox"], ["POST", "/gc-stages"],
      ["POST", "/verify-and-rebuild"], ["GET", "/telemetry/proposal-activity"], ["DELETE", "/telemetry/proposal-activity"],
    ] as const) {
      const { status, body } = await requestJson(fresh, path, { method }, token);
      expect([path, status, body.error.code]).toEqual([path, 400, "InvalidManifest"]);
    }
    expect((await requestJson(fresh, "/checkpoint", {}, token)).status).toBe(404);
    expect(refusal(await fresh.handle.gcStages({ token })).code).toBe("InvalidManifest");
    expect(refusal(await fresh.handle.search({ query: "x", token })).code).toBe("InvalidManifest");
  });
});

describe("repository keys in tokens", () => {
  it("RIVET-07: a token bound to one actor key cannot create or use a repository under another", async (t) => {
    const harness = await startHarness(t);
    const a = await createRepo(harness, { policy: ungated });
    const nowMs = harness.clock.now();
    const scopes = ["read", "promote"] as const;
    const key = `customer-${crypto.randomUUID()}`;
    const target = harness.client.bedstone.getOrCreate([key]);
    const create = (token: string) => target.submitArtifact({ artifact: a.inception as never, blobs: a.init.blobs, token });
    const elsewhere = await mint(a.bedstoneId, scopes, { nowMs, repoKey: a.key });
    expect(refusal(await create(elsewhere))).toMatchObject({ code: "BindingMismatch", field: "repoKey" });
    expect(must(await a.handle.getState({ token: elsewhere })).bedstoneId).toBe(a.bedstoneId);
    must(await create(await mint(a.bedstoneId, scopes, { nowMs, repoKey: key })));
    expect(refusal(await target.getState({ token: elsewhere }))).toMatchObject({ field: "repoKey" });
  });

  it("RIVET-07: requireRepoKeyBinding refuses tokens that name no key", async (t) => {
    const harness = await startHarness(t, { requireRepoKeyBinding: true });
    const bound = await createRepo(harness, { policy: ungated, bindTokens: true });
    const nowMs = harness.clock.now();
    const unbound = await mint(bound.bedstoneId, ["read", "promote"], { nowMs });
    expect(refusal(await bound.handle.getState({ token: unbound }))).toMatchObject({ field: "repoKey" });
    must(await bound.handle.getState({ token: bound.readToken }));
    for (const key of [["tenant", "repo"], [`single-${crypto.randomUUID()}`]]) {
      const handle = harness.client.bedstone.getOrCreate(key);
      const create = (token: string) => handle.submitArtifact({ artifact: bound.inception as never, blobs: bound.init.blobs, token });
      expect(refusal(await create(unbound))).toMatchObject({ code: "BindingMismatch", field: "repoKey" });
      must(await create(await mint(bound.bedstoneId, ["promote"], { nowMs, repoKey: repoKeyForActor(key) })));
    }
    expect(new Set([["a", "b"], ["a/b"], ['["a","b"]'], ["a,b"]].map(repoKeyForActor)).size).toBe(4);
    expect(repoKeyForActor("my-repo")).toBe("my-repo");
  });
});

describe("connections", () => {
  const connect = (harness: Awaited<ReturnType<typeof startHarness>>, repo: Repo, params: Record<string, unknown>, subscribe = true) => {
    const events: BedstoneRealtimeEvent[] = [];
    const connection = harness.client.bedstone.getOrCreate([repo.key], { params }).connect();
    if (subscribe) connection.on("bedstone:event", (event) => void events.push(event as BedstoneRealtimeEvent));
    connection.onError(() => {});
    return { events, connection };
  };

  it("RIVET-15: only a valid read token for this repository can hold a connection", async (t) => {
    const harness = await startHarness(t, { broadcastEvents: true }, {
      countConnections: (c) => c.conns.size,
    });
    const repo = await createRepo(harness, { policy: ungated });
    const other = await createRepo(harness, { policy: ungated });
    const expired = await mint(repo.bedstoneId, ["read"], { nowMs: harness.clock.now() - HOUR_MS });
    const refused = [{}, { token: "nonsense" }, { token: other.readToken }, { token: expired }, { token: repo.stageToken }].flatMap((params) =>
      [true, false].map((subscribe) => connect(harness, repo, params, subscribe)));
    const reader = connect(harness, repo, { token: repo.readToken });
    must(await reader.connection.getState({ token: repo.readToken }));
    await sleep(1_500);
    // The reader, and the call that asks.
    expect(await (repo.handle as unknown as { countConnections(): Promise<number> }).countConnections()).toBe(2);
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    await waitFor("the reader's event", () => reader.events.length === 1);
    await sleep(500);
    for (const { events } of refused) expect(events).toEqual([]);
    for (const { connection } of [...refused, reader]) await connection.dispose();
  });

  it("RIVET-15: a reader keeps one connection when the read allowance is spent", async (t) => {
    const harness = await startHarness(t, { broadcastEvents: true, resourceLimits: { repoMaxRequestsPerWindow: 3 } }, {
      countConnections: (c) => c.conns.size,
    });
    const repo = await createRepo(harness, { policy: ungated });
    expect(await statuses(4, () => request(repo, "/refs", {}, repo.readToken))).toContain(429);
    const reader = connect(harness, repo, { token: repo.readToken });
    await sleep(1_500);
    expect(await (repo.handle as unknown as { countConnections(): Promise<number> }).countConnections()).toBe(2);
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    await waitFor("the reader's event", () => reader.events.length === 1);
    await reader.connection.dispose();
  });

  it("RIVET-09: a subscription ends when its token expires or its key is withdrawn", async (t) => {
    const withdrawn = new Set<string>();
    const harness = await startHarness(t, {
      broadcastEvents: true,
      tokenVerifier: { resolveHmacKey: (keyId) => (withdrawn.has(keyId) ? null : HMAC_SECRET) },
    });
    const repo = await createRepo(harness, { policy: ungated });
    const nowMs = harness.clock.now();
    const subscribers = {
      expiring: connect(harness, repo, { token: await mint(repo.bedstoneId, ["read"], { nowMs, ttlMs: 60_000 }) }),
      withdrawn: connect(harness, repo, { token: await mint(repo.bedstoneId, ["read"], { nowMs, ttlMs: HOUR_MS, keyId: "old" }) }),
      valid: connect(harness, repo, { token: await mint(repo.bedstoneId, ["read"], { nowMs, ttlMs: HOUR_MS }) }),
    };
    await sleep(1_000);
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "before", tree), tree.blobs));
    await waitFor("the first event", () => Object.values(subscribers).every(({ events }) => events.length === 1));
    harness.clock.advance(120_000);
    withdrawn.add("old");
    must(await submit(repo, await makeStage(repo, "after", tree), tree.blobs));
    await waitFor("the second event", () => subscribers.valid.events.length === 2);
    await sleep(500);
    expect([subscribers.expiring.events.length, subscribers.withdrawn.events.length]).toEqual([1, 1]);
    for (const { connection } of Object.values(subscribers)) await connection.dispose();
  });

  it("holds: a client call to bedstoneCleanup collects nothing", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree, { extra: { ttl_ms: 60_000 } }), tree.blobs));
    harness.clock.advance(2 * HOUR_MS);
    await (repo.handle as unknown as { bedstoneCleanup(...args: unknown[]): Promise<unknown> }).bedstoneCleanup({ fireId: "x" });
    expect(await count(repo, "stages")).toBe(1);
  });
});
