import { describe, expect, it } from "vitest";
import { createToken, repoKeyForActor, type BedstoneEvent } from "../src/index.js";
import { TokenVerifier } from "../src/tokens.js";
import {
  ALL_SCOPES,
  codeOf,
  core,
  count,
  createRepo,
  forge,
  HMAC_SECRET,
  HOUR_MS,
  json,
  kit,
  makeRevocation,
  MINUTE_MS,
  mint,
  must,
  post,
  push,
  request,
  sleep,
  startHarness,
  sync,
  waitFor,
  type Harness,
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

const ZERO = "0".repeat(64);
/** One request for every route, with the scope it needs. */
const ROUTES = [
  ["GET", `/artifacts/${ZERO}`, "read"],
  ["GET", `/blobs/${ZERO}`, "read"],
  ["GET", "/files?ref=main", "read"],
  ["GET", "/files/a.txt?ref=main", "read"],
  ["GET", "/log?ref=main&start=0&end=1", "read"],
  ["GET", "/state", "read"],
  ["GET", "/fingerprint", "read"],
  ["GET", "/refs", "read"],
  ["GET", "/stages", "read"],
  ["GET", `/stages/${ZERO}/gates`, "read"],
  ["GET", "/timeline", "read"],
  ["GET", `/diff?from=${ZERO}&to=${ZERO}`, "read"],
  ["GET", "/blame?ref=main&path=a.txt", "read"],
  ["GET", "/explain?ref=main", "read"],
  ["GET", "/search?q=x", "read"],
  ["GET", "/bundle", "read"],
  ["GET", "/checkpoint", "read"],
  ["GET", "/checkpoints?afterVersion=0", "read"],
  ["GET", "/resources", "read"],
  ["GET", "/telemetry", "telemetry"],
  ["POST", "/inception", "promote"],
  ["POST", "/artifacts", "promote"],
  ["PUT", "/blobs", "stage"],
  ["POST", "/gc-stages", "admin"],
  ["POST", "/verify-and-rebuild", "admin"],
  ["POST", "/tokens", "admin"],
  ["POST", "/erase", "admin"],
] as const;

/** Counts signature checks other than those of access tokens. */
function countVerifications(t: { onTestFinished(run: () => void): void }) {
  const { verify } = crypto.subtle;
  const seen = { count: 0 };
  t.onTestFinished(() => void Object.assign(crypto.subtle, { verify }));
  Object.assign(crypto.subtle, {
    verify: (...args: any[]) => {
      if (args[0] !== "HMAC") seen.count++;
      return (verify as any).apply(crypto.subtle, args);
    },
  });
  return seen;
}

describe("access tokens", () => {
  it("RIVET-12, RIV-07: every route refuses other callers the same way, before it looks at anything", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness);
    const other = await createRepo(harness);
    const fresh = { ...repo, actions: harness.client.bedstone.getOrCreate([`fresh-${crypto.randomUUID()}`]) } as Repo;
    const nowMs = repo.clock.now();
    const strangers: readonly (string | null)[] = [
      null,
      "nonsense",
      other.token,
      await repo.mint({ scopes: ALL_SCOPES, issuedAt: nowMs - HOUR_MS }, MINUTE_MS),
      await repo.mint({ scopes: ALL_SCOPES, issuedAt: nowMs + MINUTE_MS }),
      await mint({ repoId: other.repoId, scopes: ALL_SCOPES }, nowMs),
      must(await createToken({ repoKey: repo.key, subject: "x", scopes: ["read"] }, { hmacSecret: `${HMAC_SECRET}-of-someone-else` })),
    ];
    // An actor checks the key types of the runtime once, when it starts.
    await json(fresh, "/health", {}, null);
    const signatures = countVerifications(t);
    const stage = kit.jcs((await repo.log.make("stage", await repo.log.stageBody(), { by: "builder" })).artifact);
    for (const [method, path, scope] of ROUTES) {
      const init = { method, ...(method === "GET" ? {} : { body: stage }) };
      for (const token of strangers) {
        const { status, body } = await json(repo, path, init, token);
        expect([path, status, body.error.code]).toEqual([path, 401, "Unauthorized"]);
      }
      const others = (["read", "stage", "telemetry", "admin"] as const).filter((name) => name !== scope);
      const { status, body } = await json(repo, path, init, await repo.mint({ scopes: others.filter((name) => scope !== "promote" || name !== "stage") }));
      expect([path, status, body.error.code]).toEqual([path, 403, "Forbidden"]);
      const early = await json(fresh, path, init, await mint({ repoId: repo.repoId, scopes: [scope] }, nowMs));
      expect([path, early.status]).toEqual([path, 401]);
    }
    expect(signatures.count).toBe(0);
  });

  it("limits each kind of artifact to the scope for it", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log } = repo;
    const stage = await log.stage();
    await sync(repo);
    const kinds = {
      stage: await log.make("stage", await log.stageBody(), { by: "builder" }),
      approve: await log.make("approval", log.approvalBody(stage), { by: "reviewer" }),
      record: await log.make("record", log.recordBody()),
      promote: await makeRevocation(repo),
    };
    const signatures = countVerifications(t);
    for (const [needed, entry] of Object.entries(kinds)) {
      const token = await repo.mint({ scopes: ALL_SCOPES.filter((scope) => scope !== needed) });
      for (const { sha256 } of core.namedBlobs(entry.artifact)) must(await repo.actions.putBlob(log.blobs.get(sha256)));
      expect([needed, codeOf(await repo.as(token).submitArtifact(entry.artifact))]).toEqual([needed, "Forbidden"]);
    }
    expect(signatures.count).toBe(0);
    for (const [needed, entry] of Object.entries(kinds)) {
      const as = repo.as(await repo.mint({ scopes: [needed as "stage"] }));
      expect([needed, codeOf(await as.submitArtifact(entry.artifact))]).toEqual([needed, "ok"]);
    }
  });

  it("confines a token to its refs and paths", async (t) => {
    const repo = await createRepo(await startHarness(t), { refModes: { events: "log" } });
    const { log } = repo;
    await log.commit({ files: { "src/a.txt": "a\n", "docs/b.txt": "b\n" } });
    await log.commit({ ref: "side", files: { "c.txt": "c\n" } });
    await log.commit({ ref: "events" });
    const onMain = await log.stage({ files: { "src/a.txt": "a2\n", "docs/b.txt": "b\n" } });
    const onSide = await log.stage({ ref: "side" });
    await sync(repo);
    const byRef = await repo.mint({ scopes: ALL_SCOPES, refs: ["main"] });
    const byPath = await repo.mint({ scopes: ALL_SCOPES, refs: ["main", "events"], pathPrefixes: ["src"] });
    const reads = [
      ["/files?ref=main", 200, 403],
      ["/files?ref=main&prefix=src", 200, 200],
      ["/files?ref=main&prefix=docs", 200, 403],
      ["/files?ref=side", 403, 403],
      [`/files?digest=${onMain}`, 403, 403],
      ["/files/src/a.txt?ref=main", 200, 200],
      ["/files/docs/b.txt?ref=main", 200, 403],
      ["/blame?ref=main&path=src/a.txt", 200, 200],
      ["/blame?ref=main&path=docs/b.txt", 200, 403],
      ["/log?ref=events&start=0&end=1", 403, 403],
      ["/stages?targetRef=main", 200, 403],
      ["/stages?targetRef=side", 403, 403],
      ["/stages", 403, 403],
      ["/fingerprint", 200, 200],
      ["/resources", 200, 200],
      ["/state", 403, 403],
      ["/timeline?ref=main", 403, 403],
      ["/search?q=a&ref=main", 403, 403],
      ["/bundle", 403, 403],
      ["/explain?ref=main", 403, 403],
      [`/artifacts/${onMain}`, 403, 403],
    ] as const;
    for (const [path, ref, prefix] of reads) {
      expect([path, ...(await Promise.all([byRef, byPath].map(async (token) => (await request(repo, path, {}, token)).status)))]).toEqual([path, ref, prefix]);
    }
    expect((await json(repo, "/refs", {}, byRef)).body.value.refs.map(({ ref }: { ref: string }) => ref)).toEqual(["main"]);

    const stage = async (body: any) => log.make("stage", await log.stageBody(body), { by: "builder" });
    const writes: readonly (readonly [string, { artifact: any; digest: string }, string, string])[] = [
      ["inside src", await stage({ delta: { set: { "src/new.txt": "n\n" } } }), "ok", "ok"],
      ["inside docs", await stage({ delta: { set: { "docs/new.txt": "n\n" } } }), "ok", "Forbidden"],
      ["both", await stage({ files: { "src/a.txt": "x\n" } }), "ok", "Forbidden"],
      ["side", await stage({ ref: "side", files: { "src/a.txt": "x\n" } }), "Forbidden", "Forbidden"],
      ["log mode", await stage({ ref: "events" }), "Forbidden", "Forbidden"],
      ["approval", await log.make("approval", log.approvalBody(onMain), { by: "reviewer" }), "ok", "Forbidden"],
      ["approval on side", await log.make("approval", log.approvalBody(onSide), { by: "reviewer" }), "Forbidden", "Forbidden"],
      ["record", await log.make("record", log.recordBody({ targets: [onMain], ephemeral: true })), "ok", "Forbidden"],
      ["record without a target", await log.make("record", log.recordBody()), "Forbidden", "Forbidden"],
      ["policy", await log.make("policy", await log.policyBody({ reason: "r" })), "Forbidden", "Forbidden"],
      ["revocation", await makeRevocation(repo), "Forbidden", "Forbidden"],
    ];
    for (const [name, entry, ref, prefix] of writes) {
      expect([name, codeOf(await push(repo, entry, repo.as(byPath)))]).toEqual([name, prefix]);
      if (prefix !== "ok") expect([name, codeOf(await push(repo, entry, repo.as(byRef)))]).toEqual([name, ref]);
    }
  });

  it("tells a token confined to paths nothing about what another ref holds", async (t) => {
    const shared = { "docs/a.md": "a\n", "src/b.ts": "b\n" };
    const onMain = { ...shared, "docs/main-only.md": "m\n" };
    const repo = await createRepo(await startHarness(t), { refModes: { events: "log" }, files: shared });
    const { log } = repo;
    const inception = log.heads.main;
    await log.commit({ files: onMain });
    await log.commit({ ref: "side", files: shared });
    await log.commit({ ref: "events" });
    const staged = await log.stage({ delta: { set: { "docs/staged.md": "s\n" } } });
    const collected = await log.stage({ ref: "side", delta: { set: { "docs/gone.md": "g\n" } }, ttlMs: MINUTE_MS });
    await sync(repo);
    const inside = repo.as(await repo.mint({ scopes: ALL_SCOPES, refs: ["side"], pathPrefixes: ["docs"] }));
    const both = repo.as(await repo.mint({ scopes: ALL_SCOPES, refs: ["main", "side"], pathPrefixes: ["docs"] }));

    type Made = { artifact: any; digest: string };
    type Edit = (unsigned: any) => any;
    const unknown = "f".repeat(64);
    const based = (baseCommit?: string): Edit => (unsigned) => {
      const { baseCommit: _, ...rest } = unsigned;
      return baseCommit === undefined ? rest : { ...rest, baseCommit };
    };
    const stage = async (body: object, edit?: Edit): Promise<Made> =>
      log.make("stage", await log.stageBody({ ref: "side", ...body }), { by: "builder", edit });
    const commit = async (body: object, edit?: Edit): Promise<Made> => log.make("commit", await log.commitBody({ ref: "side", ...body }), { edit });
    const promote = async (of: string, body: object, edit?: Edit): Promise<Made> => log.make("promote", await log.promoteBody(of, body), { edit });
    const probe = { delta: { set: { "docs/probe.md": "p\n" } } };
    const only = { files: { "docs/only.md": "o\n" } };

    // What is asked of a digest that nobody holds, and then of one that another ref holds.
    const outside: readonly (readonly [string, Made, Made])[] = [
      ["a delta", await stage({ ...probe, base: log.heads.main }, based(unknown)), await stage({ ...probe, base: log.heads.main })],
      ["a tree in full", await stage({ files: onMain }, based(unknown)), await stage({ files: onMain, base: log.heads.main })],
      ["the inception", await stage({ files: shared }, based(unknown)), await stage({ files: shared, base: inception })],
      ["a log ref", await stage(only, based(unknown)), await stage({ ...only, base: log.heads.events })],
      ["an open stage", await stage(only, based(unknown)), await stage({ ...only, base: staged })],
      ["no base", await stage(only, based(unknown)), await stage(only, based())],
      ["a commit", await commit({ files: onMain }, (unsigned) => ({ ...unsigned, parents: [unknown] })), await commit({ files: onMain, parents: [log.heads.main] })],
      ["a commit without a parent", await commit(only, (unsigned) => ({ ...unsigned, parents: [unknown] })), await commit(only, (unsigned) => ({ ...unsigned, parents: [] }))],
      [
        "a promotion",
        await promote(staged, { ref: "side", parents: [log.heads.side] }, (unsigned) => ({ ...unsigned, sourceStages: [unknown] })),
        await promote(staged, { ref: "side", parents: [log.heads.side] }),
      ],
      [
        "a promotion from another ref",
        await promote(collected, {}, (unsigned) => ({ ...unsigned, parents: [unknown] })),
        await promote(collected, { parents: [log.heads.main] }),
      ],
    ];
    const landing = await promote(collected, {});
    const allowed = await stage(probe);
    const branch = await stage({ files: onMain, base: log.heads.main, summary: "A branch from a listed ref" });
    const fromInception = await stage({ files: shared, base: inception, summary: "A branch from the inception" });

    for (const [name, absent, held] of outside) {
      const refused = await push(repo, absent, inside);
      expect([name, refused.ok, codeOf(refused)]).toEqual([name, false, "Forbidden"]);
      expect([name, await push(repo, held, inside)]).toEqual([name, refused]);
    }

    // A stage that was collected is one that the repository does not hold.
    repo.clock.advance(HOUR_MS);
    expect(must(await repo.admin.gcStages())).toMatchObject({ collectedStages: 1 });
    expect(codeOf(await push(repo, landing))).toBe("StageCollected");
    expect(await push(repo, landing, inside)).toEqual(await push(repo, outside[0]![1], inside));

    // What is inside is still taken: a change to the ref itself, and a branch from a ref that the token lists.
    expect(codeOf(await push(repo, allowed, inside))).toBe("ok");
    expect(codeOf(await push(repo, branch, inside))).toBe("Forbidden");
    expect(codeOf(await push(repo, branch, both))).toBe("ok");
    expect(codeOf(await push(repo, fromInception, both))).toBe("ok");
  });

  it("lets a token that names paths and no refs write where the head of main is still the inception artifact", async (t) => {
    const repo = await createRepo(await startHarness(t), { files: { "docs/a.md": "a\n", "src/b.ts": "b\n" } });
    const { log } = repo;
    const inception = log.heads.main;
    // Without refs every ref is listed, main among them, so the tree of the inception artifact is one it may change.
    const byPath = repo.as(await repo.mint({ scopes: ALL_SCOPES, pathPrefixes: ["docs"] }));
    const stage = async (body: object) => log.make("stage", await log.stageBody(body), { by: "builder" });
    const inside = await stage({ delta: { set: { "docs/new.md": "n\n" } } });
    const outside = await stage({ delta: { set: { "src/new.ts": "n\n" } } });
    const branch = await stage({ ref: "side", files: { "docs/a.md": "a\n", "src/b.ts": "b\n", "docs/side.md": "s\n" }, base: inception });
    const commit = await log.make("commit", await log.commitBody({ delta: { set: { "docs/committed.md": "c\n" } } }));
    for (const made of [inside, outside, branch, commit]) expect([made.artifact.baseCommit ?? made.artifact.parents[0]]).toEqual([inception]);

    expect(codeOf(await push(repo, outside, byPath))).toBe("Forbidden");
    expect(codeOf(await push(repo, inside, byPath))).toBe("ok");
    expect(codeOf(await push(repo, branch, byPath))).toBe("ok");
    log.add(inside);
    const promotion = await log.make("promote", await log.promoteBody(inside.digest));
    expect(codeOf(await push(repo, promotion, byPath))).toBe("ok");
    expect(codeOf(await push(repo, commit, byPath))).not.toBe("Forbidden");
  });

  it("RIVET-07: a token for one actor key cannot create or use a repository under another", async (t) => {
    const harness = await startHarness(t);
    const a = await createRepo(harness);
    const key = ["tenant", `customer-${crypto.randomUUID()}`];
    const create = async (claims: object) => {
      const token = await mint({ scopes: ["promote"], ...claims }, harness.clock.now());
      const target = harness.client.bedstone.getOrCreate(key, { params: { token } });
      for (const bytes of a.log.blobs.values()) {
        const put = await target.putBlob(bytes);
        if (!put.ok) return put.error.code;
      }
      return codeOf(await target.submitArtifact(a.log.entries[0].artifact));
    };
    expect(await create({ repoKey: a.key })).toBe("Unauthorized");
    expect(await create({ repoId: a.repoId })).toBe("Unauthorized");
    expect(await create({ repoKey: repoKeyForActor(key), repoId: `bedstone:${ZERO}` })).toBe("Unauthorized");
    expect(await create({ repoKey: repoKeyForActor(key), repoId: a.repoId })).toBe("ok");
    expect(new Set([["a", "b"], ["a/b"], ['["a","b"]'], ["a,b"]].map(repoKeyForActor)).size).toBe(4);
    expect(repoKeyForActor("my-repo")).toBe("my-repo");
  });

  it("issues tokens for an admin, and never an admin token", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const admin = await repo.mint({ scopes: ["admin"] });
    const issue = (body: object, token = admin) => json(repo, "/tokens", { method: "POST", body: JSON.stringify(body) }, token);
    const issued = await issue({ subject: "ci", scopes: ["read"], refs: ["main"], ttlMs: MINUTE_MS });
    expect(issued).toMatchObject({ status: 200, body: { value: { expiresAt: repo.clock.now() + MINUTE_MS } } });
    const { token } = issued.body.value;
    expect([(await json(repo, "/refs", {}, token)).status, (await json(repo, "/state", {}, token)).status]).toEqual([200, 403]);
    repo.clock.advance(MINUTE_MS);
    expect((await json(repo, "/refs", {}, token)).status).toBe(401);
    for (const body of [{ subject: "x", scopes: ["read", "admin"] }, { subject: "x", scopes: [] }, { scopes: ["read"] }, { subject: "x", scopes: ["read"], repoId: repo.repoId }]) {
      expect((await issue(body)).body.error.code).toBe("InvalidManifest");
    }
    expect((await issue({ subject: "x", scopes: ["read"] }, repo.token)).status).toBe(403);
  });

  it("verifies rotated secrets and Ed25519 keys", async () => {
    const secrets = ["first-secret-of-at-least-32-bytes!!", "other-secret-of-at-least-32-bytes!!"] as const;
    const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const publicKey = core.bytesToBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey)));
    const verifier = new TokenVerifier({ hmacSecret: secrets, ed25519PublicKeys: [publicKey] });
    const input = { repoKey: "k", subject: "s", scopes: ["read"] as const, issuedAt: 1_000 };
    for (const key of [{ hmacSecret: secrets[0] }, { hmacSecret: secrets[1] }, { ed25519PrivateKey: pair.privateKey }]) {
      const token = must(await createToken(input, key));
      expect((await verifier.verify(token, 1_000))?.claims).toMatchObject({ subject: "s" });
      const [prefix, payload, signature] = token.split(".");
      const widened = core.bytesToBase64Url(new TextEncoder().encode(Buffer.from(payload!, "base64url").toString().replace("read", "admin")));
      expect(await verifier.verify([prefix, widened, signature].join("."), 1_000)).toBeUndefined();
    }
    expect(await verifier.verify(must(await createToken(input, { hmacSecret: "third-secret-of-at-least-32-bytes!!" })), 1_000)).toBeUndefined();
    expect(() => new TokenVerifier({})).toThrow();
    expect(() => new TokenVerifier({ hmacSecret: "short" })).toThrow("32 bytes");
  });
});

describe("refusals", () => {
  it("RIV-06: name the active policy only to a token that may read", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log } = repo;
    const stale = await log.make("stage", await log.stageBody(), { by: "builder" });
    await log.setPolicy({ reason: "no change" });
    await sync(repo);
    const blind = await repo.mint({ scopes: ["stage"] });
    for (const bytes of log.blobs.values()) must(await repo.actions.putBlob(bytes));
    expect((await post(repo, stale.artifact)).body.error).toMatchObject({ code: "PolicyRefStale", expected: log.policyDigest });
    const { body } = await post(repo, stale.artifact, blind);
    expect(body.error.code).toBe("PolicyRefStale");
    expect(JSON.stringify(body)).not.toContain(log.policyDigest);
  });
});

describe("write allowances", () => {
  it("RIVET-02: replays spend their token's allowance and nothing that other writers share", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxWritesPerWindow: 6, signerMaxWritesPerWindow: 6 } });
    const repo = await createRepo(harness);
    const victim = await repo.log.stage();
    await sync(repo);
    const attacker = repo.as(await repo.mint({ scopes: ["stage"], subject: "attacker" }));
    const codes: string[] = [];
    for (let i = 0; i < 9; i++) codes.push(codeOf(await attacker.submitArtifact(repo.log.get(victim))));
    expect(codes).toEqual([...Array(6).fill("DuplicateArtifact"), ...Array(3).fill("RateLimited")]);
    await repo.log.stage();
    await sync(repo);
    must(await push(repo, await makeRevocation(repo)));
  });

  it("RIVET-08, RIVET-06: forged submissions use up their own token's allowance, also when they are concurrent", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { signerMaxWritesPerWindow: 5 } });
    const repo = await createRepo(harness);
    const attacker = repo.as(await repo.mint({ scopes: ["stage"], subject: "same" }, HOUR_MS));
    const honest = repo.as(await repo.mint({ scopes: ["stage"], subject: "same" }, 2 * HOUR_MS));
    const forged = await Promise.all(Array.from({ length: 40 }, () => forge(repo)));
    const codes = (await Promise.all(forged.map(({ artifact }) => attacker.submitArtifact(artifact)))).map(codeOf);
    expect(codes.filter((code) => code === "SignatureInvalid")).toHaveLength(5);
    expect(codes.filter((code) => code === "RateLimited")).toHaveLength(35);
    // Accepted artifacts give their allowance back.
    for (let i = 0; i < 4; i++) must(await push(repo, await repo.log.make("stage", await repo.log.stageBody({ summary: `${i}` }), { by: "builder" }), honest));
    expect(codeOf(await honest.submitArtifact(forged[0]!.artifact))).toBe("SignatureInvalid");
  });

  it("RIV-04: no number of forged or refused writes keeps a revocation or a policy out", async (t) => {
    const limits = { repoMaxWritesPerWindow: 3, signerMaxWritesPerWindow: 2, repoMaxIngressBytesPerWindow: 10_000, rateWindowMs: 600_000 };
    const repo = await createRepo(await startHarness(t, { resourceLimits: limits }));
    for (const kind of ["revocation", "stage"]) {
      const body = kind === "revocation" ? { keyIds: ["auditor"], reason: "x" } : undefined;
      for (let i = 0; i < 6; i++) expect((await post(repo, (await forge(repo, kind, body)).artifact)).status).not.toBe(200);
    }
    expect((await post(repo, (await makeRevocation(repo)).artifact)).status).toBe(200);
    expect((await post(repo, (await repo.log.make("policy", await repo.log.policyBody({ reason: "recover" }))).artifact)).status).toBe(200);
  });

  it("RIV-05, RIVET-05: meters reads, telemetry, and maintenance", async (t) => {
    const harness = await startHarness(t, { resourceLimits: { repoMaxRequestsPerWindow: 2, rateWindowMs: 600_000 } });
    const limited = [200, 200, 429, 429];
    for (const [method, path, scope] of [
      ["GET", "/refs", "read"],
      ["GET", "/resources", "read"],
      ["GET", "/telemetry", "telemetry"],
      ["POST", "/gc-stages", "admin"],
      ["POST", "/verify-and-rebuild", "admin"],
    ] as const) {
      const repo = await createRepo(harness);
      const token = await repo.mint({ scopes: [scope] });
      expect([path, await statuses(4, () => request(repo, path, { method }, token))]).toEqual([path, limited]);
      // Operators pay from an allowance of their own. Readers share one.
      const second = await repo.mint({ scopes: [scope], subject: "second" });
      expect([path, await statuses(1, () => request(repo, path, { method }, second))]).toEqual([path, [scope === "read" ? 429 : 200]]);
    }
  });
});

describe("connections", () => {
  const connect = (harness: Harness, repo: Repo, params: Record<string, unknown>, subscribe = true) => {
    const events: BedstoneEvent[] = [];
    const connection = harness.client.bedstone.getOrCreate([repo.key], { params }).connect();
    if (subscribe) connection.on("bedstone:event", (event) => void events.push(event as BedstoneEvent));
    connection.onError(() => {});
    return { events, connection };
  };
  const countConnections = (repo: Repo): Promise<number> => (repo.actions as any).countConnections();
  const counting = { countConnections: (c: any) => c.conns.size };
  const addStage = async (repo: Repo) => {
    await repo.log.stage({}, { by: "builder", at: repo.clock.now() });
    await sync(repo);
  };

  it("RIVET-15: only an unconfined read token for this repository can hold a connection", async (t) => {
    const harness = await startHarness(t, { broadcastEvents: true }, counting);
    const repo = await createRepo(harness);
    const other = await createRepo(harness);
    const tokens = [
      other.token,
      await repo.mint({ scopes: ["read"], issuedAt: harness.clock.now() - HOUR_MS }, MINUTE_MS),
      await repo.mint({ scopes: ["stage", "approve", "record", "promote", "telemetry", "admin"] }),
      await repo.mint({ scopes: ["read"], refs: ["main"] }),
      "nonsense",
    ];
    const refused = [{}, ...tokens.map((token) => ({ token }))].flatMap((params) =>
      [true, false].map((subscribe) => connect(harness, repo, params, subscribe)));
    const reader = connect(harness, repo, { token: repo.token });
    must(await reader.connection.getState());
    await sleep(1_500);
    // The reader, and the call that asks.
    expect(await countConnections(repo)).toBe(2);
    await addStage(repo);
    await waitFor("the reader's event", () => reader.events.length === 1);
    await sleep(500);
    for (const { events } of refused) expect(events).toEqual([]);
    for (const { connection } of [...refused, reader]) await connection.dispose();
  });

  it("RIVET-15: a reader keeps one connection when the read allowance is spent", async (t) => {
    const harness = await startHarness(t, { broadcastEvents: true, resourceLimits: { repoMaxRequestsPerWindow: 4 } }, counting);
    const repo = await createRepo(harness);
    const stage = await repo.log.make("stage", await repo.log.stageBody(), { by: "builder" });
    expect(await statuses(5, () => request(repo, "/refs"))).toEqual([200, 200, 200, 200, 429]);
    const reader = connect(harness, repo, { token: repo.token });
    await sleep(1_500);
    expect(await countConnections(repo)).toBe(2);
    must(await push(repo, stage));
    await waitFor("the reader's event", () => reader.events.length === 1);
    await reader.connection.dispose();
  });

  it("RIVET-09: a subscription ends when its token expires", async (t) => {
    const harness = await startHarness(t, { broadcastEvents: true });
    const repo = await createRepo(harness);
    const expiring = connect(harness, repo, { token: await repo.mint({ scopes: ["read"] }, MINUTE_MS) });
    const valid = connect(harness, repo, { token: repo.token });
    await sleep(1_000);
    await addStage(repo);
    await waitFor("the first event", () => [expiring, valid].every(({ events }) => events.length === 1));
    harness.clock.advance(2 * MINUTE_MS);
    await addStage(repo);
    await waitFor("the second event", () => valid.events.length === 2);
    await sleep(500);
    expect(expiring.events).toHaveLength(1);
    for (const { connection } of [expiring, valid]) await connection.dispose();
  });

  it("holds: a client call to the maintenance action collects nothing", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness);
    await repo.log.stage({ ttlMs: MINUTE_MS });
    await sync(repo);
    harness.clock.advance(2 * HOUR_MS);
    await (repo.admin as any).bedstoneMaintenance({ fireId: "x" });
    expect(await count(repo, "artifacts")).toBe(2);
  });
});
