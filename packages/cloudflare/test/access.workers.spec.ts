import { env, listDurableObjectIds, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { issueTokenEd25519, issueTokenHs256, verifyToken } from "../src/tokens.js";
import { ALL, answerOf, Client, core, kit, newLog, ORIGIN, token, type Loose } from "./host.js";

describe("access tokens", () => {
  it("opens no Durable Object for a request without a genuine token", async () => {
    const claims = { repoKey: "nobody", subject: "x", scopes: ALL, issuedAt: 0, expiresAt: Date.now() + 60_000 };
    const tokens = [
      undefined, "x", "bst3.hs256.e30.e30", await issueTokenHs256(claims, "another-secret-of-at-least-32-bytes!"),
      await token({ repoKey: "nobody", expiresAt: Date.now() - 1 }), await token({ repoKey: "nobody", issuedAt: Date.now() + 60_000 }),
      await token({ repoKey: "other" }),
    ];
    for (const held of tokens) {
      for (const [method, path] of [["GET", "/state"], ["POST", "/artifacts"], ["PUT", "/blobs"], ["POST", "/erase"]] as const) {
        const headers = held === undefined ? {} : { authorization: `Bearer ${held}` };
        const response = await SELF.fetch(`${ORIGIN}/repos/nobody${path}`, { method, headers, ...(method === "GET" ? {} : { body: "{}" }) });
        expect(await answerOf(response)).toMatchObject({ status: 401, code: "Unauthorized" });
      }
    }
    expect(await listDurableObjectIds(env.BEDSTONE_DO)).toEqual([]);
  });

  it("checks Ed25519 tokens against the public key", async () => {
    const pair = (await crypto.subtle.generateKey("Ed25519", true, ["sign", "verify"])) as CryptoKeyPair;
    const ed25519PublicKey = core.bytesToBase64Url(new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer));
    const claims = { repoKey: "r", subject: "x", scopes: ["read"] as const, issuedAt: 1, expiresAt: 10 };
    const held = await issueTokenEd25519(claims, pair.privateKey);
    expect(await verifyToken(held, { ed25519PublicKey }, 5)).toEqual({ ok: true, value: claims });
    for (const at of [0, 10]) expect((await verifyToken(held, { ed25519PublicKey }, at)).ok).toBe(false);
    expect((await verifyToken(held, { hmacSecret: env.BEDSTONE_TOKEN_HMAC_SECRET! }, 5)).ok).toBe(false);
  });

  it("is for one repository, by name and by ID", async () => {
    const log = await newLog();
    const client = new Client("bound");
    await client.follow(log);
    const code = async (claims: object): Promise<string> => (await new Client("bound", claims).get("/state")).code;
    expect(await code({ repoId: log.repoId })).toBe("ok");
    expect(await code({ repoId: log.repoId, repoKey: "bound" })).toBe("ok");
    const other = `bedstone:${"0".repeat(64)}`;
    expect(await code({ repoId: other })).toBe("Unauthorized");
    expect(await code({ repoId: other, repoKey: "bound" })).toBe("Unauthorized");
    // A token with only an ID cannot create the repository under a name that is free.
    const free = new Client("free-name", { repoId: log.repoId });
    expect((await free.submit(log.entries[0])).code).toBe("Unauthorized");
    expect((await free.put("x")).code).toBe("Unauthorized");
  });

  it("refuses a token outside its scope before any verification step runs", async () => {
    const log = await newLog();
    const client = new Client("scopes");
    await client.follow(log);
    const open = await log.stage();
    await client.follow(log, 1);
    const body = await log.commitBody();
    const delegation = await log.make("delegation", await log.delegationBody());
    const samples: [string, Loose][] = [
      ["stage", await log.make("stage", await log.stageBody(), { by: "builder" })],
      ["approve", await log.make("approval", log.approvalBody(open), { by: "reviewer" })],
      ["record", await log.make("record", log.recordBody(), { by: "auditor" })],
      ["promote", await log.make("commit", body)],
      ["promote", delegation],
    ];
    await client.uploadAll(log);
    await client.inside((host) => {
      host.calls = 0;
      const { verify } = host;
      host.verify = (...given: unknown[]) => (host.calls++, verify.apply(host, given));
    });
    for (const [scope, entry] of samples) {
      for (const held of [...ALL, "admin" as const].filter((name) => name !== scope)) {
        expect([held, (await client.as({ scopes: [held] }).submit(entry)).code]).toEqual([held, "Forbidden"]);
      }
    }
    expect(await client.inside((host) => host.calls)).toBe(0);
    for (const [scope, entry] of samples) {
      expect([scope, (await client.as({ scopes: [scope as "stage"] }).submit(entry)).code]).toEqual([scope, "ok"]);
    }

    const admin = client.as({ scopes: ["admin"] });
    for (const path of ["/state", "/resources", "/telemetry", "/bundle"]) expect((await admin.get(path)).code).toBe("Forbidden");
    const all = client.as({ scopes: ALL });
    for (const path of ["/gc-stages", "/verify-and-rebuild", "/erase", "/tokens"]) expect((await all.post(path, {})).code).toBe("Forbidden");
    expect((await client.as({ scopes: ["read"] }).get("/telemetry")).code).toBe("Forbidden");
    expect((await client.as({ scopes: ["approve"] }).put("x")).code).toBe("Forbidden");
  });

  it("confines a token to refs and paths", async () => {
    const log = await newLog();
    await log.commit({ ref: "side", files: { "docs/a.md": "a\n", "src/b.ts": "b\n" } });
    const client = new Client("confined");
    await client.follow(log);
    const inside = client.as({ refs: ["side"], pathPrefixes: ["docs"] });
    const byRef = client.as({ refs: ["side"] });
    const code = async (of: Client, path: string): Promise<string> => (await of.get(path)).code;
    for (const path of ["/files?ref=side&prefix=docs", "/files/docs/a.md?ref=side", "/blame?ref=side&path=docs/a.md", "/refs", "/fingerprint", "/resources"]) {
      expect([path, await code(inside, path)]).toEqual([path, "ok"]);
    }
    const outside = [
      "/files?ref=side", "/files?ref=main&prefix=docs", `/files?digest=${log.heads.side}&prefix=docs`, "/files/src/b.ts?ref=side", "/state", "/timeline",
      "/stages?targetRef=side", "/bundle", "/search?q=a", "/explain?ref=side", `/artifacts/${log.heads.side}`, "/telemetry", "/checkpoint",
    ];
    for (const path of outside) expect([path, await code(inside, path)]).toEqual([path, "Forbidden"]);
    expect(await code(byRef, "/stages?targetRef=side")).toBe("ok");
    expect(await code(byRef, "/stages")).toBe("Forbidden");
    expect((await byRef.get("/refs")).value.refs.map(({ ref }: Loose) => ref)).toEqual(["side"]);

    const stage = async (body: object): Promise<string> => {
      const made = await log.make("stage", await log.stageBody(body), { by: "builder" });
      await client.uploadAll(log);
      return (await inside.submit(made)).code;
    };
    expect(await stage({ ref: "side", delta: { set: { "docs/a.md": "new\n" } } })).toBe("ok");
    expect(await stage({ ref: "side", files: { "docs/a.md": "full\n", "src/b.ts": "b\n" } })).toBe("ok");
    expect(await stage({ ref: "side", delta: { set: { "src/b.ts": "new\n" } } })).toBe("Forbidden");
    expect(await stage({ ref: "side", files: { "docs/a.md": "a\n" } })).toBe("Forbidden");
    expect(await stage({ ref: "main", delta: { set: { "docs/a.md": "new\n" } } })).toBe("Forbidden");
    const record = (targets: string[]): Promise<Loose> => log.make("record", log.recordBody({ targets }), { by: "auditor" });
    expect((await byRef.submit(await record([log.heads.side]))).code).toBe("ok");
    expect((await byRef.submit(await record([log.heads.main]))).code).toBe("Forbidden");
    expect((await byRef.submit(await record([]))).code).toBe("Forbidden");
    // Whether a digest exists is not told.
    expect((await byRef.submit(await record(["0".repeat(64)]))).code).toBe("Forbidden");
    expect((await inside.submit(await log.make("policy", await log.policyBody({ maxDelegationTtlMs: 5 })))).code).toBe("Forbidden");
  });

  it("takes the blobs of an inception before the repository exists, from a token for that name alone", async () => {
    for (const isAlias of [true, false]) {
      const log = await newLog({ files: { "a.txt": "a\n", "big.bin": "b".repeat(300_000) } });
      const [name, claims] = isAlias ? ["fresh", { repoKey: "fresh" }] : [log.repoId, { repoId: log.repoId }];
      const client = new Client(name, { ...claims, scopes: ["promote"] });
      // Nothing is accepted, and nothing is created, for a token that is for something else.
      for (const other of [{ repoKey: "other" }, { repoId: `bedstone:${"0".repeat(64)}` }]) {
        expect((await new Client(name, other).put("x", `/blobs/${"0".repeat(64)}`)).code).toBe("Unauthorized");
      }
      const anonymous = await client.fetch("/blobs", { method: "PUT", body: "x", headers: { authorization: "" } });
      expect((await answerOf(anonymous)).status).toBe(401);
      for (const scope of ["read", "approve", "admin"] as const) {
        expect((await client.as({ scopes: [scope] }).put("x")).code).toBe("Forbidden");
      }
      expect((await client.put("x", `/blobs/${"0".repeat(64)}`)).code).toBe("DigestMismatch");
      for (const [sha256, bytes] of log.blobs as Map<string, Uint8Array>) {
        for (const path of [`/blobs/${sha256}`, "/blobs"]) {
          expect((await client.put(bytes, path)).value).toEqual({ sha256, size: bytes.length });
        }
      }
      const reader = new Client(name, claims);
      expect((await reader.get("/state")).code).toBe("NotFound");
      expect((await client.submit(log.entries[0])).code).toBe("ok");
      expect((await reader.get("/files?ref=main")).value.files).toHaveLength(2);
    }
  });

  it("issues tokens for this repository, and never an admin token", async () => {
    const admin = new Client("issuer", { repoKey: "issuer", scopes: ["admin"] });
    const wanted = { subject: "ci", scopes: ["promote", "read"], ttlMs: 60_000 };
    // Until the repository exists there is nothing that a token could be for.
    expect((await admin.post("/tokens", wanted)).code).toBe("NotFound");
    const log = await newLog();
    await new Client("issuer").follow(log);
    const issued = await admin.post("/tokens", wanted);
    expect(issued.value.expiresAt).toBeGreaterThan(Date.now());
    const use = async (path: string, init: RequestInit = {}) =>
      answerOf(await SELF.fetch(`${ORIGIN}/repos/issuer${path}`, { ...init, headers: { authorization: `Bearer ${issued.value.token}` } }));
    const commit = await log.make("commit", await log.commitBody());
    for (const bytes of log.blobs.values()) expect((await use("/blobs", { method: "PUT", body: bytes })).code).toBe("ok");
    expect((await use("/artifacts", { method: "POST", body: kit.jcs(commit.artifact) })).code).toBe("ok");
    expect((await use("/state")).code).toBe("ok");
    for (const body of [{ scopes: ["read"] }, { subject: "x", scopes: ["admin"] }, { subject: "x", scopes: ["read"], ttlMs: 0 },
      { subject: "x", scopes: ["read"], repoId: log.repoId }, { subject: "x", scopes: ["read"], more: 1 }, { subject: "x", scopes: [] }]) {
      expect((await admin.post("/tokens", body)).code).toBe("InvalidManifest");
    }
  });
});
