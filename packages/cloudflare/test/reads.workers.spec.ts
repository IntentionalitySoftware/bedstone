import { createExecutionContext, env, waitOnExecutionContext } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import worker from "../src/worker.js";
import { answerOf, Client, core, kit, newLog, ORIGIN, token, type Loose } from "./host.js";

const IMMUTABLE = "private, max-age=31536000, immutable";

describe("reading a repository", () => {
  let log: Loose;
  let client: Client;
  let stage: string;
  let commit: string;

  beforeEach(async () => {
    log = await newLog({ refModes: { events: "log" } });
    client = new Client("reads");
    stage = await log.stage({ files: { "docs/a.md": "alpha beta\n", "docs/b.md": "beta\n", "src/x.ts": "const beta = 1;\n" } });
    commit = await log.promote(stage);
    await log.commit({ ref: "events" });
    await log.commit({ ref: "events" });
    await log.record({ topic: "ticket", payload: { text: "alpha \u202e ticket" } }, { by: "auditor" });
    await client.follow(log);
  });

  const files = (query: string, headers = {}): ReturnType<Client["get"]> => client.get(`/files?${query}`, headers);

  it("sets validators and cache rules by what a response names", async () => {
    const sha256 = log.treeAt(commit)["docs/a.md"].sha256;
    const { value } = await client.get("/fingerprint");
    const expected: [string, string, string][] = [
      [`/artifacts/${stage}`, stage, IMMUTABLE],
      [`/blobs/${sha256}`, sha256, IMMUTABLE],
      [`/files/docs/a.md?digest=${commit}`, sha256, IMMUTABLE],
      ["/files/docs/a.md?ref=main", sha256, "private, no-cache"],
      [`/files?digest=${commit}`, commit, IMMUTABLE],
      ["/files?ref=main", commit, "private, no-cache"],
      ["/state", value.fingerprint.stateFingerprint, "private, no-cache"],
      ["/fingerprint", `${value.fingerprint.stateFingerprint}/${value.logId}/${value.atSeq}`, "private, no-cache"],
    ];
    for (const [path, tag, cache] of expected) {
      const answer = await client.get(path);
      expect([path, answer.status, answer.headers.get("etag"), answer.headers.get("cache-control")]).toEqual([path, 200, `"${tag}"`, cache]);
      const again = await client.fetch(path, { headers: { "if-none-match": `"${tag}"` } });
      expect([path, again.status, await again.text()]).toEqual([path, 304, ""]);
      // The caller is authenticated before validators are compared.
      const anonymous = await client.fetch(path, { headers: { "if-none-match": `"${tag}"`, authorization: "Bearer x" } });
      expect(anonymous.status).toBe(401);
      await anonymous.body?.cancel();
    }
    for (const path of ["/refs", "/stages", "/timeline", "/log?ref=events&start=0&end=2", "/search?q=beta"]) {
      const { headers, code } = await client.get(path);
      expect([path, code, headers.get("etag"), headers.get("cache-control")]).toEqual([path, "ok", null, "no-store"]);
    }
    const gone = await client.get(`/artifacts/${"0".repeat(64)}`);
    expect([gone.status, gone.code, gone.headers.get("cache-control")]).toEqual([404, "NotFound", "no-store"]);
  });

  it("changes the validator of the fingerprint when a stage that is not durable arrives", async () => {
    const before = await client.get("/fingerprint");
    await log.stage({ files: { "c.txt": "c\n" } });
    await client.follow(log, log.entries.length - 1);
    const after = await client.get("/fingerprint", { "if-none-match": before.headers.get("etag")! });
    expect(after.status).toBe(200);
    expect(after.value.fingerprint).toEqual(before.value.fingerprint);
    expect((await client.get("/state")).headers.get("etag")).toBe(`"${before.value.fingerprint.stateFingerprint}"`);
  });

  it("serves artifacts, blobs, and files as they were stored", async () => {
    const { value } = await client.get(`/artifacts/${stage}`);
    expect(value).toEqual({ seq: 2, digest: stage, manifest: log.get(stage) });
    const file = await client.fetch("/files/docs/a.md?ref=main");
    expect(await file.text()).toBe("alpha beta\n");
    expect([file.headers.get("x-bedstone-mode"), file.headers.get("x-bedstone-digest")]).toEqual(["100644", commit]);
    expect((await client.get("/files/docs/none.md?ref=main")).code).toBe("NotFound");
  });

  it("lists files with prefixes, pages, and content", async () => {
    const all = (await files("ref=main")).value;
    expect([all.digest, all.ref, all.treeDigest]).toEqual([commit, "main", log.get(commit).treeDigest]);
    expect(all.files.map(({ path }: Loose) => path)).toEqual(["docs/a.md", "docs/b.md", "src/x.ts"]);
    expect((await files("ref=main&prefix=docs")).value.files).toHaveLength(2);
    expect((await files("ref=main&prefix=none")).value.files).toEqual([]);
    const inline = (await files(`digest=${commit}&inline=8`)).value.files;
    expect(inline.map(({ bytes }: Loose) => bytes && atob(bytes))).toEqual([undefined, "beta\n", undefined]);

    const page = (await files("ref=main&limit=2")).value;
    expect((await files(`ref=main&limit=2&cursor=${page.nextCursor}`)).value.files).toHaveLength(1);
    await log.commit();
    await client.follow(log, log.entries.length - 1);
    expect((await files(`ref=main&cursor=${page.nextCursor}`)).code).toBe("CursorStale");
    expect((await files(`digest=${commit}&cursor=${page.nextCursor}`)).value.files).toHaveLength(1);
  });

  it("refuses unknown, repeated, and malformed parameters, and a subject that is not exactly one", async () => {
    const malformed = [
      "/files", `/files?ref=main&digest=${commit}`, "/files?ref=main&inline=0", "/files?ref=main&limit=1001", "/files?ref=main&x=1",
      "/files?ref=main&ref=main", "/files/docs/a.md", "/blame?ref=main", "/fingerprint?atSeq=0", "/fingerprint?atSeq=x", "/state?include=stages",
      "/search?q=", "/stages?status=promoted", "/timeline?order=up", "/diff?from=x&to=y", "/bundle?sinceSeq=1", "/checkpoints",
    ];
    for (const path of malformed) expect([path, (await client.get(path)).code]).toEqual([path, "InvalidManifest"]);
    expect((await client.get("/fingerprint?atSeq=99")).code).toBe("CursorStale");
    expect((await files("ref=events")).code).toBe("RefModeMismatch");
    expect((await client.get("/changes?from=a&to=b")).code).toBe("NotFound");
  });

  it("returns what the functions of core return", async () => {
    const open = await log.stage({ files: { "open.txt": "open\n" } });
    await log.approve(open, { scope: "security" });
    await client.follow(log, log.entries.length - 2);
    const state = await kit.stateOf(log);
    const inception = log.entries[0].digest;
    const asOfMs = Date.now();
    const expected: [string, unknown][] = [
      [`/diff?from=${inception}&to=${commit}`, core.diff(state, inception, commit)],
      [`/diff?from=${inception}&to=${commit}&content=true`, await core.changes(state, inception, commit, { blobs: log.blobs })],
      ["/log?ref=events&start=0&end=2", core.logEntries(state, "events", 0, 2)],
      ["/blame?ref=main&path=docs/a.md", core.blame(state, { ref: "main" }, "docs/a.md")],
      ["/blame?ref=events&start=0&end=2", core.blame(state, { ref: "events" }, { start: 0, end: 2 })],
      ["/timeline", core.timeline(state)],
      ["/timeline?order=desc&limit=2", core.timeline(state, { order: "desc", limit: 2 })],
      ["/timeline?order=desc&beforeSeq=4&limit=2", core.timeline(state, { order: "desc", limit: 2, beforeSeq: 4 })],
      ["/timeline?ref=main&kind=promote", core.timeline(state, { ref: "main", kind: "promote" })],
      [`/timeline?targetDigest=${stage}`, core.timeline(state, { targetDigest: stage })],
      ["/timeline?topic=ticket&authorKeyId=auditor", core.timeline(state, { topic: "ticket", authorKeyId: "auditor" })],
      [`/stages/${open}/gates?asOfMs=${asOfMs}`, core.evaluateStageGates(state, open, asOfMs)],
    ];
    for (const subject of [{ digest: commit }, { digest: stage }, { digest: open }, { ref: "main" }, { ref: "events" }] as const) {
      const query = Object.entries(subject).map(([name, value]) => `${name}=${value}`).join("");
      const explained = await core.explainArtifact({ state, subject, asOfMs, source: "remote", blobs: log.blobs });
      expected.push([`/explain?${query}&asOfMs=${asOfMs}`, explained]);
    }
    for (const [path, result] of expected) {
      const { value, code } = await client.get(path);
      expect([path, code]).toEqual([path, "ok"]);
      expect(kit.jcs(value), path).toBe(kit.jcs(kit.must(result)));
    }
  });

  it("lists open stages with the status that explain gives them", async () => {
    const open = await log.stage({ ref: "side", files: { "s.txt": "s\n" } });
    const expired = await log.stage({ files: { "t.txt": "t\n" }, ttlMs: 1_000 });
    await log.reject(open);
    await client.follow(log, log.entries.length - 3);
    const { stages, asOfMs } = (await client.get("/stages")).value;
    expect(stages.map(({ digest }: Loose) => digest)).toEqual([open, expired]);
    for (const { digest, status, manifest } of stages) {
      expect(manifest).toBeUndefined();
      expect((await client.get(`/explain?digest=${digest}&asOfMs=${asOfMs}`)).value.status).toBe(status);
    }
    expect((await client.get("/stages?targetRef=side&includeManifest=true")).value.stages[0].manifest).toEqual(log.get(open));
    expect((await client.get("/stages?status=expired")).value.stages).toHaveLength(1);
    const first = (await client.get("/stages?limit=1")).value;
    expect((await client.get(`/stages?limit=1&afterSeq=${first.nextAfterSeq}`)).value.stages[0].digest).toBe(expired);
  });

  it("searches files of one tree and records, with every character literal", async () => {
    const search = async (query: string): Promise<Loose> => (await client.get(`/search?${query}`)).value;
    const all = await search("q=beta");
    expect([all.digest, all.partial]).toEqual([commit, false]);
    expect(all.hits.map(({ path }: Loose) => path)).toEqual(["docs/a.md", "docs/b.md", "src/x.ts"]);
    expect((await search("q=alpha")).hits.map(({ kind }: Loose) => kind)).toEqual(["file", "record"]);
    expect((await search("q=alpha%20beta")).hits).toHaveLength(1);
    expect((await search("q=beta&pathPrefix=src")).hits).toHaveLength(1);
    expect((await search("q=alpha&kinds=record")).hits[0]).toMatchObject({ kind: "record", topic: "ticket", seq: 6 });
    expect((await search("q=alpha%20OR%20zeta")).hits).toEqual([]);
    expect((await search("q=%22%20*%20NEAR(")).hits).toEqual([]);
    expect((await search(`q=beta&digest=${log.entries[0].digest}`)).hits).toEqual([]);
    const page = await search("q=beta&limit=2");
    expect((await search(`q=beta&limit=2&cursor=${page.nextCursor}`)).hits.map(({ path }: Loose) => path)).toEqual(["src/x.ts"]);
  });
});

describe("the host itself", () => {
  const ask = async (path: string, authorization?: string) =>
    answerOf(await worker.fetch(new Request(ORIGIN + path, { headers: authorization ? { authorization } : {} }), env, createExecutionContext()));

  it("reports its health to anyone, and its budgets and capabilities to a token holder", async () => {
    const keyTypes = { "ml-dsa-65": true, "ecdsa-p384": true, "ecdsa-p256": true, ed25519: true, "webauthn-es256": true };
    expect((await ask("/health")).value).toEqual({ status: "ok", protocolVersion: "0.3", crypto: { keyTypes } });
    expect((await ask("/resources")).code).toBe("Unauthorized");
    const { value } = await ask("/resources", `Bearer ${await token({ repoKey: "any" })}`);
    expect(value.crypto.keyTypes).toEqual(keyTypes);
    expect(value.capabilities).toEqual({ search: true, tokens: true, multiRepo: true, edgeBlobCache: false });
    expect(value.budgets).toMatchObject({ inlineBlobMaxBytes: 262_144, maxManifestBytesByKind: { revocation: 1_048_576 } });
    const log = await newLog();
    const client = new Client("resources");
    await client.follow(log);
    expect((await client.get("/resources")).value.usage).toMatchObject({ openStages: 0, capacityBand: "normal" });
  });

  it("lists only the repository that a token may read", async () => {
    const [a, b] = [new Client("repo-a"), new Client("repo-b")];
    const logs = [await newLog({ metadata: { name: "a" } }), await newLog({ metadata: { name: "b" } })];
    await a.follow(logs[0]);
    await b.follow(logs[1]);
    const list = async (query = "", claims = {}) => ask(`/repos${query}`, `Bearer ${await token({ repoKey: "repo-a", ...claims })}`);
    const { value, headers } = await list();
    expect(value.repos).toEqual([
      { repoId: logs[0].repoId, alias: "repo-a", lastSeq: 1, stateFingerprint: (await a.get("/fingerprint")).value.fingerprint.stateFingerprint },
    ]);
    expect(headers.get("cache-control")).toBe("no-store");
    expect((await list(`?afterRepoId=${logs[0].repoId}`)).value.repos).toEqual([]);
    expect((await list("", { repoKey: "repo-none" })).value.repos).toEqual([]);
    expect((await list("", { scopes: ["stage"] })).code).toBe("Forbidden");
    expect((await list("", { refs: ["main"] })).code).toBe("Forbidden");
  });

  it("refuses to run on a malformed configuration", async () => {
    const request = new Request(`${ORIGIN}/repos/x/state`);
    for (const limits of ["{", '{"unknown":1}', '{"maxTreeFiles":"10"}', '{"inlineBlobMaxBytes":1}']) {
      const broken = await worker.fetch(request, { ...env, BEDSTONE_RESOURCE_LIMITS: limits }, createExecutionContext());
      expect(broken.status).toBe(500);
      await broken.body?.cancel();
    }
  });

  it("serves large blobs from the edge cache only to callers it has authorized", async () => {
    const log = await newLog();
    const big = "x".repeat(300_000);
    await log.commit({ files: { "big.txt": big, "small.txt": "s" } });
    const client = new Client("edge");
    await client.follow(log);
    const sha256 = log.treeAt(log.heads.main)["big.txt"].sha256;
    const bucket = { gets: 0 };
    const counted = new Proxy(env.BEDSTONE_BLOBS, {
      get: (target, name) => {
        if (name === "get") bucket.gets++;
        const member = Reflect.get(target, name);
        return typeof member === "function" ? member.bind(target) : member;
      },
    });
    const fetchBlob = async (path: string, claims = {}, headers = {}): Promise<Response> => {
      const ctx = createExecutionContext();
      const authorization = `Bearer ${await token({ repoKey: "edge", ...claims })}`;
      const request = new Request(`${ORIGIN}/repos/edge${path}`, { headers: { authorization, ...headers } });
      const response = await worker.fetch(request, { ...env, BEDSTONE_EDGE_BLOB_CACHE: "true", BEDSTONE_BLOBS: counted }, ctx);
      const copy = new Response(await response.arrayBuffer().then((bytes) => (bytes.byteLength ? bytes : null)), response);
      await waitOnExecutionContext(ctx);
      return copy;
    };
    for (const path of [`/blobs/${sha256}`, "/files/big.txt?ref=main", `/blobs/${sha256}`]) {
      const response = await fetchBlob(path);
      expect([...response.headers.keys()].filter((name) => name.startsWith("x-bedstone-edge"))).toEqual([]);
      expect(response.headers.get("cache-control")).toMatch(/^private/);
      expect(response.headers.get("etag")).toBe(`"${sha256}"`);
      expect((await response.text()).length).toBe(big.length);
    }
    expect(bucket.gets).toBe(1);
    expect((await fetchBlob("/files/small.txt?ref=main")).status).toBe(200);
    expect((await fetchBlob(`/blobs/${sha256}`, {}, { "if-none-match": `"${sha256}"` })).status).toBe(304);
    expect((await fetchBlob(`/blobs/${sha256}`, { scopes: ["stage"] })).status).toBe(403);
    expect((await fetchBlob(`/blobs/${sha256}`, { repoKey: "other" })).status).toBe(401);
    expect((await fetchBlob(`/blobs/${sha256}`, { expiresAt: Date.now() - 1 })).status).toBe(401);
    // A client cannot ask the Durable Object where a blob is.
    const direct = await client.fetch(`/blobs/${sha256}`, { headers: { "x-bedstone-edge-lookup": "1", "x-bedstone-summary": "1" } });
    expect((await direct.text()).length).toBe(big.length);
  });

  it("never caches or serves an altered object, nor a blob of an erased repository", async () => {
    const log = await newLog();
    const big = "y".repeat(300_000);
    await log.commit({ files: { "big.txt": big } });
    const client = new Client("edge-failures");
    await client.follow(log);
    const { sha256 } = log.treeAt(log.heads.main)["big.txt"];
    const read = async (): Promise<[number, string]> => {
      const ctx = createExecutionContext();
      const headers = { authorization: `Bearer ${await token({ repoKey: "edge-failures" })}` };
      const request = new Request(`${ORIGIN}/repos/edge-failures/blobs/${sha256}`, { headers });
      const response = await worker.fetch(request, { ...env, BEDSTONE_EDGE_BLOB_CACHE: "true" }, ctx);
      const text = await response.text();
      await waitOnExecutionContext(ctx);
      return [response.status, text];
    };
    const [object] = (await env.BEDSTONE_BLOBS.list()).objects;
    await env.BEDSTONE_BLOBS.put(object!.key, "z".repeat(300_000));
    for (let i = 0; i < 2; i++) {
      const [status, text] = await read();
      expect([status, JSON.parse(text).error.code]).toEqual([422, "DigestMismatch"]);
    }
    await env.BEDSTONE_BLOBS.put(object!.key, big);
    expect(await read()).toEqual([200, big]);
    await env.BEDSTONE_BLOBS.delete(object!.key);
    expect(await read()).toEqual([200, big]);
    const { repoId } = (await client.get("/state")).value;
    expect((await client.as({ scopes: ["admin"] }).post("/erase", { repoId })).code).toBe("ok");
    const [status, text] = await read();
    expect([status, JSON.parse(text).error.code]).toEqual([410, "RepositoryErased"]);
  });
});
