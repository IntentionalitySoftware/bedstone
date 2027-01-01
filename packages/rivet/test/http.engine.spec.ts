import { describe, expect, it } from "vitest";
import { codeOf, core, createRepo, json, kit, must, post, randomBytes, request, startHarness, sync, type Repo } from "./fixtures.js";

const IMMUTABLE = "private, max-age=31536000, immutable";

async function world(t: Parameters<typeof startHarness>[0]) {
  const repo = await createRepo(await startHarness(t, {}), { refModes: { events: "log" } });
  const { log } = repo;
  const commit = await log.commit({ files: { "a.txt": "alpha beta\n", "dir/b c.txt": "gamma\n", "dir/ü.txt": "delta\n" } });
  await log.commit({ ref: "events" });
  // A gated ref takes no direct commits.
  await log.setPolicy({ approvalGates: [{ scope: "security", k: 1, refs: ["main"] }] });
  const stage = await log.stage({ files: { "a.txt": "alpha BETA\n" } });
  await log.record({ topic: "note", payload: { text: "alpha in a record" }, externalTargets: [{ repoId: repo.repoId, digest: commit }] });
  await sync(repo);
  return { repo, log, commit, stage };
}

describe("HTTP and actions", () => {
  it("return the same bytes for the same question", async (t) => {
    const { repo, log, commit, stage } = await world(t);
    const { actions } = repo;
    const blob = log.get(commit).tree["a.txt"].sha256;
    const held = must(await actions.getFingerprint({ atSeq: 1 }));
    const main = { ref: "main" };
    const cases: readonly (readonly [string, () => Promise<core.Result<unknown>>])[] = [
      [`/artifacts/${stage}`, () => actions.getArtifact({ digest: stage })],
      ["/files?ref=main&inline=1000&prefix=dir", () => actions.listFiles({ subject: main, inline: 1000, prefix: "dir" })],
      [`/files?digest=${stage}&limit=1`, () => actions.listFiles({ subject: { digest: stage }, limit: 1 })],
      ["/log?ref=events&start=0&end=1", () => actions.getLogEntries({ ref: "events", start: 0, end: 1 })],
      ["/state", () => actions.getState()],
      ["/fingerprint", () => actions.getFingerprint()],
      ["/fingerprint?atSeq=2", () => actions.getFingerprint({ atSeq: 2 })],
      ["/refs", () => actions.getRefs()],
      ["/stages?targetRef=main&status=awaiting_approval&asOfMs=5&includeManifest=true", () => actions.getStages({ targetRef: "main", status: "awaiting_approval", asOfMs: 5, includeManifest: true })],
      [`/stages/${stage}/gates?asOfMs=5`, () => actions.getStageGates({ digest: stage, asOfMs: 5 })],
      ["/timeline?order=desc&beforeSeq=5&limit=2", () => actions.getTimeline({ order: "desc", beforeSeq: 5, limit: 2 })],
      [`/timeline?externalTarget=${repo.repoId}/${commit}`, () => actions.getTimeline({ externalTarget: { repoId: repo.repoId, digest: commit } })],
      [`/timeline?externalTarget=${repo.repoId}`, () => actions.getTimeline({ externalTarget: { repoId: repo.repoId } })],
      [`/diff?from=${commit}&to=${stage}`, () => actions.diff({ from: commit, to: stage })],
      [`/diff?from=${commit}&to=${stage}&content=true&maxChanges=2`, () => actions.changes({ from: commit, to: stage, bounds: { maxChanges: 2 } })],
      ["/blame?ref=main&path=dir", () => actions.blame({ subject: main, path: "dir" })],
      ["/blame?ref=events&start=0&end=1", () => actions.blame({ subject: { ref: "events" }, start: 0, end: 1 })],
      [`/explain?digest=${stage}&asOfMs=5&maxChanges=1`, () => actions.explainArtifact({ subject: { digest: stage }, asOfMs: 5, bounds: { maxChanges: 1 } })],
      ["/search?q=alpha&kinds=file,record", () => actions.search({ q: "alpha", kinds: ["file", "record"] })],
      ["/checkpoint", () => actions.getCheckpoint()],
      ["/checkpoints?afterVersion=0", () => actions.getCheckpoints({ afterVersion: 0 })],
      ["/health", () => actions.getHealth()],
      // Refusals are the same too.
      ["/artifacts/" + "0".repeat(64), () => actions.getArtifact({ digest: "0".repeat(64) })],
      ["/files", () => actions.listFiles({ subject: {} as never })],
      [`/files?ref=main&digest=${stage}`, () => actions.listFiles({ subject: { ref: "main", digest: stage } as never })],
      ["/files?ref=events", () => actions.listFiles({ subject: { ref: "events" } })],
      ["/fingerprint?atSeq=99", () => actions.getFingerprint({ atSeq: 99 })],
      ["/fingerprint?atSeq=0", () => actions.getFingerprint({ atSeq: 0 })],
      ["/timeline?limit=1001", () => actions.getTimeline({ limit: 1001 })],
      ["/search?q=alpha&limit=101", () => actions.search({ q: "alpha", limit: 101 })],
      ["/bundle?sinceSeq=1", () => actions.exportBundle({ sinceSeq: 1 })],
    ];
    const plain = (value: unknown): unknown =>
      JSON.parse(JSON.stringify(value, (_, member) => (member instanceof Uint8Array ? core.bytesToBase64Url(member) : member)));
    for (const [path, act] of cases) {
      const response = await request(repo, path);
      const acted = await act();
      expect([path, await response.text()]).toEqual([path, kit.jcs(plain(acted))]);
      expect([path, response.status]).toEqual([path, acted.ok ? 200 : core.errorHttpStatus(acted.error.code)]);
    }
    expect(Buffer.from(await (await request(repo, `/blobs/${blob}`)).arrayBuffer()).equals(Buffer.from(must(await actions.getBlob({ sha256: blob }))))).toBe(true);
    const delta = { sinceSeq: 1, logId: held.logId, baseStateFingerprint: held.fingerprint.stateFingerprint };
    expect(await (await request(repo, `/bundle?${new URLSearchParams(delta as never)}`)).text()).toBe(must(await actions.exportBundle(delta)));
  });

  it("serves files by path with their mode", async (t) => {
    const { repo, commit } = await world(t);
    const response = await request(repo, "/files/dir/b%20c.txt?ref=main");
    expect(await response.text()).toBe("gamma\n");
    expect(Object.fromEntries(["content-type", "x-bedstone-mode", "x-bedstone-digest"].map((name) => [name, response.headers.get(name)]))).toEqual({
      "content-type": "application/octet-stream",
      "x-bedstone-mode": "100644",
      "x-bedstone-digest": commit,
    });
    expect(await (await request(repo, "/files/dir/%C3%BC.txt?ref=main")).text()).toBe("delta\n");
    expect((await json(repo, "/files/dir?ref=main")).status).toBe(404);
    expect((await json(repo, "/files/%ff?ref=main")).body.error.code).toBe("InvalidManifest");
  });

  it("sets validators, and never marks a response that names a ref as immutable", async (t) => {
    const { repo, log, commit, stage } = await world(t);
    const blob = log.get(commit).tree["a.txt"].sha256;
    const { stateFingerprint } = must(await repo.actions.getState()).fingerprint;
    const { logId, atSeq } = must(await repo.actions.getFingerprint());
    const table = [
      [`/artifacts/${stage}`, stage, IMMUTABLE],
      [`/blobs/${blob}`, blob, IMMUTABLE],
      [`/files/a.txt?digest=${commit}`, blob, IMMUTABLE],
      ["/files/a.txt?ref=main", blob, "private, no-cache"],
      [`/files?digest=${commit}`, commit, IMMUTABLE],
      ["/files?ref=main", commit, "private, no-cache"],
      ["/state", stateFingerprint, "private, no-cache"],
      ["/fingerprint", `${stateFingerprint}/${logId}/${atSeq}`, "private, no-cache"],
      ["/refs", null, "no-store"],
      ["/bundle", null, "no-store"],
      ["/explain?ref=main", null, "no-store"],
    ] as const;
    for (const [path, etag, cache] of table) {
      const response = await request(repo, path);
      await response.arrayBuffer();
      const validator = etag && `"${etag}"`;
      expect([path, response.headers.get("etag"), response.headers.get("cache-control")]).toEqual([path, validator, cache]);
      if (!validator) continue;
      const again = await request(repo, path, { headers: { "if-none-match": `"x", ${validator}` } });
      expect([path, again.status, await again.text()]).toEqual([path, 304, ""]);
      // A caller that may not read learns nothing from a validator.
      const blind = await json(repo, path, { headers: { "if-none-match": validator } }, null);
      expect([path, blind.status, blind.headers.get("cache-control")]).toEqual([path, 401, "no-store"]);
    }
  });

  it("changes the validator of /fingerprint, and not of /state, for a stage that is not durable", async (t) => {
    const { repo, log } = await world(t);
    const tags = async () => Promise.all(["/fingerprint", "/state"].map(async (path) => (await json(repo, path)).headers.get("etag")));
    const [fingerprint, state] = await tags();
    await log.stage();
    await sync(repo);
    const [later, same] = await tags();
    expect(later).not.toBe(fingerprint);
    expect(same).toBe(state);
  });

  it("refuses unknown, repeated, and malformed parameters", async (t) => {
    const { repo } = await world(t);
    for (const path of ["/refs?x=1", "/timeline?limit=1&limit=2", "/timeline?limit=01", "/stages?includeManifest=yes", "/files?ref=main&inline=0", "/state?include=stages", "/blame?ref=main", "/blame?ref=main&path=a.txt&start=0", "/timeline?kind=ticket", "/files?ref=main&inline=5&limit=257"]) {
      expect([path, (await json(repo, path)).status]).toEqual([path, 400]);
    }
    expect((await json(repo, "/repos")).status).toBe(404);
    expect((await json(repo, "/nothing")).status).toBe(404);
  });

  it("pages through files, and stops when the ref moves", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log, actions } = repo;
    const files = Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`f${i}.bin`, randomBytes(1_000_000)]));
    await log.commit({ files });
    await sync(repo);
    const first = must(await actions.listFiles({ subject: { ref: "main" }, inline: 1_048_576 }));
    expect(first.files.map(({ path }) => path)).toEqual(["f0.bin", "f1.bin", "f2.bin", "f3.bin"]);
    const rest = must(await actions.listFiles({ subject: { digest: first.digest }, inline: 1_048_576, cursor: first.nextCursor! }));
    expect([rest.files.length, rest.nextCursor]).toEqual([2, undefined]);
    expect(Buffer.from(rest.files[1]!.bytes!).equals(Buffer.from(files["f5.bin"]!))).toBe(true);
    await log.commit({ files: { "g.txt": "g" } });
    await sync(repo);
    expect(codeOf(await actions.listFiles({ subject: { ref: "main" }, cursor: first.nextCursor! }))).toBe("CursorStale");
    expect(codeOf(await actions.listFiles({ subject: { ref: "main" }, cursor: "bm90anNvbg" }))).toBe("InvalidManifest");
  });
});

describe("submitting over HTTP", () => {
  it("takes canonical manifests, at the root and under this repository's own address", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness);
    const { log } = repo;
    const stage = async () => {
      const made = await log.make("stage", await log.stageBody(), { by: "builder" });
      for (const { sha256 } of core.namedBlobs(made.artifact)) {
        const put = await json(repo, "/blobs", { method: "PUT", body: log.blobs.get(sha256) });
        expect([put.status, put.body.value.sha256]).toEqual([200, sha256]);
      }
      return log.add(made), made;
    };
    const plain = await stage();
    const { logId, fingerprint } = must(await repo.actions.getFingerprint());
    expect(await post(repo, plain.artifact)).toMatchObject({
      status: 200,
      body: { ok: true, value: { digest: plain.digest, seq: 2, logId, stateFingerprint: fingerprint.stateFingerprint } },
    });
    expect((await post(repo, (await stage()).artifact, repo.token, `/repos/${repo.repoId}/artifacts`)).status).toBe(200);
    expect((await post(repo, (await stage()).artifact, repo.token, `/repos/${repo.key}/artifacts`)).status).toBe(200);
    expect((await post(repo, (await stage()).artifact, repo.token, `/repos/bedstone:${"0".repeat(64)}/artifacts`)).status).toBe(404);
    const loose = JSON.stringify((await stage()).artifact, null, 1);
    expect((await json(repo, "/artifacts", { method: "POST", body: loose })).body.error.code).toBe("DigestMismatch");
    expect((await json(repo, "/artifacts", { method: "POST", body: "{" })).body.error.code).toBe("InvalidManifest");
  });

  it("creates only the repository that the address names", async (t) => {
    const harness = await startHarness(t);
    const known = await createRepo(harness);
    const log = await kit.start({ keys: { founder: ["promoter"] } }, { at: harness.clock.now() });
    const key = `repo-${crypto.randomUUID()}`;
    const fresh = { ...known, key, log, actions: known.as(), token: await known.mint({ repoKey: key, scopes: ["promote", "read"] }) } as Repo;
    fresh.actions = harness.client.bedstone.getOrCreate([key], { params: { token: fresh.token } });
    for (const bytes of log.blobs.values()) must(await fresh.actions.putBlob(bytes));
    const { artifact, digest } = log.entries[0];
    const wrong = await post(fresh, artifact, fresh.token, `/repos/${known.repoId}/inception`);
    expect(wrong).toMatchObject({ status: 422, body: { error: { code: "DigestMismatch" } } });
    expect((await json(fresh, "/state")).status).toBe(404);
    expect((await post(fresh, artifact, fresh.token, "/artifacts")).status).toBe(400);
    expect((await post(fresh, artifact, fresh.token, `/repos/bedstone:${digest}/inception`)).status).toBe(200);
  });
});
