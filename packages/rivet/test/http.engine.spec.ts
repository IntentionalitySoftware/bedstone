import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { decodeBundle, sha256Hex, verifyRepository } from "@bedstone/core";
import { describe, expect, it } from "vitest";
import {
  ControlledBlobStore,
  createRepo,
  makeDecision,
  makePromote,
  makeStage,
  makeTree,
  mint,
  MINUTE_MS,
  must,
  postArtifact,
  randomBytes,
  request,
  requestJson,
  startHarness,
  submit,
  ungated,
  type Repo,
} from "./fixtures.js";

const CLI = fileURLToPath(new URL("../../cli/dist/bin.js", import.meta.url));

describe("HTTP API", () => {
  it("serves every read route with its validators", async (t) => {
    const repo = await createRepo(await startHarness(t, { outbox: "enabled" }), {
      policy: ungated,
      files: { "docs/a b.md": "hello searchable\n" },
    });
    const tree = await makeTree({ "README.md": "next\n" });
    const posted = await postArtifact(repo, await makeStage(repo, "s", tree), tree.blobs, repo.stageToken);
    expect(posted.status).toBe(201);
    const stageDigest = posted.body.value.digest as string;

    const file = await request(repo, "/files/docs/a%20b.md");
    expect(await file.text()).toBe("hello searchable\n");
    const sha = repo.init.tree["docs/a b.md"]!.sha256;
    expect(file.headers.get("etag")).toBe(`"${sha}"`);

    const blob = await request(repo, `/blobs/${sha}`);
    expect(blob.headers.get("cache-control")).toBe("private, max-age=31536000, immutable");

    for (const path of ["/files/docs/a%20b.md", `/blobs/${sha}`, "/refs", "/tree", "/bundle"]) {
      const first = await request(repo, path);
      expect([path, first.status]).toEqual([path, 200]);
      await first.arrayBuffer();
      const etag = first.headers.get("etag")!;
      const second = await request(repo, path, { headers: { "if-none-match": etag } });
      expect([path, second.status, await second.text()]).toEqual([path, 304, ""]);
    }

    expect((await requestJson(repo, "/tree")).body.value).toMatchObject({ ref: "main", headDigest: repo.incDigest, tree: repo.init.tree });
    expect((await requestJson(repo, "/files?prefix=docs/&inline=true")).body.value.entries).toMatchObject([{ path: "docs/a b.md", content: "hello searchable\n" }]);
    expect((await requestJson(repo, "/stages?status=open")).body.value.stages).toMatchObject([{ digest: stageDigest, stageId: "s" }]);
    expect((await requestJson(repo, `/stages/${stageDigest}/gates`)).body.value).toMatchObject({ ready: true });
    expect((await requestJson(repo, "/history?kind=stage")).body.value.entries).toMatchObject([{ digest: stageDigest }]);
    expect((await requestJson(repo, "/search?q=searchable")).body.value.hits).toMatchObject([{ entityId: "docs/a b.md" }]);
    expect((await requestJson(repo, "/state?includeTrees=false")).body.value.trees).toBeUndefined();
    expect((await requestJson(repo, `/diff?from=main&to=${stageDigest}`)).status).toBe(200);
    expect((await requestJson(repo, "/outbox")).body.value).toHaveLength(2);
    expect((await requestJson(repo, "/resources")).body.value).toMatchObject({ capacityBand: "normal", artifactCount: 2 });
    expect((await requestJson(repo, "/verify-and-rebuild", { method: "POST" })).body.value.divergenceDetected).toBe(false);
    expect((await requestJson(repo, "/gc-stages", { method: "POST" })).body.value.deletedStages).toEqual([]);

    for (const [path, status] of [
      ["/files/missing.md", 404],
      ["/tree?ref=nope", 404],
      ["/checkpoint", 404],
      ["/nope", 404],
      ["/stages?limit=0", 400],
      ["/stages?status=bogus", 400],
      ["/files/%E0%A4%A", 400],
    ] as const) {
      expect([path, (await request(repo, path)).status]).toEqual([path, status]);
    }
  });

  it("holds every token to its repository, scopes, and expiry", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, { policy: ungated });
    const other = await createRepo(harness, { policy: ungated });
    const status = async (path: string, token: string | null, method = "GET") =>
      (await request(repo, path, { method }, token)).status;

    expect(await status("/refs", repo.readToken)).toBe(200);
    expect(await status("/refs", "bst1.garbage")).toBe(400);
    for (const token of [null, other.token, repo.stageToken, repo.telemetryToken]) {
      expect(await status("/refs", token)).toBe(403);
      expect(await status("/bundle", token)).toBe(403);
    }
    expect(await status("/telemetry/proposal-activity", repo.token)).toBe(403);
    expect(await status("/telemetry/proposal-activity", repo.telemetryToken)).toBe(200);
    expect(await status("/telemetry/proposal-activity", repo.token, "DELETE")).toBe(403);
    expect(await status("/telemetry/proposal-activity", repo.telemetryToken, "DELETE")).toBe(200);
    expect(await status("/gc-stages", repo.readToken, "POST")).toBe(403);
    expect(await status("/verify-and-rebuild", repo.stageToken, "POST")).toBe(403);

    const tree = await makeTree({ "a.txt": "a\n" });
    const stage = await makeStage(repo, "s", tree);
    expect((await postArtifact(repo, stage, tree.blobs, repo.readToken)).status).toBe(403);
    const staged = await postArtifact(repo, stage, tree.blobs, repo.stageToken);
    expect(staged.status).toBe(201);
    const promote = await makePromote(repo, staged.body.value.digest, tree);
    expect((await postArtifact(repo, promote, {}, repo.stageToken)).status).toBe(403);

    const short = await mint(repo.bedstoneId, ["read"], { ttlMs: MINUTE_MS, nowMs: harness.clock.now() });
    expect(await status("/refs", short)).toBe(200);
    harness.clock.advance(MINUTE_MS + 1);
    expect(await status("/refs", short)).toBe(401);
  });

  it("tells an uninitialized or unproven caller nothing", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const repo = await createRepo(harness);
    const empty = harness.client.bedstone.getOrCreate([`empty-${crypto.randomUUID()}`]);
    const foreign = await empty.fetch("/refs", { headers: { authorization: `Bearer ${repo.token}` } });
    expect(foreign.ok).toBe(false);
    expect(((await foreign.json()) as any).error.code).toBe("InvalidManifest");

    const large = await makeTree({ "large.bin": randomBytes(300_000) });
    const calls = { ...blobStore.calls };
    const forged = await makeStage(repo, "forged", large, { signer: { pair: repo.founder, id: "agent" } });
    const unknownParent = await makeStage(repo, "probe", large, {
      signer: { pair: repo.founder, id: "agent" },
      extra: { base_commit: "a".repeat(64), parents: ["a".repeat(64)] },
    });
    const refusals = [];
    for (const artifact of [forged, unknownParent]) {
      const res = await postArtifact(repo, artifact, large.blobs, repo.stageToken);
      expect(res.status).toBeGreaterThanOrEqual(400);
      refusals.push(res.body.error);
    }
    expect(refusals[1].code).toBe(refusals[0].code);
    expect(JSON.stringify(refusals)).not.toContain(repo.incDigest);
    expect(blobStore.calls).toEqual(calls);
  });

  it("moves large blobs over HTTP and streams a bundle that verifies offline", async (t) => {
    const blobStore = new ControlledBlobStore();
    const repo = await createRepo(await startHarness(t, { blobStore }), { policy: ungated });
    const bytes = randomBytes(6 * 1024 * 1024);
    const sha256 = await sha256Hex(bytes);
    const put = await requestJson(repo, "/blobs", { method: "PUT", body: new Uint8Array(bytes) });
    expect(put.body.value).toMatchObject({ sha256, storage: "external" });
    expect(blobStore.has(sha256)).toBe(true);

    const tree = await makeTree({ "large.bin": bytes });
    const staged = await postArtifact(repo, await makeStage(repo, "s", tree));
    must(await submit(repo, await makePromote(repo, staged.body.value.digest, tree)));
    const read = new Uint8Array(await (await request(repo, "/files/large.bin")).arrayBuffer());
    expect(await sha256Hex(read)).toBe(sha256);

    const bundle = await request(repo, "/bundle");
    const ndjson = await bundle.text();
    const expected = must(await repo.handle.exportBundle({ token: repo.token }));
    expect(ndjson).toBe(expected.ndjson);
    expect(bundle.headers.get("x-bedstone-bundle-sha256")).toBe(expected.sha256);
    const decoded = must(await decodeBundle(ndjson));
    must(
      await verifyRepository(
        { expectedBedstoneId: repo.bedstoneId, artifacts: decoded.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })) },
        { verifyBlobs: true, ports: { blobs: decoded.blobStore } },
      ),
    );
  });
});

describe("@bedstone/cli against a Rivet-hosted repository", () => {
  async function cli(args: string[], repo: Repo, url: string) {
    const dir = await mkdtemp(join(tmpdir(), "bedstone-rivet-cli-"));
    try {
      const { stdout } = await promisify(execFile)(
        process.execPath,
        [CLI, ...args, "--remote", url, "--token", repo.token, "--expected-id", repo.bedstoneId, "--json"],
        { cwd: dir, maxBuffer: 64 << 20 },
      ).catch((error: { stdout?: string; stderr?: string }) => {
        throw new Error(`bedstone ${args.join(" ")} failed: ${error.stdout} ${error.stderr}`);
      });
      return JSON.parse(stdout);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  it("works through the gateway URL and through an application route", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, { files: { "docs/a.md": "alpha\n" } });
    const tree = await makeTree({ "docs/a.md": "beta\n" });
    const stage = must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    must(await submit(repo, await makeDecision(repo, stage.digest, "approved")));

    const { client } = harness;
    // The handler from the README.
    async function serveRepository(request: Request): Promise<Response> {
      const url = new URL(request.url);
      const match = /^\/repos\/([^/]+)(\/.*)$/.exec(url.pathname);
      if (match === null) return new Response("Not found", { status: 404 });
      const repo = client.bedstone.get([decodeURIComponent(match[1]!)]);
      return repo.fetch(new Request(new URL(match[2]! + url.search, url), request));
    }
    const server = createServer(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk as Buffer);
      const response = await serveRepository(
        new Request(`http://localhost${req.url}`, {
          method: req.method!,
          headers: { authorization: req.headers.authorization ?? "", "content-type": req.headers["content-type"] ?? "" },
          ...(chunks.length > 0 ? { body: Buffer.concat(chunks) } : {}),
        }),
      );
      response.headers.forEach((value, name) => res.setHeader(name, value));
      res.statusCode = response.status;
      res.end(Buffer.from(await response.arrayBuffer()));
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    t.onTestFinished(() => new Promise<void>((resolve) => server.close(() => resolve())));
    const route = `http://127.0.0.1:${(server.address() as AddressInfo).port}/repos/${repo.key}`;

    const actorId = await (repo.handle as unknown as { resolve(): Promise<string> }).resolve();
    // The gateway URL from the README, which addresses the actor by key in its query string.
    const gateway = new URL(await client.bedstone.get([repo.key]).getGatewayUrl());
    gateway.pathname += "/request";
    const rivetToken = gateway.searchParams.get("rvt-token")!;
    const direct = `${gateway.origin}/gateway/${encodeURIComponent(actorId)}@${encodeURIComponent(rivetToken)}/request`;

    for (const url of [route, direct, gateway.href]) {
      expect((await cli(["log"], repo, url)).ok).toBe(true);
      expect(await cli(["stage", "status", stage.digest], repo, url)).toMatchObject({ ok: true });
      expect(JSON.stringify(await cli(["files", "docs/", "--inline"], repo, url))).toContain("alpha");
      expect(await cli(["explain", stage.digest], repo, url)).toMatchObject({ ok: true, status: "ready_to_promote" });
    }

    // Without --expected-id the CLI reads single endpoints, which add their own query parameters.
    const work = await mkdtemp(join(tmpdir(), "bedstone-rivet-bundle-"));
    t.onTestFinished(() => rm(work, { recursive: true, force: true }));
    const run = (args: string[], token = repo.token) =>
      promisify(execFile)(process.execPath, [CLI, ...args, "--remote", gateway.href, "--token", token], { cwd: work });
    const listed = await run(["files", "--ref", "main", "--prefix", "docs/", "--inline", "--json"]);
    const entries = JSON.parse(listed.stdout).entries as { path: string; content: string }[];
    expect(entries.map((e) => [e.path, e.content])).toEqual([["docs/a.md", "alpha\n"]]);
    const status = await run(["stage", "status", stage.digest, "--ref", "main", "--json"]);
    expect(JSON.parse(status.stdout)).toMatchObject({ source: "remote", stageDigest: stage.digest, ready: true });

    const keyFile = join(work, "agent.json");
    const pkcs8 = await crypto.subtle.exportKey("pkcs8", repo.agent.privateKey);
    await writeFile(
      keyFile,
      JSON.stringify({
        format: 1,
        id: "agent",
        algorithm: "ed25519",
        public_key: repo.agent.publicKeyBase64Url,
        private_key_pkcs8: Buffer.from(pkcs8).toString("base64url"),
      }),
      { mode: 0o600 },
    );
    await writeFile(join(work, "new.txt"), "staged through the gateway\n");
    const written = JSON.parse((await run(["stage", "--file", "new.txt", "--key", keyFile, "--json"])).stdout);
    const stages = must(await repo.handle.getStages({ token: repo.token }));
    expect(JSON.stringify(stages)).toContain(written.stageDigest);

    const denied = await run(["files"], "not-a-token").then(
      () => undefined,
      (error: { stdout: string; stderr: string }) => error.stdout + error.stderr,
    );
    expect(denied).toContain("Error [");
    expect(denied).not.toContain(rivetToken);

    const upload = await fetch(`${route}/blobs`, {
      method: "PUT",
      headers: { authorization: `Bearer ${repo.token}` },
      body: new Uint8Array(randomBytes(300_000)),
    });
    expect(upload.status).toBe(201);
    const missing = await fetch(route.replace(repo.key, "no-such-repo") + "/refs");
    expect(missing.ok).toBe(false);

    const bundle = join(work, "bundle.ndjson");
    await writeFile(bundle, must(await repo.handle.exportBundle({ token: repo.token })).ndjson);
    const { stdout } = await promisify(execFile)(process.execPath, [CLI, "verify", bundle, "--expected-id", repo.bedstoneId, "--json"], { cwd: work });
    expect(JSON.parse(stdout)).toMatchObject({ ok: true, verified: true });
  });
});
