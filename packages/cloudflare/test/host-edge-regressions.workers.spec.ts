import {
  createExecutionContext,
  env,
  listDurableObjectIds,
  runInDurableObject,
  SELF,
} from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { utf8Encode } from "@bedstone/core";
import { createBedstoneWorker, resolveResourceLimits, ResourceLimitsConfigError } from "../src/index.js";
import type { BedstoneEnv } from "../src/types.js";
import { encodeBlobs, filled, makeStage, must, setupHostRepo } from "./host-fixtures.js";
import { makeTreeWithBlobs, mintTestToken, TEST_HMAC_SECRET } from "./helpers.js";

const workerEnv = (extra: Partial<BedstoneEnv> = {}) => ({ ...env, ...extra }) as unknown as BedstoneEnv;
const bearer = (token: string) => ({ authorization: `Bearer ${token}` });

describe("RES-10: createBedstoneWorker({ resourceLimits }) reaches the Durable Object", () => {
  it("enforces the configured body limit on a chunked request and every other limit in the DO", async () => {
    const worker = createBedstoneWorker({ resourceLimits: { maxJsonRequestBytes: 4_096, maxOpenStagesPerRepo: 0 } });
    const repo = await setupHostRepo("res10-options");
    const post = async (content: string) => {
      const tree = await makeTreeWithBlobs({ "a.txt": content });
      const body = JSON.stringify({ artifact: await makeStage(repo, "s", tree), blobs: encodeBlobs(tree.blobs) });
      const response = await worker.fetch(
        new Request(`https://bedstone.test/repos/${repo.repoName}/artifacts`, {
          method: "POST",
          headers: { ...bearer(repo.token), "content-type": "application/json" },
          body: new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(utf8Encode(body));
              controller.close();
            },
          }),
          duplex: "half",
        } as RequestInit),
        workerEnv(),
        createExecutionContext(),
      );
      return { status: response.status, body: (await response.json()) as { error?: { resource?: string } } };
    };
    expect((await post("x".repeat(6_000))).status).toBe(413);
    const refused = await post("small");
    expect(refused.status).toBe(507);
    expect(refused.body.error?.resource).toBe("open_stages_repo");
    const applied = await runInDurableObject(repo.stub, (instance) => instance.getResourceLimits());
    expect(applied).toMatchObject({ maxJsonRequestBytes: 4_096, maxOpenStagesPerRepo: 0 });
  });
});

describe("RES-13: only a genuine token opens a Durable Object", () => {
  it("refuses missing, garbage and wrongly signed tokens without creating any object", async () => {
    const worker = createBedstoneWorker();
    const foreign = await mintTestToken("bedstone:" + "0".repeat(64), ["read"]);
    const forged = foreign.slice(0, -4) + (foreign.endsWith("AAAA") ? "BBBB" : "AAAA");
    const before = (await listDurableObjectIds(env.BEDSTONE_DO)).length;
    for (const headers of [{}, bearer("garbage"), bearer(forged)] as Record<string, string>[]) {
      const response = await worker.fetch(
        new Request(`https://bedstone.test/repos/res13-${crypto.randomUUID()}/refs`, { headers }),
        workerEnv(),
        createExecutionContext(),
      );
      expect([400, 401, 403]).toContain(response.status);
      await response.arrayBuffer();
    }
    expect((await listDurableObjectIds(env.BEDSTONE_DO)).length).toBe(before);
  });

  it("does not spend the repository's Worker rate limit on unauthenticated requests", async () => {
    const worker = createBedstoneWorker();
    let limited = 0;
    const limiter = { limit: async () => (limited++, { success: true }) };
    const response = await worker.fetch(
      new Request("https://bedstone.test/repos/res13-limiter/refs"),
      workerEnv({ BEDSTONE_RATE_LIMITER: limiter }),
      createExecutionContext(),
    );
    expect(response.status).toBe(403);
    await response.arrayBuffer();
    expect(limited).toBe(0);
  });

  it("accepts a custom verifier through the tokenVerifier option", async () => {
    const repo = await setupHostRepo("res13-verifier");
    const request = () =>
      new Request(`https://bedstone.test/repos/${repo.repoName}/refs`, { headers: bearer(repo.readToken) });
    const status = async (hmacSecret: string) => {
      const response = await createBedstoneWorker({ tokenVerifier: { hmacSecret } }).fetch(
        request(),
        workerEnv(),
        createExecutionContext(),
      );
      await response.arrayBuffer();
      return response.status;
    };
    expect(await status(TEST_HMAC_SECRET)).toBe(200);
    expect([401, 403]).toContain(await status("another-secret-that-is-long-enough-000"));
  });
});

describe("RES-14: malformed resource limits stop the host instead of being ignored", () => {
  it.each([
    ["invalid JSON", "{operatingStorageBudgetBytes: 800000000}"],
    ["a JSON array", "[]"],
    ["a number written as a string", '{"operatingStorageBudgetBytes":"800000000"}'],
    ["a misspelled key", '{"operatingStorageBudgetbytes":800000000}'],
    ["a percentage instead of a ratio", '{"bandThresholds":{"criticalEnter":95}}'],
  ])("%s", async (_label, raw) => {
    expect(() => resolveResourceLimits(null, raw)).toThrow(ResourceLimitsConfigError);
    const response = await createBedstoneWorker().fetch(
      new Request("https://bedstone.test/repos/res14/refs"),
      workerEnv({ BEDSTONE_RESOURCE_LIMITS: raw }),
      createExecutionContext(),
    );
    expect(response.status).toBe(500);
    expect(await response.json()).toMatchObject({ error: { field: "BEDSTONE_RESOURCE_LIMITS" } });
  });

  it("accepts valid limits and an empty binding", () => {
    expect(resolveResourceLimits(null, '{"maxOpenStagesPerRepo":10}').maxOpenStagesPerRepo).toBe(10);
    expect(resolveResourceLimits(null, "  ").maxOpenStagesPerRepo).toBe(1_000);
  });
});

describe("RES-15: malformed percent-encoding is a 400", () => {
  it("in the Worker before authentication, and in the Durable Object", async () => {
    const repo = await setupHostRepo("res15-encoding");
    for (const path of ["/blobs/%zz", "/files/%E0%A4%A", "/stages/%zz/gates"]) {
      for (const response of [
        await SELF.fetch(`https://bedstone.test/repos/${repo.repoName}${path}`),
        await repo.stub.fetch(`https://bedstone.do${path}`),
      ]) {
        expect(response.status).toBe(400);
        expect(await response.json()).toMatchObject({ error: { code: "InvalidManifest" } });
      }
    }
  });
});

describe("RES-16: a token for one repository says nothing about an uninitialized one", () => {
  it("refuses telemetry and resource routes before inception", async () => {
    const repo = await setupHostRepo("res16-foreign");
    const headers = bearer(await mintTestToken(repo.bedstoneId, ["telemetry"]));
    const probe = async (repoName: string, method: string, path: string) => {
      const response = await SELF.fetch(`https://bedstone.test/repos/${repoName}${path}`, { method, headers });
      await response.arrayBuffer();
      return response.status;
    };
    const empty = `res16-empty-${crypto.randomUUID()}`;
    for (const [method, path] of [
      ["GET", "/telemetry/proposal-activity"],
      ["DELETE", "/telemetry/proposal-activity"],
      ["GET", "/resources"],
    ] as const) {
      expect(await probe(repo.repoName, method, path)).toBe(200);
      expect(await probe(empty, method, path)).toBe(400);
    }
  });
});

describe("BEDS-45: blob responses are never publicly cacheable", () => {
  it("sends Cache-Control: private for inline, R2, edge-cached and 304 responses", async () => {
    const repo = await setupHostRepo("beds45-cache");
    const inline = must(await repo.stub.putBlob({ bytes: filled(1_000, 1), token: repo.token }));
    const r2 = must(await repo.stub.putBlob({ bytes: filled(300_000, 2), token: repo.token }));
    for (const edgeBlobCache of [false, true]) {
      const worker = createBedstoneWorker({ edgeBlobCache });
      for (const { sha256 } of [inline, r2, r2]) {
        for (const extra of [{}, { "if-none-match": `"${sha256}"` }] as Record<string, string>[]) {
          const response = await worker.fetch(
            new Request(`https://bedstone.test/repos/${repo.repoName}/blobs/${sha256}`, {
              headers: { ...bearer(repo.readToken), ...extra },
            }),
            workerEnv(),
            createExecutionContext(),
          );
          expect(response.status).toBe("if-none-match" in extra ? 304 : 200);
          expect(response.headers.get("cache-control")).toBe("private, max-age=31536000, immutable");
          await response.arrayBuffer();
        }
      }
    }
  });
});
