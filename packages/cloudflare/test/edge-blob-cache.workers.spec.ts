import {
  createExecutionContext,
  env,
  runInDurableObject,
  waitOnExecutionContext,
} from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  sha256Hex,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
} from "@bedstone/core";
import { createBedstoneWorker, formatR2BlobKey, type BedstoneEnv } from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

const BLOB_BYTES = 300_000;

function countGets(bucket: R2Bucket, counter: { gets: number }): R2Bucket {
  return new Proxy(bucket, {
    get(target: any, prop) {
      if (prop === "get") {
        return (...args: unknown[]) => {
          counter.gets++;
          return target.get(...args);
        };
      }
      const value = target[prop];
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function errorCode(body: Uint8Array): string {
  return JSON.parse(new TextDecoder().decode(body)).error.code;
}

async function createRepo(label: string) {
  const founder = await generateEd25519KeyPair();
  const t0 = Date.now() - 60_000;
  const payload = (fill: number) => new Uint8Array(BLOB_BYTES).fill(fill);
  const initial = await makeTreeWithBlobs({
    "big.bin": payload(1),
    "small.txt": "inline\n",
  });
  const unsigned: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: t0,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "steward", "contributor", "stage"],
        },
      },
      promotionQuorum: { k: 1 },
    },
    initial_tree: initial.tree,
    tree_digest: initial.treeDigest,
  };
  const inception = {
    ...unsigned,
    signatures: [await mustSignEd25519(founder, "founder", unsigned)],
  };
  const digest = await digestManifest(inception as unknown as Record<string, unknown>);
  if (!digest.ok) throw new Error(digest.error.message);
  const bedstoneId = formatBedstoneId(digest.value);
  const token = await mintTestToken(
    bedstoneId,
    ["read", "stage", "append", "promote"],
    { ttlMs: 600_000, nowMs: t0 },
  );
  const repoKey = `${label}-${crypto.randomUUID()}`;
  const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));
  const res = await stub.inception({
    artifact: inception,
    blobs: initial.blobs,
    token,
    nowMs: t0,
  });
  expect(res.ok).toBe(true);

  const workerR2 = { gets: 0 };
  const doR2 = { gets: 0 };
  await runInDurableObject(stub, (inst: any) => {
    inst.env = {
      ...inst.env,
      BEDSTONE_BLOBS: countGets(inst.env.BEDSTONE_BLOBS, doR2),
    };
  });
  const workerEnv = {
    BEDSTONE_DO: env.BEDSTONE_DO,
    BEDSTONE_BLOBS: countGets(env.BEDSTONE_BLOBS, workerR2),
  } as unknown as BedstoneEnv;

  const get = async (
    path: string,
    options: {
      token?: string | null;
      headers?: Record<string, string>;
      edgeBlobCache?: boolean;
      env?: Partial<BedstoneEnv>;
    } = {},
  ) => {
    const ctx = createExecutionContext();
    const auth = options.token === undefined ? token : options.token;
    const response = await createBedstoneWorker(
      options.edgeBlobCache === undefined && options.env !== undefined
        ? undefined
        : { edgeBlobCache: options.edgeBlobCache ?? true },
    ).fetch(
      new Request(`https://bedstone.test/repos/${repoKey}${path}`, {
        headers: {
          ...(auth === null ? {} : { authorization: `Bearer ${auth}` }),
          ...options.headers,
        },
      }),
      { ...workerEnv, ...options.env },
      ctx,
    );
    const body = new Uint8Array(await response.arrayBuffer());
    await waitOnExecutionContext(ctx);
    return {
      status: response.status,
      body,
      edge: response.headers.get("x-bedstone-edge-cache"),
      header: (name: string) => response.headers.get(name),
      headers: [...response.headers.keys()],
    };
  };

  return {
    t0,
    stub,
    founder,
    token,
    bedstoneId,
    inceptionDigest: digest.value,
    bigSha: initial.tree["big.bin"]!.sha256,
    payload,
    workerR2,
    doR2,
    get,
    cacheKey: (sha256: string) =>
      `https://bedstone-edge-cache.internal/v1/${bedstoneId}/${sha256}`,
  };
}

describe("Post-auth Worker edge cache for R2-backed blobs", () => {
  it("serves exact verified bytes from cache without a second R2 read, sharing one entry across /files and /blobs", async () => {
    const repo = await createRepo("edge-hit");

    const miss = await repo.get("/files/big.bin");
    expect(miss.status).toBe(200);
    expect(miss.edge).toBe("miss");
    expect(miss.body).toEqual(repo.payload(1));
    expect(repo.workerR2.gets).toBe(1);

    const stored = await caches.default.match(repo.cacheKey(repo.bigSha));
    expect(await sha256Hex(new Uint8Array(await stored!.arrayBuffer()))).toBe(repo.bigSha);

    const fileHit = await repo.get("/files/big.bin");
    const blobHit = await repo.get(`/blobs/${repo.bigSha}`);
    for (const hit of [fileHit, blobHit]) {
      expect(hit.status).toBe(200);
      expect(hit.edge).toBe("hit");
      expect(hit.body).toEqual(repo.payload(1));
      expect(hit.header("etag")).toBe(`"${repo.bigSha}"`);
      expect(hit.header("content-type")).toBe("application/octet-stream");
      expect(hit.header("x-bedstone-storage")).toBe("r2");
      expect(hit.headers.some((h) => h.startsWith("x-bedstone-edge-blob"))).toBe(false);
    }
    expect(fileHit.header("cache-control")).toBe("no-cache");
    expect(blobHit.header("cache-control")).toBe("private, max-age=31536000, immutable");
    expect(repo.workerR2.gets).toBe(1);
    expect(repo.doR2.gets).toBe(0);
  });

  it("rejects missing, malformed, forged, expired, wrong-repo, and wrong-scope tokens while the blob is cached", async () => {
    const repo = await createRepo("edge-auth");
    const other = await createRepo("edge-auth-other");
    expect((await repo.get("/files/big.bin")).edge).toBe("miss");
    expect((await repo.get("/files/big.bin")).edge).toBe("hit");

    const [head, signature] = [repo.token.slice(0, -4), repo.token.slice(-4)];
    const denied: Record<string, string | null> = {
      missing: null,
      malformed: "bst1.not-a-token",
      forged: head + (signature === "AAAA" ? "BBBB" : "AAAA"),
      expired: await mintTestToken(repo.bedstoneId, ["read"], {
        ttlMs: 1_000,
        nowMs: Date.now() - 60_000,
      }),
      wrongRepo: other.token,
      wrongScope: await mintTestToken(repo.bedstoneId, ["stage", "append", "promote", "telemetry"]),
    };
    for (const [name, token] of Object.entries(denied)) {
      for (const path of ["/files/big.bin", `/blobs/${repo.bigSha}`]) {
        for (const headers of [{}, { "if-none-match": `"${repo.bigSha}"` }]) {
          const cached = await repo.get(path, { token, headers });
          const baseline = await repo.get(path, { token, headers, edgeBlobCache: false });
          const expected = name === "malformed" ? [400] : [401, 403];
          expect(expected, `${name} ${path}`).toContain(cached.status);
          expect(cached.status).toBe(baseline.status);
          expect(errorCode(cached.body)).toBe(errorCode(baseline.body));
          expect(cached.edge).toBeNull();
        }
      }
    }
    expect((await repo.get("/files/big.bin")).edge).toBe("hit");

    // A token that worked against the cached blob stops working the moment the DO clock passes its expiry.
    await runInDurableObject(repo.stub, (inst: any) => {
      inst.setClock({ now: () => repo.t0 + 600_001 });
    });
    expect((await repo.get("/files/big.bin")).status).toBe(401);
    expect((await repo.get(`/blobs/${repo.bigSha}`)).status).toBe(401);
  });

  it("serves the new digest immediately after a path changes and keeps ETag / 304 semantics", async () => {
    const repo = await createRepo("edge-update");
    await repo.get("/files/big.bin");
    const before = await repo.get("/files/big.bin");
    expect(before.edge).toBe("hit");
    const oldEtag = before.header("etag")!;

    for (const path of ["/files/big.bin", `/blobs/${repo.bigSha}`]) {
      const notModified = await repo.get(path, { headers: { "if-none-match": oldEtag } });
      expect(notModified.status).toBe(304);
      expect(notModified.body).toHaveLength(0);
      expect(notModified.header("etag")).toBe(oldEtag);
    }

    const next = await makeTreeWithBlobs({ "big.bin": repo.payload(2) });
    const unsigned: CommitManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "commit",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.inceptionDigest],
      signed_at: repo.t0 + 10,
      tree: next.tree,
      tree_digest: next.treeDigest,
      message: "replace big.bin",
    };
    const committed = await repo.stub.submitArtifact({
      artifact: {
        ...unsigned,
        signatures: [await mustSignEd25519(repo.founder, "founder", unsigned)],
      },
      blobs: next.blobs,
      token: repo.token,
      nowMs: repo.t0 + 10,
    });
    expect(committed.ok).toBe(true);

    const after = await repo.get("/files/big.bin", { headers: { "if-none-match": oldEtag } });
    expect(after.status).toBe(200);
    expect(after.edge).toBe("miss");
    expect(after.body).toEqual(repo.payload(2));
    expect(after.header("etag")).toBe(`"${next.tree["big.bin"]!.sha256}"`);
    const afterHit = await repo.get("/files/big.bin");
    expect(afterHit.edge).toBe("hit");
    expect(afterHit.body).toEqual(repo.payload(2));
  });

  it("is off by default, can be enabled by env, and ignores a client-supplied lookup header", async () => {
    const repo = await createRepo("edge-config");
    const spoof = { "x-bedstone-edge-blob-lookup": "1" };

    for (const headers of [{}, spoof]) {
      const res = await repo.get("/files/big.bin", { headers, env: {} });
      expect(res.status).toBe(200);
      expect(res.edge).toBeNull();
      expect(res.body).toEqual(repo.payload(1));
      expect(res.headers.some((h) => h.startsWith("x-bedstone-edge"))).toBe(false);
    }
    expect(await caches.default.match(repo.cacheKey(repo.bigSha))).toBeUndefined();

    const flag = { BEDSTONE_EDGE_BLOB_CACHE: "true" };
    expect((await repo.get("/files/big.bin", { env: flag, edgeBlobCache: false })).edge).toBeNull();
    expect((await repo.get("/files/big.bin", { env: flag })).edge).toBe("miss");
    expect((await repo.get("/files/big.bin", { env: flag })).edge).toBe("hit");

    const inline = await repo.get("/files/small.txt");
    expect(inline.status).toBe(200);
    expect(inline.edge).toBeNull();
    expect(new TextDecoder().decode(inline.body)).toBe("inline\n");
    const meta = await repo.get("/files/big.bin?meta=true");
    expect(meta.edge).toBeNull();
    expect(JSON.parse(new TextDecoder().decode(meta.body)).value.entry.sha256).toBe(repo.bigSha);
  });

  it("falls back to the DO on Worker R2 errors, never caches tampered bytes, and never serves a garbage-collected blob", async () => {
    const repo = await createRepo("edge-integrity");
    const failingBucket = {
      get: () => Promise.reject(new Error("R2 unavailable")),
    } as unknown as R2Bucket;
    const fallback = await repo.get("/files/big.bin", {
      edgeBlobCache: true,
      env: { BEDSTONE_BLOBS: failingBucket },
    });
    expect(fallback.status).toBe(200);
    expect(fallback.edge).toBeNull();
    expect(fallback.body).toEqual(repo.payload(1));

    const key = formatR2BlobKey(repo.bedstoneId, repo.bigSha);
    await env.BEDSTONE_BLOBS.put(key, repo.payload(9));
    for (const path of ["/files/big.bin", `/blobs/${repo.bigSha}`]) {
      const tampered = await repo.get(path);
      expect(tampered.status).toBe(422);
      expect(tampered.edge).toBeNull();
    }
    expect(await caches.default.match(repo.cacheKey(repo.bigSha))).toBeUndefined();

    const orphan = await repo.stub.putBlob({
      bytes: repo.payload(5),
      token: repo.token,
      nowMs: repo.t0,
    });
    if (!orphan.ok) throw new Error(orphan.error.message);
    const orphanPath = `/blobs/${orphan.value.sha256}`;
    expect((await repo.get(orphanPath)).edge).toBe("miss");
    expect((await repo.get(orphanPath)).edge).toBe("hit");

    const gc = await repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 30 * 86_400_000 });
    expect(gc.ok).toBe(true);
    expect(await caches.default.match(repo.cacheKey(orphan.value.sha256))).toBeDefined();
    const collected = await repo.get(orphanPath);
    expect(collected.status).toBe(404);
    expect(collected.edge).toBeNull();
  });
});
