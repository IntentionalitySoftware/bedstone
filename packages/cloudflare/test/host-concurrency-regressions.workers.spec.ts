import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { decodeBundle, sha256Hex, verifyRepository } from "@bedstone/core";
import { formatR2BlobKey } from "../src/index.js";
import {
  collectEverything,
  createGate,
  filled,
  HOUR_MS,
  inR2,
  makeCommit,
  makeFinanceDecision,
  makePromote,
  makeStage,
  must,
  postArtifact,
  resourceStatus,
  setLimits,
  setupHostRepo,
  sleep,
  sqlCount,
  ungated,
  withBucket,
  type HostRepo,
} from "./host-fixtures.js";
import { makeLargeTextBlob, makeTreeWithBlobs } from "./helpers.js";

const pinCount = (repo: HostRepo) =>
  runInDurableObject(
    repo.stub,
    (instance) => (instance as unknown as { inFlightBlobs: Map<string, number> }).inFlightBlobs.size,
  );

const verifiedCacheSize = (repo: HostRepo) =>
  runInDurableObject(
    repo.stub,
    (instance) =>
      (instance as unknown as { verifiedBlobSizes: Map<string, unknown> }).verifiedBlobSizes.size,
  );

async function expectOfflineValid(repo: HostRepo): Promise<void> {
  const bundle = must(await repo.stub.exportBundle({ token: repo.token }));
  const decoded = must(await decodeBundle(bundle.ndjson));
  must(
    await verifyRepository(
      {
        expectedBedstoneId: repo.bedstoneId,
        artifacts: decoded.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
      },
      { mode: "offline", verifyBlobs: true, ports: { blobs: decoded.blobStore } },
    ),
  );
}

/** A stage holding one inline and one R2 blob that expires an hour after `t0`. */
async function submitExpiringStage(repo: HostRepo, seed: number) {
  const tree = await makeTreeWithBlobs({
    "small.txt": `inline ${seed} ` + "z".repeat(3_000),
    "big.bin": filled(300_000, seed),
  });
  const stage = must(
    await repo.stub.submitArtifact({
      artifact: await makeStage(repo, `expiring-${seed}`, tree, {
        signedAt: repo.t0 + 100,
        ttlMs: HOUR_MS,
      }),
      blobs: tree.blobs,
      token: repo.token,
      nowMs: repo.t0 + 105,
    }),
  );
  return {
    tree,
    digest: stage.digest,
    smallSha: tree.tree["small.txt"]!.sha256,
    bigSha: tree.tree["big.bin"]!.sha256,
  };
}

describe("CONC-1: a promote never outlives the approval it was verified with", () => {
  async function setupGatedPromote(label: string) {
    const repo = await setupHostRepo(label);
    const tree = await makeTreeWithBlobs({ "big.bin": filled(300_000, 0x41) });
    const stage = must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "proposal", tree, { signedAt: repo.t0 + 100 }),
        blobs: tree.blobs,
        token: repo.token,
        nowMs: repo.t0 + 105,
      }),
    );
    const approval = must(
      await repo.stub.submitArtifact({
        artifact: await makeFinanceDecision(repo, stage.digest, "approved", repo.t0 + 200),
        token: repo.token,
        nowMs: repo.t0 + 205,
      }),
    );
    const promote = {
      artifact: await makePromote(repo, stage.digest, tree, [approval.digest], repo.t0 + 400),
      blobs: tree.blobs,
      token: repo.token,
      nowMs: repo.t0 + 405,
    };
    return { repo, stage, promote };
  }

  it("refuses the promote when the approval is withdrawn while the promote waits on R2", async () => {
    const { repo, stage, promote } = await setupGatedPromote("conc1-withdrawn");
    const gate = createGate();
    const promoted = await withBucket(
      repo,
      { put: async (forward) => (await gate.pass(), forward()) },
      async () => {
        const pending = repo.stub.submitArtifact(promote);
        try {
          await gate.waitUntilEntered();
          must(
            await repo.stub.submitArtifact({
              artifact: await makeFinanceDecision(repo, stage.digest, "rejected", repo.t0 + 300),
              token: repo.token,
              nowMs: repo.t0 + 406,
            }),
          );
        } finally {
          gate.open();
        }
        return pending;
      },
    );
    expect(promoted.ok).toBe(false);

    const refs = must(await repo.stub.getRefs({ token: repo.token }));
    expect(refs.refs["main"]).toBe(repo.incDigest);
    expect(must(await repo.stub.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
    await expectOfflineValid(repo);
  });

  it("still commits the promote when an unrelated artifact lands while it waits on R2", async () => {
    const { repo, promote } = await setupGatedPromote("conc1-unrelated");
    const gate = createGate();
    const other = await makeTreeWithBlobs({ "other.txt": "unrelated\n" });
    const promoted = await withBucket(
      repo,
      { put: async (forward) => (await gate.pass(), forward()) },
      async () => {
        const pending = repo.stub.submitArtifact(promote);
        try {
          await gate.waitUntilEntered();
          must(
            await repo.stub.submitArtifact({
              artifact: await makeStage(repo, "unrelated", other, { signedAt: repo.t0 + 300 }),
              blobs: other.blobs,
              token: repo.token,
              nowMs: repo.t0 + 406,
            }),
          );
        } finally {
          gate.open();
        }
        return pending;
      },
    );
    must(promoted);
    await expectOfflineValid(repo);
  });
});

describe("GC-1 / CONC-3: GC never loses track of a blob it could not delete", () => {
  it("keeps blobs pinned by a stalled GET /bundle on the books and reclaims them once the reader leaves", async () => {
    const repo = await setupHostRepo("gc1-pinned", { policy: ungated });
    const filler = await makeTreeWithBlobs(
      Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`filler-${i}.bin`, filled(900_000, 0x30 + i)])),
    );
    must(
      await repo.stub.submitArtifact({
        artifact: await makeCommit(repo, filler, repo.t0 + 50),
        blobs: filler.blobs,
        token: repo.token,
        nowMs: repo.t0 + 55,
      }),
    );
    const stage = await submitExpiringStage(repo, 0x44);

    const reader = await repo.stub.fetch("https://bedstone.do/bundle", {
      headers: { authorization: `Bearer ${repo.readToken}` },
    });
    expect(reader.status).toBe(200);
    expect(await pinCount(repo)).toBeGreaterThan(0);

    const during = must(await repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 2 * HOUR_MS }));
    expect(during.deletedStages).toEqual([stage.digest]);
    expect(during.deletedInlineBlobs).toEqual([]);
    expect(during.deletedR2Blobs).toEqual([]);
    expect(during.nextAlarmAt).not.toBeNull();
    const status = await resourceStatus(repo);
    expect(status.orphanBlobCount).toBe(2);
    expect(status.r2OrphanBytes).toBe(300_000);

    await reader.body!.cancel();
    for (let i = 0; i < 400 && (await pinCount(repo)) > 0; i++) await sleep(5);
    expect(await pinCount(repo)).toBe(0);

    // The default grace period applies to uploads, not to blobs that GC itself released.
    must(await repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 2 * HOUR_MS + 1 }));
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM inline_blobs WHERE sha256 = ?", stage.smallSha)).toBe(0);
    expect(await inR2(repo, stage.bigSha)).toBe(false);
    expect((await resourceStatus(repo)).orphanBlobCount).toBe(0);
  });

  it("retries every blob after R2.delete() fails, and reports the pass as successful", async () => {
    const repo = await setupHostRepo("gc1-delete-failure");
    const tree = await makeTreeWithBlobs(
      Object.fromEntries(Array.from({ length: 3 }, (_, i) => [`big-${i}.bin`, filled(280_000 + i, 0x60 + i)])),
    );
    const shas = Object.values(tree.tree).map((entry) => entry.sha256);
    must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "expiring", tree, { signedAt: repo.t0 + 100, ttlMs: HOUR_MS }),
        blobs: tree.blobs,
        token: repo.token,
        nowMs: repo.t0 + 105,
      }),
    );

    const failing = await withBucket(
      repo,
      { delete: async () => Promise.reject(new Error("simulated R2 outage")) },
      async () => repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 2 * HOUR_MS }),
    );
    const failed = must(failing);
    expect(failed.deletedStages.length).toBe(1);
    expect(failed.deletedR2Blobs).toEqual([]);
    expect(failed.nextAlarmAt).not.toBeNull();
    expect((await resourceStatus(repo)).r2OrphanCount).toBe(3);

    const retried = must(await repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 2 * HOUR_MS + 1 }));
    expect([...retried.deletedR2Blobs].sort()).toEqual([...shas].sort());
    for (const sha of shas) expect(await inR2(repo, sha)).toBe(false);
    expect((await resourceStatus(repo)).r2OrphanCount).toBe(0);
  });
});

describe("CONC-2 / RES-07: stage GC respects the grace period of a fresh upload", () => {
  it("keeps re-uploaded blobs shared with an expired stage so the manifest-only submit succeeds", async () => {
    const repo = await setupHostRepo("conc2-fresh-upload");
    const stage = await submitExpiringStage(repo, 0x42);
    const now = repo.t0 + 2 * HOUR_MS;
    for (const bytes of Object.values(stage.tree.blobs)) {
      must(await repo.stub.putBlob({ bytes, token: repo.stageToken, nowMs: now - 1_000 }));
    }

    const gc = must(await repo.stub.gcStages({ token: repo.token, nowMs: now }));
    expect(gc.deletedStages).toEqual([stage.digest]);
    expect(gc.deletedInlineBlobs).toEqual([]);
    expect(gc.deletedR2Blobs).toEqual([]);

    must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "attempt-2", stage.tree, { signedAt: now + 1_000 }),
        token: repo.token,
        nowMs: now + 1_005,
      }),
    );
  });
});

describe("CONC-4 / RES-06 / BEDS43-01: every R2 upload is recorded before it is written", () => {
  it("never lets concurrent PUT /blobs overshoot the orphan budget", async () => {
    const repo = await setupHostRepo("conc4-put");
    await setLimits(repo, { maxR2OrphanBytes: 650_000 });
    const blobs = [0x51, 0x52, 0x53, 0x54].map((byte) => filled(300_000, byte));
    const gate = createGate();
    const results = await withBucket(
      repo,
      { put: async (forward) => (await gate.pass(), forward()) },
      async (calls) => {
        const pending = Promise.all(
          blobs.map((bytes) => repo.stub.putBlob({ bytes, token: repo.stageToken })),
        );
        try {
          await gate.waitUntilEntered(2);
          expect((await resourceStatus(repo)).r2OrphanBytes).toBe(600_000);
        } finally {
          gate.open();
        }
        const settled = await pending;
        expect(calls.put).toBe(2);
        return settled;
      },
    );
    expect(results.filter((r) => r.ok).length).toBe(2);
    for (const refused of results.filter((r) => !r.ok)) {
      expect(refused.ok ? null : refused.error).toMatchObject({
        code: "CapacityExceeded",
        resource: "r2_orphans",
      });
    }
    const shas = await Promise.all(blobs.map((bytes) => sha256Hex(bytes)));
    expect((await Promise.all(shas.map((sha) => inR2(repo, sha)))).filter(Boolean).length).toBe(2);
    await collectEverything(repo);
    for (const sha of shas) expect(await inR2(repo, sha)).toBe(false);
  });

  it("never lets concurrent PUT /blobs overshoot the R2 upload window", async () => {
    const repo = await setupHostRepo("conc4-window");
    await setLimits(repo, { maxR2UploadBytesPerWindow: 650_000 });
    const results = await Promise.all(
      [0x55, 0x56, 0x57, 0x58].map((byte) =>
        repo.stub.putBlob({ bytes: filled(300_000, byte), token: repo.stageToken }),
      ),
    );
    expect(results.filter((r) => r.ok).length).toBe(2);
  });

  it("reclaims the blob of a commit that loses the head race after its upload", async () => {
    const repo = await setupHostRepo("conc4-head-race", { policy: ungated });
    const losing = await makeTreeWithBlobs({ "big.bin": filled(300_000, 0x61) });
    const winning = await makeTreeWithBlobs({ "README.md": "B\n" });
    const bigSha = losing.tree["big.bin"]!.sha256;
    const gate = createGate();
    const lost = await withBucket(
      repo,
      { put: async (forward) => (await gate.pass(), forward()) },
      async () => {
        const pending = repo.stub.submitArtifact({
          artifact: await makeCommit(repo, losing, repo.t0 + 100, repo.incDigest, "A"),
          blobs: losing.blobs,
          token: repo.token,
          nowMs: repo.t0 + 105,
        });
        try {
          await gate.waitUntilEntered();
          expect((await resourceStatus(repo)).r2OrphanBytes).toBe(300_000);
          must(
            await repo.stub.submitArtifact({
              artifact: await makeCommit(repo, winning, repo.t0 + 110, repo.incDigest, "B"),
              blobs: winning.blobs,
              token: repo.token,
              nowMs: repo.t0 + 115,
            }),
          );
        } finally {
          gate.open();
        }
        return pending;
      },
    );
    expect(lost.ok ? null : lost.error.code).toBe("HeadMismatch");
    must(await repo.stub.gcStages({ token: repo.token }));
    expect(await inR2(repo, bigSha)).toBe(false);
    expect((await resourceStatus(repo)).r2OrphanCount).toBe(0);
  });

  it("reclaims the blob of a write that the commit transaction refuses for capacity", async () => {
    const repo = await setupHostRepo("conc4-refused");
    const { databaseSizeBytes } = await resourceStatus(repo);
    await setLimits(repo, { operatingStorageBudgetBytes: Math.round(databaseSizeBytes / 0.6) });
    const tree = await makeTreeWithBlobs({
      "inline.bin": filled(200_000, 0x01),
      "big.bin": filled(400_000, 0x02),
    });
    const response = await postArtifact(repo, repo.token, await makeStage(repo, "too-big", tree), tree.blobs);
    expect(response.status).toBe(507);
    await response.arrayBuffer();
    must(await repo.stub.gcStages({ token: repo.token }));
    expect(await inR2(repo, tree.tree["big.bin"]!.sha256)).toBe(false);
    expect((await resourceStatus(repo)).r2OrphanCount).toBe(0);
  });

  it("keeps a referenced blob when a failed submit re-uploaded it", async () => {
    const repo = await setupHostRepo("conc4-referenced", { policy: ungated });
    const tree = await makeTreeWithBlobs({ "big.bin": filled(300_000, 0x62) });
    const first = must(
      await repo.stub.submitArtifact({
        artifact: await makeCommit(repo, tree, repo.t0 + 100),
        blobs: tree.blobs,
        token: repo.token,
        nowMs: repo.t0 + 105,
      }),
    );
    const retry = {
      artifact: await makeCommit(repo, tree, repo.t0 + 200, first.digest, "retry"),
      blobs: tree.blobs,
      token: repo.token,
      nowMs: repo.t0 + 205,
    };
    const failed = await withBucket(
      repo,
      { put: async () => Promise.reject(new Error("simulated R2 outage")) },
      async () => repo.stub.submitArtifact(retry),
    );
    expect(failed.ok).toBe(false);
    await collectEverything(repo);
    expect(await inR2(repo, tree.tree["big.bin"]!.sha256)).toBe(true);
    must(await repo.stub.submitArtifact(retry));
  });
});

describe("CONC-5: a failed upload batch stops, settles and stays accounted for", () => {
  it("returns a typed storage error with no upload still running and nothing left behind", async () => {
    const repo = await setupHostRepo("conc5-batch", { policy: ungated });
    const tree = await makeTreeWithBlobs(
      Object.fromEntries(Array.from({ length: 8 }, (_, i) => [`big-${i}.bin`, filled(270_000 + i, 0x70 + i)])),
    );
    const shas = Object.values(tree.tree).map((entry) => entry.sha256);
    let completed = 0;
    const submit = {
      artifact: await makeCommit(repo, tree, repo.t0 + 100),
      blobs: tree.blobs,
      token: repo.token,
      nowMs: repo.t0 + 105,
    };
    const { result, startedAtReturn, completedAtReturn, startedLater } = await withBucket(
      repo,
      {
        put: async (forward, call) => {
          if (call === 0) throw new Error("simulated R2 outage");
          await sleep(100);
          const object = await forward();
          completed++;
          return object;
        },
      },
      async (calls) => {
        const result = await repo.stub.submitArtifact(submit);
        const startedAtReturn = calls.put;
        const completedAtReturn = completed;
        await sleep(400);
        return { result, startedAtReturn, completedAtReturn, startedLater: calls.put };
      },
    );
    expect(result.ok ? null : result.error).toMatchObject({
      code: "CapacityExceeded",
      resource: "r2_unavailable",
      retryable: true,
    });
    expect(startedAtReturn).toBeLessThan(8);
    expect(completedAtReturn).toBe(startedAtReturn - 1);
    expect(startedLater).toBe(startedAtReturn);
    expect(await pinCount(repo)).toBe(0);
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM artifacts")).toBe(1);

    await collectEverything(repo);
    for (const sha of shas) expect(await inR2(repo, sha)).toBe(false);
    must(await repo.stub.submitArtifact(submit));
  });

  it("answers 503 over HTTP for a write and for a read, never 500 CorruptProjection", async () => {
    const repo = await setupHostRepo("conc5-http", { policy: ungated });
    const stored = must(await repo.stub.putBlob({ bytes: filled(270_000, 0x10), token: repo.token }));
    const tree = await makeTreeWithBlobs({ "a.bin": filled(270_000, 0x11) });
    const outage = async () => Promise.reject(new Error("simulated R2 outage"));
    const responses = await withBucket(repo, { put: outage, get: outage }, async () => [
      await postArtifact(repo, repo.token, await makeCommit(repo, tree, Date.now()), tree.blobs),
      await repo.stub.fetch(`https://bedstone.do/blobs/${stored.sha256}`, {
        headers: { authorization: `Bearer ${repo.readToken}` },
      }),
    ]);
    for (const response of responses) {
      expect(response.status).toBe(503);
      expect(response.headers.get("retry-after")).toBe("1");
      expect(await response.json()).toMatchObject({
        ok: false,
        error: { code: "CapacityExceeded", resource: "r2_unavailable" },
      });
    }
  });
});

describe("CONC-6: a read token cannot flush the verified-blob cache", () => {
  it("leaves the cache alone on GET /blobs/<malformed>, so the next write still uses R2.head()", async () => {
    const repo = await setupHostRepo("conc6-flush", { policy: ungated });
    const big = [0x21, 0x22, 0x23].map((byte) => filled(270_000 + byte, byte));
    for (const bytes of big) must(await repo.stub.putBlob({ bytes, token: repo.token }));
    const cached = await verifiedCacheSize(repo);
    expect(cached).toBeGreaterThanOrEqual(3);

    const malformed = await repo.stub.fetch("https://bedstone.do/blobs/zz", {
      headers: { authorization: `Bearer ${repo.readToken}` },
    });
    expect(malformed.status).toBeGreaterThanOrEqual(400);
    await malformed.arrayBuffer();
    expect(await verifiedCacheSize(repo)).toBe(cached);

    const tree = await makeTreeWithBlobs({ "0.bin": big[0]!, "1.bin": big[1]!, "2.bin": big[2]! });
    await withBucket(repo, {}, async (calls) => {
      must(
        await repo.stub.submitArtifact({
          artifact: await makeCommit(repo, tree, Date.now()),
          token: repo.token,
        }),
      );
      expect(calls).toMatchObject({ head: 3, get: 0 });
    });
  });
});

describe("CONC-7: changing inlineBlobMaxBytes never splits a blob across tiers", () => {
  it("keeps a committed R2 blob in R2, so search and divergence checks do not change", async () => {
    const repo = await setupHostRepo("conc7-fts", { policy: ungated });
    await setLimits(repo, { inlineBlobMaxBytes: 65_536 });
    const doc = makeLargeTextBlob("conc7doc", 100_000);
    const tree = await makeTreeWithBlobs({ "doc.md": doc });
    must(
      await repo.stub.submitArtifact({
        artifact: await makeCommit(repo, tree, repo.t0 + 100),
        blobs: tree.blobs,
        token: repo.token,
        nowMs: repo.t0 + 105,
      }),
    );
    const docSha = tree.tree["doc.md"]!.sha256;
    await setLimits(repo, { inlineBlobMaxBytes: 262_144 });
    const before = must(await repo.stub.search({ query: "conc7doc", token: repo.readToken }));

    const put = must(await repo.stub.putBlob({ bytes: doc, token: repo.stageToken }));
    expect(put.storage).toBe("r2");
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM inline_blobs WHERE sha256 = ?", docSha)).toBe(0);
    expect(must(await repo.stub.verifyAndRebuild({ token: repo.token })).divergentFields).toEqual([]);
    expect(must(await repo.stub.search({ query: "conc7doc", token: repo.readToken }))).toEqual(before);
  });

  it("deletes both copies of a blob that an older host left in both tiers", async () => {
    const repo = await setupHostRepo("conc7-gc");
    await setLimits(repo, { inlineBlobMaxBytes: 65_536 });
    const bytes = filled(100_000, 0x5a);
    const tree = await makeTreeWithBlobs({ "z.bin": bytes });
    const sha = tree.tree["z.bin"]!.sha256;
    must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "legacy", tree, { signedAt: repo.t0 + 100, ttlMs: HOUR_MS }),
        blobs: tree.blobs,
        token: repo.token,
        nowMs: repo.t0 + 105,
      }),
    );
    await setLimits(repo, { inlineBlobMaxBytes: 262_144 });
    await runInDurableObject(repo.stub, (_instance, state) => {
      state.storage.sql.exec("INSERT INTO inline_blobs (sha256, bytes) VALUES (?, ?)", sha, bytes.buffer);
    });

    const gc = await collectEverything(repo);
    expect(gc.deletedInlineBlobs).toContain(sha);
    expect(gc.deletedR2Blobs).toContain(sha);
    expect(await inR2(repo, sha)).toBe(false);
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM uploaded_blobs")).toBe(0);
  });
});

describe("CONC-8: verifyAndRebuild tolerates a concurrent stage GC", () => {
  it("succeeds without divergence when GC collects a stage while its blobs are being read", async () => {
    const repo = await setupHostRepo("conc8-rebuild", { policy: ungated });
    const committed = await makeTreeWithBlobs({ "a.bin": filled(300_000, 0x31) });
    must(
      await repo.stub.submitArtifact({
        artifact: await makeCommit(repo, committed, repo.t0 + 50),
        blobs: committed.blobs,
        token: repo.token,
        nowMs: repo.t0 + 55,
      }),
    );
    const stage = await submitExpiringStage(repo, 0x32);
    const gate = createGate();
    const rebuilt = await withBucket(
      repo,
      { get: async (forward) => (await gate.pass(), forward()) },
      async () => {
        const pending = repo.stub.verifyAndRebuild({ token: repo.token });
        try {
          await gate.waitUntilEntered();
          const gc = must(await repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 2 * HOUR_MS }));
          expect(gc.deletedStages).toEqual([stage.digest]);
        } finally {
          gate.open();
        }
        return pending;
      },
    );
    expect(must(rebuilt).divergenceDetected).toBe(false);
    await collectEverything(repo);
    expect(await inR2(repo, stage.bigSha)).toBe(false);
  });
});

describe("CONC-9: the R2 fast path notices a replaced object of the same length", () => {
  it("refuses an artifact whose R2 object no longer matches its hash", async () => {
    const repo = await setupHostRepo("conc9-substituted", { policy: ungated });
    const good = filled(300_000, 0x55);
    const put = must(await repo.stub.putBlob({ bytes: good, token: repo.token }));
    await env.BEDSTONE_BLOBS.put(formatR2BlobKey(repo.bedstoneId, put.sha256), filled(300_000, 0x66));

    const tree = await makeTreeWithBlobs({ "asset.bin": good });
    const commit = { artifact: await makeCommit(repo, tree, Date.now()), token: repo.token };
    const refused = await repo.stub.submitArtifact(commit);
    expect(refused.ok ? null : refused.error.code).toBe("DigestMismatch");

    must(await repo.stub.submitArtifact({ ...commit, blobs: tree.blobs }));
    must(await repo.stub.verifyAndRebuild({ token: repo.token }));
  });
});

describe("CONC-11: overlapping GC runs", () => {
  it("do not apply one run's protections to the other", async () => {
    const repo = await setupHostRepo("conc11-overlap");
    const orphan = filled(300_000, 0x81);
    must(await repo.stub.putBlob({ bytes: orphan, token: repo.stageToken, nowMs: repo.t0 + 1_000 }));
    const uploadedDuringFirst = filled(300_000, 0x83);
    const sha = await sha256Hex(uploadedDuringFirst);
    const gate = createGate();
    const [first, second] = await withBucket(
      repo,
      { delete: async (forward) => (await gate.pass(), forward()) },
      async () => {
        const firstRun = repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 2_000, orphanBlobGraceMs: 0 });
        let secondRun: typeof firstRun | undefined;
        try {
          await gate.waitUntilEntered();
          must(
            await repo.stub.putBlob({
              bytes: uploadedDuringFirst,
              token: repo.stageToken,
              nowMs: repo.t0 + 3_000,
            }),
          );
          secondRun = repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 4_000, orphanBlobGraceMs: 0 });
          await sleep(50);
        } finally {
          gate.open();
        }
        return [must(await firstRun), must(await secondRun)] as const;
      },
    );
    expect(first.deletedR2Blobs).not.toContain(sha);
    expect(second.deletedR2Blobs).toContain(sha);
    expect(await inR2(repo, sha)).toBe(false);
    expect(await inR2(repo, await sha256Hex(orphan))).toBe(false);
    expect((await resourceStatus(repo)).orphanBlobCount).toBe(0);
  });

  it("make a re-upload of a blob wait for the delete already in progress", async () => {
    const repo = await setupHostRepo("conc11-reupload");
    const bytes = filled(300_000, 0x84);
    const sha = await sha256Hex(bytes);
    must(await repo.stub.putBlob({ bytes, token: repo.stageToken, nowMs: repo.t0 + 1_000 }));
    const gate = createGate();
    await withBucket(
      repo,
      { delete: async (forward) => (await gate.pass(), forward()) },
      async () => {
        const gc = repo.stub.gcStages({ token: repo.token, nowMs: repo.t0 + 2_000, orphanBlobGraceMs: 0 });
        let upload: ReturnType<typeof repo.stub.putBlob> | undefined;
        try {
          await gate.waitUntilEntered();
          upload = repo.stub.putBlob({ bytes, token: repo.stageToken, nowMs: repo.t0 + 3_000 });
          await sleep(50);
        } finally {
          gate.open();
        }
        must(await gc);
        must(await upload!);
      },
    );
    expect(await inR2(repo, sha)).toBe(true);
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM uploaded_blobs WHERE sha256 = ?", sha)).toBe(1);
  });
});
