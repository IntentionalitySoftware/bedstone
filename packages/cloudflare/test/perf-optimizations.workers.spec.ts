import { env, runInDurableObject, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  decodeBundle,
  digestManifest,
  formatBedstoneId,
  sha256Hex,
  verifyCheckpoint,
  verifyRepository,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
  type StageManifestUnsigned,
} from "@bedstone/core";
import {
  CF_MAX_OUTGOING_CONNECTIONS,
  DEFAULT_INLINE_BLOB_MAX_BYTES,
  formatR2BlobKey,
  INLINE_BLOB_MAX_BYTES,
  MAX_INLINE_BLOB_MAX_BYTES,
  MIN_INLINE_BLOB_MAX_BYTES,
  resolveResourceLimits,
  type ListFilesResponse,
  type ResourceStatusResponse,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

async function createTestRepo(
  repoKey: string,
  options?: {
    readonly checkpointSignerId?: string;
    readonly checkpointPublicKeyBase64Url?: string;
    readonly inlineBlobMaxBytes?: number;
  },
) {
  const founder = await generateEd25519KeyPair();
  const t0 = Date.now() - 60_000;
  const base = await makeTreeWithBlobs({ "README.md": "perf test repo\n" });

  const signers: Record<string, any> = {
    founder: {
      id: "founder",
      algorithm: "ed25519",
      public_key: founder.publicKeyBase64Url,
      roles: ["promoter", "steward", "contributor", "stage"],
    },
  };
  if (options?.checkpointSignerId && options?.checkpointPublicKeyBase64Url) {
    signers[options.checkpointSignerId] = {
      id: options.checkpointSignerId,
      algorithm: "ed25519",
      public_key: options.checkpointPublicKeyBase64Url,
      roles: ["observer"],
    };
  }

  const incU: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: t0,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers,
      promotionQuorum: { k: 1 },
      ...(options?.checkpointSignerId
        ? {
            checkpointPolicy: {
              signerIds: [options.checkpointSignerId],
              k: 1,
            },
          }
        : {}),
    },
    initial_tree: base.tree,
    tree_digest: base.treeDigest,
  };
  const inc = {
    ...incU,
    signatures: [await mustSignEd25519(founder, "founder", incU)],
  };
  const incDigestRes = await digestManifest(
    inc as unknown as Record<string, unknown>,
  );
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const incDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(incDigest);
  const token = await mintTestToken(
    bedstoneId,
    ["read", "stage", "append", "promote"],
    { ttlMs: 600_000, nowMs: t0 },
  );
  const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));

  if (options?.inlineBlobMaxBytes !== undefined) {
    await runInDurableObject(stub, (inst: any) => {
      inst.setResourceLimits({
        inlineBlobMaxBytes: options.inlineBlobMaxBytes,
      });
    });
  }

  const incRes = await stub.inception({
    artifact: inc,
    blobs: base.blobs,
    token,
    nowMs: t0,
  });
  expect(incRes.ok).toBe(true);

  return {
    repoKey,
    stub,
    founder,
    bedstoneId,
    incDigest,
    token,
    t0,
  };
}

async function signCommit(
  repo: Awaited<ReturnType<typeof createTestRepo>>,
  parentDigest: string,
  tree: Awaited<ReturnType<typeof makeTreeWithBlobs>>,
  signedAt: number,
  message: string,
) {
  const cU: CommitManifestUnsigned = {
    format: 1,
    kind: "commit",
    bedstone_id: repo.bedstoneId,
    ref: "main",
    parents: [parentDigest],
    signed_at: signedAt,
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    message,
  };
  return {
    ...cU,
    signatures: [await mustSignEd25519(repo.founder, "founder", cU)],
  };
}

describe("Cloudflare P0/P1 Performance Optimizations & Invariants", () => {
  it("keeps 256 KiB blobs inline by default (0 R2 objects), spills 256 KiB + 1 to R2, and clamps inlineBlobMaxBytes to [4 KiB, 1 MiB]", async () => {
    expect(DEFAULT_INLINE_BLOB_MAX_BYTES).toBe(262_144);
    expect(INLINE_BLOB_MAX_BYTES).toBe(262_144);
    expect(MIN_INLINE_BLOB_MAX_BYTES).toBe(4_096);
    expect(MAX_INLINE_BLOB_MAX_BYTES).toBe(1_048_576);

    // Pure resolution clamping checks
    expect(resolveResourceLimits().inlineBlobMaxBytes).toBe(262_144);
    expect(resolveResourceLimits({ inlineBlobMaxBytes: 0 }).inlineBlobMaxBytes).toBe(4_096);
    expect(resolveResourceLimits({ inlineBlobMaxBytes: -100 }).inlineBlobMaxBytes).toBe(4_096);
    expect(resolveResourceLimits({ inlineBlobMaxBytes: 1_024 }).inlineBlobMaxBytes).toBe(4_096);
    expect(resolveResourceLimits({ inlineBlobMaxBytes: 65_536 }).inlineBlobMaxBytes).toBe(65_536);
    expect(resolveResourceLimits({ inlineBlobMaxBytes: 524_288 }).inlineBlobMaxBytes).toBe(524_288);
    expect(resolveResourceLimits({ inlineBlobMaxBytes: 5_000_000 }).inlineBlobMaxBytes).toBe(1_048_576);
    expect(
      resolveResourceLimits(null, JSON.stringify({ inlineBlobMaxBytes: 131_072 }))
        .inlineBlobMaxBytes,
    ).toBe(131_072);

    const repo = await createTestRepo("perf-inline-threshold-default");

    // Exactly 256 KiB -> inline (0 R2 objects)
    const exact256 = new Uint8Array(262_144).fill(0x2a);
    const exact256Sha = await sha256Hex(exact256);
    const putInline = await repo.stub.putBlob({
      bytes: exact256,
      expectedSha256: exact256Sha,
      token: repo.token,
      nowMs: repo.t0 + 10,
    });
    expect(putInline.ok).toBe(true);
    if (putInline.ok) {
      expect(putInline.value.storage).toBe("inline");
      expect(putInline.value.r2Key).toBeUndefined();
    }
    expect(
      await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, exact256Sha)),
    ).toBeNull();

    // 256 KiB + 1 -> spills to R2
    const over256 = new Uint8Array(262_145).fill(0x2b);
    const over256Sha = await sha256Hex(over256);
    const putR2 = await repo.stub.putBlob({
      bytes: over256,
      expectedSha256: over256Sha,
      token: repo.token,
      nowMs: repo.t0 + 20,
    });
    expect(putR2.ok).toBe(true);
    if (putR2.ok) {
      expect(putR2.value.storage).toBe("r2");
      expect(putR2.value.r2Key).toBe(formatR2BlobKey(repo.bedstoneId, over256Sha));
    }
    expect(
      await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, over256Sha)),
    ).not.toBeNull();

    // Same boundary via submitArtifact inline blobs
    const exactInlineCommitBlob = new Uint8Array(262_144).fill(0x3a);
    const overCommitBlob = new Uint8Array(262_145).fill(0x3b);
    const t1 = await makeTreeWithBlobs({
      "exact-256k.bin": exactInlineCommitBlob,
      "over-256k.bin": overCommitBlob,
    });
    const c1 = await signCommit(repo, repo.incDigest, t1, repo.t0 + 30, "boundary commit");
    const c1Res = await repo.stub.submitArtifact({
      artifact: c1,
      blobs: t1.blobs,
      token: repo.token,
      nowMs: repo.t0 + 30,
    });
    expect(c1Res.ok).toBe(true);

    const exactCommitSha = t1.tree["exact-256k.bin"]!.sha256;
    const overCommitSha = t1.tree["over-256k.bin"]!.sha256;
    expect(
      await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, exactCommitSha)),
    ).toBeNull();
    expect(
      await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, overCommitSha)),
    ).not.toBeNull();

    // Verify GET /resources reports clamped inlineBlobMaxBytes
    const resStatus = await SELF.fetch(
      `https://bedstone.test/repos/${repo.repoKey}/resources`,
      { headers: { authorization: `Bearer ${repo.token}` } },
    );
    expect(resStatus.status).toBe(200);
    const statusJson = (await resStatus.json()) as {
      ok: true;
      value: ResourceStatusResponse;
    };
    expect(statusJson.value.limits.inlineBlobMaxBytes).toBe(262_144);
  });

  it("uses R2.head() with 0 R2.get() calls after PUT /blobs, enforces L-3 fail-closed on missing/tampered R2 objects, recovers on cold miss, and skips pre-PUT R2.head()", async () => {
    const repo = await createTestRepo("perf-putblob-cache-and-l3");

    const counters = { head: 0, get: 0, put: 0 };
    const installCounters = async () => {
      await runInDurableObject(repo.stub, (inst: any) => {
        if (!inst.__origBucket) {
          inst.__origBucket = inst.env.BEDSTONE_BLOBS;
        }
        inst.__r2Counts = { head: 0, get: 0, put: 0 };
        const orig = inst.__origBucket;
        inst.env = {
          ...inst.env,
          BEDSTONE_BLOBS: new Proxy(orig, {
            get(target: any, prop: any) {
              if (prop === "head" || prop === "get" || prop === "put") {
                return (...args: any[]) => {
                  inst.__r2Counts[prop]++;
                  return target[prop](...args);
                };
              }
              const v = target[prop];
              return typeof v === "function" ? v.bind(target) : v;
            },
          }),
        };
      });
    };
    const readAndResetCounts = async () =>
      runInDurableObject(repo.stub, (inst: any) => {
        const snapshot = { ...inst.__r2Counts } as typeof counters;
        inst.__r2Counts.head = 0;
        inst.__r2Counts.get = 0;
        inst.__r2Counts.put = 0;
        return snapshot;
      });

    await installCounters();

    try {
      // 1. Upload 3 >256 KiB blobs via PUT /blobs -> 3 R2.put(), 0 R2.head(), 0 R2.get()
      const b0 = new Uint8Array(270_000).fill(0x11);
      const b1 = new Uint8Array(271_000).fill(0x22);
      const b2 = new Uint8Array(272_000).fill(0x33);
      for (const b of [b0, b1, b2]) {
        const p = await repo.stub.putBlob({ bytes: b, token: repo.token, nowMs: repo.t0 + 10 });
        expect(p.ok).toBe(true);
        if (p.ok) expect(p.value.storage).toBe("r2");
      }
      const afterPut = await readAndResetCounts();
      expect(afterPut.put).toBe(3);
      expect(afterPut.head).toBe(0);
      expect(afterPut.get).toBe(0);

      // 2. Commit referencing the 3 pre-uploaded blobs -> 3 R2.head(), ZERO R2.get(), ZERO R2.put()!
      const t1 = await makeTreeWithBlobs({
        "f0.bin": b0,
        "f1.bin": b1,
        "f2.bin": b2,
      });
      const c1 = await signCommit(repo, repo.incDigest, t1, repo.t0 + 20, "commit cached blobs");
      const c1Res = await repo.stub.submitArtifact({
        artifact: c1,
        token: repo.token,
        nowMs: repo.t0 + 20,
      });
      expect(c1Res.ok).toBe(true);
      if (!c1Res.ok) return;
      const afterCommit1 = await readAndResetCounts();
      expect(afterCommit1.head).toBe(3);
      expect(afterCommit1.get).toBe(0);
      expect(afterCommit1.put).toBe(0);

      // 3. L-3 (POC-W8): PUT /blobs caches sha, out-of-band delete from R2 -> submitArtifact MUST fail closed DigestMismatch!
      const bGone = new Uint8Array(270_500).fill(0x44);
      const pGone = await repo.stub.putBlob({
        bytes: bGone,
        token: repo.token,
        nowMs: repo.t0 + 30,
      });
      expect(pGone.ok).toBe(true);
      if (!pGone.ok) return;
      const goneKey = formatR2BlobKey(repo.bedstoneId, pGone.value.sha256);
      await env.BEDSTONE_BLOBS.delete(goneKey);
      await readAndResetCounts();

      const tGone = await makeTreeWithBlobs({ "gone.bin": bGone });
      const cGone = await signCommit(repo, c1Res.value.digest, tGone, repo.t0 + 40, "cites deleted R2 blob");
      const cGoneRes = await repo.stub.submitArtifact({
        artifact: cGone,
        token: repo.token,
        nowMs: repo.t0 + 40,
      });
      expect(cGoneRes.ok).toBe(false);
      if (!cGoneRes.ok) expect(cGoneRes.error.code).toBe("DigestMismatch");
      const afterL3Delete = await readAndResetCounts();
      expect(afterL3Delete.head).toBe(1);
      expect(afterL3Delete.get).toBe(0);

      // Verify verifiedBlobSizes evicted the deleted hash
      const stillCached = await runInDurableObject(repo.stub, (inst: any) =>
        inst.verifiedBlobSizes.has(pGone.value.sha256),
      );
      expect(stillCached).toBe(false);

      // 4. L-3 size tamper: overwrite cached R2 blob with mismatched size -> fails closed DigestMismatch!
      const bTamper = new Uint8Array(270_600).fill(0x55);
      const pTamper = await repo.stub.putBlob({
        bytes: bTamper,
        token: repo.token,
        nowMs: repo.t0 + 50,
      });
      expect(pTamper.ok).toBe(true);
      if (!pTamper.ok) return;
      await env.BEDSTONE_BLOBS.put(
        formatR2BlobKey(repo.bedstoneId, pTamper.value.sha256),
        new Uint8Array(270_599).fill(0x55),
      );
      await readAndResetCounts();

      const tTamper = await makeTreeWithBlobs({ "tamper.bin": bTamper });
      const cTamper = await signCommit(repo, c1Res.value.digest, tTamper, repo.t0 + 60, "cites size-tampered R2 blob");
      const cTamperRes = await repo.stub.submitArtifact({
        artifact: cTamper,
        token: repo.token,
        nowMs: repo.t0 + 60,
      });
      expect(cTamperRes.ok).toBe(false);
      if (!cTamperRes.ok) expect(cTamperRes.error.code).toBe("DigestMismatch");

      // 5. Cold DO isolate miss (clear verifiedBlobSizes) -> runs R2.get() + SHA-256 & repopulates cache
      await runInDurableObject(repo.stub, (inst: any) => {
        inst.verifiedBlobSizes.clear();
      });
      await readAndResetCounts();

      const t2 = await makeTreeWithBlobs({
        "f0.bin": b0,
        "f1.bin": b1,
        "f2.bin": b2,
        "note.txt": "cold miss repopulate",
      });
      const onlySmall: Record<string, Uint8Array> = {
        [t2.tree["note.txt"]!.sha256]: t2.blobs[t2.tree["note.txt"]!.sha256]!,
      };
      const c2 = await signCommit(repo, c1Res.value.digest, t2, repo.t0 + 70, "cold cache commit");
      const c2Res = await repo.stub.submitArtifact({
        artifact: c2,
        blobs: onlySmall,
        token: repo.token,
        nowMs: repo.t0 + 70,
      });
      expect(c2Res.ok).toBe(true);
      if (!c2Res.ok) return;
      const afterColdMiss = await readAndResetCounts();
      expect(afterColdMiss.head).toBe(0);
      expect(afterColdMiss.get).toBe(3);

      // Follow-up commit after cold miss is now warm again -> 3 R2.head(), 0 R2.get()!
      const t3 = await makeTreeWithBlobs({
        "f0.bin": b0,
        "f1.bin": b1,
        "f2.bin": b2,
        "note.txt": "warm again",
      });
      const onlySmall3: Record<string, Uint8Array> = {
        [t3.tree["note.txt"]!.sha256]: t3.blobs[t3.tree["note.txt"]!.sha256]!,
      };
      const c3 = await signCommit(repo, c2Res.value.digest, t3, repo.t0 + 80, "warm after repopulate");
      const c3Res = await repo.stub.submitArtifact({
        artifact: c3,
        blobs: onlySmall3,
        token: repo.token,
        nowMs: repo.t0 + 80,
      });
      expect(c3Res.ok).toBe(true);
      if (!c3Res.ok) return;
      const afterWarmAgain = await readAndResetCounts();
      expect(afterWarmAgain.head).toBe(3);
      expect(afterWarmAgain.get).toBe(0);

      // 6. Inline spillover of 2 new >256 KiB blobs skips redundant pre-PUT R2.head() (head=0, put=2)
      const s0 = new Uint8Array(265_000).fill(0x61);
      const s1 = new Uint8Array(266_000).fill(0x62);
      const t4 = await makeTreeWithBlobs({ "s0.bin": s0, "s1.bin": s1 });
      const c4 = await signCommit(repo, c3Res.value.digest, t4, repo.t0 + 90, "inline spillover no head");
      const c4Res = await repo.stub.submitArtifact({
        artifact: c4,
        blobs: t4.blobs,
        token: repo.token,
        nowMs: repo.t0 + 90,
      });
      expect(c4Res.ok).toBe(true);
      const afterSpill = await readAndResetCounts();
      expect(afterSpill.head).toBe(0);
      expect(afterSpill.put).toBe(2);
    } finally {
      await runInDurableObject(repo.stub, (inst: any) => {
        if (inst.__origBucket) {
          inst.env = { ...inst.env, BEDSTONE_BLOBS: inst.__origBucket };
          delete inst.__origBucket;
          delete inst.__r2Counts;
        }
      });
    }
  });

  it("maintains 100% backward-compatible reads, listFiles, verifyAndRebuild, gcStages, and offline bundle export when inlineBlobMaxBytes changes between writes", async () => {
    const repo = await createTestRepo("perf-threshold-compat", {
      inlineBlobMaxBytes: 65_536, // Start at legacy 64 KiB
    });

    // Write 1 (threshold = 64 KiB): 100 KiB spills to R2, 1 KiB stays inline
    const legacyR2Bytes = makeLargeTextBlob("legacy-r2-100k", 100_000);
    const tinyBytes = new TextEncoder().encode("tiny inline file\n");
    const t1 = await makeTreeWithBlobs({
      "legacy-r2.md": legacyR2Bytes,
      "tiny.txt": tinyBytes,
    });
    const c1 = await signCommit(repo, repo.incDigest, t1, repo.t0 + 10, "commit under 64 KiB");
    const c1Res = await repo.stub.submitArtifact({
      artifact: c1,
      blobs: t1.blobs,
      token: repo.token,
      nowMs: repo.t0 + 10,
    });
    expect(c1Res.ok).toBe(true);
    if (!c1Res.ok) return;
    const legacyR2Sha = t1.tree["legacy-r2.md"]!.sha256;
    expect(
      await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, legacyR2Sha)),
    ).not.toBeNull();

    // Raise threshold to 256 KiB on the live DO
    await runInDurableObject(repo.stub, (inst: any) => {
      inst.setResourceLimits({ inlineBlobMaxBytes: 262_144 });
    });

    // Write 2 (threshold = 256 KiB): 120 KiB stays inline while still citing legacy 100 KiB R2 blob!
    const newInlineBytes = makeLargeTextBlob("new-inline-120k", 120_000);
    const t2 = await makeTreeWithBlobs({
      "legacy-r2.md": legacyR2Bytes,
      "tiny.txt": tinyBytes,
      "new-inline.md": newInlineBytes,
    });
    const onlyNewInline: Record<string, Uint8Array> = {
      [t2.tree["new-inline.md"]!.sha256]: newInlineBytes,
    };
    const c2 = await signCommit(repo, c1Res.value.digest, t2, repo.t0 + 20, "commit under 256 KiB");
    const c2Res = await repo.stub.submitArtifact({
      artifact: c2,
      blobs: onlyNewInline,
      token: repo.token,
      nowMs: repo.t0 + 20,
    });
    expect(c2Res.ok).toBe(true);
    if (!c2Res.ok) return;
    const newInlineSha = t2.tree["new-inline.md"]!.sha256;
    expect(
      await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, newInlineSha)),
    ).toBeNull();

    // Lower threshold back down to 64 KiB on the live DO
    await runInDurableObject(repo.stub, (inst: any) => {
      inst.setResourceLimits({ inlineBlobMaxBytes: 65_536 });
    });

    // Write 3 (threshold = 64 KiB): 80 KiB spills to R2 while citing both legacy R2 (100 KiB) and existing inline (120 KiB)!
    const loweredR2Bytes = makeLargeTextBlob("lowered-r2-80k", 80_000);
    const t3 = await makeTreeWithBlobs({
      "legacy-r2.md": legacyR2Bytes,
      "tiny.txt": tinyBytes,
      "new-inline.md": newInlineBytes,
      "lowered-r2.md": loweredR2Bytes,
    });
    const onlyLowered: Record<string, Uint8Array> = {
      [t3.tree["lowered-r2.md"]!.sha256]: loweredR2Bytes,
    };
    const c3 = await signCommit(repo, c2Res.value.digest, t3, repo.t0 + 30, "commit after lowering to 64 KiB");
    const c3Res = await repo.stub.submitArtifact({
      artifact: c3,
      blobs: onlyLowered,
      token: repo.token,
      nowMs: repo.t0 + 30,
    });
    expect(c3Res.ok).toBe(true);
    if (!c3Res.ok) return;

    // 1. Direct getFile reads across both tiers (and test under BOTH 64 KiB and 256 KiB active threshold!)
    for (const activeThreshold of [65_536, 262_144]) {
      await runInDurableObject(repo.stub, (inst: any) => {
        inst.setResourceLimits({ inlineBlobMaxBytes: activeThreshold });
      });

      const fLegacy = await repo.stub.getFile({ path: "legacy-r2.md", token: repo.token });
      expect(fLegacy.ok && fLegacy.value?.storage === "r2").toBe(true);
      if (fLegacy.ok && fLegacy.value) {
        expect(fLegacy.value.bytes).toEqual(legacyR2Bytes);
      }

      const fNewInline = await repo.stub.getFile({ path: "new-inline.md", token: repo.token });
      expect(fNewInline.ok && fNewInline.value?.storage === "inline").toBe(true);
      if (fNewInline.ok && fNewInline.value) {
        expect(fNewInline.value.bytes).toEqual(newInlineBytes);
      }

      const fLowered = await repo.stub.getFile({ path: "lowered-r2.md", token: repo.token });
      expect(fLowered.ok && fLowered.value?.storage === "r2").toBe(true);
      if (fLowered.ok && fLowered.value) {
        expect(fLowered.value.bytes).toEqual(loweredR2Bytes);
      }

      // listFiles?inline=true must hydrate inline blobs and skip R2 blobs cleanly without false DigestMismatch!
      const listRes = await SELF.fetch(
        `https://bedstone.test/repos/${repo.repoKey}/files?ref=main&inline=true`,
        { headers: { authorization: `Bearer ${repo.token}` } },
      );
      expect(listRes.status).toBe(200);
      const listJson = (await listRes.json()) as {
        ok: true;
        value: ListFilesResponse;
      };
      const byPath = new Map(listJson.value.entries.map((e) => [e.path, e]));
      expect(byPath.get("tiny.txt")?.storage).toBe("inline");
      expect(byPath.get("tiny.txt")?.inline).toBe(true);
      expect(byPath.get("new-inline.md")?.storage).toBe("inline");
      expect(byPath.get("new-inline.md")?.inline).toBe(true);
      expect(byPath.get("legacy-r2.md")?.storage).toBe("r2");
      expect(byPath.get("legacy-r2.md")?.inline).toBe(false);
      expect(byPath.get("lowered-r2.md")?.storage).toBe("r2");
      expect(byPath.get("lowered-r2.md")?.inline).toBe(false);

      // verifyAndRebuild reports ZERO divergence regardless of active threshold!
      const rebuild = await repo.stub.verifyAndRebuild({ token: repo.token });
      expect(rebuild.ok).toBe(true);
      if (rebuild.ok) {
        expect(rebuild.value.divergenceDetected).toBe(false);
        expect(rebuild.value.divergentFields).toEqual([]);
      }
    }

    // 2. exportBundle verifies 100% offline with all 4 blobs intact
    const exported = await repo.stub.exportBundle({ token: repo.token });
    expect(exported.ok).toBe(true);
    if (!exported.ok) return;
    const decoded = await decodeBundle(exported.value.ndjson);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    const verified = await verifyRepository(
      { artifacts: decoded.value.artifacts },
      { ports: { blobs: decoded.value.blobStore }, verifyBlobs: true },
    );
    expect(verified.ok).toBe(true);
    expect(decoded.value.blobs.get(legacyR2Sha)).toEqual(legacyR2Bytes);
    expect(decoded.value.blobs.get(newInlineSha)).toEqual(newInlineBytes);

    // 3. gcStages reclaims mixed-tier expired stage blobs cleanly after threshold changes
    const expInlineBytes = makeLargeTextBlob("exp-inline-110k", 110_000);
    await runInDurableObject(repo.stub, (inst: any) => {
      inst.setResourceLimits({ inlineBlobMaxBytes: 262_144 });
    });
    const expStageTree1 = await makeTreeWithBlobs({ "exp-inline.md": expInlineBytes });
    const expStage1U: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "exp-mixed-inline",
      base_commit: c3Res.value.digest,
      parents: [c3Res.value.digest],
      signed_at: repo.t0 + 40,
      tree: expStageTree1.tree,
      tree_digest: expStageTree1.treeDigest,
      summary: "expired inline 110k",
      ttl_ms: 1_000,
    };
    const expStage1 = {
      ...expStage1U,
      signatures: [await mustSignEd25519(repo.founder, "founder", expStage1U)],
    };
    expect(
      (
        await repo.stub.submitArtifact({
          artifact: expStage1,
          blobs: expStageTree1.blobs,
          token: repo.token,
          nowMs: repo.t0 + 40,
        })
      ).ok,
    ).toBe(true);

    // Lower threshold to 64 KiB and stage an expired 90 KiB R2 blob, then raise back to 256 KiB before GC!
    await runInDurableObject(repo.stub, (inst: any) => {
      inst.setResourceLimits({ inlineBlobMaxBytes: 65_536 });
    });
    const expR2Bytes = makeLargeTextBlob("exp-r2-90k", 90_000);
    const expStageTree2 = await makeTreeWithBlobs({ "exp-r2.md": expR2Bytes });
    const expStage2U: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "exp-mixed-r2",
      base_commit: c3Res.value.digest,
      parents: [c3Res.value.digest],
      signed_at: repo.t0 + 45,
      tree: expStageTree2.tree,
      tree_digest: expStageTree2.treeDigest,
      summary: "expired r2 90k",
      ttl_ms: 1_000,
    };
    const expStage2 = {
      ...expStage2U,
      signatures: [await mustSignEd25519(repo.founder, "founder", expStage2U)],
    };
    expect(
      (
        await repo.stub.submitArtifact({
          artifact: expStage2,
          blobs: expStageTree2.blobs,
          token: repo.token,
          nowMs: repo.t0 + 45,
        })
      ).ok,
    ).toBe(true);

    await runInDurableObject(repo.stub, (inst: any) => {
      inst.setResourceLimits({ inlineBlobMaxBytes: 262_144 });
    });
    const gcRes = await repo.stub.gcStages({
      token: repo.token,
      nowMs: repo.t0 + 60_000,
    });
    expect(gcRes.ok).toBe(true);
    if (gcRes.ok) {
      expect(gcRes.value.deletedInlineBlobs).toContain(
        expStageTree1.tree["exp-inline.md"]!.sha256,
      );
      expect(gcRes.value.deletedR2Blobs).toContain(
        expStageTree2.tree["exp-r2.md"]!.sha256,
      );
    }
    await runInDurableObject(repo.stub, async (_inst: any, state: any) => {
      await state.storage.deleteAlarm();
    });
  });

  it("executes parallel R2 put, head, and cold-miss get operations with concurrency strictly bounded to CF_MAX_OUTGOING_CONNECTIONS (6)", async () => {
    // Use 4 KiB threshold so 12 x 6 KiB blobs exercise full R2 parallelism quickly in workerd
    const repo = await createTestRepo("perf-parallel-r2-c6", {
      inlineBlobMaxBytes: 4_096,
    });

    await runInDurableObject(repo.stub, (inst: any) => {
      inst.__origBucket = inst.env.BEDSTONE_BLOBS;
      inst.__conc = {
        put: { active: 0, max: 0, calls: 0 },
        head: { active: 0, max: 0, calls: 0 },
        get: { active: 0, max: 0, calls: 0 },
      };
      const orig = inst.__origBucket;
      inst.env = {
        ...inst.env,
        BEDSTONE_BLOBS: new Proxy(orig, {
          get(target: any, prop: any) {
            if (prop === "put" || prop === "head" || prop === "get") {
              return async (...args: any[]) => {
                const stat = inst.__conc[prop];
                stat.calls++;
                stat.active++;
                if (stat.active > stat.max) stat.max = stat.active;
                try {
                  await new Promise((resolve) => setTimeout(resolve, 10));
                  return await target[prop](...args);
                } finally {
                  stat.active--;
                }
              };
            }
            const v = target[prop];
            return typeof v === "function" ? v.bind(target) : v;
          },
        }),
      };
    });

    const resetStats = async () =>
      runInDurableObject(repo.stub, (inst: any) => {
        const snap = JSON.parse(JSON.stringify(inst.__conc)) as Record<
          "put" | "head" | "get",
          { active: number; max: number; calls: number }
        >;
        for (const k of ["put", "head", "get"] as const) {
          inst.__conc[k].active = 0;
          inst.__conc[k].max = 0;
          inst.__conc[k].calls = 0;
        }
        return snap;
      });

    try {
      const files: Record<string, Uint8Array> = {};
      for (let i = 0; i < 12; i++) {
        files[`blob-${String(i).padStart(2, "0")}.bin`] = new Uint8Array(6_000).fill(0x20 + i);
      }
      const t1 = await makeTreeWithBlobs(files);

      // 1. Parallel R2 PUT (12 spilled blobs -> bounded to <= 6 concurrent, > 1 parallel, 0 pre-PUT head)
      const c1 = await signCommit(repo, repo.incDigest, t1, repo.t0 + 10, "parallel put 12");
      const c1Res = await repo.stub.submitArtifact({
        artifact: c1,
        blobs: t1.blobs,
        token: repo.token,
        nowMs: repo.t0 + 10,
      });
      expect(c1Res.ok).toBe(true);
      if (!c1Res.ok) return;
      const putStats = await resetStats();
      expect(putStats.put.calls).toBe(12);
      expect(putStats.put.max).toBeGreaterThan(1);
      expect(putStats.put.max).toBeLessThanOrEqual(CF_MAX_OUTGOING_CONNECTIONS);
      expect(putStats.head.calls).toBe(0);

      // 2. Parallel R2 HEAD on warm verifiedBlobSizes hits (12 external R2 blobs, 0 R2.get())
      const t2 = await makeTreeWithBlobs({ ...files, "meta.txt": "warm head check" });
      const onlyMeta2: Record<string, Uint8Array> = {
        [t2.tree["meta.txt"]!.sha256]: t2.blobs[t2.tree["meta.txt"]!.sha256]!,
      };
      const c2 = await signCommit(repo, c1Res.value.digest, t2, repo.t0 + 20, "parallel head 12");
      const c2Res = await repo.stub.submitArtifact({
        artifact: c2,
        blobs: onlyMeta2,
        token: repo.token,
        nowMs: repo.t0 + 20,
      });
      expect(c2Res.ok).toBe(true);
      if (!c2Res.ok) return;
      const headStats = await resetStats();
      expect(headStats.head.calls).toBe(12);
      expect(headStats.head.max).toBeGreaterThan(1);
      expect(headStats.head.max).toBeLessThanOrEqual(CF_MAX_OUTGOING_CONNECTIONS);
      expect(headStats.get.calls).toBe(0);

      // 3. Parallel R2 GET on cold verifiedBlobSizes misses (12 external R2 blobs)
      await runInDurableObject(repo.stub, (inst: any) => {
        inst.verifiedBlobSizes.clear();
      });
      const t3 = await makeTreeWithBlobs({ ...files, "meta.txt": "cold get check" });
      const onlyMeta3: Record<string, Uint8Array> = {
        [t3.tree["meta.txt"]!.sha256]: t3.blobs[t3.tree["meta.txt"]!.sha256]!,
      };
      const c3 = await signCommit(repo, c2Res.value.digest, t3, repo.t0 + 30, "parallel get 12");
      const c3Res = await repo.stub.submitArtifact({
        artifact: c3,
        blobs: onlyMeta3,
        token: repo.token,
        nowMs: repo.t0 + 30,
      });
      expect(c3Res.ok).toBe(true);
      const getStats = await resetStats();
      expect(getStats.get.calls).toBe(12);
      expect(getStats.get.max).toBeGreaterThan(1);
      expect(getStats.get.max).toBeLessThanOrEqual(CF_MAX_OUTGOING_CONNECTIONS);
      expect(getStats.head.calls).toBe(0);
    } finally {
      await runInDurableObject(repo.stub, (inst: any) => {
        if (inst.__origBucket) {
          inst.env = { ...inst.env, BEDSTONE_BLOBS: inst.__origBucket };
          delete inst.__origBucket;
          delete inst.__conc;
        }
      });
    }
  });

  it("skips checkpoint CryptoKey import when checkpointPolicy is absent and caches the imported CryptoKey across permanent writes when enabled", async () => {
    const cpKeyPair = await generateEd25519KeyPair();
    const cpPkcs8 = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", cpKeyPair.privateKey),
    );
    const cpPkcs8B64u = bytesToBase64Url(cpPkcs8);

    // Case A: checkpointPolicy absent, signer configured -> 0 PKCS#8 sign key imports across commits
    const repoOff = await createTestRepo("perf-cp-key-off");
    await runInDurableObject(repoOff.stub, (inst: any) => {
      inst.setCheckpointSigner({
        signerId: "host-cp",
        privateKey: cpPkcs8B64u,
      });
    });

    const offImports = await runInDurableObject(repoOff.stub, async (inst: any) => {
      const origImport = crypto.subtle.importKey.bind(crypto.subtle);
      let pkcs8SignImports = 0;
      (crypto.subtle as any).importKey = (format: any, keyData: any, algo: any, extractable: any, usages: any) => {
        if (format === "pkcs8" && Array.isArray(usages) && usages.includes("sign")) {
          pkcs8SignImports++;
        }
        return origImport(format, keyData, algo, extractable, usages);
      };
      try {
        let head = repoOff.incDigest;
        for (let i = 0; i < 3; i++) {
          const t = await makeTreeWithBlobs({ "f.txt": `off-${i}` });
          const c = await signCommit(repoOff, head, t, repoOff.t0 + 10 + i, `off-${i}`);
          const r = await inst.submitArtifact({
            artifact: c,
            blobs: t.blobs,
            token: repoOff.token,
            nowMs: repoOff.t0 + 10 + i,
          });
          expect(r.ok).toBe(true);
          if (r.ok) head = r.value.digest;
        }
        return pkcs8SignImports;
      } finally {
        (crypto.subtle as any).importKey = origImport;
      }
    });
    expect(offImports).toBe(0);

    // Case B: checkpointPolicy enabled -> PKCS#8 sign key imported ONCE across inception + 4 consecutive permanent commits (5 checkpoints)!
    const founderOn = await generateEd25519KeyPair();
    const t0On = Date.now() - 60_000;
    const baseOn = await makeTreeWithBlobs({ "README.md": "cp cache test\n" });
    const incOnU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0On,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founderOn.publicKeyBase64Url,
            roles: ["promoter", "steward", "contributor", "stage"],
          },
          "host-cp": {
            id: "host-cp",
            algorithm: "ed25519",
            public_key: cpKeyPair.publicKeyBase64Url,
            roles: ["observer"],
          },
        },
        promotionQuorum: { k: 1 },
        checkpointPolicy: {
          signerIds: ["host-cp"],
          k: 1,
        },
      },
      initial_tree: baseOn.tree,
      tree_digest: baseOn.treeDigest,
    };
    const incOn = {
      ...incOnU,
      signatures: [await mustSignEd25519(founderOn, "founder", incOnU)],
    };
    const incOnDigestRes = await digestManifest(
      incOn as unknown as Record<string, unknown>,
    );
    if (!incOnDigestRes.ok) throw new Error(incOnDigestRes.error.message);
    const incOnDigest = incOnDigestRes.value;
    const bedstoneIdOn = formatBedstoneId(incOnDigest);
    const tokenOn = await mintTestToken(
      bedstoneIdOn,
      ["read", "stage", "append", "promote"],
      { ttlMs: 600_000, nowMs: t0On },
    );
    const stubOn = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("perf-cp-key-on"));

    const onImports = await runInDurableObject(stubOn, async (inst: any) => {
      inst.setCheckpointSigner({
        signerId: "host-cp",
        privateKey: cpPkcs8B64u,
      });
      const origImport = crypto.subtle.importKey.bind(crypto.subtle);
      let pkcs8SignImports = 0;
      (crypto.subtle as any).importKey = (format: any, keyData: any, algo: any, extractable: any, usages: any) => {
        if (format === "pkcs8" && Array.isArray(usages) && usages.includes("sign")) {
          pkcs8SignImports++;
        }
        return origImport(format, keyData, algo, extractable, usages);
      };
      try {
        const incRes = await inst.inception({
          artifact: incOn,
          blobs: baseOn.blobs,
          token: tokenOn,
          nowMs: t0On,
        });
        expect(incRes.ok).toBe(true);
        let head = incOnDigest;
        for (let i = 0; i < 4; i++) {
          const t = await makeTreeWithBlobs({ "f.txt": `on-${i}` });
          const cU: CommitManifestUnsigned = {
            format: 1,
            kind: "commit",
            bedstone_id: bedstoneIdOn,
            ref: "main",
            parents: [head],
            signed_at: t0On + 10 + i,
            tree: t.tree,
            tree_digest: t.treeDigest,
            message: `on-${i}`,
          };
          const c = {
            ...cU,
            signatures: [await mustSignEd25519(founderOn, "founder", cU)],
          };
          const r = await inst.submitArtifact({
            artifact: c,
            blobs: t.blobs,
            token: tokenOn,
            nowMs: t0On + 10 + i,
          });
          expect(r.ok).toBe(true);
          if (r.ok) head = r.value.digest;
        }
        return pkcs8SignImports;
      } finally {
        (crypto.subtle as any).importKey = origImport;
      }
    });
    expect(onImports).toBe(1);

    // Confirm latest checkpoint emitted (v5) & verifies offline cleanly
    const cpRes = await stubOn.getCheckpoint({ token: tokenOn });
    expect(cpRes.ok && cpRes.value !== null).toBe(true);
    if (cpRes.ok && cpRes.value) {
      expect(cpRes.value.checkpoint.checkpoint_version).toBe(5);
    }
    const expRes = await stubOn.exportBundle({ token: tokenOn });
    expect(expRes.ok).toBe(true);
    if (!cpRes.ok || !cpRes.value || !expRes.ok) return;
    const dec = await decodeBundle(expRes.value.ndjson);
    expect(dec.ok).toBe(true);
    if (!dec.ok) return;
    const ver = await verifyRepository(
      { artifacts: dec.value.artifacts },
      { ports: { blobs: dec.value.blobStore }, verifyBlobs: true },
    );
    expect(ver.ok).toBe(true);
    if (!ver.ok) return;
    const cpVer = await verifyCheckpoint({
      state: ver.value,
      checkpoint: cpRes.value.checkpoint,
    });
    expect(cpVer.ok).toBe(true);
  });
});
