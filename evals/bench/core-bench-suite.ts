import {
  canonicalizeJcs,
  computeTreeDigest,
  createMemoryBlobStore,
  decodeBundle,
  diffTrees,
  digestManifest,
  encodeBundle,
  formatBedstoneId,
  generateEd25519KeyPair,
  sha256Hex,
  signArtifactEd25519,
  signEd25519,
  utf8Encode,
  verifyEd25519,
  verifyWebAuthnAssertion,
  type CommitManifestUnsigned,
  type FileEntry,
  type FileTree,
  type InceptionManifestUnsigned,
  type SignedArtifact,
} from "../../packages/core/dist/index.js";
import {
  generateP256KeyPair,
  makeSyntheticTree,
  signDigestWebAuthn,
} from "../shared/crypto-fixtures.js";
import { SeededPrng } from "../shared/prng.js";
import { round2, round4 } from "../shared/stats.js";

export interface CoreBenchResult {
  readonly id: string;
  readonly name: string;
  readonly iterations: number;
  readonly totalMs: number;
  readonly msPerOp: number;
  readonly opsPerSec: number;
  readonly throughputMBs?: number;
  readonly artifactsPerSec?: number;
  readonly extra?: Record<string, number | string>;
}

export interface CoreBenchSuiteReport {
  readonly runtime: string;
  readonly minBatchMs: number;
  readonly results: readonly CoreBenchResult[];
}

/**
 * Calibrated microbenchmark runner that handles both high-res clocks (Node/Bun)
 * and 1ms-quantized clocks (workerd Spectre mitigation) by running batches >= minBatchMs.
 */
async function measureOp(
  id: string,
  name: string,
  fn: () => unknown | Promise<unknown>,
  opts: {
    readonly warmup: number;
    readonly initialBatch: number;
    readonly minBatchMs: number;
    readonly bytesPerOp?: number;
    readonly artifactsPerOp?: number;
    readonly extra?: Record<string, number | string>;
  },
): Promise<CoreBenchResult> {
  // Warmup
  for (let i = 0; i < opts.warmup; i++) {
    await fn();
  }

  // Calibrate iterations so total timed window >= minBatchMs
  let iters = Math.max(1, opts.initialBatch);
  while (true) {
    const t0 = performance.now();
    for (let i = 0; i < iters; i++) {
      await fn();
    }
    const elapsed = performance.now() - t0;
    if (elapsed >= opts.minBatchMs || iters >= 500_000) {
      const safeElapsed = Math.max(elapsed, 0.001);
      const msPerOp = safeElapsed / iters;
      const opsPerSec = (iters * 1000) / safeElapsed;
      const out: CoreBenchResult = {
        id,
        name,
        iterations: iters,
        totalMs: round2(safeElapsed),
        msPerOp: round4(msPerOp),
        opsPerSec: round2(opsPerSec),
        ...(opts.bytesPerOp !== undefined
          ? {
              throughputMBs: round2(
                ((opts.bytesPerOp * iters) / (1024 * 1024)) / (safeElapsed / 1000),
              ),
            }
          : {}),
        ...(opts.artifactsPerOp !== undefined
          ? {
              artifactsPerSec: round2(
                (opts.artifactsPerOp * iters) / (safeElapsed / 1000),
              ),
            }
          : {}),
        ...(opts.extra ? { extra: opts.extra } : {}),
      };
      return out;
    }
    if (elapsed < 2) {
      iters *= 8;
    } else {
      const factor = Math.min(16, Math.max(2, Math.ceil((opts.minBatchMs * 1.2) / elapsed)));
      iters *= factor;
    }
  }
}

function mutateSyntheticTree(
  base: FileTree,
  prng: SeededPrng,
  modifyPct = 0.1,
  addCount = 25,
  removeCount = 25,
): FileTree {
  const next: Record<string, FileEntry> = { ...base };
  const keys = Object.keys(next);
  for (let i = 0; i < Math.min(removeCount, keys.length); i++) {
    delete next[keys[i]!];
  }
  const modCount = Math.floor(keys.length * modifyPct);
  for (let i = removeCount; i < Math.min(removeCount + modCount, keys.length); i++) {
    const k = keys[i]!;
    const prev = next[k]!;
    next[k] = {
      sha256: prng.hex(64),
      size: prev.size + prng.range(1, 512),
      mode: prev.mode,
    };
  }
  for (let i = 0; i < addCount; i++) {
    next[`added/new-doc-${String(i).padStart(4, "0")}.md`] = {
      sha256: prng.hex(64),
      size: prng.range(256, 8192),
      mode: "100644",
    };
  }
  return next;
}

export async function runCoreBenchSuite(
  runtimeLabel: string,
  minBatchMs = 200,
): Promise<CoreBenchSuiteReport> {
  const prng = new SeededPrng(0xbed570e1);
  const results: CoreBenchResult[] = [];

  // ── Fixtures ──
  const edPair = await generateEd25519KeyPair();
  const p256Pair = await generateP256KeyPair();

  const smallManifest: Record<string, unknown> = {
    format: 1,
    kind: "note",
    bedstone_id: "bedstone:" + "a".repeat(64),
    policy_ref: "a".repeat(64),
    parents: ["a".repeat(64)],
    signed_at: 1767000000000,
    title: "Governance invariant benchmark note",
    body: "Validity lives in the signed artifact DAG, not the host.",
    tags: ["bench", "jcs", "v0"],
  };

  const tree500 = makeSyntheticTree(500, prng.fork(1));
  const tree2000 = makeSyntheticTree(2000, prng.fork(2));
  const tree5000 = makeSyntheticTree(5000, prng.fork(3));

  const tree500After = mutateSyntheticTree(tree500, prng.fork(11), 0.1, 20, 20);
  const tree2000After = mutateSyntheticTree(tree2000, prng.fork(12), 0.1, 50, 50);
  const tree5000After = mutateSyntheticTree(tree5000, prng.fork(13), 0.1, 100, 100);

  const manifest500: Record<string, unknown> = {
    format: 1,
    kind: "commit",
    bedstone_id: "bedstone:" + "b".repeat(64),
    ref: "main",
    parents: ["b".repeat(64)],
    signed_at: 1767000001000,
    tree: tree500,
    tree_digest: "c".repeat(64),
    message: "500-file commit benchmark",
  };
  const manifest2000: Record<string, unknown> = {
    format: 1,
    kind: "commit",
    bedstone_id: "bedstone:" + "b".repeat(64),
    ref: "main",
    parents: ["b".repeat(64)],
    signed_at: 1767000002000,
    tree: tree2000,
    tree_digest: "d".repeat(64),
    message: "2000-file commit benchmark",
  };

  // 1. canonicalizeJcs + digestManifest
  results.push(
    await measureOp(
      "jcs_digest_small",
      "canonicalizeJcs + digestManifest (small)",
      async () => {
        const c = canonicalizeJcs(smallManifest);
        if (!c.ok) throw new Error(c.error.message);
        const d = await digestManifest(smallManifest);
        if (!d.ok) throw new Error(d.error.message);
      },
      { warmup: 20, initialBatch: 500, minBatchMs },
    ),
  );

  results.push(
    await measureOp(
      "jcs_digest_500",
      "canonicalizeJcs + digestManifest (500-file tree)",
      async () => {
        const c = canonicalizeJcs(manifest500);
        if (!c.ok) throw new Error(c.error.message);
        const d = await digestManifest(manifest500);
        if (!d.ok) throw new Error(d.error.message);
      },
      { warmup: 5, initialBatch: 20, minBatchMs },
    ),
  );

  results.push(
    await measureOp(
      "jcs_digest_2000",
      "canonicalizeJcs + digestManifest (2,000-file tree)",
      async () => {
        const c = canonicalizeJcs(manifest2000);
        if (!c.ok) throw new Error(c.error.message);
        const d = await digestManifest(manifest2000);
        if (!d.ok) throw new Error(d.error.message);
      },
      { warmup: 3, initialBatch: 5, minBatchMs },
    ),
  );

  // 2. Ed25519 sign & verify
  const sampleDigest = (await digestManifest(smallManifest)).ok
    ? ((await digestManifest(smallManifest)) as { ok: true; value: string }).value
    : "a".repeat(64);
  const sampleEdSig = await signEd25519(edPair.privateKey, sampleDigest);
  if (!sampleEdSig.ok) throw new Error(sampleEdSig.error.message);

  results.push(
    await measureOp(
      "ed25519_sign",
      "Ed25519 sign",
      async () => {
        const s = await signEd25519(edPair.privateKey, sampleDigest);
        if (!s.ok) throw new Error(s.error.message);
      },
      { warmup: 20, initialBatch: 200, minBatchMs },
    ),
  );

  results.push(
    await measureOp(
      "ed25519_verify",
      "Ed25519 verify (CryptoKey)",
      async () => {
        const v = await verifyEd25519(edPair.publicKey, sampleDigest, sampleEdSig.value);
        if (!v.ok || !v.value) throw new Error("Ed25519 verify failed");
      },
      { warmup: 20, initialBatch: 200, minBatchMs },
    ),
  );

  results.push(
    await measureOp(
      "ed25519_verify_jwk",
      "Ed25519 import JWK + verify",
      async () => {
        const v = await verifyEd25519(edPair.publicKeyJwk, sampleDigest, sampleEdSig.value);
        if (!v.ok || !v.value) throw new Error("Ed25519 JWK verify failed");
      },
      { warmup: 20, initialBatch: 200, minBatchMs },
    ),
  );

  // 3. WebAuthn ECDSA P-256 DER -> P1363 + SHA-256 + verify
  const webAuthnSig = await signDigestWebAuthn(p256Pair.privateKey, sampleDigest, {
    rpId: "bedstone.dev",
    signerId: "founder-passkey",
    origin: "https://bedstone.dev",
    signatureFormat: "der",
  });

  results.push(
    await measureOp(
      "webauthn_p256_verify",
      "WebAuthn P-256 DER->P1363 + SHA-256 + verify (CryptoKey)",
      async () => {
        const v = await verifyWebAuthnAssertion({
          authenticatorData: webAuthnSig.authenticator_data,
          clientDataJSON: webAuthnSig.client_data_json,
          signature: webAuthnSig.signature,
          artifactDigest: sampleDigest,
          rpId: "bedstone.dev",
          allowedOrigins: ["https://bedstone.dev"],
          publicKey: p256Pair.publicKey,
          deviceBoundOnly: true,
        });
        if (!v.ok) throw new Error(v.error.message);
      },
      { warmup: 10, initialBatch: 100, minBatchMs },
    ),
  );

  results.push(
    await measureOp(
      "webauthn_p256_verify_jwk",
      "WebAuthn P-256 import JWK + DER->P1363 + SHA-256 + verify",
      async () => {
        const v = await verifyWebAuthnAssertion({
          authenticatorData: webAuthnSig.authenticator_data,
          clientDataJSON: webAuthnSig.client_data_json,
          signature: webAuthnSig.signature,
          artifactDigest: sampleDigest,
          rpId: "bedstone.dev",
          allowedOrigins: ["https://bedstone.dev"],
          publicKey: p256Pair.publicKeyJwk,
          deviceBoundOnly: true,
        });
        if (!v.ok) throw new Error(v.error.message);
      },
      { warmup: 10, initialBatch: 100, minBatchMs },
    ),
  );

  // 4. diffTrees (500, 2,000, 5,000 files)
  results.push(
    await measureOp(
      "diff_trees_500",
      "diffTrees (500 files)",
      () => {
        const d = diffTrees(tree500, tree500After);
        if (d.stats.added === 0) throw new Error("unexpected diff");
      },
      { warmup: 20, initialBatch: 200, minBatchMs },
    ),
  );

  results.push(
    await measureOp(
      "diff_trees_2000",
      "diffTrees (2,000 files)",
      () => {
        const d = diffTrees(tree2000, tree2000After);
        if (d.stats.added === 0) throw new Error("unexpected diff");
      },
      { warmup: 10, initialBatch: 50, minBatchMs },
    ),
  );

  results.push(
    await measureOp(
      "diff_trees_5000",
      "diffTrees (5,000 files)",
      () => {
        const d = diffTrees(tree5000, tree5000After);
        if (d.stats.added === 0) throw new Error("unexpected diff");
      },
      { warmup: 5, initialBatch: 20, minBatchMs },
    ),
  );

  // 5. encodeBundle / decodeBundle streaming throughput (50 artifacts + 50 blobs ~2 MiB total)
  const bundleArtifacts: SignedArtifact[] = [];
  const bundleBlobs = new Map<string, Uint8Array>();
  const initBytes = utf8Encode("# Bedstone Bundle Benchmark Seed\n".repeat(400));
  const initSha = await sha256Hex(initBytes);
  bundleBlobs.set(initSha, initBytes);
  let curTree: Record<string, FileEntry> = {
    "canon/seed.md": { sha256: initSha, size: initBytes.byteLength, mode: "100644" },
  };
  const initTd = await computeTreeDigest(curTree);
  if (!initTd.ok) throw new Error(initTd.error.message);

  const incU: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: 1767000000000,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: edPair.publicKeyJwk,
          roles: ["promoter", "steward", "contributor", "stage"],
        },
      },
      promotionQuorum: { k: 1 },
    },
    initial_tree: curTree,
    tree_digest: initTd.value,
  };
  const incSig = await signArtifactEd25519(edPair.privateKey, "founder", incU);
  if (!incSig.ok) throw new Error(incSig.error.message);
  const inc: SignedArtifact = { ...incU, signatures: [incSig.value] };
  const incDig = await digestManifest(inc as unknown as Record<string, unknown>);
  if (!incDig.ok) throw new Error(incDig.error.message);
  const bedstoneId = formatBedstoneId(incDig.value);
  bundleArtifacts.push(inc);

  let head = incDig.value;
  const BUNDLE_COMMIT_COUNT = 49; // total 50 artifacts
  const blobPayloadPrng = prng.fork(99);
  for (let i = 0; i < BUNDLE_COMMIT_COUNT; i++) {
    // 32 KiB per blob -> ~1.6 MiB raw blobs, ~2.2 MiB NDJSON bundle
    const b = blobPayloadPrng.bytes(32_768);
    const bSha = await sha256Hex(b);
    bundleBlobs.set(bSha, b);
    curTree = {
      ...curTree,
      [`docs/pack-${String(i).padStart(3, "0")}.bin`]: {
        sha256: bSha,
        size: b.byteLength,
        mode: "100644",
      },
    };
    const td = await computeTreeDigest(curTree);
    if (!td.ok) throw new Error(td.error.message);
    const cU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [head],
      signed_at: 1767000000000 + (i + 1) * 1000,
      tree: curTree,
      tree_digest: td.value,
      message: `Benchmark commit #${i + 1}`,
    };
    const cSig = await signArtifactEd25519(edPair.privateKey, "founder", cU);
    if (!cSig.ok) throw new Error(cSig.error.message);
    const cArt: SignedArtifact = { ...cU, signatures: [cSig.value] };
    const cDig = await digestManifest(cArt as unknown as Record<string, unknown>);
    if (!cDig.ok) throw new Error(cDig.error.message);
    head = cDig.value;
    bundleArtifacts.push(cArt);
  }

  const encodedOnce = await encodeBundle({
    artifacts: bundleArtifacts,
    blobs: createMemoryBlobStore(Object.fromEntries(bundleBlobs)),
  });
  if (!encodedOnce.ok) throw new Error(encodedOnce.error.message);
  const ndjsonBytes = utf8Encode(encodedOnce.value);

  results.push(
    await measureOp(
      "bundle_encode",
      `encodeBundle (${bundleArtifacts.length} artifacts, ${round2(ndjsonBytes.byteLength / (1024 * 1024))} MiB)`,
      async () => {
        const res = await encodeBundle({
          artifacts: bundleArtifacts,
          blobs: bundleBlobs,
        });
        if (!res.ok) throw new Error(res.error.message);
      },
      {
        warmup: 2,
        initialBatch: 5,
        minBatchMs,
        bytesPerOp: ndjsonBytes.byteLength,
        artifactsPerOp: bundleArtifacts.length,
        extra: { bundleBytes: ndjsonBytes.byteLength, artifactCount: bundleArtifacts.length },
      },
    ),
  );

  results.push(
    await measureOp(
      "bundle_decode",
      `decodeBundle (${bundleArtifacts.length} artifacts, ${round2(ndjsonBytes.byteLength / (1024 * 1024))} MiB)`,
      async () => {
        const res = await decodeBundle(ndjsonBytes);
        if (!res.ok) throw new Error(res.error.message);
      },
      {
        warmup: 2,
        initialBatch: 5,
        minBatchMs,
        bytesPerOp: ndjsonBytes.byteLength,
        artifactsPerOp: bundleArtifacts.length,
        extra: { bundleBytes: ndjsonBytes.byteLength, artifactCount: bundleArtifacts.length },
      },
    ),
  );

  return {
    runtime: runtimeLabel,
    minBatchMs,
    results,
  };
}
