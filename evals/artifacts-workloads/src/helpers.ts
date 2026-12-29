import { execFile } from "node:child_process";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import {
  computeTreeDigest,
  digestManifest,
  formatBedstoneId,
  sha256Hex,
  type CommitManifestUnsigned,
  type FileEntry,
  type FileTree,
  type InceptionManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type SignedArtifact,
} from "../../../packages/core/dist/index.js";
import {
  generateP256KeyPair,
  mintToken,
  SCALE_HMAC_SECRET,
  signArtifactWebAuthn,
  type GeneratedP256KeyPair,
} from "../../seedspec-scale/src/crypto-helpers.ts";
import type { GeneratedSeedSpecRepo } from "../../seedspec-scale/src/generator.ts";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, "../../..");
export const CLOUDFLARE_WRANGLER_CONFIG = resolve(
  REPO_ROOT,
  "packages/cloudflare/wrangler.toml",
);
export const CLI_BIN = resolve(REPO_ROOT, "packages/cli/dist/bin.js");
export const WORKLOAD_HMAC_SECRET = SCALE_HMAC_SECRET;
export const TEXT_ENCODER = new TextEncoder();

export interface WorkerHandle {
  fetch(input: string, init?: RequestInit): Promise<Response>;
  dispose(): Promise<void>;
}

interface WranglerModule {
  unstable_startWorker(opts: Record<string, unknown>): Promise<WorkerHandle>;
}

export async function startBedstoneWorker(opts?: {
  readonly persistDir?: string;
  readonly requireTokens?: boolean;
}): Promise<WorkerHandle> {
  const cfPkgPath = resolve(REPO_ROOT, "packages/cloudflare/package.json");
  const req = createRequire(cfPkgPath);
  const { unstable_startWorker } = req("wrangler") as WranglerModule;
  const requireTokens = opts?.requireTokens ?? true;

  return unstable_startWorker({
    config: CLOUDFLARE_WRANGLER_CONFIG,
    dev: {
      server: { hostname: "127.0.0.1", port: 0 },
      persist: opts?.persistDir ?? false,
      inspector: false,
      logLevel: "error",
    },
    bindings: {
      BEDSTONE_TOKEN_HMAC_SECRET: {
        type: "plain_text",
        value: WORKLOAD_HMAC_SECRET,
      },
      BEDSTONE_REQUIRE_TOKENS: {
        type: "plain_text",
        value: requireTokens ? "true" : "false",
      },
    },
  });
}

export interface LatencyStats {
  readonly count: number;
  readonly minMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly p99Ms: number;
  readonly maxMs: number;
  readonly meanMs: number;
}

export function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

export function summarizeLatencies(samples: readonly number[]): LatencyStats {
  if (samples.length === 0) {
    return {
      count: 0,
      minMs: 0,
      p50Ms: 0,
      p95Ms: 0,
      p99Ms: 0,
      maxMs: 0,
      meanMs: 0,
    };
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const pct = (p: number): number => {
    const idx = Math.min(
      sorted.length - 1,
      Math.max(0, Math.ceil(sorted.length * p) - 1),
    );
    return sorted[idx]!;
  };
  const sum = samples.reduce((acc, v) => acc + v, 0);
  return {
    count: samples.length,
    minMs: round2(sorted[0]!),
    p50Ms: round2(pct(0.5)),
    p95Ms: round2(pct(0.95)),
    p99Ms: round2(pct(0.99)),
    maxMs: round2(sorted[sorted.length - 1]!),
    meanMs: round2(sum / samples.length),
  };
}

export async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<void>,
): Promise<void> {
  let cursor = 0;
  const workers = Array.from(
    { length: Math.min(limit, items.length) },
    async () => {
      while (cursor < items.length) {
        const idx = cursor++;
        await fn(items[idx]!, idx);
      }
    },
  );
  await Promise.all(workers);
}

export async function computeTreeDigestOrThrow(tree: FileTree): Promise<string> {
  const res = await computeTreeDigest(tree);
  if (!res.ok) {
    throw new Error("computeTreeDigest failed: " + res.error.message);
  }
  return res.value;
}

export async function digestManifestOrThrow(
  manifest: Record<string, unknown>,
): Promise<string> {
  const res = await digestManifest(manifest);
  if (!res.ok) {
    throw new Error("digestManifest failed: " + res.error.message);
  }
  return res.value;
}

export interface BootstrappedRepo {
  readonly bedstoneId: string;
  readonly repoPath: string;
  readonly inceptionDigest: string;
  readonly activePolicyDigest: string;
  readonly initialCommitDigest: string;
  readonly tree: FileTree;
  readonly founder: GeneratedP256KeyPair;
  readonly promoteToken: string;
  readonly readToken: string;
  readonly t0: number;
  signCount: number;
  readonly artifacts: SignedArtifact[];
  readonly ingestStats: {
    readonly blobCount: number;
    readonly uniqueBlobBytes: number;
    readonly blobUploadMs: number;
    readonly initialCommitMs: number;
    readonly totalIngestMs: number;
  };
}

/**
 * Initializes a BedstoneDO repository with WebAuthn founder inception + policy,
 * uploads all SeedSpec blobs concurrently, and commits the initial FileTree on main.
 */
export async function bootstrapSeedSpecRepo(opts: {
  readonly worker: WorkerHandle;
  readonly repo: GeneratedSeedSpecRepo;
  readonly extraSigners?: Policy["signers"];
  readonly policyModifier?: (base: Policy) => Policy;
  readonly policyReason?: string;
  readonly uploadConcurrency?: number;
  readonly rpId?: string;
}): Promise<BootstrappedRepo> {
  const rpId = opts.rpId ?? "bedstone.dev";
  const founder = await generateP256KeyPair();
  // Anchor t0 slightly in the past so monotonic signed_at timestamps stay <= DO Date.now()
  const t0 = Date.now() - 120_000;
  let signCount = 1;
  const artifacts: SignedArtifact[] = [];

  const emptyTreeDigest = await computeTreeDigestOrThrow({});
  const incUnsigned: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: t0,
    rp_id: rpId,
    allowed_origins: ["https://" + rpId],
    policy: {
      signers: {
        "founder-passkey": {
          id: "founder-passkey",
          algorithm: "webauthn-es256",
          public_key: founder.publicKeyJwk,
          roles: ["promoter", "steward", "contributor", "approver"],
        },
      },
      promotionQuorum: { k: 1, distinctFromAuthor: true },
      deviceBoundOnly: true,
    },
    initial_tree: {},
    tree_digest: emptyTreeDigest,
  };
  const incArtifact: SignedArtifact = {
    ...incUnsigned,
    signatures: [
      await signArtifactWebAuthn(founder.privateKey, incUnsigned, {
        rpId,
        signerId: "founder-passkey",
        signCount: signCount++,
      }),
    ],
  };
  const inceptionDigest = await digestManifestOrThrow(
    incArtifact as unknown as Record<string, unknown>,
  );
  const bedstoneId = formatBedstoneId(inceptionDigest);
  const repoPath = encodeURIComponent(bedstoneId);

  const tokenNow = Date.now();
  const promoteToken = await mintToken(bedstoneId, ["read", "promote", "append", "stage"], {
    keyId: "founder-passkey",
    ttlMs: 3_600_000,
    nowMs: tokenNow,
  });
  const readToken = await mintToken(bedstoneId, ["read"], {
    keyId: "reader-sandbox",
    ttlMs: 3_600_000,
    nowMs: tokenNow,
  });

  const incRes = await opts.worker.fetch(
    "http://bedstone.local/repos/" + repoPath + "/inception",
    {
      method: "POST",
      headers: {
        authorization: "Bearer " + promoteToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ artifact: incArtifact }),
    },
  );
  if (incRes.status !== 201) {
    throw new Error(
      "Inception failed (" + incRes.status + "): " + (await incRes.text()),
    );
  }
  artifacts.push(incArtifact);

  let activePolicyDigest = inceptionDigest;
  let mainHead = inceptionDigest;

  if (opts.extraSigners || opts.policyModifier) {
    const basePolicy: Policy = {
      signers: {
        "founder-passkey": {
          id: "founder-passkey",
          algorithm: "webauthn-es256",
          public_key: founder.publicKeyJwk,
          roles: ["promoter", "steward", "contributor", "approver"],
        },
        ...(opts.extraSigners ?? {}),
      },
      promotionQuorum: { k: 1, distinctFromAuthor: true },
      deviceBoundOnly: true,
    };
    const finalPolicy = opts.policyModifier
      ? opts.policyModifier(basePolicy)
      : basePolicy;

    const polUnsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [inceptionDigest],
      signed_at: t0 + 10,
      reason: opts.policyReason ?? "Register workload signers",
      policy: finalPolicy,
    };
    const polArtifact: SignedArtifact = {
      ...polUnsigned,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, polUnsigned, {
          rpId,
          signerId: "founder-passkey",
          signCount: signCount++,
        }),
      ],
    };
    const polRes = await opts.worker.fetch(
      "http://bedstone.local/repos/" + repoPath + "/artifacts",
      {
        method: "POST",
        headers: {
          authorization: "Bearer " + promoteToken,
          "content-type": "application/json",
        },
        body: JSON.stringify({ artifact: polArtifact }),
      },
    );
    if (polRes.status !== 201) {
      throw new Error(
        "Policy failed (" + polRes.status + "): " + (await polRes.text()),
      );
    }
    const polJson = (await polRes.json()) as {
      ok: true;
      value: { digest: string };
    };
    activePolicyDigest = polJson.value.digest;
    mainHead = activePolicyDigest;
    artifacts.push(polArtifact);
  }

  // Upload unique SeedSpec blobs and submit initial commit
  const tIngestStart = performance.now();
  const treeMutable: Record<string, FileEntry> = {};
  const uniqueBlobs = new Map<string, Uint8Array>();
  for (const [path, bytes] of opts.repo.files.entries()) {
    const sha = await sha256Hex(bytes);
    treeMutable[path] = { sha256: sha, size: bytes.byteLength, mode: "100644" };
    if (!uniqueBlobs.has(sha)) {
      uniqueBlobs.set(sha, bytes);
    }
  }
  let uniqueBlobBytes = 0;
  for (const b of uniqueBlobs.values()) uniqueBlobBytes += b.byteLength;

  const tBlobStart = performance.now();
  await runWithConcurrency(
    Array.from(uniqueBlobs.entries()),
    opts.uploadConcurrency ?? 16,
    async ([sha, bytes]) => {
      const putRes = await opts.worker.fetch(
        "http://bedstone.local/repos/" + repoPath + "/blobs?sha256=" + sha,
        {
          method: "PUT",
          headers: { authorization: "Bearer " + promoteToken },
          body: new Uint8Array(bytes),
        },
      );
      if (putRes.status !== 201) {
        throw new Error(
          "PUT /blobs failed (" + putRes.status + ") for " + sha + ": " + (await putRes.text()),
        );
      }
    },
  );
  const blobUploadMs = performance.now() - tBlobStart;

  const treeDigest = await computeTreeDigestOrThrow(treeMutable);
  const commitUnsigned: CommitManifestUnsigned = {
    format: 1,
    kind: "commit",
    bedstone_id: bedstoneId,
    ref: "main",
    parents: [mainHead],
    signed_at: t0 + 20,
    tree: treeMutable,
    tree_digest: treeDigest,
    message: "Initial SeedSpec ingest (" + opts.repo.tier.id.toUpperCase() + ")",
  };
  const commitArtifact: SignedArtifact = {
    ...commitUnsigned,
    signatures: [
      await signArtifactWebAuthn(founder.privateKey, commitUnsigned, {
        rpId,
        signerId: "founder-passkey",
        signCount: signCount++,
      }),
    ],
  };

  const tCommitStart = performance.now();
  const commitRes = await opts.worker.fetch(
    "http://bedstone.local/repos/" + repoPath + "/artifacts",
    {
      method: "POST",
      headers: {
        authorization: "Bearer " + promoteToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ artifact: commitArtifact }),
    },
  );
  const initialCommitMs = performance.now() - tCommitStart;
  if (commitRes.status !== 201) {
    throw new Error(
      "Initial commit failed (" + commitRes.status + "): " + (await commitRes.text()),
    );
  }
  const commitJson = (await commitRes.json()) as {
    ok: true;
    value: { digest: string };
  };
  artifacts.push(commitArtifact);

  return {
    bedstoneId,
    repoPath,
    inceptionDigest,
    activePolicyDigest,
    initialCommitDigest: commitJson.value.digest,
    tree: treeMutable,
    founder,
    promoteToken,
    readToken,
    t0,
    signCount,
    artifacts,
    ingestStats: {
      blobCount: uniqueBlobs.size,
      uniqueBlobBytes,
      blobUploadMs: round2(blobUploadMs),
      initialCommitMs: round2(initialCommitMs),
      totalIngestMs: round2(performance.now() - tIngestStart),
    },
  };
}

// ── Real ZIP Archive Builder + Inflater for Workload B Comparison ──

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export interface BuiltZipArchive {
  readonly zipBytes: Uint8Array;
  readonly fileCount: number;
  readonly uncompressedBytes: number;
  readonly compressedBytes: number;
  readonly compressMs: number;
}

/**
 * Builds a standards-compliant DEFLATE-6 ZIP archive in memory so Workload B can
 * measure real archive byte size AND real unzip (inflate) latency honestly.
 */
export function buildRealZipArchive(
  files: ReadonlyMap<string, Uint8Array>,
  level = 6,
): BuiltZipArchive {
  const t0 = performance.now();
  const sortedPaths = Array.from(files.keys()).sort();
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;
  let uncompressedBytes = 0;

  for (const path of sortedPaths) {
    const raw = files.get(path)!;
    const nameBytes = TEXT_ENCODER.encode(path);
    const crc = crc32(raw);
    const deflated = deflateRawSync(raw, { level });
    const useDeflate = deflated.byteLength < raw.byteLength;
    const method = useDeflate ? 8 : 0;
    const payload = useDeflate ? deflated : raw;

    uncompressedBytes += raw.byteLength;

    const localHdr = new Uint8Array(30 + nameBytes.byteLength);
    const lv = new DataView(localHdr.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true); // UTF-8
    lv.setUint16(8, method, true);
    lv.setUint32(14, crc, true);
    lv.setUint32(18, payload.byteLength, true);
    lv.setUint32(22, raw.byteLength, true);
    lv.setUint16(26, nameBytes.byteLength, true);
    localHdr.set(nameBytes, 30);

    localParts.push(localHdr, payload);

    const centralHdr = new Uint8Array(46 + nameBytes.byteLength);
    const cv = new DataView(centralHdr.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, method, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, payload.byteLength, true);
    cv.setUint32(24, raw.byteLength, true);
    cv.setUint16(28, nameBytes.byteLength, true);
    cv.setUint32(42, offset, true);
    centralHdr.set(nameBytes, 46);
    centralParts.push(centralHdr);

    offset += localHdr.byteLength + payload.byteLength;
  }

  let centralSize = 0;
  for (const part of centralParts) centralSize += part.byteLength;

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, sortedPaths.length, true);
  ev.setUint16(10, sortedPaths.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);

  const totalSize = offset + centralSize + 22;
  const zipBytes = new Uint8Array(totalSize);
  let cursor = 0;
  for (const p of localParts) {
    zipBytes.set(p, cursor);
    cursor += p.byteLength;
  }
  for (const p of centralParts) {
    zipBytes.set(p, cursor);
    cursor += p.byteLength;
  }
  zipBytes.set(eocd, cursor);

  return {
    zipBytes,
    fileCount: sortedPaths.length,
    uncompressedBytes,
    compressedBytes: zipBytes.byteLength,
    compressMs: round2(performance.now() - t0),
  };
}

/**
 * Unpacks every file from a ZIP archive using real inflateRawSync and verifies sizes.
 */
export function unpackRealZipArchive(zipBytes: Uint8Array): {
  readonly fileCount: number;
  readonly unpackedBytes: number;
  readonly unpackMs: number;
} {
  const t0 = performance.now();
  const view = new DataView(
    zipBytes.buffer,
    zipBytes.byteOffset,
    zipBytes.byteLength,
  );
  let offset = 0;
  let fileCount = 0;
  let unpackedBytes = 0;

  while (offset + 30 <= zipBytes.byteLength) {
    const sig = view.getUint32(offset, true);
    if (sig !== 0x04034b50) break;
    const method = view.getUint16(offset + 8, true);
    const compSize = view.getUint32(offset + 18, true);
    const uncompSize = view.getUint32(offset + 22, true);
    const nameLen = view.getUint16(offset + 26, true);
    const extraLen = view.getUint16(offset + 28, true);
    const dataStart = offset + 30 + nameLen + extraLen;
    const slice = zipBytes.subarray(dataStart, dataStart + compSize);
    const inflated = method === 8 ? inflateRawSync(slice) : slice;
    if (inflated.byteLength !== uncompSize) {
      throw new Error("ZIP inflate size mismatch");
    }
    unpackedBytes += inflated.byteLength;
    fileCount++;
    offset = dataStart + compSize;
  }

  return {
    fileCount,
    unpackedBytes,
    unpackMs: round2(performance.now() - t0),
  };
}

export async function runCliJson(
  runtime: "node" | "bun",
  args: readonly string[],
): Promise<{
  readonly elapsedMs: number;
  readonly exitCode: number;
  readonly stdout: string;
  readonly json: unknown;
}> {
  const cmd = runtime === "node" ? process.execPath : "bun";
  const t0 = performance.now();
  const { stdout } = await execFileAsync(cmd, [CLI_BIN, ...args], {
    maxBuffer: 64 * 1024 * 1024,
  });
  const elapsedMs = performance.now() - t0;
  return {
    elapsedMs: round2(elapsedMs),
    exitCode: 0,
    stdout,
    json: JSON.parse(stdout),
  };
}
