import { execFile } from "node:child_process";
import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { deflateRawSync } from "node:zlib";
import {
  canonicalizeJcs,
  computeTreeDigest,
  diffTrees,
  digestManifest,
  formatBedstoneId,
  sha256Hex,
  type CommitManifestUnsigned,
  type FileEntry,
  type FileTree,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "../../../packages/core/dist/index.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  mintToken,
  mustSignEd25519,
  SCALE_HMAC_SECRET,
  signArtifactWebAuthn,
} from "./crypto-helpers.ts";
import {
  buildStepMutation,
  generateSeedSpecRepo,
  type TierId,
} from "./generator.ts";
import {
  inspectPersistDirectory,
  type SqliteStorageBreakdown,
} from "./sqlite-inspect.ts";

const execFileAsync = promisify(execFile);
const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");
const WRANGLER_CONFIG = resolve(REPO_ROOT, "packages/cloudflare/wrangler.toml");
const CLI_BIN = resolve(REPO_ROOT, "packages/cli/dist/bin.js");
const TEXT_ENCODER = new TextEncoder();

interface LatencySummary {
  readonly count: number;
  readonly minMs: number;
  readonly p50Ms: number;
  readonly p95Ms: number;
  readonly maxMs: number;
  readonly meanMs: number;
  readonly firstMs: number;
  readonly lastMs: number;
}

function summarizeLatencies(samples: readonly number[]): LatencySummary {
  if (samples.length === 0) {
    return {
      count: 0,
      minMs: 0,
      p50Ms: 0,
      p95Ms: 0,
      maxMs: 0,
      meanMs: 0,
      firstMs: 0,
      lastMs: 0,
    };
  }
  const sorted = [...samples].sort((a, b) => a - b);
  const pct = (p: number) => {
    const idx = Math.min(
      sorted.length - 1,
      Math.max(0, Math.ceil(sorted.length * p) - 1),
    );
    return sorted[idx]!;
  };
  const sum = samples.reduce((a, b) => a + b, 0);
  const round = (n: number) => Math.round(n * 100) / 100;
  return {
    count: samples.length,
    minMs: round(sorted[0]!),
    p50Ms: round(pct(0.5)),
    p95Ms: round(pct(0.95)),
    maxMs: round(sorted[sorted.length - 1]!),
    meanMs: round(sum / samples.length),
    firstMs: round(samples[0]!),
    lastMs: round(samples[samples.length - 1]!),
  };
}

class IncrementalZipTracker {
  private readonly perPathEntryBytes = new Map<string, number>();
  private totalUncompressedBytes = 0;
  private totalEntryBytes = 0;

  seed(files: ReadonlyMap<string, Uint8Array>): { zipBytes: number; durationMs: number } {
    const start = performance.now();
    this.perPathEntryBytes.clear();
    this.totalUncompressedBytes = 0;
    this.totalEntryBytes = 0;
    for (const [path, bytes] of files.entries()) {
      const entryBytes = this.computeEntryBytes(path, bytes);
      this.perPathEntryBytes.set(path, entryBytes);
      this.totalUncompressedBytes += bytes.byteLength;
      this.totalEntryBytes += entryBytes;
    }
    return {
      zipBytes: this.totalEntryBytes + 22,
      durationMs: Math.round((performance.now() - start) * 100) / 100,
    };
  }

  applyChanged(
    changed: ReadonlyMap<string, Uint8Array>,
    prevFiles: ReadonlyMap<string, Uint8Array>,
  ): number {
    for (const [path, nextBytes] of changed.entries()) {
      const prevEntry = this.perPathEntryBytes.get(path) ?? 0;
      const prevRaw = prevFiles.get(path)?.byteLength ?? 0;
      const nextEntry = this.computeEntryBytes(path, nextBytes);
      this.perPathEntryBytes.set(path, nextEntry);
      this.totalEntryBytes += nextEntry - prevEntry;
      this.totalUncompressedBytes += nextBytes.byteLength - prevRaw;
    }
    return this.totalEntryBytes + 22;
  }

  get currentZipBytes(): number {
    return this.totalEntryBytes + 22;
  }

  get currentUncompressedBytes(): number {
    return this.totalUncompressedBytes;
  }

  private computeEntryBytes(path: string, raw: Uint8Array): number {
    const nameLen = TEXT_ENCODER.encode(path).byteLength;
    const deflated = deflateRawSync(raw, { level: 6 });
    const compLen = deflated.byteLength < raw.byteLength ? deflated.byteLength : raw.byteLength;
    // 30-byte local header + 46-byte central dir header + 2*filename + compressed payload
    return 76 + nameLen * 2 + compLen;
  }
}

async function runWithConcurrency<T>(
  items: readonly T[],
  limit: number,
  fn: (item: T) => Promise<void>,
): Promise<void> {
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const idx = cursor++;
      await fn(items[idx]!);
    }
  });
  await Promise.all(workers);
}

interface SearchQueryMetric {
  readonly label: string;
  readonly query: string;
  readonly kind?: string;
  readonly hitCount: number;
  readonly latency: LatencySummary;
}

interface StepTracePoint {
  readonly step: number;
  readonly diffTreesMs: number;
  readonly stageMs: number;
  readonly competingStageMs: number;
  readonly ticketMs: number;
  readonly noteMs: number;
  readonly promoteMs: number;
  readonly headMismatchMs: number;
  readonly stageManifestJcsBytes: number;
  readonly promoteManifestJcsBytes: number;
  readonly changedFilesCount: number;
  readonly changedBlobBytes: number;
}

export interface TierBenchmarkResult {
  readonly tierId: TierId;
  readonly tierLabel: string;
  readonly status: "ok" | "cliff_or_error";
  readonly failure?: {
    readonly phase: string;
    readonly step?: number;
    readonly message: string;
  };
  readonly corpus: {
    readonly fileCount: number;
    readonly totalBytes: number;
    readonly inlineCount: number;
    readonly inlineBytes: number;
    readonly r2Count: number;
    readonly r2Bytes: number;
    readonly bundledPackageCount: number;
    readonly markdownFileCount: number;
  };
  readonly initialIngest?: {
    readonly setupInceptionPolicyMs: number;
    readonly blobUploadMs: number;
    readonly treeDigestMs: number;
    readonly commitSubmitMs: number;
    readonly totalIngestCommitMs: number;
    readonly commitManifestJcsBytes: number;
    readonly sqliteBytesAfterInitial: number;
    readonly r2BytesAfterInitial: number;
    readonly singleVersionZipBytes: number;
    readonly singleVersionZipMs: number;
  };
  readonly incremental?: {
    readonly completedSteps: number;
    readonly targetSteps: number;
    readonly diffTrees: LatencySummary;
    readonly blobUpload: LatencySummary;
    readonly stage: LatencySummary;
    readonly competingStage: LatencySummary;
    readonly ticketDelta: LatencySummary;
    readonly note: LatencySummary;
    readonly promote: LatencySummary;
    readonly headMismatch: LatencySummary;
    readonly gcStages: LatencySummary;
    readonly gcDeletedStagesTotal: number;
    readonly gcDeletedInlineBlobsTotal: number;
    readonly gcDeletedR2BlobsTotal: number;
    readonly stageManifestJcsBytesMean: number;
    readonly promoteManifestJcsBytesMean: number;
    readonly totalIncrementalBlobBytesUploaded: number;
    readonly traceSamples: readonly StepTracePoint[];
  };
  readonly search?: readonly SearchQueryMetric[];
  readonly verifyAndRebuild?: {
    readonly durationMs: number;
    readonly artifactCount: number;
    readonly divergenceDetected: boolean;
    readonly rebuilt: boolean;
  };
  readonly exportAndOfflineVerify?: {
    readonly exportBundleMs: number;
    readonly bundleNdjsonBytes: number;
    readonly bundleArtifactCount: number;
    readonly bundleBlobCount: number;
    readonly nodeCliVerifyMs: number;
    readonly bunCliVerifyMs: number;
    readonly runtimeParityMatched: boolean;
    readonly projectionDigest: string;
  };
  readonly storageComparison?: {
    readonly versionsCount: number;
    readonly bedstoneSqliteDiskBytes: number;
    readonly bedstoneSqliteLogicalBytes: number;
    readonly bedstoneR2DiskBytes: number;
    readonly bedstoneTotalBytes: number;
    readonly naiveUnpackedAllVersionsBytes: number;
    readonly naiveZippedSingleVersionBytes: number;
    readonly naiveZippedAllVersionsBytes: number;
    readonly bedstoneVsNaiveZippedRatio: number;
    readonly bedstoneVsNaiveUnpackedRatio: number;
    readonly sqliteBreakdown: SqliteStorageBreakdown;
  };
}

interface WranglerWorker {
  fetch(input: string, init?: RequestInit): Promise<Response>;
  dispose(): Promise<void>;
}

async function startWorkerd(persistDir: string): Promise<WranglerWorker> {
  const req = createRequire(resolve(REPO_ROOT, "packages/cloudflare/package.json"));
  const wranglerMod = (await import(
    pathToFileURL(req.resolve("wrangler")).href
  )) as {
    unstable_startWorker: (opts: unknown) => Promise<WranglerWorker>;
  };
  return wranglerMod.unstable_startWorker({
    config: WRANGLER_CONFIG,
    dev: {
      server: { hostname: "127.0.0.1", port: 0 },
      persist: persistDir,
      inspector: false,
      logLevel: "error",
    },
    bindings: {
      BEDSTONE_TOKEN_HMAC_SECRET: {
        type: "plain_text",
        value: SCALE_HMAC_SECRET,
      },
      BEDSTONE_REQUIRE_TOKENS: {
        type: "plain_text",
        value: "true",
      },
    },
  });
}

async function measureDiskSizes(persistDir: string): Promise<{ sqliteBytes: number; r2Bytes: number }> {
  const inspected = inspectPersistDirectory(persistDir);
  return {
    sqliteBytes: inspected.sqliteDiskBytes,
    r2Bytes: inspected.r2DiskBytes,
  };
}

async function runTier(
  tierId: TierId,
  steps: number,
  seed: number,
  skipCli: boolean,
): Promise<TierBenchmarkResult> {
  const repo = generateSeedSpecRepo(tierId, seed);
  const persistDir = await mkdtemp(join(tmpdir(), "bedstone-seedspec-" + tierId + "-"));
  const zipTracker = new IncrementalZipTracker();

  let phase = "startup";
  let currentStep = 0;
  let worker: WranglerWorker | null = null;
  let initialIngest: TierBenchmarkResult["initialIngest"];
  let incremental: TierBenchmarkResult["incremental"];
  let searchMetrics: SearchQueryMetric[] | undefined;
  let verifyAndRebuild: TierBenchmarkResult["verifyAndRebuild"];
  let exportAndOfflineVerify: TierBenchmarkResult["exportAndOfflineVerify"];
  let cumulativeZippedBytes = 0;
  let cumulativeUnpackedBytes = 0;
  let completedVersions = 1;

  try {
    worker = await startWorkerd(persistDir);

    const founder = await generateP256KeyPair();
    const agentAlpha = await generateEd25519KeyPair();
    const agentBeta = await generateEd25519KeyPair();
    const t0 = Date.now();
    let signCount = 1;

    // 1. Inception + Policy admitting agent-alpha & agent-beta
    phase = "inception_policy";
    const tSetupStart = performance.now();
    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          "founder-passkey": {
            id: "founder-passkey",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyJwk,
            roles: ["promoter", "steward", "contributor"],
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
        deviceBoundOnly: true,
      },
      initial_tree: {},
      tree_digest: (await computeTreeDigest({})).ok
        ? ((await computeTreeDigest({})) as { ok: true; value: string }).value
        : "",
    };
    const incArtifact = {
      ...incU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, incU, {
          rpId: "bedstone.dev",
          signerId: "founder-passkey",
          signCount: signCount++,
        }),
      ],
    };
    const incDigestRes = await digestManifest(
      incArtifact as unknown as Record<string, unknown>,
    );
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);
    const repoPath = encodeURIComponent(bedstoneId);

    const tokenTtlMs = 3_600_000;
    const promoteToken = await mintToken(bedstoneId, ["read", "promote"], {
      keyId: "founder-passkey",
      ttlMs: tokenTtlMs,
      nowMs: t0,
    });
    const alphaToken = await mintToken(bedstoneId, ["read", "stage", "append"], {
      keyId: "agent-alpha",
      ttlMs: tokenTtlMs,
      nowMs: t0,
    });
    const betaToken = await mintToken(bedstoneId, ["read", "stage", "append"], {
      keyId: "agent-beta",
      ttlMs: tokenTtlMs,
      nowMs: t0,
    });

    const incRes = await worker.fetch(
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
      throw new Error("Inception failed (" + incRes.status + "): " + (await incRes.text()));
    }

    const policyU: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: t0 + 10,
      reason: "Admit ephemeral SeedSpec agents agent-alpha and agent-beta",
      policy: {
        signers: {
          "founder-passkey": {
            id: "founder-passkey",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyJwk,
            roles: ["promoter", "steward", "contributor"],
          },
          "agent-alpha": {
            id: "agent-alpha",
            algorithm: "ed25519",
            public_key: agentAlpha.publicKeyJwk,
            roles: ["stage", "contributor"],
            notBefore: t0 - 60_000,
            notAfter: t0 + 86_400_000,
          },
          "agent-beta": {
            id: "agent-beta",
            algorithm: "ed25519",
            public_key: agentBeta.publicKeyJwk,
            roles: ["stage", "contributor"],
            notBefore: t0 - 60_000,
            notAfter: t0 + 86_400_000,
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
        deviceBoundOnly: true,
      },
    };
    const policyArtifact = {
      ...policyU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, policyU, {
          rpId: "bedstone.dev",
          signerId: "founder-passkey",
          signCount: signCount++,
        }),
      ],
    };
    const polRes = await worker.fetch(
      "http://bedstone.local/repos/" + repoPath + "/artifacts",
      {
        method: "POST",
        headers: {
          authorization: "Bearer " + promoteToken,
          "content-type": "application/json",
        },
        body: JSON.stringify({ artifact: policyArtifact }),
      },
    );
    if (polRes.status !== 201) {
      throw new Error("Policy failed (" + polRes.status + "): " + (await polRes.text()));
    }
    const polJson = (await polRes.json()) as { ok: true; value: { digest: string } };
    const activePolicyDigest = polJson.value.digest;
    let mainHead = activePolicyDigest;
    const setupInceptionPolicyMs = performance.now() - tSetupStart;

    // 2. Initial SeedSpec Ingest & Commit
    phase = "initial_ingest";
    const tIngestStart = performance.now();
    const currentFiles = new Map<string, Uint8Array>(repo.files);
    const currentTreeMutable: Record<string, FileEntry> = {};
    const uniqueInitialBlobs = new Map<string, Uint8Array>();

    for (const [path, bytes] of currentFiles.entries()) {
      const sha = await sha256Hex(bytes);
      currentTreeMutable[path] = { sha256: sha, size: bytes.byteLength, mode: "100644" };
      if (!uniqueInitialBlobs.has(sha)) {
        uniqueInitialBlobs.set(sha, bytes);
      }
    }

    const tBlobStart = performance.now();
    const blobEntries = Array.from(uniqueInitialBlobs.entries());
    await runWithConcurrency(blobEntries, 16, async ([sha, bytes]) => {
      const res = await worker!.fetch(
        "http://bedstone.local/repos/" + repoPath + "/blobs?sha256=" + sha,
        {
          method: "PUT",
          headers: { authorization: "Bearer " + promoteToken },
          body: new Uint8Array(bytes),
        },
      );
      if (res.status !== 201) {
        throw new Error("PUT /blobs failed (" + res.status + ") for " + sha + ": " + (await res.text()));
      }
    });
    const blobUploadMs = performance.now() - tBlobStart;

    const tTreeDigestStart = performance.now();
    const tdRes = await computeTreeDigest(currentTreeMutable);
    if (!tdRes.ok) throw new Error(tdRes.error.message);
    const treeDigestMs = performance.now() - tTreeDigestStart;

    const commitU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [mainHead],
      signed_at: t0 + 100,
      tree: { ...currentTreeMutable },
      tree_digest: tdRes.value,
      message: "Initial unpacked SeedSpec 0.6 ingest (" + repo.tier.label + ")",
    };
    const commitArtifact = {
      ...commitU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, commitU, {
          rpId: "bedstone.dev",
          signerId: "founder-passkey",
          signCount: signCount++,
        }),
      ],
    };
    const commitJcs = canonicalizeJcs(commitArtifact);
    if (!commitJcs.ok) throw new Error(commitJcs.error.message);
    const commitManifestJcsBytes = TEXT_ENCODER.encode(commitJcs.value).byteLength;

    const tCommitSubmitStart = performance.now();
    const commitRes = await worker.fetch(
      "http://bedstone.local/repos/" + repoPath + "/artifacts",
      {
        method: "POST",
        headers: {
          authorization: "Bearer " + promoteToken,
          "content-type": "application/json",
        },
        body: JSON.stringify({ rawJson: commitJcs.value }),
      },
    );
    if (commitRes.status !== 201) {
      throw new Error("Initial commit failed (" + commitRes.status + "): " + (await commitRes.text()));
    }
    const commitJson = (await commitRes.json()) as { ok: true; value: { digest: string } };
    const commitSubmitMs = performance.now() - tCommitSubmitStart;
    mainHead = commitJson.value.digest;
    const totalIngestCommitMs = performance.now() - tIngestStart;

    const zipV0 = zipTracker.seed(currentFiles);
    cumulativeZippedBytes = zipV0.zipBytes;
    cumulativeUnpackedBytes = zipTracker.currentUncompressedBytes;

    const sizesAfterInitial = await measureDiskSizes(persistDir);
    initialIngest = {
      setupInceptionPolicyMs: Math.round(setupInceptionPolicyMs * 100) / 100,
      blobUploadMs: Math.round(blobUploadMs * 100) / 100,
      treeDigestMs: Math.round(treeDigestMs * 100) / 100,
      commitSubmitMs: Math.round(commitSubmitMs * 100) / 100,
      totalIngestCommitMs: Math.round(totalIngestCommitMs * 100) / 100,
      commitManifestJcsBytes,
      sqliteBytesAfterInitial: sizesAfterInitial.sqliteBytes,
      r2BytesAfterInitial: sizesAfterInitial.r2Bytes,
      singleVersionZipBytes: zipV0.zipBytes,
      singleVersionZipMs: zipV0.durationMs,
    };

    // 3. Incremental Multi-Agent Edit Cycles (N version steps)
    phase = "incremental_cycles";
    const diffLatencies: number[] = [];
    const incBlobUploadLatencies: number[] = [];
    const stageLatencies: number[] = [];
    const competingStageLatencies: number[] = [];
    const ticketLatencies: number[] = [];
    const noteLatencies: number[] = [];
    const promoteLatencies: number[] = [];
    const headMismatchLatencies: number[] = [];
    const gcLatencies: number[] = [];
    const stageManifestSizes: number[] = [];
    const promoteManifestSizes: number[] = [];
    const traceSamples: StepTracePoint[] = [];

    let gcDeletedStagesTotal = 0;
    let gcDeletedInlineBlobsTotal = 0;
    let gcDeletedR2BlobsTotal = 0;
    let totalIncrementalBlobBytesUploaded = 0;
    let lastSentinelToken = "";

    let clockMs = t0 + 1_000;

    for (let step = 1; step <= steps; step++) {
      currentStep = step;
      clockMs += 1_000;

      const mutation = buildStepMutation(repo, currentFiles, step, seed);
      lastSentinelToken = mutation.sentinelToken;

      const prevTree: FileTree = { ...currentTreeMutable };
      const nextTreeMutable: Record<string, FileEntry> = { ...currentTreeMutable };
      const changedBlobsToUpload: [string, Uint8Array][] = [];
      let changedBlobBytes = 0;

      for (const [path, bytes] of mutation.changedFiles.entries()) {
        const sha = await sha256Hex(bytes);
        nextTreeMutable[path] = { sha256: sha, size: bytes.byteLength, mode: "100644" };
        changedBlobsToUpload.push([sha, bytes]);
        changedBlobBytes += bytes.byteLength;
      }

      // Measure diffTrees()
      const tDiffStart = performance.now();
      const diff = diffTrees(prevTree, nextTreeMutable);
      const diffMs = performance.now() - tDiffStart;
      if (diff.stats.modified + diff.stats.added !== mutation.changedFiles.size) {
        throw new Error("diffTrees mismatch at step " + step);
      }
      diffLatencies.push(diffMs);

      // Upload ONLY the 1-3 changed blobs
      const tIncBlobStart = performance.now();
      for (const [sha, bytes] of changedBlobsToUpload) {
        const putRes = await worker.fetch(
          "http://bedstone.local/repos/" + repoPath + "/blobs?sha256=" + sha,
          {
            method: "PUT",
            headers: { authorization: "Bearer " + alphaToken },
            body: new Uint8Array(bytes),
          },
        );
        if (putRes.status !== 201) {
          throw new Error("Incremental PUT /blobs failed at step " + step + ": " + (await putRes.text()));
        }
      }
      incBlobUploadLatencies.push(performance.now() - tIncBlobStart);
      totalIncrementalBlobBytesUploaded += changedBlobBytes;

      // Agent-alpha stages proposal
      const nextTreeDigestRes = await computeTreeDigest(nextTreeMutable);
      if (!nextTreeDigestRes.ok) throw new Error(nextTreeDigestRes.error.message);

      const stageU: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        stage_id: "stage-" + tierId + "-v" + String(step).padStart(2, "0"),
        base_commit: mainHead,
        parents: [mainHead],
        signed_at: clockMs,
        tree: nextTreeMutable,
        tree_digest: nextTreeDigestRes.value,
        summary: mutation.summary,
        ttl_ms: 300_000,
        target_ref: "main",
      };
      const stageArtifact = {
        ...stageU,
        signatures: [await mustSignEd25519(agentAlpha, "agent-alpha", stageU)],
      };
      const stageJcsRes = canonicalizeJcs(stageArtifact);
      if (!stageJcsRes.ok) throw new Error(stageJcsRes.error.message);
      const stageManifestJcsBytes = TEXT_ENCODER.encode(stageJcsRes.value).byteLength;
      stageManifestSizes.push(stageManifestJcsBytes);

      const tStageStart = performance.now();
      const stageRes = await worker.fetch(
        "http://bedstone.local/repos/" + repoPath + "/artifacts",
        {
          method: "POST",
          headers: {
            authorization: "Bearer " + alphaToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ rawJson: stageJcsRes.value }),
        },
      );
      const stageMs = performance.now() - tStageStart;
      if (stageRes.status !== 201) {
        throw new Error("Stage failed at step " + step + " (" + stageRes.status + "): " + (await stageRes.text()));
      }
      const stageJson = (await stageRes.json()) as { ok: true; value: { digest: string } };
      const stageDigest = stageJson.value.digest;
      stageLatencies.push(stageMs);

      // Competing agent-beta stages against the same base_commit
      const competingTreeMutable: Record<string, FileEntry> = { ...currentTreeMutable };
      for (const [path, bytes] of mutation.competingFiles.entries()) {
        const sha = await sha256Hex(bytes);
        competingTreeMutable[path] = { sha256: sha, size: bytes.byteLength, mode: "100644" };
        const putComp = await worker.fetch(
          "http://bedstone.local/repos/" + repoPath + "/blobs?sha256=" + sha,
          {
            method: "PUT",
            headers: { authorization: "Bearer " + betaToken },
            body: new Uint8Array(bytes),
          },
        );
        if (putComp.status !== 201) {
          throw new Error("Competing PUT /blobs failed at step " + step);
        }
      }
      const compTdRes = await computeTreeDigest(competingTreeMutable);
      if (!compTdRes.ok) throw new Error(compTdRes.error.message);

      const compStageU: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        stage_id: "competing-" + tierId + "-v" + String(step).padStart(2, "0"),
        base_commit: mainHead,
        parents: [mainHead],
        signed_at: clockMs + 5,
        tree: competingTreeMutable,
        tree_digest: compTdRes.value,
        summary: "Competing proposal v" + String(step),
        ttl_ms: 300_000,
        target_ref: "main",
      };
      const compStageArtifact = {
        ...compStageU,
        signatures: [await mustSignEd25519(agentBeta, "agent-beta", compStageU)],
      };
      const compStageJcsRes = canonicalizeJcs(compStageArtifact);
      if (!compStageJcsRes.ok) throw new Error(compStageJcsRes.error.message);

      const tCompStageStart = performance.now();
      const compStageRes = await worker.fetch(
        "http://bedstone.local/repos/" + repoPath + "/artifacts",
        {
          method: "POST",
          headers: {
            authorization: "Bearer " + betaToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ rawJson: compStageJcsRes.value }),
        },
      );
      const competingStageMs = performance.now() - tCompStageStart;
      if (compStageRes.status !== 201) {
        throw new Error("Competing stage failed at step " + step + ": " + (await compStageRes.text()));
      }
      const compStageJson = (await compStageRes.json()) as { ok: true; value: { digest: string } };
      const competingStageDigest = compStageJson.value.digest;
      competingStageLatencies.push(competingStageMs);

      // Append ticket_delta + note
      const ticketU: TicketDeltaManifestUnsigned = {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        parents: [mainHead],
        signed_at: clockMs + 10,
        ticket_id: "SPEC-REV-" + String(step).padStart(3, "0"),
        title: "Review SeedSpec revision v1.0." + String(step) + " (" + mutation.sentinelToken + ")",
        status: "resolved",
        fields: { tier: tierId, changed_files: mutation.changedFiles.size },
        linked_digests: [stageDigest, competingStageDigest],
        comment: "Verified " + mutation.summary + " with quorum_audit_ticket_marker.",
      };
      const ticketArtifact = {
        ...ticketU,
        signatures: [await mustSignEd25519(agentAlpha, "agent-alpha", ticketU)],
      };
      const tTicketStart = performance.now();
      const ticketRes = await worker.fetch(
        "http://bedstone.local/repos/" + repoPath + "/artifacts",
        {
          method: "POST",
          headers: {
            authorization: "Bearer " + alphaToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: ticketArtifact }),
        },
      );
      const ticketMs = performance.now() - tTicketStart;
      if (ticketRes.status !== 201) {
        throw new Error("ticket_delta failed at step " + step + ": " + (await ticketRes.text()));
      }
      ticketLatencies.push(ticketMs);

      const noteU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        parents: [mainHead],
        signed_at: clockMs + 15,
        title: "Audit note v1.0." + String(step),
        body: "Promoted " + mutation.sentinelToken + " after offline_digest_note_marker validation.",
        target_digests: [stageDigest],
        tags: ["seedspec", "tier-" + tierId],
      };
      const noteArtifact = {
        ...noteU,
        signatures: [await mustSignEd25519(agentAlpha, "agent-alpha", noteU)],
      };
      const tNoteStart = performance.now();
      const noteRes = await worker.fetch(
        "http://bedstone.local/repos/" + repoPath + "/artifacts",
        {
          method: "POST",
          headers: {
            authorization: "Bearer " + alphaToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: noteArtifact }),
        },
      );
      const noteMs = performance.now() - tNoteStart;
      if (noteRes.status !== 201) {
        throw new Error("note failed at step " + step + ": " + (await noteRes.text()));
      }
      noteLatencies.push(noteMs);

      // Founder promotes agent-alpha's stage (WebAuthn ES256)
      const promoU: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [mainHead],
        signed_at: clockMs + 20,
        stage_digest: stageDigest,
        tree_digest: nextTreeDigestRes.value,
        message: "Promote " + mutation.summary,
      };
      const promoArtifact = {
        ...promoU,
        signatures: [
          await signArtifactWebAuthn(founder.privateKey, promoU, {
            rpId: "bedstone.dev",
            signerId: "founder-passkey",
            signCount: signCount++,
          }),
        ],
      };
      const promoJcsRes = canonicalizeJcs(promoArtifact);
      if (!promoJcsRes.ok) throw new Error(promoJcsRes.error.message);
      const promoteManifestJcsBytes = TEXT_ENCODER.encode(promoJcsRes.value).byteLength;
      promoteManifestSizes.push(promoteManifestJcsBytes);

      const tPromoStart = performance.now();
      const promoRes = await worker.fetch(
        "http://bedstone.local/repos/" + repoPath + "/artifacts",
        {
          method: "POST",
          headers: {
            authorization: "Bearer " + promoteToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ rawJson: promoJcsRes.value }),
        },
      );
      const promoteMs = performance.now() - tPromoStart;
      if (promoRes.status !== 201) {
        throw new Error("Promote failed at step " + step + " (" + promoRes.status + "): " + (await promoRes.text()));
      }
      const promoJson = (await promoRes.json()) as { ok: true; value: { digest: string } };
      promoteLatencies.push(promoteMs);

      // Competing promote attempt hits 409 HeadMismatch
      const compPromoU: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [mainHead],
        signed_at: clockMs + 25,
        stage_digest: competingStageDigest,
        tree_digest: compTdRes.value,
        message: "Stale competing promote",
      };
      const compPromoArtifact = {
        ...compPromoU,
        signatures: [
          await signArtifactWebAuthn(founder.privateKey, compPromoU, {
            rpId: "bedstone.dev",
            signerId: "founder-passkey",
            signCount: signCount++,
          }),
        ],
      };
      const tHeadMismatchStart = performance.now();
      const compPromoRes = await worker.fetch(
        "http://bedstone.local/repos/" + repoPath + "/artifacts",
        {
          method: "POST",
          headers: {
            authorization: "Bearer " + promoteToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: compPromoArtifact }),
        },
      );
      const headMismatchMs = performance.now() - tHeadMismatchStart;
      const compPromoJson = (await compPromoRes.json()) as {
        ok: boolean;
        error?: { code?: string };
      };
      if (compPromoRes.status !== 409 || compPromoJson.error?.code !== "HeadMismatch") {
        throw new Error(
          "Expected 409 HeadMismatch at step " + step + ", got " + compPromoRes.status + " " + JSON.stringify(compPromoJson),
        );
      }
      headMismatchLatencies.push(headMismatchMs);

      // Advance local tracking state + exact incremental ZIP cumulative storage
      mainHead = promoJson.value.digest;
      const zipAfterStep = zipTracker.applyChanged(mutation.changedFiles, currentFiles);
      for (const [path, bytes] of mutation.changedFiles.entries()) {
        currentFiles.set(path, bytes);
        currentTreeMutable[path] = nextTreeMutable[path]!;
      }
      cumulativeZippedBytes += zipAfterStep;
      cumulativeUnpackedBytes += zipTracker.currentUncompressedBytes;
      completedVersions++;

      // Periodic gcStages() every 5 steps + final step
      if (step % 5 === 0 || step === steps) {
        const gcNow = clockMs + 400_000;
        const gcToken = await mintToken(bedstoneId, ["read", "promote"], {
          keyId: "founder-passkey",
          ttlMs: 120_000,
          nowMs: gcNow,
        });
        const tGcStart = performance.now();
        const gcRes = await worker.fetch(
          "http://bedstone.local/repos/" + repoPath + "/gc-stages?nowMs=" + String(gcNow),
          {
            method: "POST",
            headers: { authorization: "Bearer " + gcToken },
          },
        );
        const gcMs = performance.now() - tGcStart;
        if (gcRes.status !== 200) {
          throw new Error("gcStages failed at step " + step + ": " + (await gcRes.text()));
        }
        const gcJson = (await gcRes.json()) as {
          ok: true;
          value: {
            deletedStages: string[];
            deletedInlineBlobs: string[];
            deletedR2Blobs: string[];
          };
        };
        gcLatencies.push(gcMs);
        gcDeletedStagesTotal += gcJson.value.deletedStages.length;
        gcDeletedInlineBlobsTotal += gcJson.value.deletedInlineBlobs.length;
        gcDeletedR2BlobsTotal += gcJson.value.deletedR2Blobs.length;
      }

      if (step === 1 || step === 5 || step === 10 || step === 15 || step === steps) {
        traceSamples.push({
          step,
          diffTreesMs: Math.round(diffMs * 100) / 100,
          stageMs: Math.round(stageMs * 100) / 100,
          competingStageMs: Math.round(competingStageMs * 100) / 100,
          ticketMs: Math.round(ticketMs * 100) / 100,
          noteMs: Math.round(noteMs * 100) / 100,
          promoteMs: Math.round(promoteMs * 100) / 100,
          headMismatchMs: Math.round(headMismatchMs * 100) / 100,
          stageManifestJcsBytes,
          promoteManifestJcsBytes,
          changedFilesCount: mutation.changedFiles.size,
          changedBlobBytes,
        });
      }
    }

    const mean = (arr: readonly number[]) =>
      arr.length === 0 ? 0 : Math.round(arr.reduce((a, b) => a + b, 0) / arr.length);

    incremental = {
      completedSteps: steps,
      targetSteps: steps,
      diffTrees: summarizeLatencies(diffLatencies),
      blobUpload: summarizeLatencies(incBlobUploadLatencies),
      stage: summarizeLatencies(stageLatencies),
      competingStage: summarizeLatencies(competingStageLatencies),
      ticketDelta: summarizeLatencies(ticketLatencies),
      note: summarizeLatencies(noteLatencies),
      promote: summarizeLatencies(promoteLatencies),
      headMismatch: summarizeLatencies(headMismatchLatencies),
      gcStages: summarizeLatencies(gcLatencies),
      gcDeletedStagesTotal,
      gcDeletedInlineBlobsTotal,
      gcDeletedR2BlobsTotal,
      stageManifestJcsBytesMean: mean(stageManifestSizes),
      promoteManifestJcsBytesMean: mean(promoteManifestSizes),
      totalIncrementalBlobBytesUploaded,
      traceSamples,
    };

    // 4. Search (FTS5) Benchmarks
    phase = "search_fts";
    const queries: { label: string; query: string; kind?: string }[] = [
      { label: "targeted_root_anchor", query: "seedspec_root_anchor_" + tierId },
      { label: "cross_package_phrase", query: '"loudness normalization"' },
      { label: "ticket_review_search", query: "quorum_audit_ticket_marker", kind: "ticket" },
      { label: "note_audit_search", query: "offline_digest_note_marker", kind: "note" },
      { label: "latest_step_sentinel", query: lastSentinelToken },
    ];
    searchMetrics = [];
    for (const q of queries) {
      const samples: number[] = [];
      let hitCount = 0;
      for (let run = 0; run < 5; run++) {
        const qs = new URLSearchParams({ q: q.query, limit: "25" });
        if (q.kind) qs.set("kind", q.kind);
        const tS = performance.now();
        const sRes = await worker.fetch(
          "http://bedstone.local/repos/" + repoPath + "/search?" + qs.toString(),
          { headers: { authorization: "Bearer " + promoteToken } },
        );
        const dur = performance.now() - tS;
        if (sRes.status !== 200) {
          throw new Error("Search failed for " + q.label + ": " + (await sRes.text()));
        }
        const sJson = (await sRes.json()) as { ok: true; value: { hits: unknown[] } };
        hitCount = sJson.value.hits.length;
        samples.push(dur);
      }
      if (hitCount === 0) {
        throw new Error("FTS5 query " + q.label + " returned 0 hits (expected >= 1)");
      }
      searchMetrics.push({
        label: q.label,
        query: q.query,
        ...(q.kind ? { kind: q.kind } : {}),
        hitCount,
        latency: summarizeLatencies(samples),
      });
    }

    // 5. verifyAndRebuild() on the populated DO
    phase = "verify_and_rebuild";
    const tRebuildStart = performance.now();
    const rebuildRes = await worker.fetch(
      "http://bedstone.local/repos/" + repoPath + "/verify-and-rebuild",
      {
        method: "POST",
        headers: { authorization: "Bearer " + promoteToken },
      },
    );
    const rebuildDurationMs = performance.now() - tRebuildStart;
    if (rebuildRes.status !== 200) {
      throw new Error("verifyAndRebuild failed (" + rebuildRes.status + "): " + (await rebuildRes.text()));
    }
    const rebuildJson = (await rebuildRes.json()) as {
      ok: true;
      value: {
        artifactCount: number;
        divergenceDetected: boolean;
        rebuilt: boolean;
      };
    };
    verifyAndRebuild = {
      durationMs: Math.round(rebuildDurationMs * 100) / 100,
      artifactCount: rebuildJson.value.artifactCount,
      divergenceDetected: rebuildJson.value.divergenceDetected,
      rebuilt: rebuildJson.value.rebuilt,
    };

    // 6. exportBundle() + Offline CLI verify (--json) in Node 24 & Bun 1.4.4
    phase = "export_and_offline_verify";
    const tExportStart = performance.now();
    const bundleRes = await worker.fetch(
      "http://bedstone.local/repos/" + repoPath + "/bundle",
      { headers: { authorization: "Bearer " + promoteToken } },
    );
    if (bundleRes.status !== 200) {
      throw new Error("exportBundle failed (" + bundleRes.status + "): " + (await bundleRes.text()));
    }
    const bundleNdjson = await bundleRes.text();
    const exportBundleMs = performance.now() - tExportStart;

    const headerSha = bundleRes.headers.get("x-bedstone-bundle-sha256");
    const actualBundleSha = await sha256Hex(bundleNdjson);
    if (headerSha && headerSha !== actualBundleSha) {
      throw new Error("Bundle SHA-256 mismatch: header=" + headerSha + " actual=" + actualBundleSha);
    }

    const bundlePath = join(persistDir, "exported-" + tierId + ".ndjson");
    await writeFile(bundlePath, bundleNdjson, "utf8");
    const bundleStat = await stat(bundlePath);

    let nodeCliVerifyMs = 0;
    let bunCliVerifyMs = 0;
    let runtimeParityMatched = true;
    let projectionDigest = "";
    let bundleArtifactCount = 0;
    let bundleBlobCount = 0;

    if (!skipCli) {
      const tNodeStart = performance.now();
      const nodeOut = await execFileAsync(
        process.execPath,
        [CLI_BIN, "verify", bundlePath, "--json"],
        { maxBuffer: 16 * 1024 * 1024 },
      );
      nodeCliVerifyMs = performance.now() - tNodeStart;
      const nodeJson = JSON.parse(nodeOut.stdout) as {
        ok: boolean;
        verified: boolean;
        bedstoneId: string;
        artifactCount: number;
        blobCount: number;
        projectionDigest: string;
      };
      if (!nodeJson.ok || !nodeJson.verified) {
        throw new Error("Node CLI verify returned failure: " + nodeOut.stdout);
      }
      projectionDigest = nodeJson.projectionDigest;
      bundleArtifactCount = nodeJson.artifactCount;
      bundleBlobCount = nodeJson.blobCount;

      const tBunStart = performance.now();
      const bunOut = await execFileAsync(
        "bun",
        [CLI_BIN, "verify", bundlePath, "--json"],
        { maxBuffer: 16 * 1024 * 1024 },
      );
      bunCliVerifyMs = performance.now() - tBunStart;
      const bunJson = JSON.parse(bunOut.stdout) as {
        ok: boolean;
        verified: boolean;
        bedstoneId: string;
        projectionDigest: string;
      };
      runtimeParityMatched =
        bunJson.ok &&
        bunJson.verified &&
        bunJson.bedstoneId === nodeJson.bedstoneId &&
        bunJson.projectionDigest === nodeJson.projectionDigest;
      if (!runtimeParityMatched) {
        throw new Error("Node 24 vs Bun 1.4.4 CLI verify parity mismatch!");
      }
    }

    exportAndOfflineVerify = {
      exportBundleMs: Math.round(exportBundleMs * 100) / 100,
      bundleNdjsonBytes: bundleStat.size,
      bundleArtifactCount,
      bundleBlobCount,
      nodeCliVerifyMs: Math.round(nodeCliVerifyMs * 100) / 100,
      bunCliVerifyMs: Math.round(bunCliVerifyMs * 100) / 100,
      runtimeParityMatched,
      projectionDigest,
    };

    // Dispose workerd cleanly so SQLite WAL checkpoints before deep inspection
    await worker.dispose();
    worker = null;

    const sqliteBreakdown = inspectPersistDirectory(persistDir);
    const bedstoneTotalBytes = sqliteBreakdown.sqliteLogicalBytes + sqliteBreakdown.r2DiskBytes;

    return {
      tierId,
      tierLabel: repo.tier.label,
      status: "ok",
      corpus: repo.stats,
      initialIngest,
      incremental,
      search: searchMetrics,
      verifyAndRebuild,
      exportAndOfflineVerify,
      storageComparison: {
        versionsCount: completedVersions,
        bedstoneSqliteDiskBytes: sqliteBreakdown.sqliteDiskBytes,
        bedstoneSqliteLogicalBytes: sqliteBreakdown.sqliteLogicalBytes,
        bedstoneR2DiskBytes: sqliteBreakdown.r2DiskBytes,
        bedstoneTotalBytes,
        naiveUnpackedAllVersionsBytes: cumulativeUnpackedBytes,
        naiveZippedSingleVersionBytes: initialIngest.singleVersionZipBytes,
        naiveZippedAllVersionsBytes: cumulativeZippedBytes,
        bedstoneVsNaiveZippedRatio:
          cumulativeZippedBytes > 0
            ? Math.round((bedstoneTotalBytes / cumulativeZippedBytes) * 1000) / 1000
            : 0,
        bedstoneVsNaiveUnpackedRatio:
          cumulativeUnpackedBytes > 0
            ? Math.round((bedstoneTotalBytes / cumulativeUnpackedBytes) * 1000) / 1000
            : 0,
        sqliteBreakdown,
      },
    };
  } catch (e) {
    if (worker) {
      try {
        await worker.dispose();
      } catch {
        // ignore dispose error after crash
      }
      worker = null;
    }
    let sqliteBreakdown: SqliteStorageBreakdown | undefined;
    try {
      sqliteBreakdown = inspectPersistDirectory(persistDir);
    } catch {
      sqliteBreakdown = undefined;
    }
    return {
      tierId,
      tierLabel: repo.tier.label,
      status: "cliff_or_error",
      failure: {
        phase,
        ...(currentStep > 0 ? { step: currentStep } : {}),
        message: e instanceof Error ? e.message : String(e),
      },
      corpus: repo.stats,
      ...(initialIngest ? { initialIngest } : {}),
      ...(incremental ? { incremental } : {}),
      ...(searchMetrics ? { search: searchMetrics } : {}),
      ...(verifyAndRebuild ? { verifyAndRebuild } : {}),
      ...(exportAndOfflineVerify ? { exportAndOfflineVerify } : {}),
      ...(sqliteBreakdown
        ? {
            storageComparison: {
              versionsCount: completedVersions,
              bedstoneSqliteDiskBytes: sqliteBreakdown.sqliteDiskBytes,
              bedstoneSqliteLogicalBytes: sqliteBreakdown.sqliteLogicalBytes,
              bedstoneR2DiskBytes: sqliteBreakdown.r2DiskBytes,
              bedstoneTotalBytes: sqliteBreakdown.sqliteLogicalBytes + sqliteBreakdown.r2DiskBytes,
              naiveUnpackedAllVersionsBytes: cumulativeUnpackedBytes,
              naiveZippedSingleVersionBytes: initialIngest?.singleVersionZipBytes ?? 0,
              naiveZippedAllVersionsBytes: cumulativeZippedBytes,
              bedstoneVsNaiveZippedRatio:
                cumulativeZippedBytes > 0
                  ? Math.round(
                      ((sqliteBreakdown.sqliteLogicalBytes + sqliteBreakdown.r2DiskBytes) /
                        cumulativeZippedBytes) *
                        1000,
                    ) / 1000
                  : 0,
              bedstoneVsNaiveUnpackedRatio:
                cumulativeUnpackedBytes > 0
                  ? Math.round(
                      ((sqliteBreakdown.sqliteLogicalBytes + sqliteBreakdown.r2DiskBytes) /
                        cumulativeUnpackedBytes) *
                        1000,
                    ) / 1000
                  : 0,
              sqliteBreakdown,
            },
          }
        : {}),
    };
  } finally {
    await rm(persistDir, { recursive: true, force: true });
  }
}

function fmtBytes(bytes: number): string {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KiB";
  return (bytes / (1024 * 1024)).toFixed(2) + " MiB";
}

function parseArgs(argv: readonly string[]): {
  readonly json: boolean;
  readonly tiers: readonly TierId[];
  readonly steps: number;
  readonly seed: number;
  readonly outPath?: string;
  readonly skipCli: boolean;
} {
  let json = false;
  let tiers: TierId[] = ["s", "m", "l", "xl"];
  let steps = 20;
  let seed = 20261229;
  let outPath: string | undefined;
  let skipCli = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--") continue;
    if (arg === "--json") {
      json = true;
    } else if (arg === "--skip-cli") {
      skipCli = true;
    } else if (arg === "--tiers" && argv[i + 1]) {
      const raw = argv[++i]!.toLowerCase().split(",").map((s) => s.trim()).filter(Boolean);
      const valid: TierId[] = [];
      for (const r of raw) {
        if (r === "s" || r === "m" || r === "l" || r === "xl") {
          valid.push(r);
        } else {
          throw new Error("Unknown tier: " + r + " (expected s,m,l,xl)");
        }
      }
      tiers = valid;
    } else if (arg === "--steps" && argv[i + 1]) {
      steps = Number.parseInt(argv[++i]!, 10);
      if (!Number.isFinite(steps) || steps < 1) {
        throw new Error("Invalid --steps value");
      }
    } else if (arg === "--seed" && argv[i + 1]) {
      seed = Number.parseInt(argv[++i]!, 10);
    } else if (arg === "--out" && argv[i + 1]) {
      outPath = argv[++i]!;
    }
  }

  return { json, tiers, steps, seed, outPath, skipCli };
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  const startedAt = new Date().toISOString();
  const bunVerRes = await execFileAsync("bun", ["--version"]).catch(() => ({ stdout: "unavailable" }));

  const results: TierBenchmarkResult[] = [];
  for (const tierId of opts.tiers) {
    if (!opts.json) {
      process.stderr.write("Running tier " + tierId.toUpperCase() + " (" + opts.steps + " incremental steps)...\n");
    }
    const res = await runTier(tierId, opts.steps, opts.seed, opts.skipCli);
    results.push(res);
    if (!opts.json) {
      process.stderr.write(
        "  -> " +
          tierId.toUpperCase() +
          " " +
          res.status +
          (res.failure ? " [" + res.failure.phase + ": " + res.failure.message + "]" : "") +
          "\n",
      );
    }
  }

  const report = {
    experiment: "seedspec-in-bedstone-scale",
    startedAt,
    completedAt: new Date().toISOString(),
    environment: {
      node: process.version,
      bun: bunVerRes.stdout.trim(),
      platform: process.platform + "/" + process.arch,
    },
    config: {
      tiers: opts.tiers,
      steps: opts.steps,
      seed: opts.seed,
    },
    results,
  };

  if (opts.outPath) {
    await writeFile(opts.outPath, JSON.stringify(report, null, 2) + "\n", "utf8");
  }

  if (opts.json) {
    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return;
  }

  const lines: string[] = [
    "",
    "=== SeedSpec-in-Bedstone Scale & Workload Experiment ===",
    "Node " + report.environment.node + " | Bun " + report.environment.bun + " | Steps=" + opts.steps + " | Seed=" + opts.seed,
    "",
  ];
  for (const r of results) {
    lines.push("[" + r.tierId.toUpperCase() + "] " + r.tierLabel + " — " + r.status.toUpperCase());
    lines.push(
      "  Corpus:      " +
        r.corpus.fileCount +
        " files, " +
        fmtBytes(r.corpus.totalBytes) +
        " (inline: " +
        r.corpus.inlineCount +
        " / " +
        fmtBytes(r.corpus.inlineBytes) +
        ", R2: " +
        r.corpus.r2Count +
        " / " +
        fmtBytes(r.corpus.r2Bytes) +
        ")",
    );
    if (r.initialIngest) {
      lines.push(
        "  Initial:     total=" +
          r.initialIngest.totalIngestCommitMs +
          "ms (blobs=" +
          r.initialIngest.blobUploadMs +
          "ms, commit=" +
          r.initialIngest.commitSubmitMs +
          "ms), manifestJCS=" +
          fmtBytes(r.initialIngest.commitManifestJcsBytes) +
          ", v0 ZIP=" +
          fmtBytes(r.initialIngest.singleVersionZipBytes),
      );
    }
    if (r.incremental) {
      lines.push(
        "  Incremental: stage p50=" +
          r.incremental.stage.p50Ms +
          "ms (max=" +
          r.incremental.stage.maxMs +
          "ms), promote p50=" +
          r.incremental.promote.p50Ms +
          "ms (max=" +
          r.incremental.promote.maxMs +
          "ms), diffTrees p50=" +
          r.incremental.diffTrees.p50Ms +
          "ms, gc p50=" +
          r.incremental.gcStages.p50Ms +
          "ms",
      );
    }
    if (r.search) {
      const ftsSummary = r.search
        .map((s) => s.label + "=" + s.latency.p50Ms + "ms(" + s.hitCount + ")")
        .join(", ");
      lines.push("  FTS5 Search: " + ftsSummary);
    }
    if (r.verifyAndRebuild) {
      lines.push(
        "  Rebuild:     " +
          r.verifyAndRebuild.durationMs +
          "ms (" +
          r.verifyAndRebuild.artifactCount +
          " artifacts, divergence=" +
          String(r.verifyAndRebuild.divergenceDetected) +
          ")",
      );
    }
    if (r.exportAndOfflineVerify) {
      lines.push(
        "  Export+CLI:  export=" +
          r.exportAndOfflineVerify.exportBundleMs +
          "ms (" +
          fmtBytes(r.exportAndOfflineVerify.bundleNdjsonBytes) +
          "), Node verify=" +
          r.exportAndOfflineVerify.nodeCliVerifyMs +
          "ms, Bun verify=" +
          r.exportAndOfflineVerify.bunCliVerifyMs +
          "ms, parity=" +
          String(r.exportAndOfflineVerify.runtimeParityMatched),
      );
    }
    if (r.storageComparison) {
      const sc = r.storageComparison;
      lines.push(
        "  Storage (" +
          sc.versionsCount +
          "v): Bedstone=" +
          fmtBytes(sc.bedstoneTotalBytes) +
          " (SQLite logical=" +
          fmtBytes(sc.bedstoneSqliteLogicalBytes) +
          ", WAL=" +
          fmtBytes(sc.sqliteBreakdown.sqliteWalBytes) +
          ", R2=" +
          fmtBytes(sc.bedstoneR2DiskBytes) +
          ") vs Zipped(" +
          sc.versionsCount +
          "v)=" +
          fmtBytes(sc.naiveZippedAllVersionsBytes) +
          " (" +
          sc.bedstoneVsNaiveZippedRatio +
          "x) vs Unpacked(" +
          sc.versionsCount +
          "v)=" +
          fmtBytes(sc.naiveUnpackedAllVersionsBytes) +
          " (" +
          sc.bedstoneVsNaiveUnpackedRatio +
          "x)",
      );
      const tb = sc.sqliteBreakdown.tables;
      lines.push(
        "  SQLite Breakdown: artifacts.raw_json=" +
          fmtBytes(tb.artifactsRawJsonBytes) +
          ", inline_blobs=" +
          fmtBytes(tb.inlineBlobsBytes) +
          ", stages.tree_json=" +
          fmtBytes(tb.stagesTreeJsonBytes) +
          ", search_fts=" +
          fmtBytes(tb.searchFtsShadowBytes) +
          ", policy_state=" +
          fmtBytes(tb.policyStateBytes),
      );
    }
    if (r.failure) {
      lines.push("  FAILURE:     phase=" + r.failure.phase + (r.failure.step ? " step=" + r.failure.step : "") + " — " + r.failure.message);
    }
    lines.push("");
  }
  process.stdout.write(lines.join("\n") + "\n");
}

main().catch((e) => {
  process.stderr.write("Fatal error: " + (e instanceof Error ? e.stack ?? e.message : String(e)) + "\n");
  process.exit(1);
});
