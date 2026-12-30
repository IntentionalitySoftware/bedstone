import { appendFile, mkdir, readFile, stat, writeFile } from "node:fs/promises";
import { basename, join, resolve } from "node:path";
import {
  canonicalizeJcs,
  decodeBundle,
  err,
  ok,
  parseStrictCanonicalJson,
  sha256Hex,
  verifyArtifact,
  verifyRepository,
  type BedstoneError,
  type BlobStorePort,
  type RepositoryArtifactRecord,
  type Result,
  type SignedArtifact,
  type SignedCheckpoint,
  type VerifyOptions,
  type VerifiedRepoState,
} from "@bedstone/core";
import type { CliIo } from "./io.js";

export const BEDSTONE_DIR_NAME = ".bedstone";
export const ARTIFACTS_FILE_NAME = "artifacts.ndjson";
export const BLOBS_DIR_NAME = "blobs";
export const KEYS_DIR_NAME = "keys";
export const CONFIG_FILE_NAME = "config.json";

export interface LocalRepoConfig {
  readonly default_key_id?: string;
}

export interface LocalStorePaths {
  readonly repoDir: string;
  readonly bedstoneDir: string;
  readonly artifactsPath: string;
  readonly blobsDir: string;
  readonly keysDir: string;
  readonly configPath: string;
}

export function getStorePaths(dirPath: string): LocalStorePaths {
  const abs = resolve(dirPath);
  if (basename(abs) === BEDSTONE_DIR_NAME) {
    return {
      repoDir: resolve(abs, ".."),
      bedstoneDir: abs,
      artifactsPath: join(abs, ARTIFACTS_FILE_NAME),
      blobsDir: join(abs, BLOBS_DIR_NAME),
      keysDir: join(abs, KEYS_DIR_NAME),
      configPath: join(abs, CONFIG_FILE_NAME),
    };
  }
  const bedstoneDir = join(abs, BEDSTONE_DIR_NAME);
  return {
    repoDir: abs,
    bedstoneDir,
    artifactsPath: join(bedstoneDir, ARTIFACTS_FILE_NAME),
    blobsDir: join(bedstoneDir, BLOBS_DIR_NAME),
    keysDir: join(bedstoneDir, KEYS_DIR_NAME),
    configPath: join(bedstoneDir, CONFIG_FILE_NAME),
  };
}

export async function resolveExistingStorePaths(
  dirPath: string,
): Promise<LocalStorePaths | null> {
  const abs = resolve(dirPath);
  // Direct .bedstone directory containing artifacts.ndjson
  try {
    const directInfo = await stat(join(abs, ARTIFACTS_FILE_NAME));
    if (directInfo.isFile()) {
      return {
        repoDir: basename(abs) === BEDSTONE_DIR_NAME ? resolve(abs, "..") : abs,
        bedstoneDir: abs,
        artifactsPath: join(abs, ARTIFACTS_FILE_NAME),
        blobsDir: join(abs, BLOBS_DIR_NAME),
        keysDir: join(abs, KEYS_DIR_NAME),
        configPath: join(abs, CONFIG_FILE_NAME),
      };
    }
  } catch {
    // not directly an artifacts dir
  }
  const standard = getStorePaths(abs);
  try {
    const info = await stat(standard.artifactsPath);
    if (info.isFile()) {
      return standard;
    }
  } catch {
    // not initialized
  }
  return null;
}

export function createFsBlobStore(blobsDir: string): BlobStorePort {
  const SHA256_RE = /^[0-9a-f]{64}$/;
  return {
    async get(sha256: string): Promise<Uint8Array | null> {
      if (!SHA256_RE.test(sha256)) {
        return null;
      }
      const p = join(blobsDir, sha256);
      try {
        const buf = await readFile(p);
        return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
      } catch {
        return null;
      }
    },
    async put(sha256: string, bytes: Uint8Array): Promise<void> {
      if (!SHA256_RE.test(sha256)) {
        throw new Error(`Invalid sha256 key: ${sha256}`);
      }
      const actual = await sha256Hex(bytes);
      if (actual !== sha256) {
        throw new Error(`Blob digest mismatch: expected ${sha256}, got ${actual}`);
      }
      await mkdir(blobsDir, { recursive: true });
      const p = join(blobsDir, sha256);
      try {
        await stat(p);
        return;
      } catch {
        await writeFile(p, bytes);
      }
    },
    async has(sha256: string): Promise<boolean> {
      if (!SHA256_RE.test(sha256)) {
        return false;
      }
      try {
        const info = await stat(join(blobsDir, sha256));
        return info.isFile();
      } catch {
        return false;
      }
    },
  };
}

export async function readLocalConfig(
  paths: LocalStorePaths,
): Promise<LocalRepoConfig> {
  try {
    const raw = await readFile(paths.configPath, "utf8");
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      return {
        ...(typeof obj["default_key_id"] === "string"
          ? { default_key_id: obj["default_key_id"] }
          : {}),
      };
    }
  } catch {
    // optional config
  }
  return {};
}

export async function writeLocalConfig(
  paths: LocalStorePaths,
  config: LocalRepoConfig,
): Promise<void> {
  await mkdir(paths.bedstoneDir, { recursive: true });
  await writeFile(
    paths.configPath,
    JSON.stringify(config, null, 2) + "\n",
    "utf8",
  );
}

export async function readLocalArtifactRecords(
  paths: LocalStorePaths,
): Promise<Result<RepositoryArtifactRecord[], BedstoneError>> {
  let raw: string;
  try {
    raw = await readFile(paths.artifactsPath, "utf8");
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Bedstone repository not found at "${paths.bedstoneDir}" (run "bedstone init" first)`,
    });
  }
  const normalized = raw.endsWith("\n") ? raw.slice(0, -1) : raw;
  if (normalized.length === 0) {
    return err({
      code: "InvalidManifest",
      message: `Repository artifact log "${paths.artifactsPath}" is empty`,
    });
  }
  const lines = normalized.split("\n");
  const records: RepositoryArtifactRecord[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.length === 0) {
      return err({
        code: "DigestMismatch",
        message: `Unexpected blank line in artifacts.ndjson at line ${i + 1}`,
        target: `artifacts.ndjson:${i + 1}`,
      });
    }
    const parsed = parseStrictCanonicalJson(line);
    if (!parsed.ok) {
      return parsed;
    }
    records.push({
      rawJson: line,
      artifact: parsed.value,
    });
  }
  return ok(records);
}

export interface LoadedVerifiedRepo {
  readonly source: "local" | "bundle" | "stdin" | "remote";
  readonly state: VerifiedRepoState;
  readonly blobStore: BlobStorePort;
  readonly blobCount: number;
  readonly storePaths: LocalStorePaths | null;
  readonly checkpoint?: SignedCheckpoint;
  readonly checkpointDigest?: string;
}

export function countReferencedBlobs(artifacts: readonly SignedArtifact[]): number {
  const hashes = new Set<string>();
  const addTree = (tree: Readonly<Record<string, { sha256: string }>> | undefined) => {
    if (!tree) return;
    for (const entry of Object.values(tree)) {
      hashes.add(entry.sha256);
    }
  };
  for (const a of artifacts) {
    if (a.kind === "inception") addTree(a.initial_tree);
    else if (a.kind === "commit" || a.kind === "stage") addTree(a.tree);
    else if (a.kind === "promote") addTree(a.tree);
  }
  return hashes.size;
}

export async function loadAndVerifyLocalRepo(
  dirPath: string,
  options?: {
    readonly expectedBedstoneId?: string;
    readonly verifyOptions?: VerifyOptions;
  },
): Promise<Result<LoadedVerifiedRepo, BedstoneError>> {
  const paths = await resolveExistingStorePaths(dirPath);
  if (!paths) {
    return err({
      code: "InvalidManifest",
      message: `Bedstone repository not found in "${resolve(dirPath)}" (run "bedstone init" first)`,
    });
  }
  const recordsRes = await readLocalArtifactRecords(paths);
  if (!recordsRes.ok) {
    return recordsRes;
  }
  const blobStore = createFsBlobStore(paths.blobsDir);
  const verifyRes = await verifyRepository(
    {
      expectedBedstoneId: options?.expectedBedstoneId,
      artifacts: recordsRes.value,
    },
    {
      ...options?.verifyOptions,
      verifyBlobs: true,
      ports: {
        ...options?.verifyOptions?.ports,
        blobs: blobStore,
      },
    },
  );
  if (!verifyRes.ok) {
    return verifyRes;
  }
  const signedArtifacts = verifyRes.value.artifacts.map((a) => a.artifact);
  return ok({
    source: "local",
    state: verifyRes.value,
    blobStore,
    blobCount: countReferencedBlobs(signedArtifacts),
    storePaths: paths,
  });
}

export async function loadAndVerifyBundle(
  bundleTarget: string,
  io: CliIo,
  options?: {
    readonly expectedBedstoneId?: string;
    readonly verifyOptions?: VerifyOptions;
  },
): Promise<Result<LoadedVerifiedRepo, BedstoneError>> {
  let bytes: Uint8Array;
  let source: "bundle" | "stdin" = "bundle";

  if (bundleTarget === "-") {
    source = "stdin";
    bytes = await io.readStdin();
  } else {
    const abs = resolve(io.cwd, bundleTarget);
    try {
      const buf = await readFile(abs);
      bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } catch {
      return err({
        code: "InvalidManifest",
        message: `Bundle file not found: "${abs}"`,
      });
    }
  }

  // Decode and cryptographically verify every line, artifact digest, and blob SHA-256
  const decodedRes = await decodeBundle(bytes);
  if (!decodedRes.ok) {
    return decodedRes;
  }
  const decoded = decodedRes.value;

  const verifyRes = await verifyRepository(
    {
      expectedBedstoneId: options?.expectedBedstoneId ?? decoded.bedstoneId,
      artifacts: decoded.records.map((r) => ({
        rawJson: r.rawJson,
        expectedDigest: r.digest,
      })),
    },
    {
      ...options?.verifyOptions,
      verifyBlobs: true,
      ports: {
        ...options?.verifyOptions?.ports,
        blobs: decoded.blobStore,
      },
    },
  );
  if (!verifyRes.ok) {
    return verifyRes;
  }

  return ok({
    source,
    state: verifyRes.value,
    blobStore: decoded.blobStore,
    blobCount: decoded.blobs.size,
    storePaths: null,
    ...(decoded.checkpoint !== undefined
      ? {
          checkpoint: decoded.checkpoint,
          checkpointDigest: decoded.checkpointDigest,
        }
      : {}),
  });
}

export async function loadAndVerifyTarget(
  target: string | undefined,
  dir: string,
  io: CliIo,
  options?: {
    readonly expectedBedstoneId?: string;
    readonly verifyOptions?: VerifyOptions;
  },
): Promise<Result<LoadedVerifiedRepo, BedstoneError>> {
  if (target === undefined) {
    return loadAndVerifyLocalRepo(dir, options);
  }
  if (target === "-") {
    return loadAndVerifyBundle("-", io, options);
  }
  const abs = resolve(io.cwd, target);
  try {
    const info = await stat(abs);
    if (info.isDirectory()) {
      return loadAndVerifyLocalRepo(abs, options);
    }
    return loadAndVerifyBundle(abs, io, options);
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Target path not found: "${abs}"`,
    });
  }
}

export async function initializeLocalStore(
  dirPath: string,
  inception: SignedArtifact,
  blobs: ReadonlyMap<string, Uint8Array>,
  defaultKeyId: string,
): Promise<Result<{ paths: LocalStorePaths; state: VerifiedRepoState }, BedstoneError>> {
  const paths = getStorePaths(dirPath);
  const existing = await resolveExistingStorePaths(dirPath);
  if (existing !== null) {
    return err({
      code: "InvalidManifest",
      message: `Bedstone repository already initialized at "${existing.bedstoneDir}"`,
    });
  }

  const jcsRes = canonicalizeJcs(inception);
  if (!jcsRes.ok) {
    return jcsRes;
  }

  // Verify before writing anything to disk
  const memBlobs = new Map(blobs);
  const memStore: BlobStorePort = {
    async get(sha) {
      return memBlobs.get(sha) ?? null;
    },
    async put(sha, b) {
      memBlobs.set(sha, b);
    },
    async has(sha) {
      return memBlobs.has(sha);
    },
  };
  const verifyRes = await verifyRepository(
    { artifacts: [{ rawJson: jcsRes.value }] },
    { verifyBlobs: true, ports: { blobs: memStore } },
  );
  if (!verifyRes.ok) {
    return verifyRes;
  }

  await mkdir(paths.bedstoneDir, { recursive: true });
  await mkdir(paths.blobsDir, { recursive: true });
  await mkdir(paths.keysDir, { recursive: true, mode: 0o700 });

  const fsBlobs = createFsBlobStore(paths.blobsDir);
  for (const [sha, bytes] of blobs.entries()) {
    await fsBlobs.put(sha, bytes);
  }

  await writeFile(paths.artifactsPath, jcsRes.value + "\n", "utf8");
  await writeLocalConfig(paths, { default_key_id: defaultKeyId });

  return ok({ paths, state: verifyRes.value });
}

export async function appendVerifiedLocalArtifact(
  paths: LocalStorePaths,
  currentState: VerifiedRepoState,
  artifact: SignedArtifact,
  newBlobs?: ReadonlyMap<string, Uint8Array>,
): Promise<Result<{ digest: string; state: VerifiedRepoState }, BedstoneError>> {
  const jcsRes = canonicalizeJcs(artifact);
  if (!jcsRes.ok) {
    return jcsRes;
  }

  const fsBlobs = createFsBlobStore(paths.blobsDir);
  const overlayBlobs: BlobStorePort = {
    async get(sha) {
      const hit = newBlobs?.get(sha);
      if (hit !== undefined) return hit;
      return fsBlobs.get(sha);
    },
    async put(sha, b) {
      await fsBlobs.put(sha, b);
    },
    async has(sha) {
      if (newBlobs?.has(sha)) return true;
      return fsBlobs.has(sha);
    },
  };

  // Cryptographically verify artifact BEFORE mutating disk
  const verifyRes = await verifyArtifact(
    {
      rawJson: jcsRes.value,
      state: currentState,
    },
    {
      verifyBlobs: true,
      ports: { blobs: overlayBlobs },
    },
  );
  if (!verifyRes.ok) {
    return verifyRes;
  }

  // Persist blobs first (idempotent by sha256), then append canonical artifact line
  if (newBlobs) {
    for (const [sha, bytes] of newBlobs.entries()) {
      await fsBlobs.put(sha, bytes);
    }
  }
  await appendFile(paths.artifactsPath, jcsRes.value + "\n", "utf8");

  return ok({
    digest: verifyRes.value.entry.digest,
    state: verifyRes.value.state,
  });
}
