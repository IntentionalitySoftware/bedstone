import {
  err,
  isValidSha256Hex,
  ok,
  sha256Hex,
  type BedstoneError,
  type BlobStorePort,
  type CryptoPort,
  type Result,
} from "@bedstone/core";
import { sqlBlobToUint8Array, toExactArrayBuffer } from "./schema.js";
import { INLINE_BLOB_MAX_BYTES, type PutBlobResponse } from "./types.js";

/** Set only by `createBedstoneWorker` (and stripped from client requests) to ask the DO for blob metadata instead of R2 bytes. */
export const EDGE_BLOB_LOOKUP_HEADER = "x-bedstone-edge-blob-lookup";
export const EDGE_BLOB_BEDSTONE_ID_HEADER = "x-bedstone-edge-blob-bedstone-id";
export const EDGE_BLOB_SIZE_HEADER = "x-bedstone-edge-blob-size";

/** An R2 call failed for a host reason (network, throttling, outage); never evidence that a blob or artifact is invalid. */
export class R2UnavailableError extends Error {
  constructor(operation: string, cause: unknown) {
    super(`R2 ${operation} failed`, { cause });
    this.name = "R2UnavailableError";
  }
}

export async function callR2<T>(
  operation: string,
  call: () => Promise<T>,
): Promise<T> {
  try {
    return await call();
  } catch (cause) {
    throw new R2UnavailableError(operation, cause);
  }
}

export function formatR2BlobKey(bedstoneId: string, sha256: string): string {
  return `blobs/${bedstoneId}/${sha256}`;
}

/** Reads an R2 object with its `version`, which R2 changes on every overwrite of the key. */
export function readR2Object(
  bucket: R2Bucket,
  r2Key: string,
): Promise<{ readonly bytes: Uint8Array; readonly version: string } | null> {
  return callR2("get", async () => {
    const obj = await bucket.get(r2Key);
    return obj === null
      ? null
      : { bytes: new Uint8Array(await obj.arrayBuffer()), version: obj.version };
  });
}

export function readInlineBlobSync(
  sql: SqlStorage,
  sha256: string,
): Uint8Array | null {
  const rows = sql
    .exec<{ bytes: ArrayBuffer }>(
      "SELECT bytes FROM inline_blobs WHERE sha256 = ?",
      sha256,
    )
    .toArray();
  const row = rows[0];
  if (!row) return null;
  return sqlBlobToUint8Array(row.bytes);
}

export function writeInlineBlobSync(
  sql: SqlStorage,
  sha256: string,
  bytes: Uint8Array,
): void {
  sql.exec(
    "INSERT OR IGNORE INTO inline_blobs (sha256, bytes) VALUES (?, ?)",
    sha256,
    toExactArrayBuffer(bytes),
  );
}

export function hasInlineBlobSync(sql: SqlStorage, sha256: string): boolean {
  const rows = sql
    .exec<{ found: number }>(
      "SELECT 1 AS found FROM inline_blobs WHERE sha256 = ? LIMIT 1",
      sha256,
    )
    .toArray();
  return rows.length > 0;
}

export function readInlineBlobLengthSync(
  sql: SqlStorage,
  sha256: string,
): number | null {
  const rows = sql
    .exec<{ len: number }>(
      "SELECT LENGTH(bytes) AS len FROM inline_blobs WHERE sha256 = ? LIMIT 1",
      sha256,
    )
    .toArray();
  const row = rows[0];
  return row ? row.len : null;
}

/**
 * Runs `fn` over `items` with bounded concurrency. After the first rejection no further item starts, and the
 * returned promise rejects only once every started call has settled, so callers never leave work running behind them.
 */
export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const limit = Math.max(1, Math.min(Math.trunc(concurrency), items.length));
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  let failure: { readonly error: unknown } | null = null;
  const workers: Promise<void>[] = [];
  for (let w = 0; w < limit; w++) {
    workers.push(
      (async () => {
        while (failure === null) {
          const idx = nextIndex++;
          if (idx >= items.length) return;
          try {
            results[idx] = await fn(items[idx]!, idx);
          } catch (error) {
            failure ??= { error };
          }
        }
      })(),
    );
  }
  await Promise.all(workers);
  const failed = failure as { readonly error: unknown } | null;
  if (failed !== null) throw failed.error;
  return results;
}

/** Writes already-hashed bytes to R2, which checks them against `sha256` before storing the object. */
export async function putR2Blob(
  bucket: R2Bucket,
  bedstoneId: string,
  sha256: string,
  bytes: Uint8Array,
): Promise<{ readonly r2Key: string; readonly version: string }> {
  const r2Key = formatR2BlobKey(bedstoneId, sha256);
  const object = await callR2("put", () =>
    bucket.put(r2Key, toExactArrayBuffer(bytes), {
      sha256,
      customMetadata: { sha256, bedstoneId },
    }),
  );
  return { r2Key, version: object.version };
}

/**
 * Stores a blob: <= inlineBlobMaxBytes (default 256 KiB) inline in DO SQLite,
 * larger blobs in R2 at blobs/<bedstone_id>/<sha256>.
 * Async R2 spillover happens BEFORE any SQLite transactionSync commit.
 */
export async function storeBlob(params: {
  readonly sql: SqlStorage;
  readonly bucket: R2Bucket;
  readonly bytes: Uint8Array;
  readonly bedstoneId: string | null;
  readonly expectedSha256?: string;
  /** Optional already-verified SHA-256 hex digest of params.bytes to avoid double-hashing. */
  readonly precomputedSha256?: string;
  readonly crypto?: CryptoPort;
  /** When true, skips SQLite write for inline blobs (caller writes inside transactionSync). */
  readonly deferInlineWrite?: boolean;
  /** Optional active inline blob byte threshold (defaults to INLINE_BLOB_MAX_BYTES = 256 KiB). */
  readonly inlineBlobMaxBytes?: number;
}): Promise<Result<PutBlobResponse, BedstoneError>> {
  const inlineMax = params.inlineBlobMaxBytes ?? INLINE_BLOB_MAX_BYTES;
  const actualSha =
    params.precomputedSha256 ?? (await sha256Hex(params.bytes, params.crypto));
  if (
    params.expectedSha256 !== undefined &&
    params.expectedSha256 !== actualSha
  ) {
    return err({
      code: "DigestMismatch",
      message: "Blob SHA-256 does not match expected sha256",
      expected: params.expectedSha256,
      actual: actualSha,
      target: `blob:${params.expectedSha256}`,
    });
  }

  if (params.bytes.byteLength <= inlineMax) {
    if (!params.deferInlineWrite) {
      writeInlineBlobSync(params.sql, actualSha, params.bytes);
    }
    return ok({
      sha256: actualSha,
      size: params.bytes.byteLength,
      storage: "inline",
    });
  }

  if (!params.bedstoneId) {
    return err({
      code: "InvalidManifest",
      message:
        `Cannot spill > ${inlineMax} byte blob to R2 without bedstoneId (initialize repository or pass bedstoneId)`,
      path: "bedstoneId",
    });
  }

  const { r2Key } = await putR2Blob(
    params.bucket,
    params.bedstoneId,
    actualSha,
    params.bytes,
  );

  return ok({
    sha256: actualSha,
    size: params.bytes.byteLength,
    storage: "r2",
    r2Key,
  });
}

/**
 * Fetches a blob from DO SQLite (inline_blobs) or R2 and strictly verifies SHA-256 digest.
 * Fails closed with DigestMismatch if either inline SQLite bytes or R2 bytes were tampered.
 */
export async function fetchVerifiedBlob(params: {
  readonly sql: SqlStorage;
  readonly bucket: R2Bucket;
  readonly bedstoneId: string | null;
  readonly sha256: string;
  readonly crypto?: CryptoPort;
}): Promise<
  Result<
    { readonly bytes: Uint8Array; readonly storage: "inline" | "r2" } | null,
    BedstoneError
  >
> {
  if (!isValidSha256Hex(params.sha256)) {
    return err({
      code: "InvalidManifest",
      message: `Invalid sha256 hex digest "${params.sha256}"`,
      path: "sha256",
    });
  }

  const inline = readInlineBlobSync(params.sql, params.sha256);
  if (inline !== null) {
    const actualSha = await sha256Hex(inline, params.crypto);
    if (actualSha !== params.sha256) {
      return err({
        code: "DigestMismatch",
        message: `Inline SQLite blob digest mismatch for ${params.sha256}`,
        expected: params.sha256,
        actual: actualSha,
        target: `inline_blob:${params.sha256}`,
      });
    }
    return ok({ bytes: inline, storage: "inline" });
  }

  if (!params.bedstoneId) {
    return ok(null);
  }

  const r2Key = formatR2BlobKey(params.bedstoneId, params.sha256);
  const object = await readR2Object(params.bucket, r2Key);
  if (object === null) {
    return ok(null);
  }
  const { bytes } = object;

  const actualSha = await sha256Hex(bytes, params.crypto);
  if (actualSha !== params.sha256) {
    return err({
      code: "DigestMismatch",
      message: `R2 blob digest mismatch for ${r2Key}`,
      expected: params.sha256,
      actual: actualSha,
      target: `r2:${r2Key}`,
    });
  }

  return ok({ bytes, storage: "r2" });
}

/**
 * BlobStorePort adapter over DO SQLite + R2 + optional pre-commit overlay.
 * Returns raw bytes so @bedstone/core's verifyTreeBlobs verifies SHA-256 and returns typed DigestMismatch
 * without throwing exceptions, while caching fetched bytes for synchronous FTS5 indexing afterward.
 */
export function createDoBlobStorePort(params: {
  readonly sql: SqlStorage;
  readonly bucket: R2Bucket;
  readonly bedstoneId: string | null;
  readonly overlay?: ReadonlyMap<string, Uint8Array>;
  readonly cache?: Map<string, Uint8Array>;
  readonly inlineBlobMaxBytes?: number;
  readonly knownMissingR2?: ReadonlySet<string>;
}): BlobStorePort {
  const inlineMax = params.inlineBlobMaxBytes ?? INLINE_BLOB_MAX_BYTES;
  return {
    async get(sha256: string): Promise<Uint8Array | null> {
      const fromOverlay = params.overlay?.get(sha256);
      if (fromOverlay !== undefined) {
        params.cache?.set(sha256, fromOverlay);
        return new Uint8Array(fromOverlay);
      }

      const fromCache = params.cache?.get(sha256);
      if (fromCache !== undefined) {
        return new Uint8Array(fromCache);
      }

      const inline = readInlineBlobSync(params.sql, sha256);
      if (inline !== null) {
        params.cache?.set(sha256, inline);
        return inline;
      }

      if (!params.bedstoneId || params.knownMissingR2?.has(sha256)) {
        return null;
      }

      const r2Key = formatR2BlobKey(params.bedstoneId, sha256);
      const object = await readR2Object(params.bucket, r2Key);
      if (object === null) {
        return null;
      }
      params.cache?.set(sha256, object.bytes);
      return object.bytes;
    },

    async put(sha256: string, bytes: Uint8Array): Promise<void> {
      params.cache?.set(sha256, new Uint8Array(bytes));
      if (bytes.byteLength <= inlineMax) {
        writeInlineBlobSync(params.sql, sha256, bytes);
        return;
      }
      if (!params.bedstoneId) {
        return;
      }
      const r2Key = formatR2BlobKey(params.bedstoneId, sha256);
      await callR2("put", () =>
        params.bucket.put(r2Key, toExactArrayBuffer(bytes)),
      );
    },

    async has(sha256: string): Promise<boolean> {
      if (params.overlay?.has(sha256) || params.cache?.has(sha256)) {
        return true;
      }
      if (hasInlineBlobSync(params.sql, sha256)) {
        return true;
      }
      if (!params.bedstoneId) {
        return false;
      }
      const r2Key = formatR2BlobKey(params.bedstoneId, sha256);
      const head = await callR2("head", () => params.bucket.head(r2Key));
      return head !== null;
    },
  };
}
