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
import type { BedstoneBlobStore, BlobStoreHead } from "./blob-store.js";
import type { SqlExecutor } from "./sql.js";

/** A blob store call failed for a host reason (network, throttling, outage); never evidence that a blob or artifact is invalid. */
export class BlobStoreUnavailableError extends Error {
  constructor(operation: string, cause: unknown) {
    super(`Blob store ${operation} failed`, { cause });
    this.name = "BlobStoreUnavailableError";
  }
}

async function callBlobStore<T>(
  operation: string,
  call: () => Promise<T>,
): Promise<T> {
  try {
    return await call();
  } catch (cause) {
    throw new BlobStoreUnavailableError(operation, cause);
  }
}

/**
 * One repository's view of the external blob store, or an always-empty view in inline-only mode. Keys carry the actor
 * id: two actors can hold the same inception in one store, and neither may collect the other's blobs.
 */
export class ExternalBlobs {
  constructor(
    private readonly store: BedstoneBlobStore | null,
    private readonly namespace: string,
  ) {}

  get enabled(): boolean {
    return this.store !== null;
  }

  key(bedstoneId: string, sha256: string): string {
    return `blobs/${this.namespace}/${bedstoneId}/${sha256}`;
  }

  async read(
    bedstoneId: string,
    sha256: string,
  ): Promise<{ readonly bytes: Uint8Array; readonly version?: string } | null> {
    const { store } = this;
    if (store === null) return null;
    return callBlobStore("get", () => store.get(this.key(bedstoneId, sha256)));
  }

  async head(bedstoneId: string, sha256: string): Promise<BlobStoreHead | null> {
    const { store } = this;
    if (store === null) return null;
    return callBlobStore("head", () => store.head(this.key(bedstoneId, sha256)));
  }

  async put(
    bedstoneId: string,
    sha256: string,
    bytes: Uint8Array,
  ): Promise<{ readonly blobKey: string; readonly version?: string }> {
    const { store } = this;
    if (store === null) {
      throw new Error("An external blob was written without a blob store");
    }
    const blobKey = this.key(bedstoneId, sha256);
    const stored = await callBlobStore("put", () => store.put(blobKey, bytes, { sha256 }));
    return {
      blobKey,
      ...(stored?.version !== undefined ? { version: stored.version } : {}),
    };
  }

  async delete(bedstoneId: string, sha256: string): Promise<void> {
    const { store } = this;
    if (store === null) return;
    await callBlobStore("delete", () => store.delete(this.key(bedstoneId, sha256)));
  }
}

/** Reads through `hex()` because RivetKit returns BLOB columns as `number[]`, about 14 times slower for large blobs. */
export async function readInlineBlob(
  sql: SqlExecutor,
  sha256: string,
): Promise<Uint8Array | null> {
  const row = (
    await sql.exec<{ hex: string }>(
      "SELECT hex(bytes) AS hex FROM inline_blobs WHERE sha256 = ?",
      sha256,
    )
  )[0];
  return row === undefined ? null : new Uint8Array(Buffer.from(row.hex, "hex"));
}

export async function writeInlineBlob(
  sql: SqlExecutor,
  sha256: string,
  bytes: Uint8Array,
): Promise<void> {
  await sql.exec(
    "INSERT OR IGNORE INTO inline_blobs (sha256, bytes) VALUES (?, ?)",
    sha256,
    bytes,
  );
}

export async function hasInlineBlob(sql: SqlExecutor, sha256: string): Promise<boolean> {
  const rows = await sql
    .exec<{ found: number }>(
      "SELECT 1 AS found FROM inline_blobs WHERE sha256 = ? LIMIT 1",
      sha256,
    );
  return rows.length > 0;
}

export async function readInlineBlobLength(
  sql: SqlExecutor,
  sha256: string,
): Promise<number | null> {
  const rows = await sql
    .exec<{ len: number }>(
      "SELECT LENGTH(bytes) AS len FROM inline_blobs WHERE sha256 = ? LIMIT 1",
      sha256,
    );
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

/**
 * Fetches a blob from SQLite (inline_blobs) or the external store and strictly verifies its SHA-256 digest.
 * Fails closed with DigestMismatch if the bytes in either tier were tampered with.
 */
export async function fetchVerifiedBlob(params: {
  readonly sql: SqlExecutor;
  readonly external: ExternalBlobs;
  readonly bedstoneId: string | null;
  readonly sha256: string;
  readonly crypto?: CryptoPort;
}): Promise<
  Result<
    { readonly bytes: Uint8Array; readonly storage: "inline" | "external" } | null,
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

  const inline = await readInlineBlob(params.sql, params.sha256);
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

  const object = await params.external.read(params.bedstoneId, params.sha256);
  if (object === null) {
    return ok(null);
  }
  const { bytes } = object;

  const actualSha = await sha256Hex(bytes, params.crypto);
  if (actualSha !== params.sha256) {
    return err({
      code: "DigestMismatch",
      message: `External blob digest mismatch for ${params.sha256}`,
      expected: params.sha256,
      actual: actualSha,
      target: `external_blob:${params.sha256}`,
    });
  }

  return ok({ bytes, storage: "external" });
}

/**
 * BlobStorePort over SQLite, the external store, and blobs that arrived with the request being verified. It returns raw
 * bytes: @bedstone/core hashes them and reports a mismatch itself.
 */
export function createRepositoryBlobPort(params: {
  readonly sql: SqlExecutor;
  readonly external: ExternalBlobs;
  readonly bedstoneId: string;
  readonly overlay?: ReadonlyMap<string, Uint8Array>;
  readonly knownMissingExternal?: ReadonlySet<string>;
}): BlobStorePort {
  const get = async (sha256: string): Promise<Uint8Array | null> => {
    const fromOverlay = params.overlay?.get(sha256);
    if (fromOverlay !== undefined) return new Uint8Array(fromOverlay);
    const inline = await readInlineBlob(params.sql, sha256);
    if (inline !== null) return inline;
    if (params.knownMissingExternal?.has(sha256)) return null;
    return (await params.external.read(params.bedstoneId, sha256))?.bytes ?? null;
  };
  return {
    get,
    async has(sha256: string): Promise<boolean> {
      return (
        params.overlay?.has(sha256) === true ||
        (await hasInlineBlob(params.sql, sha256)) ||
        (await params.external.head(params.bedstoneId, sha256)) !== null
      );
    },
    async put(): Promise<void> {
      throw new Error("Verification must not write blobs");
    },
  };
}
