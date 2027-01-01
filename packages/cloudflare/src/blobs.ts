import { compareCodeUnits, err, ok, sha256Hex, type BedstoneError, type BlobSource, type Result } from "@bedstone/core";
import type { RateWindow } from "./admission.js";
import { capacityExceeded, type ResourceLimits } from "./resources.js";
import { edgeCacheUrl } from "./types.js";

/** Workers allows six connections to be open at once for each request. */
const R2_CONCURRENCY = 6;
/** R2 deletes at most this many keys in one call. */
const R2_DELETE_BATCH = 1_000;
/** Each deletion from the edge cache is a call of its own, and one request may make only so many. */
const CACHED_DELETE_BATCH = 100;
const SIZE_CACHE_ENTRIES = 100_000;
/** Bytes read ahead of a reader. A Durable Object has 128 MB of memory in all. */
const READ_AHEAD_BYTES = 8 * 1024 * 1024;

export type BlobTier = "inline" | "r2";

interface KnownBlob {
  readonly size: number;
  readonly tier: BlobTier;
}

export function blobUnavailable(sha256: string): BedstoneError {
  return { code: "BlobUnavailable", message: `Blob ${sha256} is not available`, sha256 };
}

function corrupt(sha256: string): BedstoneError {
  return { code: "DigestMismatch", message: `The stored bytes of blob ${sha256} do not match it`, digest: sha256 };
}

export function toHex(bytes: ArrayBuffer): string {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * Runs `work` over `items` with bounded concurrency. After the first rejection no further item starts, and the promise
 * rejects only once every started call has settled, so a caller never leaves work running behind it.
 */
export async function mapConcurrently<T, R>(items: readonly T[], work: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let next = 0;
  let failure: { readonly cause: unknown } | undefined;
  const worker = async (): Promise<void> => {
    while (!failure && next < items.length) {
      const at = next++;
      try {
        results[at] = await work(items[at]!);
      } catch (cause) {
        failure ??= { cause };
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(R2_CONCURRENCY, items.length) }, worker));
  if (failure) throw (failure as { readonly cause: unknown }).cause;
  return results;
}

/** Whether an R2 object holds the blob, by the SHA-256 that R2 checked when it stored the object. */
function isIntact(object: R2Object | null, sha256: string, size: number): boolean {
  const checksum = object?.checksums.sha256;
  return object?.size === size && checksum !== undefined && toHex(checksum) === sha256;
}

/**
 * The blobs of one repository. Small ones are rows in SQLite and larger ones are objects in R2. A row is written before
 * the object it describes and deleted after it, so there is never an object that the host does not know about.
 */
export class BlobStore {
  /** Blobs that were verified when they were stored, with their sizes. It saves a row read for each named blob. */
  private readonly verifiedBlobSizes = new Map<string, KnownBlob>();
  private readonly pins = new Map<string, number>();
  private readonly deletes = new Map<string, Promise<void>>();
  private readonly uploads = new Set<Promise<unknown>>();
  private orphanTotal: number | undefined;
  private closed = false;

  constructor(
    private readonly sql: SqlStorage,
    private readonly bucket: R2Bucket,
    private readonly keyPrefix: string,
    private readonly limits: ResourceLimits,
    private readonly uploadWindow: RateWindow,
    private readonly isEdgeCached = false,
  ) {}

  key(sha256: string): string {
    return `${this.keyPrefix}${sha256}`;
  }

  /** Forgets what is cached about blobs, after the tables changed under it. */
  invalidate(): void {
    this.verifiedBlobSizes.clear();
    this.orphanTotal = undefined;
  }

  /** The orphan total changes whenever an artifact names a blob or is collected. */
  invalidateOrphans(): void {
    this.orphanTotal = undefined;
  }

  /** Keeps collection away from blobs that a submission in progress names. */
  pinInFlightBlobs(names: Iterable<string>): () => void {
    const held = [...new Set(names)];
    for (const sha256 of held) this.pins.set(sha256, (this.pins.get(sha256) ?? 0) + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      for (const sha256 of held) {
        const left = this.pins.get(sha256)! - 1;
        if (left === 0) this.pins.delete(sha256);
        else this.pins.set(sha256, left);
      }
    };
  }

  /** What is stored for a blob whose upload completed. */
  lookup(sha256: string): KnownBlob | undefined {
    const held = this.verifiedBlobSizes.get(sha256);
    if (held) return held;
    const [row] = this.sql
      .exec<{ size: number; tier: string }>("SELECT size, tier FROM blobs WHERE sha256 = ? AND status = 'ready'", sha256)
      .toArray();
    if (!row) return undefined;
    const known = { size: row.size, tier: row.tier as BlobTier };
    this.remember(sha256, known);
    return known;
  }

  private remember(sha256: string, known: KnownBlob): void {
    if (this.verifiedBlobSizes.size >= SIZE_CACHE_ENTRIES) this.verifiedBlobSizes.clear();
    this.verifiedBlobSizes.set(sha256, known);
  }

  private orphanBytes(): number {
    this.orphanTotal ??= this.sql
      .exec<{ total: number }>("SELECT COALESCE(SUM(size), 0) AS total FROM blobs WHERE orphan = 1")
      .one().total;
    return this.orphanTotal;
  }

  /** Stores a blob under its digest. Storing one that is held already costs nothing and renews its grace period. */
  async put(sha256: string, bytes: Uint8Array, nowMs: number): Promise<Result<void>> {
    const unpin = this.pinInFlightBlobs([sha256]);
    try {
      await this.deletes.get(sha256);
      const known = this.lookup(sha256);
      if (known) {
        this.sql.exec("UPDATE blobs SET uploaded_at = ? WHERE sha256 = ? AND orphan = 1", nowMs, sha256);
        if (known.tier === "inline" || isIntact(await this.bucket.head(this.key(sha256)), sha256, known.size)) {
          return ok(undefined);
        }
        // The object was lost or replaced. Its row stays as it is, because artifacts may name the blob.
        return await this.upload(sha256, bytes, nowMs);
      }
      const size = bytes.length;
      if (this.orphanBytes() + size > this.limits.maxOrphanBytes) {
        return err(capacityExceeded("Blobs that no artifact names fill their budget"));
      }
      if (size > this.limits.inlineBlobMaxBytes) {
        return await this.upload(sha256, bytes, nowMs, () => this.record(sha256, size, "r2", "uploading", nowMs));
      }
      this.record(sha256, size, "inline", "ready", nowMs);
      this.sql.exec("INSERT OR REPLACE INTO inline_blobs VALUES (?, ?)", sha256, bytes.slice().buffer);
      this.remember(sha256, { size, tier: "inline" });
      return ok(undefined);
    } finally {
      unpin();
    }
  }

  private record(sha256: string, size: number, tier: BlobTier, status: "ready" | "uploading", nowMs: number): void {
    const isNew = this.sql.exec("SELECT 1 FROM blobs WHERE sha256 = ?", sha256).toArray().length === 0;
    // A row that is there already belongs to an upload or a deletion that did not finish.
    this.sql.exec(
      `INSERT INTO blobs (sha256, size, tier, status, uploaded_at) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT (sha256) DO UPDATE SET tier = excluded.tier, status = excluded.status, uploaded_at = excluded.uploaded_at`,
      sha256,
      size,
      tier,
      status,
      nowMs,
    );
    if (isNew && this.orphanTotal !== undefined) this.orphanTotal += size;
  }

  private async upload(sha256: string, bytes: Uint8Array, nowMs: number, before = (): void => {}): Promise<Result<void>> {
    if (this.closed) return err(blobUnavailable(sha256));
    const { maxExternalUploadBytesPerWindow: max } = this.limits;
    const charged = this.uploadWindow.charge("external", bytes.length, max, nowMs, "Object storage upload");
    if (!charged.ok) return charged;
    before();
    const put = this.bucket.put(this.key(sha256), bytes, { sha256 });
    this.uploads.add(put);
    try {
      await put;
    } catch {
      return err(capacityExceeded("Object storage did not take the blob"));
    } finally {
      this.uploads.delete(put);
    }
    this.sql.exec("UPDATE blobs SET status = 'ready' WHERE sha256 = ?", sha256);
    this.remember(sha256, { size: bytes.length, tier: "r2" });
    return ok(undefined);
  }

  /**
   * The blob check of §7.9, with the result that core would give for the same blobs. Inline blobs were hashed when they
   * were stored. For objects in R2, one `head` each shows the size and the SHA-256 that R2 verified.
   */
  async check(named: readonly { readonly sha256: string; readonly size: number }[]): Promise<BedstoneError | undefined> {
    const found = new Map<string, KnownBlob | undefined>();
    for (const { sha256 } of named) if (!found.has(sha256)) found.set(sha256, this.lookup(sha256));
    const external = [...found].filter(([, known]) => known?.tier === "r2");
    const states = new Map<string, "missing" | "altered">();
    await mapConcurrently(external, async ([sha256, known]) => {
      const object = await this.bucket.head(this.key(sha256)).catch(() => null);
      if (!object) states.set(sha256, "missing");
      else if (!isIntact(object, sha256, known!.size)) states.set(sha256, "altered");
    });
    for (const { sha256, size } of named) {
      const known = found.get(sha256);
      if (!known || states.get(sha256) === "missing") return blobUnavailable(sha256);
      if (known.size !== size || states.has(sha256)) {
        return { code: "DigestMismatch", message: `Blob ${sha256} does not match the artifact that names it`, digest: sha256 };
      }
    }
    return undefined;
  }

  /** Whether `check` would ask object storage about any of these blobs. */
  hasExternal(names: Iterable<string>): boolean {
    return [...names].some((sha256) => this.lookup(sha256)?.tier === "r2");
  }

  /** The bytes of a blob, checked against its digest. */
  async read(sha256: string): Promise<Result<Uint8Array>> {
    const known = this.lookup(sha256);
    if (!known) return err(blobUnavailable(sha256));
    let bytes: Uint8Array | undefined;
    if (known.tier === "inline") {
      const [row] = this.sql.exec<{ bytes: ArrayBuffer }>("SELECT bytes FROM inline_blobs WHERE sha256 = ?", sha256).toArray();
      bytes = row && new Uint8Array(row.bytes);
    } else {
      const object = await this.bucket.get(this.key(sha256)).catch(() => null);
      bytes = object ? new Uint8Array(await object.arrayBuffer()) : undefined;
    }
    if (!bytes) return err(blobUnavailable(sha256));
    return (await sha256Hex(bytes)) === sha256 ? ok(bytes) : err(corrupt(sha256));
  }

  /** The text of a blob held in SQLite, for the search index. */
  inlineBytes(sha256: string): Uint8Array | undefined {
    const [row] = this.sql.exec<{ bytes: ArrayBuffer }>("SELECT bytes FROM inline_blobs WHERE sha256 = ?", sha256).toArray();
    return row && new Uint8Array(row.bytes);
  }

  /**
   * A source for core functions. Blobs they will ask for next can be named in the order they will be asked for. Some are
   * then read ahead at once, within a bound on their number and on their bytes. `hold` is told the size of each blob
   * before it is returned, and may refuse by throwing.
   */
  source(
    upcoming: readonly string[] = [],
    hold: (bytes: number) => void = () => {},
  ): BlobSource & { failure: BedstoneError | undefined } {
    const store = this;
    const ahead = new Map<string, { readonly size: number; readonly read: Promise<Result<Uint8Array>> }>();
    let next = 0;
    let aheadBytes = 0;
    const hasRoom = (): boolean =>
      ahead.size < R2_CONCURRENCY && aheadBytes + (store.lookup(upcoming[next]!)?.size ?? 0) <= READ_AHEAD_BYTES;
    return {
      failure: undefined,
      async get(sha256) {
        while (next < upcoming.length && (hasRoom() || compareCodeUnits(upcoming[next]!, sha256) <= 0)) {
          const name = upcoming[next++]!;
          if (compareCodeUnits(name, sha256) < 0) continue;
          const size = store.lookup(name)?.size ?? 0;
          aheadBytes += size;
          const read = store.read(name);
          // A reader that stops early leaves this promise behind.
          read.catch(() => {});
          ahead.set(name, { size, read });
        }
        hold(store.lookup(sha256)?.size ?? 0);
        const held = ahead.get(sha256);
        const read = await (held?.read ?? store.read(sha256));
        aheadBytes -= held?.size ?? 0;
        ahead.delete(sha256);
        if (read.ok) return read.value;
        this.failure ??= read.error;
        return undefined;
      },
    };
  }

  /**
   * Deletes blobs that no artifact names, no submission pins, and whose grace period has passed. A blob stays on the
   * books until its object is gone, so a failed delete is tried again on the next pass.
   */
  async collectOrphans(nowMs: number): Promise<{ readonly deleted: number; readonly failed: boolean }> {
    const due = this.sql
      .exec<{ sha256: string; tier: string }>(
        "SELECT sha256, tier FROM blobs WHERE orphan = 1 AND uploaded_at <= ? ORDER BY uploaded_at LIMIT ?",
        nowMs - this.limits.orphanBlobGraceMs,
        R2_DELETE_BATCH,
      )
      .toArray()
      .filter(({ sha256 }) => !this.pins.has(sha256) && !this.deletes.has(sha256));
    if (due.length === 0) return { deleted: 0, failed: false };
    const external = due.filter(({ tier }) => tier === "r2").map(({ sha256 }) => sha256);
    for (const { sha256 } of due) this.verifiedBlobSizes.delete(sha256);
    this.forget(due.filter(({ tier }) => tier === "inline").map(({ sha256 }) => sha256));
    if (external.length === 0) return { deleted: due.length, failed: false };

    this.sql.exec(
      "UPDATE blobs SET status = 'deleting' WHERE sha256 IN (SELECT value FROM json_each(?))",
      JSON.stringify(external),
    );
    let failed = false;
    const deletion = this.bucket
      .delete(external.map((sha256) => this.key(sha256)))
      .then(
        () => this.forget(external),
        () => {
          failed = true;
        },
      )
      .finally(() => {
        for (const sha256 of external) this.deletes.delete(sha256);
      });
    for (const sha256 of external) this.deletes.set(sha256, deletion);
    await deletion;
    return { deleted: failed ? due.length - external.length : due.length, failed };
  }

  private forget(names: readonly string[]): void {
    const list = JSON.stringify(names);
    this.sql.exec("DELETE FROM inline_blobs WHERE sha256 IN (SELECT value FROM json_each(?))", list);
    this.sql.exec("DELETE FROM blobs WHERE sha256 IN (SELECT value FROM json_each(?))", list);
    this.orphanTotal = undefined;
  }

  /** When the next orphan may be deleted. */
  nextOrphanAt(): number | undefined {
    const row = this.sql.exec<{ at: number | null }>("SELECT MIN(uploaded_at) AS at FROM blobs WHERE orphan = 1").one();
    return row.at === null ? undefined : row.at + this.limits.orphanBlobGraceMs;
  }

  /** Deletes every object under the prefix of this repository and its copy in the edge cache, uploads in progress included. */
  async purge(): Promise<void> {
    this.closed = true;
    await Promise.allSettled([...this.uploads, ...this.deletes.values()]);
    for (;;) {
      const limit = this.isEdgeCached ? CACHED_DELETE_BATCH : R2_DELETE_BATCH;
      const { objects } = await this.bucket.list({ prefix: this.keyPrefix, limit });
      if (objects.length === 0) return;
      const keys = objects.map(({ key }) => key);
      // The copy goes first: an object that is still there is found again when this is repeated.
      if (this.isEdgeCached) await mapConcurrently(keys, (key) => caches.default.delete(edgeCacheUrl(key)));
      await this.bucket.delete(keys);
    }
  }
}
