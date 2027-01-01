import { compareCodeUnits, namedBlobs, ok, sha256Hex, utf8Decode, type Artifact, type BedstoneError, type Result } from "@bedstone/core";
import type { BedstoneBlobStore } from "./blob-store.js";
import { blobUnavailable, refuse, type Refusal } from "./errors.js";
import type { Budgets } from "./limits.js";
import type { Release } from "./rates.js";
import type { BedstoneDatabase } from "./sql.js";

/** A blob store call failed, for example in an outage. It is never evidence that a blob or an artifact is invalid. */
export class BlobStoreError extends Error {
  constructor(
    readonly operation: "get" | "head" | "put" | "delete",
    readonly sha256: string,
    cause: unknown,
  ) {
    super(`The blob store failed to ${operation} ${sha256}`, { cause });
    this.name = "BlobStoreError";
  }

  get isWrite(): boolean {
    return this.operation === "put";
  }
}

interface BlobRow {
  readonly id: number;
  readonly sha256: string;
  readonly size: number;
  readonly external: number;
  readonly stored: number;
  readonly version: string | null;
  readonly named: number;
}

const MAX_PARALLEL_CALLS = 16;

/** Runs `run` over `items`, a bounded number at a time. After a failure nothing new starts, and it rejects once all have settled. */
export async function forEachParallel<T>(items: readonly T[], run: (item: T) => Promise<void>): Promise<void> {
  const failures: unknown[] = [];
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < items.length && failures.length === 0) await run(items[next++]!).catch((error) => void failures.push(error));
  };
  await Promise.all(Array.from({ length: Math.min(MAX_PARALLEL_CALLS, items.length) }, worker));
  if (failures.length > 0) throw failures[0];
}

/** The text of a blob that can be searched, or undefined for binary content. */
export function searchableText(bytes: Uint8Array): string | undefined {
  const text = bytes.includes(0) ? undefined : utf8Decode(bytes);
  return text?.ok ? text.value : undefined;
}

/**
 * The blobs of one repository, in SQLite up to `inlineBlobMaxBytes` and in the blob store above it. Every byte is hashed
 * on the way in, so a row with `stored = 1` means that the blob was there. Blob store calls never run in a transaction.
 */
export class RepositoryBlobs {
  /** Blobs that a request in progress relies on. Collection leaves them alone. */
  private readonly pins = new Map<string, number>();
  /** External blobs that collection is deciding on. A writer pins a blob first and then waits for its entry to clear. */
  private readonly deleting = new Map<string, Promise<void>>();

  constructor(
    private readonly sql: BedstoneDatabase,
    private readonly store: BedstoneBlobStore | undefined,
    /** Two actors can share one store, and neither may collect the other's blobs. */
    private readonly namespace: string,
    private readonly budgets: Budgets,
  ) {}

  private async call<T>(
    operation: BlobStoreError["operation"],
    sha256: string,
    run: (store: BedstoneBlobStore, key: string) => Promise<T>,
  ): Promise<T> {
    if (!this.store) throw new BlobStoreError(operation, sha256, new Error("No blob store is configured"));
    try {
      return await run(this.store, `blobs/${this.namespace}/${sha256}`);
    } catch (cause) {
      throw new BlobStoreError(operation, sha256, cause);
    }
  }

  /** Keeps blobs from being collected, and waits for deletions of them that are already under way. */
  async pin(digests: Iterable<string>): Promise<Release> {
    const pinned = [...new Set(digests)];
    for (const sha256 of pinned) this.pins.set(sha256, (this.pins.get(sha256) ?? 0) + 1);
    for (const sha256 of pinned) await this.deleting.get(sha256);
    return () => {
      for (const sha256 of pinned.splice(0)) {
        const left = this.pins.get(sha256)! - 1;
        if (left === 0) this.pins.delete(sha256);
        else this.pins.set(sha256, left);
      }
    };
  }

  private async rows(digests: readonly string[]): Promise<Map<string, BlobRow>> {
    const rows = await this.sql.exec<BlobRow>(
      "SELECT id, sha256, size, external, stored, version, named FROM blobs WHERE sha256 IN (SELECT value FROM json_each(?))",
      JSON.stringify(digests),
    );
    return new Map(rows.map((row) => [row.sha256, row]));
  }

  async sizeOf(sha256: string): Promise<number | undefined> {
    const row = (await this.rows([sha256])).get(sha256);
    return row?.stored ? row.size : undefined;
  }

  /** The bytes of a blob, or undefined when the host does not have bytes with this digest. */
  async get(sha256: string): Promise<Uint8Array | undefined> {
    const row = (await this.rows([sha256])).get(sha256);
    if (!row?.stored) return undefined;
    const bytes = row.external
      ? (await this.call("get", sha256, (store, key) => store.get(key)))?.bytes
      : await this.readInline(row.id);
    return bytes && (await sha256Hex(bytes)) === sha256 ? bytes : undefined;
  }

  /** RivetKit returns BLOB columns as `number[]`, which is many times slower than hex for large blobs. */
  private async readInline(id: number): Promise<Uint8Array | undefined> {
    const [row] = await this.sql.exec<{ hex: string }>("SELECT hex(bytes) AS hex FROM inline_blobs WHERE id = ?", id);
    return row && new Uint8Array(Buffer.from(row.hex, "hex"));
  }

  /**
   * The blob check of §7.9, which comes last in core's order, so it can run after `verifyCandidate`. It relies on the
   * hash that was taken when a blob was written, and reads an external blob again only if its object has changed since.
   */
  async check(digest: string, artifact: Artifact): Promise<BedstoneError | undefined> {
    const named = namedBlobs(artifact);
    const rows = await this.rows([...new Set(named.map(({ sha256 }) => sha256))]);
    const gone = new Set<string>();
    await forEachParallel([...rows.values()].filter(({ external, stored }) => external && stored), async (row) => {
      const head = await this.call("head", row.sha256, (store, key) => store.head(key));
      const unchanged = head?.version !== undefined && head.version === row.version && head.size === row.size;
      if (!unchanged && (!head || !(await this.get(row.sha256)))) gone.add(row.sha256);
    });
    for (const { sha256, size } of named) {
      const row = rows.get(sha256);
      if (!row?.stored || gone.has(sha256)) return blobUnavailable(sha256).error;
      if (row.size !== size) {
        return refuse("DigestMismatch", `Blob ${sha256} does not match the artifact that names it`, { digest }).error;
      }
    }
    return undefined;
  }

  /** Whether writing this blob goes to the blob store. */
  isExternal(size: number): boolean {
    return this.store !== undefined && size > this.budgets.inlineBlobMaxBytes;
  }

  /** Stores a blob. `admit` runs in the transaction that records it and may still refuse. */
  async put(
    sha256: string,
    bytes: Uint8Array,
    nowMs: number,
    admit: () => Promise<Refusal | undefined>,
  ): Promise<Result<{ readonly sha256: string; readonly size: number }>> {
    const unpin = await this.pin([sha256]);
    try {
      const row = (await this.rows([sha256])).get(sha256);
      const external = row ? row.external === 1 && this.store !== undefined : this.isExternal(bytes.length);
      const present = row?.stored === 1 && (await this.isIntact(row));
      const recorded = await this.sql.transaction("bedstone.blob", async (): Promise<Refusal | undefined> => {
        const refused = await admit();
        if (refused) return refused;
        if (!present && !row?.named) {
          const full = await this.checkOrphanBudget(bytes.length, row);
          if (full) return full;
        }
        // The row comes first, so that bytes in the blob store are never without one.
        await this.sql.exec(
          `INSERT INTO blobs (sha256, size, external, stored, uploaded_at) VALUES (?, ?, ?, 0, ?)
           ON CONFLICT (sha256) DO UPDATE SET external = excluded.external, uploaded_at = excluded.uploaded_at`,
          sha256,
          bytes.length,
          external,
          nowMs,
        );
        if (!present && !external) await this.writeInline(sha256, bytes);
        return undefined;
      });
      if (recorded) return recorded;
      if (!present && external) {
        const written = await this.call("put", sha256, (store, key) => store.put(key, bytes, { sha256 }));
        await this.sql.exec("UPDATE blobs SET stored = 1, version = ? WHERE sha256 = ?", written?.version, sha256);
      }
      return ok({ sha256, size: bytes.length });
    } finally {
      unpin();
    }
  }

  private async isIntact(row: BlobRow): Promise<boolean> {
    if (!row.external) return (await this.get(row.sha256)) !== undefined;
    const head = await this.call("head", row.sha256, (store, key) => store.head(key));
    return head !== null && head.size === row.size && (head.version ?? null) === row.version;
  }

  private async writeInline(sha256: string, bytes: Uint8Array): Promise<void> {
    const { id } = (await this.rows([sha256])).get(sha256)!;
    const text = searchableText(bytes);
    await this.sql.exec("INSERT OR REPLACE INTO inline_blobs (id, bytes) VALUES (?, ?)", id, bytes);
    await this.sql.exec("INSERT OR REPLACE INTO blob_search (rowid, text) VALUES (?, ?)", id, text ?? "");
    await this.sql.exec("UPDATE blobs SET stored = 1, indexed = ? WHERE id = ?", text !== undefined, id);
  }

  private async checkOrphanBudget(size: number, row: BlobRow | undefined): Promise<Refusal | undefined> {
    const [orphans] = await this.sql.exec<{ bytes: number }>("SELECT COALESCE(SUM(size), 0) AS bytes FROM blobs WHERE named = 0");
    return orphans!.bytes + (row ? 0 : size) > this.budgets.maxOrphanBytes
      ? refuse("CapacityExceeded", "Too many uploaded blobs are not named by any artifact")
      : undefined;
  }

  /** Records that the artifact at `seq` names these blobs. */
  async name(seq: number, artifact: Artifact): Promise<void> {
    const digests = JSON.stringify([...new Set(namedBlobs(artifact).map(({ sha256 }) => sha256))].sort(compareCodeUnits));
    if (digests === "[]") return;
    await this.sql.exec("INSERT OR IGNORE INTO artifact_blobs (sha256, seq) SELECT value, ? FROM json_each(?)", seq, digests);
    await this.sql.exec("UPDATE blobs SET named = 1 WHERE named = 0 AND sha256 IN (SELECT value FROM json_each(?))", digests);
  }

  /** Forgets that these artifacts named any blob. */
  async unname(seqs: readonly number[]): Promise<void> {
    const list = JSON.stringify(seqs);
    const released = await this.sql.exec<{ sha256: string }>(
      "DELETE FROM artifact_blobs WHERE seq IN (SELECT value FROM json_each(?)) RETURNING sha256",
      list,
    );
    await this.sql.exec(
      `UPDATE blobs SET named = 0 WHERE sha256 IN (SELECT value FROM json_each(?))
       AND NOT EXISTS (SELECT 1 FROM artifact_blobs a WHERE a.sha256 = blobs.sha256)`,
      JSON.stringify([...new Set(released.map(({ sha256 }) => sha256))]),
    );
  }

  /** When the first blob that no artifact names may be deleted. */
  async nextOrphanAt(): Promise<number | undefined> {
    const [row] = await this.sql.exec<{ at: number | null }>("SELECT MIN(uploaded_at) AS at FROM blobs WHERE named = 0");
    return row?.at == null ? undefined : row.at + this.budgets.orphanBlobGraceMs;
  }

  /** Deletes blobs that no artifact has named since their grace period ended. Returns how many. */
  async collect(nowMs: number): Promise<number> {
    const { inline, external } = await this.sql.transaction("bedstone.gc-blobs", async () => {
      const rows = await this.sql.exec<BlobRow>(
        "SELECT id, sha256, external FROM blobs WHERE named = 0 AND uploaded_at <= ?",
        nowMs - this.budgets.orphanBlobGraceMs,
      );
      const free = rows.filter(({ sha256 }) => !this.pins.has(sha256));
      const ids = free.filter((row) => !row.external).map(({ id }) => id);
      await this.deleteRows(ids);
      return { inline: ids.length, external: free.filter((row) => row.external) };
    });
    let deleted = inline;
    await forEachParallel(external, async (row) => {
      if (await this.deleteExternal(row)) deleted++;
    });
    return deleted;
  }

  private async deleteRows(ids: readonly number[]): Promise<void> {
    if (ids.length === 0) return;
    const list = JSON.stringify(ids);
    for (const [table, column] of [["blob_search", "rowid"], ["inline_blobs", "id"], ["blobs", "id"]] as const) {
      await this.sql.exec(`DELETE FROM ${table} WHERE ${column} IN (SELECT value FROM json_each(?))`, list);
    }
  }

  /**
   * Deletes one external blob if it is still unused. The entry in `deleting` is taken in the same step as the pin check,
   * and a writer that pins the blob later waits for it to clear.
   */
  private async deleteExternal({ id, sha256 }: BlobRow): Promise<boolean> {
    if (this.pins.has(sha256) || this.deleting.has(sha256)) return false;
    let finish!: () => void;
    this.deleting.set(sha256, new Promise((resolve) => (finish = resolve)));
    try {
      const head = await this.call("head", sha256, (store, key) => store.head(key));
      const unused = await this.sql.exec("UPDATE blobs SET stored = 0 WHERE id = ? AND named = 0 RETURNING id", id);
      if (unused.length === 0) return false;
      // A writer may have pinned the blob since the check above. It waits for this entry to clear and then expects the
      // blob to be there, so nothing may run between this check and the delete.
      if (this.pins.has(sha256)) {
        if (head) await this.sql.exec("UPDATE blobs SET stored = 1, version = ? WHERE id = ?", head.version, id);
        return false;
      }
      await this.call("delete", sha256, (store, key) => store.delete(key));
      await this.deleteRows([id]);
      return true;
    } catch (error) {
      // The row is still there, so the next pass tries again.
      if (error instanceof BlobStoreError) return false;
      throw error;
    } finally {
      this.deleting.delete(sha256);
      finish();
    }
  }

  /** After an erasure: deletes what is left in the blob store. Rows that remain are tried again. */
  async deleteLeftovers(): Promise<void> {
    await this.sql.exec("DELETE FROM blobs WHERE external = 0");
    const rows = await this.sql.exec<BlobRow>("SELECT id, sha256 FROM blobs");
    await forEachParallel(rows, async (row) => void (await this.deleteExternal(row)));
  }

  /** Writes `named`, `indexed`, and the search index of files again. `artifact_blobs` is already complete. */
  async rebuild(): Promise<void> {
    await this.sql.exec("UPDATE blobs SET named = EXISTS (SELECT 1 FROM artifact_blobs a WHERE a.sha256 = blobs.sha256), indexed = 0");
    for (const { id } of await this.sql.exec<{ id: number }>("SELECT id FROM inline_blobs")) {
      const text = searchableText((await this.readInline(id))!);
      if (text === undefined) continue;
      await this.sql.exec("INSERT INTO blob_search (rowid, text) VALUES (?, ?)", id, text);
      await this.sql.exec("UPDATE blobs SET indexed = 1 WHERE id = ?", id);
    }
  }
}
