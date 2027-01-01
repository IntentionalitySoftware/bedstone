import {
  computeStateFingerprint,
  decodeArtifact,
  sha256Hex,
  verifyCandidate,
  type BedstoneError,
  type RecordArtifact,
  type StateFingerprint,
} from "@bedstone/core";
import { prepareTransition } from "./apply.js";
import { blobUnavailable, type BlobStore } from "./blobs.js";
import { must, refuse } from "./http.js";
import { createProjections, divergentProjections, dropProjections, SHADOW, swapProjections } from "./schema.js";
import { indexPendingFiles, indexRecord, resetSearch } from "./search.js";
import { Store } from "./store.js";

const ROWS_PER_READ = 50;
/** Passes over new artifacts before the last one, which holds the write lock. */
const MAX_FREE_PASSES = 8;
const RECORDS_PER_TRANSACTION = 200;

export interface RebuildResult {
  readonly fingerprint: StateFingerprint;
  readonly lastSeq: number;
  readonly artifactCount: number;
  /** The projections whose rows differed from the log and were replaced. */
  readonly repaired: readonly string[];
}

export interface RebuildContext {
  readonly storage: DurableObjectStorage;
  readonly store: Store;
  readonly blobs: BlobStore;
  readonly lastSeq: () => number;
  /** The fingerprint the host recorded with the last artifact it accepted. */
  readonly recordedFingerprint: () => string;
  /** Runs work while nothing is accepted. */
  readonly exclusively: <T>(work: () => Promise<T>) => Promise<T>;
}

/** Verifies log rows after `from` offline and applies them to the shadow projections. Returns the last seq it read. */
async function replay({ storage, store }: RebuildContext, shadow: Store, from: number): Promise<number> {
  let last = from;
  for (;;) {
    const rows = store.rows<{ seq: number; digest: string; ingested_at: number }>(
      "SELECT seq, digest, ingested_at FROM log WHERE seq > ? ORDER BY seq LIMIT ?",
      last,
      ROWS_PER_READ,
    );
    if (rows.length === 0) return last;
    for (const { seq, digest, ingested_at } of rows) {
      const text = store.manifestText(seq);
      const result = await verifyCandidate(last === 0 ? undefined : shadow, text, last === 0 ? { expectedId: store.repoId } : {});
      // An altered manifest fails some check or other. That it is not the one that was accepted says more.
      if (!result.ok || result.value.digest !== digest) must(await decodeArtifact(text, digest));
      const verified = must(result);
      store.cache.artifacts.set(digest, verified.artifact, text.length);
      const transition = await prepareTransition(shadow, verified, seq, ingested_at);
      storage.transactionSync(transition.write);
      last = seq;
    }
  }
}

/** Checks every blob that an artifact names. Inline blobs are hashed, and R2 vouches for the SHA-256 of the others. */
async function checkBlobs(shadow: Store, blobs: BlobStore): Promise<BedstoneError | undefined> {
  const names = shadow
    .rows<{ sha256: string }>("SELECT sha256 FROM $retained_blobs UNION SELECT sha256 FROM $open_blobs ORDER BY sha256")
    .map(({ sha256 }) => sha256);
  blobs.invalidate();
  const external: { sha256: string; size: number }[] = [];
  for (const sha256 of names) {
    const known = blobs.lookup(sha256);
    if (!known) return blobUnavailable(sha256);
    if (known.tier === "r2") {
      external.push({ sha256, size: known.size });
      continue;
    }
    const bytes = blobs.inlineBytes(sha256);
    if (!bytes) return blobUnavailable(sha256);
    if ((await sha256Hex(bytes)) !== sha256) {
      return { code: "DigestMismatch", message: `The stored bytes of blob ${sha256} do not match it`, digest: sha256 };
    }
  }
  return blobs.check(external);
}

/**
 * Verifies the whole log offline, rebuilds every projection from it, and replaces the ones in use. New artifacts are
 * accepted while it runs. Nothing is replaced when the log does not verify or a blob is missing.
 */
export async function rebuild(context: RebuildContext): Promise<RebuildResult> {
  const { storage, store, blobs, lastSeq, recordedFingerprint, exclusively } = context;
  const { sql } = storage;
  storage.transactionSync(() => {
    dropProjections(sql, SHADOW);
    createProjections(sql, SHADOW);
  });
  const shadow = new Store(sql, store.repoId, store.cache, SHADOW);
  try {
    let replayed = 0;
    for (let pass = 0; pass < MAX_FREE_PASSES && (pass === 0 || replayed < lastSeq()); pass++) {
      replayed = await replay(context, shadow, replayed);
    }
    const unavailable = await checkBlobs(shadow, blobs);
    if (unavailable) refuse(unavailable);

    return await exclusively(async () => {
      await replay(context, shadow, replayed);
      if (shadow.lastSeq === 0) refuse({ code: "CorruptProjection", message: "The log is empty" });
      const fingerprint = computeStateFingerprint(shadow);
      if (fingerprint.stateFingerprint !== recordedFingerprint()) {
        refuse({
          code: "CorruptProjection",
          message: "The log does not lead to the fingerprint that the host recorded: durable artifacts are missing or altered",
        });
      }
      const repaired = divergentProjections(sql);
      storage.transactionSync(() => {
        swapProjections(sql);
        store.run(
          `UPDATE blobs SET orphan =
           (sha256 NOT IN (SELECT sha256 FROM $retained_blobs) AND sha256 NOT IN (SELECT sha256 FROM $open_blobs))`,
        );
        resetSearch(store);
      });
      blobs.invalidate();
      await rebuildSearch(context);
      return { fingerprint, lastSeq: lastSeq(), artifactCount: store.entries.size, repaired };
    });
  } finally {
    storage.transactionSync(() => dropProjections(sql, SHADOW));
  }
}

async function rebuildSearch({ storage, store, blobs }: RebuildContext): Promise<void> {
  for (let last = 0; ; ) {
    const records = store.rows<{ seq: number; digest: string }>(
      "SELECT seq, digest FROM $entries WHERE kind = 'record' AND seq > ? ORDER BY seq LIMIT ?",
      last,
      RECORDS_PER_TRANSACTION,
    );
    if (records.length === 0) break;
    storage.transactionSync(() => {
      for (const { seq, digest } of records) indexRecord(storage.sql, digest, store.artifact(digest, seq) as RecordArtifact);
    });
    last = records.at(-1)!.seq;
  }
  while (storage.transactionSync(() => indexPendingFiles(storage.sql, blobs)));
}
