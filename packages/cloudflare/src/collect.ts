import type { BlobStore } from "./blobs.js";
import type { ResourceLimits } from "./resources.js";
import { removeRecord } from "./search.js";
import type { Store } from "./store.js";

/** Stages collected in one transaction. */
const BATCH = 100;

/** The digests of the stages that are not durable. */
export function openStages(store: Store): readonly string[] {
  return store.rows<{ digest: string }>("SELECT digest FROM $stages WHERE durable = 0").map(({ digest }) => digest);
}

function dueStages(store: Store, { defaultStageRetentionMs }: ResourceLimits, nowMs: number): readonly string[] {
  return store
    .rows<{ digest: string }>(
      `SELECT digest FROM $stages WHERE durable = 0 AND expires_at <= ?
       UNION SELECT digest FROM $stages WHERE durable = 0 AND expires_at IS NULL AND ingested_at <= ?`,
      nowMs,
      nowMs - defaultStageRetentionMs,
    )
    .map(({ digest }) => digest);
}

/** When the next stage may be collected. */
export function nextStageAt(store: Store, { defaultStageRetentionMs }: ResourceLimits): number | undefined {
  const { expires } = store.row<{ expires: number | null }>("SELECT MIN(expires_at) AS expires FROM $stages WHERE durable = 0")!;
  const { ingested } = store.row<{ ingested: number | null }>(
    "SELECT MIN(ingested_at) AS ingested FROM $stages WHERE durable = 0 AND expires_at IS NULL",
  )!;
  const times = [expires, ingested === null ? null : ingested + defaultStageRetentionMs].filter((at) => at !== null);
  return times.length === 0 ? undefined : Math.min(...times);
}

/**
 * Discards one batch of stages that are due and are not durable, each with every stage that integrates it, their
 * approvals, and the ephemeral records that target them (§13.3). Call it inside a transaction. Nothing it removes ever
 * entered the durable order, so no fingerprint changes.
 */
export function collectStages(
  store: Store,
  blobs: BlobStore,
  limits: ResourceLimits,
  nowMs: number,
  pinned: ReadonlySet<string>,
): readonly string[] {
  const collected = new Set<string>();
  for (const root of dueStages(store, limits, nowMs)) {
    if (collected.size >= BATCH) break;
    const members = [
      root,
      ...store.rows<{ stage: string }>("SELECT stage FROM $lineage WHERE ancestor = ?", root).map(({ stage }) => stage),
    ];
    if (members.some((member) => pinned.has(member))) continue;
    for (const member of members) if (!collected.has(member)) discardStage(store, member);
    for (const member of members) collected.add(member);
  }
  // The rows above are freed first, so that a full database has room for the tombstones.
  for (const digest of collected) {
    store.run("INSERT OR IGNORE INTO gc_stage_tombstones VALUES (?, ?, 'expired')", digest, nowMs);
  }
  if (collected.size > 0) blobs.invalidateOrphans();
  return [...collected];
}

function discardStage(store: Store, digest: string): void {
  const dependants = store.rows<{ digest: string }>(
    "SELECT DISTINCT digest FROM $decisions WHERE target = ? UNION SELECT record FROM $open_ephemerals WHERE stage = ?",
    digest,
    digest,
  );
  for (const dependant of dependants) discardEntry(store, dependant.digest);
  store.run("DELETE FROM $decisions WHERE target = ?", digest);
  store.run("DELETE FROM $open_ephemerals WHERE stage = ?", digest);
  store.run("DELETE FROM $lineage WHERE stage = ?", digest);
  store.run("DELETE FROM $stages WHERE digest = ?", digest);
  discardEntry(store, digest);
}

function discardEntry(store: Store, digest: string): void {
  const entry = store.row<{ seq: number; kind: string }>("SELECT seq, kind FROM $entries WHERE digest = ?", digest);
  if (!entry) return;
  const { seq, kind } = entry;
  if (kind === "record") {
    removeRecord(store.sql, digest);
    store.run("DELETE FROM $open_ephemerals WHERE record = ?", digest);
  }
  const names = store.rows<{ sha256: string }>("SELECT sha256 FROM $open_blobs WHERE seq = ?", seq);
  for (const table of ["$authors", "$links", "$external_targets", "$open_blobs", "$entries", "manifests", "log"]) {
    store.run(`DELETE FROM ${table} WHERE seq = ?`, seq);
  }
  store.run(
    `UPDATE blobs SET orphan = 1 WHERE sha256 IN (SELECT value FROM json_each(?))
     AND sha256 NOT IN (SELECT sha256 FROM $retained_blobs) AND sha256 NOT IN (SELECT sha256 FROM $open_blobs)`,
    JSON.stringify(names.map(({ sha256 }) => sha256)),
  );
}
