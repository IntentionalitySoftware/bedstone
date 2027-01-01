import type { ArtifactKind } from "@bedstone/core";
import { mapConcurrently } from "./blobs.js";
import type { ResourceLimits } from "./resources.js";

/** One accepted artifact, as other systems are told about it (§21.10). It carries no content. */
export interface OutboxEvent {
  readonly repoKey: string;
  readonly logId: string;
  readonly seq: number;
  readonly kind: ArtifactKind;
  readonly digest: string;
  readonly changedRefs: readonly string[];
  readonly stateFingerprint: string;
}

/** Delivers one event, at least once. A rejection, or silence for too long, makes the host try again later. */
export type OutboxSink = (event: OutboxEvent) => Promise<void>;

const BATCH = 100;
const DELIVERY_TIMEOUT_MS = 30_000;
const FIRST_RETRY_MS = 1_000;
const MAX_RETRY_MS = 300_000;

interface Row extends Record<string, SqlStorageValue> {
  readonly seq: number;
  readonly kind: string;
  readonly digest: string;
  readonly changed_refs: string;
  readonly state_fingerprint: string;
  readonly attempts: number;
}

async function withTimeout(work: Promise<void>): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<never>((_resolve, reject) => {
    timer = setTimeout(() => reject(new Error("The outbox sink did not answer")), DELIVERY_TIMEOUT_MS);
  });
  try {
    await Promise.race([work, expired]);
  } finally {
    clearTimeout(timer ?? null);
  }
}

export class Outbox {
  private pendingCount: number | undefined;
  private delivering = false;

  constructor(
    private readonly sql: SqlStorage,
    private readonly limits: ResourceLimits,
    private readonly sink: OutboxSink | undefined,
  ) {}

  /**
   * Writes the event of an artifact, in the transaction that accepts it. A host with nobody to notify keeps the row for
   * the retention period and never counts it as pending.
   */
  add(event: OutboxEvent, nowMs: number): void {
    this.sql.exec(
      `INSERT INTO outbox (seq, kind, digest, changed_refs, state_fingerprint, next_attempt_at, settled_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      event.seq,
      event.kind,
      event.digest,
      JSON.stringify(event.changedRefs),
      event.stateFingerprint,
      nowMs,
      this.sink ? null : nowMs,
    );
    this.pendingCount = undefined;
  }

  pending(): number {
    this.pendingCount ??= this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM outbox WHERE settled_at IS NULL").one().n;
    return this.pendingCount;
  }

  /** Forgets the count, after a transaction that added an event was rolled back. */
  invalidate(): void {
    this.pendingCount = undefined;
  }

  /** Sends what is due. One call runs at a time, and a failed event waits longer after each attempt. */
  async deliver(repoKey: string, logId: string): Promise<void> {
    if (!this.sink || this.delivering) return;
    this.delivering = true;
    try {
      for (;;) {
        const rows = this.sql
          .exec<Row>(
            `SELECT seq, kind, digest, changed_refs, state_fingerprint, attempts FROM outbox
             WHERE settled_at IS NULL AND next_attempt_at <= ? ORDER BY next_attempt_at, seq LIMIT ?`,
            Date.now(),
            BATCH,
          )
          .toArray();
        if (rows.length === 0) return;
        await mapConcurrently(rows, (row) => this.send(row, repoKey, logId));
      }
    } finally {
      this.delivering = false;
    }
  }

  private async send(row: Row, repoKey: string, logId: string): Promise<void> {
    try {
      await withTimeout(
        this.sink!({
          repoKey,
          logId,
          seq: row.seq,
          kind: row.kind as ArtifactKind,
          digest: row.digest,
          changedRefs: JSON.parse(row.changed_refs) as string[],
          stateFingerprint: row.state_fingerprint,
        }),
      );
      this.sql.exec("UPDATE outbox SET settled_at = ? WHERE seq = ?", Date.now(), row.seq);
      this.pendingCount = undefined;
    } catch {
      const waitMs = Math.min(MAX_RETRY_MS, FIRST_RETRY_MS * 2 ** Math.min(row.attempts, 20));
      this.sql.exec("UPDATE outbox SET attempts = attempts + 1, next_attempt_at = ? WHERE seq = ?", Date.now() + waitMs, row.seq);
    }
  }

  prune(nowMs: number): void {
    this.sql.exec("DELETE FROM outbox WHERE settled_at <= ?", nowMs - this.limits.deliveredOutboxRetentionMs);
  }

  /** When the next delivery or pruning is due. */
  nextAt(): number | undefined {
    const { due } = this.sql
      .exec<{ due: number | null }>("SELECT MIN(next_attempt_at) AS due FROM outbox WHERE settled_at IS NULL")
      .one();
    const { settled } = this.sql
      .exec<{ settled: number | null }>("SELECT MIN(settled_at) AS settled FROM outbox WHERE settled_at IS NOT NULL")
      .one();
    const times = [due, settled === null ? null : settled + this.limits.deliveredOutboxRetentionMs].filter((at) => at !== null);
    return times.length === 0 ? undefined : Math.min(...times);
  }
}
