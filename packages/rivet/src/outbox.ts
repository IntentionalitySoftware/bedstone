import type { ArtifactKind } from "@bedstone/core";
import type { Budgets } from "./limits.js";
import type { BedstoneDatabase } from "./sql.js";

/** What other systems learn about an accepted artifact (§21.10). It carries no content: read the artifact by `digest`. */
export interface BedstoneEvent {
  readonly repoKey: string;
  readonly logId: string;
  readonly seq: number;
  readonly kind: ArtifactKind;
  readonly digest: string;
  readonly changedRefs: readonly string[];
  readonly stateFingerprint: string;
}

/**
 * Passes events on, for example to a queue. Delivery is at least once and not always in `seq` order, so a consumer
 * ignores an event whose `(logId, seq)` it has processed. An event whose `emit` throws is sent again later.
 */
export interface OutboxEmitter {
  emit(event: BedstoneEvent): void | Promise<void>;
}

const BATCH = 100;
const EMIT_TIMEOUT_MS = 30_000;
const MAX_BACKOFF_MS = 300_000;
/** One event that always fails must not hold up the rest, and a sink that is down must not be called for each of them. */
const MAX_FAILURES_PER_RUN = 3;

async function inTime(send: (event: BedstoneEvent) => void | Promise<void>, event: BedstoneEvent): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    await Promise.race([
      send(event),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new Error("The event was not taken in time")), EMIT_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/** One of the two places an event goes to. Trouble with one never keeps events from the other. */
interface Channel {
  /** The bit in `outbox.broadcast` that says the event got there. */
  readonly bit: 1 | 2;
  readonly send: (event: BedstoneEvent) => void | Promise<void>;
  failures: number;
}

/** Events that were written with their artifacts and still have to reach the emitter and connected clients. */
export class Outbox {
  private failedRuns = 0;
  private retryAt: number | undefined;
  private running: Promise<void> | undefined;
  private again = false;

  constructor(
    private readonly sql: BedstoneDatabase,
    private readonly emitter: OutboxEmitter | undefined,
    private readonly broadcast: ((event: BedstoneEvent) => Promise<void>) | undefined,
    private readonly budgets: Budgets,
  ) {}

  /** Without anyone to notify nothing is queued, because a queue that nobody empties would end up refusing writes. */
  get enabled(): boolean {
    return this.emitter !== undefined || this.broadcast !== undefined;
  }

  async pending(): Promise<number> {
    const [row] = await this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM outbox WHERE delivered_at IS NULL");
    return row!.n;
  }

  async isFull(): Promise<boolean> {
    return this.enabled && (await this.pending()) >= this.budgets.maxPendingOutboxEvents;
  }

  /** Call it in the transaction that accepts the artifact. */
  async add(event: BedstoneEvent): Promise<void> {
    if (this.enabled) await this.sql.exec("INSERT INTO outbox (seq, event) VALUES (?, ?)", event.seq, JSON.stringify(event));
  }

  /** When undelivered events should be tried again. */
  nextAttemptAt(): number | undefined {
    return this.retryAt;
  }

  /** Delivers what is pending. One run at a time: a call during a run makes it look once more before it ends. */
  deliver(now: () => number): Promise<void> {
    this.again = true;
    this.running ??= (async () => {
      try {
        while (this.again) {
          this.again = false;
          await this.run(now);
        }
      } catch (error) {
        this.retryLater(now);
        throw error;
      } finally {
        this.running = undefined;
      }
    })();
    return this.running;
  }

  private async run(now: () => number): Promise<void> {
    if (!this.enabled) return;
    const channels: readonly Channel[] = [
      ...(this.broadcast ? [{ bit: 1, send: this.broadcast, failures: 0 } as const] : []),
      ...(this.emitter ? [{ bit: 2, send: (event: BedstoneEvent) => this.emitter!.emit(event), failures: 0 } as const] : []),
    ];
    const isOpen = ({ failures }: Channel): boolean => failures < MAX_FAILURES_PER_RUN;
    let after = 0;
    while (channels.some(isOpen)) {
      const rows = await this.sql.exec<{ seq: number; event: string; broadcast: number }>(
        "SELECT seq, event, broadcast FROM outbox WHERE delivered_at IS NULL AND seq > ? ORDER BY seq LIMIT ?",
        after,
        BATCH,
      );
      if (rows.length === 0) break;
      for (const row of rows) {
        after = row.seq;
        const event = JSON.parse(row.event) as BedstoneEvent;
        let sent = row.broadcast;
        for (const channel of channels) {
          if (sent & channel.bit || !isOpen(channel)) continue;
          try {
            await inTime(channel.send, event);
            sent |= channel.bit;
          } catch (error) {
            channel.failures++;
            console.error(`Bedstone event ${event.seq} was not delivered and will be sent again`, error);
          }
        }
        const isDelivered = channels.every(({ bit }) => sent & bit);
        if (isDelivered) await this.sql.exec("UPDATE outbox SET broadcast = ?, delivered_at = ? WHERE seq = ?", sent, now(), row.seq);
        else if (sent !== row.broadcast) await this.sql.exec("UPDATE outbox SET broadcast = ? WHERE seq = ?", sent, row.seq);
        if (!channels.some(isOpen)) break;
      }
    }
    if (channels.some(({ failures }) => failures > 0)) {
      this.retryLater(now);
    } else {
      this.failedRuns = 0;
      this.retryAt = undefined;
    }
  }

  private retryLater(now: () => number): void {
    this.failedRuns++;
    this.retryAt = now() + Math.min(MAX_BACKOFF_MS, 1_000 * 2 ** this.failedRuns);
  }

  /** When the oldest delivered event may be deleted. */
  async nextPruneAt(): Promise<number | undefined> {
    const [row] = await this.sql.exec<{ at: number | null }>("SELECT MIN(delivered_at) AS at FROM outbox");
    return row?.at == null ? undefined : row.at + this.budgets.deliveredOutboxRetentionMs;
  }

  async prune(nowMs: number): Promise<void> {
    await this.sql.exec("DELETE FROM outbox WHERE delivered_at <= ?", nowMs - this.budgets.deliveredOutboxRetentionMs);
  }
}
