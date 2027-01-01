import type { BedstoneErrorCode } from "@bedstone/core";

export const TELEMETRY_WINDOW_SECONDS = 900;
const MAX_WINDOWS = 96;
/** Counters are written with the next artifact, or after this long. What an eviction loses in between is not recorded. */
const FLUSH_MS = 5_000;

export interface TelemetryWindow {
  readonly startMs: number;
  readonly reads: number;
  readonly writes: number;
  readonly bytesIn: number;
  readonly refusals: Readonly<Partial<Record<BedstoneErrorCode, number>>>;
  readonly partial: boolean;
}

interface Counters {
  startMs: number;
  reads: number;
  writes: number;
  bytesIn: number;
  refusals: Partial<Record<BedstoneErrorCode, number>>;
}

/** Aggregate counters in fixed windows (§21.1). They are host state, and name no caller and no content. */
export class Telemetry {
  private pending: Counters | undefined;
  private flushedAtMs = 0;

  constructor(private readonly sql: SqlStorage) {}

  private current(nowMs: number): Counters {
    const startMs = nowMs - (nowMs % (TELEMETRY_WINDOW_SECONDS * 1_000));
    if (this.pending && this.pending.startMs !== startMs) this.flush(nowMs);
    this.pending ??= { startMs, reads: 0, writes: 0, bytesIn: 0, refusals: {} };
    return this.pending;
  }

  count(kind: "reads" | "writes", bytesIn: number, nowMs: number): void {
    const counters = this.current(nowMs);
    counters[kind]++;
    counters.bytesIn += bytesIn;
  }

  refused(code: BedstoneErrorCode, nowMs: number): void {
    const { refusals } = this.current(nowMs);
    refusals[code] = (refusals[code] ?? 0) + 1;
  }

  flushIfDue(nowMs: number): void {
    if (this.pending && nowMs - this.flushedAtMs >= FLUSH_MS) this.flush(nowMs);
  }

  flush(nowMs: number): void {
    const counters = this.pending;
    if (!counters) return;
    const [held] = this.sql
      .exec<{ refusals: string }>("SELECT refusals FROM telemetry WHERE start_ms = ?", counters.startMs)
      .toArray();
    const refusals: Partial<Record<BedstoneErrorCode, number>> = held ? JSON.parse(held.refusals) : {};
    for (const [code, count] of Object.entries(counters.refusals)) {
      refusals[code as BedstoneErrorCode] = (refusals[code as BedstoneErrorCode] ?? 0) + count;
    }
    this.sql.exec(
      `INSERT INTO telemetry VALUES (?, ?, ?, ?, ?, 0) ON CONFLICT (start_ms) DO UPDATE SET
       reads = reads + excluded.reads, writes = writes + excluded.writes,
       bytes_in = bytes_in + excluded.bytes_in, refusals = excluded.refusals`,
      counters.startMs,
      counters.reads,
      counters.writes,
      counters.bytesIn,
      JSON.stringify(refusals),
    );
    this.sql.exec("DELETE FROM telemetry WHERE start_ms <= ?", counters.startMs - MAX_WINDOWS * TELEMETRY_WINDOW_SECONDS * 1_000);
    this.pending = undefined;
    this.flushedAtMs = nowMs;
  }

  windows(nowMs: number): readonly TelemetryWindow[] {
    this.flush(nowMs);
    return this.sql
      .exec<{ start_ms: number; reads: number; writes: number; bytes_in: number; refusals: string; partial: number }>(
        "SELECT * FROM telemetry ORDER BY start_ms",
      )
      .toArray()
      .map(({ start_ms, reads, writes, bytes_in, refusals, partial }) => ({
        startMs: start_ms,
        reads,
        writes,
        bytesIn: bytes_in,
        refusals: JSON.parse(refusals) as TelemetryWindow["refusals"],
        partial: partial === 1,
      }));
  }
}
