import type { BedstoneErrorCode } from "@bedstone/core";
import type { Limits } from "./limits.js";
import type { BedstoneDatabase } from "./sql.js";

export interface TelemetryWindow {
  readonly startMs: number;
  readonly reads: number;
  readonly writes: number;
  readonly bytesIn: number;
  /** Error codes, each with how often the host answered it. */
  readonly refusals: Readonly<Partial<Record<BedstoneErrorCode, number>>>;
  /** Some of what happened in this window was not counted. */
  readonly partial: boolean;
}

export interface Telemetry {
  readonly windowSeconds: number;
  readonly windows: readonly TelemetryWindow[];
}

type Counts = { -readonly [K in keyof Omit<TelemetryWindow, "startMs">]: TelemetryWindow[K] } & {
  refusals: Partial<Record<BedstoneErrorCode, number>>;
};

const FLUSH_DELAY_MS = 5_000;
const empty = (): Counts => ({ reads: 0, writes: 0, bytesIn: 0, refusals: {}, partial: false });

function add(into: Counts, more: Omit<TelemetryWindow, "startMs">): void {
  into.reads += more.reads;
  into.writes += more.writes;
  into.bytesIn += more.bytesIn;
  into.partial ||= more.partial;
  for (const [code, count] of Object.entries(more.refusals) as [BedstoneErrorCode, number][]) {
    into.refusals[code] = (into.refusals[code] ?? 0) + count;
  }
}

/** Counts in memory and writes now and then, so that refusing a request costs no transaction. */
export class TelemetryCounters {
  private readonly unsaved = new Map<number, Counts>();
  private timer: ReturnType<typeof setTimeout> | undefined;
  private stopped = false;

  constructor(
    private readonly sql: BedstoneDatabase,
    private readonly limits: Limits,
    private readonly now: () => number,
  ) {}

  private get windowMs(): number {
    return this.limits.timeouts.telemetryWindowSeconds * 1000;
  }

  count(change: Partial<Omit<TelemetryWindow, "startMs">>): void {
    if (this.stopped) return;
    const startMs = Math.floor(this.now() / this.windowMs) * this.windowMs;
    const counts = this.unsaved.get(startMs) ?? empty();
    add(counts, { ...empty(), ...change });
    this.unsaved.set(startMs, counts);
    this.timer ??= setTimeout(() => void this.flush().catch(() => {}), FLUSH_DELAY_MS);
    this.timer.unref?.();
  }

  refused(code: BedstoneErrorCode): void {
    this.count({ refusals: { [code]: 1 } });
  }

  async flush(): Promise<void> {
    clearTimeout(this.timer);
    this.timer = undefined;
    const batch = [...this.unsaved];
    this.unsaved.clear();
    if (batch.length === 0) return;
    try {
      await this.sql.transaction("bedstone.telemetry", async () => {
        for (const [startMs, counts] of batch) {
          const [row] = await this.sql.exec<{ counters: string }>("SELECT counters FROM telemetry WHERE start_ms = ?", startMs);
          const total = row ? (JSON.parse(row.counters) as Counts) : empty();
          add(total, counts);
          await this.sql.exec("INSERT OR REPLACE INTO telemetry (start_ms, counters) VALUES (?, ?)", startMs, JSON.stringify(total));
        }
        await this.sql.exec(
          "DELETE FROM telemetry WHERE start_ms < ?",
          Math.floor(this.now() / this.windowMs - this.limits.timeouts.maxTelemetryWindows + 1) * this.windowMs,
        );
      });
    } catch (error) {
      // Counters are not worth failing anything for. The window says that it is incomplete.
      for (const [startMs] of batch) this.unsaved.set(startMs, { ...(this.unsaved.get(startMs) ?? empty()), partial: true });
      throw error;
    }
  }

  async read(): Promise<Telemetry> {
    await this.flush();
    const rows = await this.sql.exec<{ start_ms: number; counters: string }>(
      "SELECT start_ms, counters FROM telemetry ORDER BY start_ms",
    );
    return {
      windowSeconds: this.limits.timeouts.telemetryWindowSeconds,
      windows: rows.map(({ start_ms: startMs, counters }) => ({ startMs, ...(JSON.parse(counters) as Counts) })),
    };
  }

  /** After an erasure nothing about the repository may be written again. */
  stop(): void {
    this.stopped = true;
    clearTimeout(this.timer);
    this.timer = undefined;
    this.unsaved.clear();
  }
}
