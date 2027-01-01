import { ok, type Result } from "@bedstone/core";
import { rateLimited, type Refusal } from "./errors.js";

interface Sample {
  at: number;
  amount: number;
}

const MAX_SAMPLES = 512;
const BUCKETS = 64;

/** Counts amounts over a sliding window, exactly while there are few and in 64 buckets when there are many. */
export class SlidingWindow {
  private samples: Sample[] = [];
  private total = 0;

  constructor(private readonly windowMs: number) {}

  private prune(nowMs: number): void {
    const kept = this.samples.findIndex(({ at }) => at > nowMs - this.windowMs);
    const expired = this.samples.splice(0, kept === -1 ? this.samples.length : kept);
    for (const { amount } of expired) this.total -= amount;
  }

  isEmpty(nowMs: number): boolean {
    this.prune(nowMs);
    return this.samples.length === 0;
  }

  /** How long until `amount` fits under `limit`, or 0 when it does now. */
  waitFor(nowMs: number, amount: number, limit: number): number {
    this.prune(nowMs);
    let excess = this.total + amount - limit;
    if (excess <= 0) return 0;
    for (const sample of this.samples) {
      excess -= sample.amount;
      if (excess <= 0) return Math.max(1, sample.at + this.windowMs - nowMs);
    }
    return this.windowMs;
  }

  record(nowMs: number, amount: number): void {
    const last = this.samples.at(-1);
    if (last && last.at >= nowMs) last.amount += amount;
    else this.samples.push({ at: nowMs, amount });
    this.total += amount;
    if (this.samples.length > MAX_SAMPLES) this.coalesce();
  }

  private coalesce(): void {
    const width = Math.max(1, Math.ceil(this.windowMs / BUCKETS));
    const merged: Sample[] = [];
    for (const { at, amount } of this.samples) {
      const bucket = Math.ceil(at / width) * width;
      const last = merged.at(-1);
      if (last?.at === bucket) last.amount += amount;
      else merged.push({ at: bucket, amount });
    }
    this.samples = merged;
  }

  /** Takes back an amount that was recorded before, newest first. */
  refund(amount: number): void {
    for (let left = amount; left > 0; ) {
      const last = this.samples.at(-1);
      if (!last) return;
      const taken = Math.min(last.amount, left);
      last.amount -= taken;
      this.total -= taken;
      left -= taken;
      if (last.amount === 0) this.samples.pop();
    }
  }
}

const MAX_KEYS = 4_096;

/** One window per key, for a bounded number of keys. */
export class KeyedWindows {
  private readonly windows = new Map<string, SlidingWindow>();

  constructor(private readonly windowMs: number) {}

  waitFor(key: string, nowMs: number, amount: number, limit: number): number {
    return (this.windows.get(key) ?? new SlidingWindow(this.windowMs)).waitFor(nowMs, amount, limit);
  }

  record(key: string, nowMs: number, amount: number): void {
    const window = this.windows.get(key) ?? new SlidingWindow(this.windowMs);
    this.windows.delete(key);
    if (this.windows.size >= MAX_KEYS) this.makeRoom(nowMs);
    this.windows.set(key, window);
    window.record(nowMs, amount);
  }

  /** Checks and records in one step, so concurrent callers cannot all pass the same check. */
  reserve(key: string, nowMs: number, limit: number): number {
    const wait = this.waitFor(key, nowMs, 1, limit);
    if (wait === 0) this.record(key, nowMs, 1);
    return wait;
  }

  refund(key: string): void {
    this.windows.get(key)?.refund(1);
  }

  private makeRoom(nowMs: number): void {
    for (const [key, window] of this.windows) if (window.isEmpty(nowMs)) this.windows.delete(key);
    const [oldest] = this.windows.keys();
    if (this.windows.size >= MAX_KEYS && oldest !== undefined) this.windows.delete(oldest);
  }
}

export type Release = () => void;

/** A fixed number of places. Nobody waits for one: a caller without a place is told to retry. */
export class Slots {
  private taken = 0;

  constructor(private readonly size: number) {}

  /** `extra` places are added for callers that must not be kept out by the others. */
  take(extra = 0): Result<Release> {
    if (this.taken >= this.size + extra) return rateLimited("Too many operations are in progress", 250);
    this.taken++;
    let held = true;
    return ok(() => {
      if (held) this.taken--;
      held = false;
    });
  }
}

/** Bytes of requests and responses held in memory. */
export class ByteBudget {
  private held = 0;

  constructor(private readonly size: number) {}

  add(bytes: number, extra = 0): Refusal | undefined {
    if (this.held + bytes > this.size + extra) return rateLimited("Too many bytes are in flight", 500);
    this.held += bytes;
    return undefined;
  }

  release(bytes: number): void {
    this.held -= bytes;
  }
}
