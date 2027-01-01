import { err, ok, type BedstoneError, type Result } from "@bedstone/core";
import { rateLimited } from "./resources.js";

const SLICES = 12;
const PRUNE_ABOVE_KEYS = 4_096;

/** Amounts charged to keys over a sliding window, kept in memory in a fixed number of slices. */
export class RateWindow {
  private readonly keys = new Map<string, { slice: number; readonly amounts: number[] }>();

  constructor(private readonly windowMs: number) {}

  private get sliceMs(): number {
    return Math.max(1, this.windowMs / SLICES);
  }

  private at(key: string, nowMs: number): number[] {
    const slice = Math.floor(nowMs / this.sliceMs);
    let held = this.keys.get(key);
    if (!held) {
      if (this.keys.size >= PRUNE_ABOVE_KEYS) this.prune(slice);
      held = { slice, amounts: new Array<number>(SLICES).fill(0) };
      this.keys.set(key, held);
    }
    for (let passed = Math.min(SLICES, slice - held.slice); passed > 0; passed--) {
      held.amounts.shift();
      held.amounts.push(0);
    }
    held.slice = Math.max(held.slice, slice);
    return held.amounts;
  }

  private prune(slice: number): void {
    for (const [key, held] of this.keys) if (slice - held.slice >= SLICES) this.keys.delete(key);
  }

  used(key: string, nowMs: number): number {
    return this.at(key, nowMs).reduce((total, amount) => total + amount, 0);
  }

  /** Charges an amount, or refuses it without charging anything. */
  charge(key: string, amount: number, max: number, nowMs: number, what: string): Result<void> {
    const amounts = this.at(key, nowMs);
    const used = amounts.reduce((total, held) => total + held, 0);
    if (used + amount > max) {
      const oldest = Math.max(0, amounts.findIndex((held) => held > 0));
      return err(rateLimited(`${what} is over its rate limit`, (oldest + 1) * this.sliceMs));
    }
    amounts[SLICES - 1]! += amount;
    return ok(undefined);
  }

  /** Takes back a charge that turned out not to count. */
  refund(key: string, amount: number, nowMs: number): void {
    const amounts = this.at(key, nowMs);
    for (let i = SLICES - 1, left = amount; i >= 0 && left > 0; i--) {
      const taken = Math.min(left, amounts[i]!);
      amounts[i]! -= taken;
      left -= taken;
    }
  }
}

interface Waiter {
  readonly owner: string;
  readonly start: () => void;
}

/** Operations in progress. A caller that finds no free slot waits its turn for a bounded time. */
export class OperationSlots {
  private active = 0;
  private readonly waiting: Waiter[] = [];

  constructor(
    private readonly slots: number,
    private readonly maxWaitingPerOwner: number,
    private readonly maxWaitMs: number,
  ) {}

  async acquire(owner: string): Promise<Result<() => void>> {
    if (this.active >= this.slots) {
      if (this.waiting.filter((waiter) => waiter.owner === owner).length >= this.maxWaitingPerOwner) return this.refuse();
      let timer: ReturnType<typeof setTimeout> | undefined;
      const started = await new Promise<boolean>((resolve) => {
        const waiter: Waiter = { owner, start: () => resolve(true) };
        this.waiting.push(waiter);
        timer = setTimeout(() => {
          const at = this.waiting.indexOf(waiter);
          if (at !== -1) this.waiting.splice(at, 1);
          resolve(at === -1);
        }, this.maxWaitMs);
      });
      clearTimeout(timer ?? null);
      if (!started) return this.refuse();
    } else {
      this.active++;
    }
    let released = false;
    return ok(() => {
      if (released) return;
      released = true;
      // The slot passes to the next waiter, so the count does not change.
      const next = this.waiting.shift();
      if (next) next.start();
      else this.active--;
    });
  }

  private refuse(): { readonly ok: false; readonly error: BedstoneError } {
    return err(rateLimited("The host is running as many operations as it allows", 1_000));
  }
}

/** Serializes appends to the log. Key containment goes ahead of everything else that waits. */
export class WriteLock {
  private held = false;
  private readonly urgent: (() => void)[] = [];
  private readonly ordinary: (() => void)[] = [];

  get isHeld(): boolean {
    return this.held;
  }

  async run<T>(work: () => Promise<T>, { urgent = false }: { readonly urgent?: boolean } = {}): Promise<T> {
    if (this.held) await new Promise<void>((resolve) => (urgent ? this.urgent : this.ordinary).push(resolve));
    this.held = true;
    try {
      return await work();
    } finally {
      const next = this.urgent.shift() ?? this.ordinary.shift();
      if (next) next();
      else this.held = false;
    }
  }
}
