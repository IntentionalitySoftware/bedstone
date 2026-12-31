import { AsyncLocalStorage } from "node:async_hooks";

/** Runs one SQL statement and returns its rows. */
export interface SqlExecutor {
  exec<T>(query: string, ...bindings: unknown[]): Promise<T[]>;
}

interface RivetSqlHandle {
  execute(query: string, ...args: unknown[]): Promise<unknown[]>;
}

/** The part of RivetKit's `c.db` this host uses. */
export interface RivetDatabase extends RivetSqlHandle {
  transaction<T>(
    run: (tx: RivetSqlHandle) => Promise<T>,
    options?: { readonly name?: string; readonly timeout?: number },
  ): Promise<T>;
}

interface TransactionScope {
  readonly tx: RivetSqlHandle;
  open: boolean;
}

const TRANSACTION_TIMEOUT_MS = 120_000;

/** Who may wait for a transaction. `priority` is for a verified key containment policy and goes ahead of everyone else. */
export type TransactionLane = "priority" | "ordinary";

/**
 * Waiters allowed per lane. RivetKit has one queue per database for transactions and single statements alike, and
 * refuses the 129th entry whoever it is, so the host never lets it get that far.
 */
const MAX_WAITING: Readonly<Record<TransactionLane, number>> = {
  priority: 32,
  ordinary: 64,
};

/** Single statements RivetKit may hold at once. The rest wait here, where there is no limit to run into. */
const MAX_STATEMENTS_IN_FLIGHT = 32;

/** Too many transactions are waiting. Nothing was written, so the same request can be retried. */
export class DatabaseBusyError extends Error {
  constructor(options?: ErrorOptions) {
    super("Too many database transactions are waiting", options);
    this.name = "DatabaseBusyError";
  }
}

function isRivetQueueFull(error: unknown): boolean {
  for (let current = error; current instanceof Error; current = current.cause) {
    if ((current as { code?: unknown }).code === "transaction_queue_full") return true;
  }
  return false;
}

/**
 * Hands RivetKit one transaction at a time. It runs them one by one anyway, but in arrival order and with a hard limit
 * on waiters; keeping the queue here lets a priority transaction run next, however many others are waiting.
 */
class TransactionGate {
  private busy = false;
  private readonly waiting: Readonly<Record<TransactionLane, Array<() => void>>> = {
    priority: [],
    ordinary: [],
  };

  async enter(lane: TransactionLane): Promise<void> {
    if (!this.busy) {
      this.busy = true;
      return;
    }
    const queue = this.waiting[lane];
    if (queue.length >= MAX_WAITING[lane]) throw new DatabaseBusyError();
    await new Promise<void>((resolve) => queue.push(resolve));
  }

  leave(): void {
    const next = this.waiting.priority.shift() ?? this.waiting.ordinary.shift();
    if (next === undefined) this.busy = false;
    else next();
  }
}

/** Lets a fixed number of single statements through to RivetKit, in arrival order. */
class StatementGate {
  private running = 0;
  private readonly waiting: Array<() => void> = [];

  async run<T>(statement: () => Promise<T>): Promise<T> {
    if (this.running < MAX_STATEMENTS_IN_FLIGHT) this.running++;
    else await new Promise<void>((resolve) => this.waiting.push(resolve));
    try {
      return await statement();
    } finally {
      // A waiting statement takes over this place, so the count stays the same.
      const next = this.waiting.shift();
      if (next === undefined) this.running--;
      else next();
    }
  }
}

/** RivetKit refuses booleans and `undefined` as bindings. */
function toBinding(value: unknown): unknown {
  if (value === undefined) return null;
  if (typeof value === "boolean") return value ? 1 : 0;
  return value;
}

/**
 * Routes every statement to the transaction its caller is running in. Using the outer database inside a RivetKit
 * transaction deadlocks until the timeout, so the choice is made here, never at a call site.
 */
export class BedstoneDatabase implements SqlExecutor {
  private readonly scope = new AsyncLocalStorage<TransactionScope>();
  private readonly gate = new TransactionGate();
  private readonly statements = new StatementGate();

  constructor(private readonly db: RivetDatabase) {}

  get inTransaction(): boolean {
    return this.scope.getStore()?.open === true;
  }

  async exec<T>(query: string, ...bindings: unknown[]): Promise<T[]> {
    const scope = this.scope.getStore();
    const values = bindings.map(toBinding);
    if (scope?.open === true) return (await scope.tx.execute(query, ...values)) as T[];
    try {
      return (await this.statements.run(() => this.db.execute(query, ...values))) as T[];
    } catch (error) {
      throw isRivetQueueFull(error) ? new DatabaseBusyError({ cause: error }) : error;
    }
  }

  /**
   * Runs `run` with the database to itself: RivetKit serializes transactions, and statements outside them wait. It
   * commits unless `run` throws, so a typed refusal must be returned before the first write. Nested calls join.
   * Throws `DatabaseBusyError` without running anything when its lane is full.
   */
  async transaction<T>(
    name: string,
    run: () => Promise<T>,
    lane: TransactionLane = "ordinary",
  ): Promise<T> {
    if (this.inTransaction) return run();
    await this.gate.enter(lane);
    try {
      return await this.db.transaction(
        async (tx) => {
          const scope: TransactionScope = { tx, open: true };
          try {
            return await this.scope.run(scope, run);
          } finally {
            scope.open = false;
          }
        },
        { name, timeout: TRANSACTION_TIMEOUT_MS },
      );
    } catch (error) {
      throw isRivetQueueFull(error) ? new DatabaseBusyError({ cause: error }) : error;
    } finally {
      this.gate.leave();
    }
  }

  /** Bytes in use. Free pages are left out because SQLite reuses them before the file grows. */
  async sizeBytes(): Promise<number> {
    const rows = await this.exec<{ bytes: number }>(
      "SELECT (p.page_count - f.freelist_count) * s.page_size AS bytes FROM pragma_page_count() p, pragma_freelist_count() f, pragma_page_size() s",
    );
    return rows[0]?.bytes ?? 0;
  }
}
