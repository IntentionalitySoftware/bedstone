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

  constructor(private readonly db: RivetDatabase) {}

  get inTransaction(): boolean {
    return this.scope.getStore()?.open === true;
  }

  async exec<T>(query: string, ...bindings: unknown[]): Promise<T[]> {
    const scope = this.scope.getStore();
    const handle = scope?.open === true ? scope.tx : this.db;
    return (await handle.execute(query, ...bindings.map(toBinding))) as T[];
  }

  /**
   * Runs `run` with the database to itself: RivetKit serializes transactions, and statements outside them wait. It
   * commits unless `run` throws, so a typed refusal must be returned before the first write. Nested calls join.
   */
  async transaction<T>(name: string, run: () => Promise<T>): Promise<T> {
    if (this.inTransaction) return run();
    return this.db.transaction(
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
  }

  /** Bytes in use. Free pages are left out because SQLite reuses them before the file grows. */
  async sizeBytes(): Promise<number> {
    const rows = await this.exec<{ bytes: number }>(
      "SELECT (p.page_count - f.freelist_count) * s.page_size AS bytes FROM pragma_page_count() p, pragma_freelist_count() f, pragma_page_size() s",
    );
    return rows[0]?.bytes ?? 0;
  }
}
