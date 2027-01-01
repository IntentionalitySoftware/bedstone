import type { SqlExecutor } from "./sql.js";

const FTS_OPTIONS = `content = '', contentless_delete = 1, tokenize = 'unicode61 remove_diacritics 0'`;

/**
 * `artifacts` and the blobs are the repository. `artifact_blobs`, `fingerprints`, and the two search indexes follow from
 * them, and `verify-and-rebuild` writes those again. The rest is host state that never leaves this database (§21.7).
 *
 * Refs, lanes, delegations, revocations, and decisions have no table: core derives them from the log when the host starts
 * (§21.5), and keeps them in memory.
 */
const TABLES: readonly string[] = [
  // One row once the repository exists. After an erasure only repo_id and erased_at are left in it.
  `CREATE TABLE IF NOT EXISTS repository (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    repo_id TEXT NOT NULL,
    log_id TEXT,
    last_seq INTEGER,
    erased_at INTEGER
  )`,
  `CREATE TABLE IF NOT EXISTS artifacts (
    seq INTEGER PRIMARY KEY,
    digest TEXT NOT NULL UNIQUE,
    manifest TEXT NOT NULL,
    ingested_at INTEGER NOT NULL
  )`,
  // named: an artifact in the log names the blob. stored: its bytes are written. indexed: its text can be searched.
  `CREATE TABLE IF NOT EXISTS blobs (
    id INTEGER PRIMARY KEY,
    sha256 TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL,
    external INTEGER NOT NULL,
    stored INTEGER NOT NULL,
    version TEXT,
    uploaded_at INTEGER NOT NULL,
    named INTEGER NOT NULL DEFAULT 0,
    indexed INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE INDEX IF NOT EXISTS orphan_blobs ON blobs (uploaded_at, size) WHERE named = 0`,
  `CREATE TABLE IF NOT EXISTS inline_blobs (id INTEGER PRIMARY KEY, bytes BLOB NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS artifact_blobs (
    sha256 TEXT NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY (sha256, seq)
  ) WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS artifact_blobs_by_seq ON artifact_blobs (seq)`,
  // The fingerprint values after each artifact that changed them (§14.4).
  `CREATE TABLE IF NOT EXISTS fingerprints (seq INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL)`,
  // The log as it was when this version last verified it or added to it. While the rows still have this digest, the host
  // loads them without verifying them again.
  `CREATE TABLE IF NOT EXISTS verified_log (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    verifier TEXT NOT NULL,
    log_id TEXT NOT NULL,
    last_seq INTEGER NOT NULL,
    state_fingerprint TEXT NOT NULL,
    rows_digest TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS gc_stage_tombstones (
    digest TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL,
    reason TEXT NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS checkpoints (
    version INTEGER PRIMARY KEY,
    at_seq INTEGER NOT NULL,
    digest TEXT NOT NULL,
    checkpoint TEXT NOT NULL
  )`,
  // broadcast: 0 until someone has the event, 1 when connected clients do, 2 when only the emitter does.
  `CREATE TABLE IF NOT EXISTS outbox (
    seq INTEGER PRIMARY KEY,
    event TEXT NOT NULL,
    broadcast INTEGER NOT NULL DEFAULT 0,
    delivered_at INTEGER
  )`,
  `CREATE INDEX IF NOT EXISTS pending_outbox ON outbox (seq) WHERE delivered_at IS NULL`,
  `CREATE TABLE IF NOT EXISTS telemetry (start_ms INTEGER PRIMARY KEY, counters TEXT NOT NULL)`,
  // The rowid is blobs.id, so a file is indexed once however many trees hold it.
  `CREATE VIRTUAL TABLE IF NOT EXISTS blob_search USING fts5(text, ${FTS_OPTIONS})`,
  // The rowid is the seq of the record.
  `CREATE VIRTUAL TABLE IF NOT EXISTS record_search USING fts5(text, ${FTS_OPTIONS})`,
];

/** Every table that holds something about the repository, for an erasure. */
export const REPOSITORY_TABLES = [
  "artifacts",
  "inline_blobs",
  "artifact_blobs",
  "fingerprints",
  "verified_log",
  "gc_stage_tombstones",
  "checkpoints",
  "outbox",
  "telemetry",
] as const;

export async function initializeSchema(db: { execute(query: string): Promise<unknown[]> }): Promise<void> {
  const tables = (await db.execute("SELECT name FROM sqlite_master WHERE name IN ('artifacts', 'repository')")) as {
    name: string;
  }[];
  if (tables.length === 1) throw new Error("This actor's database was not created by @bedstone/rivet 0.3");
  for (const statement of TABLES) await db.execute(statement);
}

/** Empties a full-text index, which a plain DELETE cannot do without the indexed text. */
export async function clearIndex(sql: SqlExecutor, table: "blob_search" | "record_search"): Promise<void> {
  await sql.exec(`INSERT INTO ${table} (${table}) VALUES ('delete-all')`);
}
