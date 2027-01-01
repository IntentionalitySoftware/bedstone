/**
 * The SQLite schema of one repository. The log tables are authoritative. Every projection table can be rebuilt from
 * them, and exists under a prefix so that `verify-and-rebuild` can fill a second set and swap it in.
 */

/** A Durable Object row holds at most 2 MB, and a manifest may be 4 MiB, so long values are stored in parts. */
export const PART_BYTES = 1_500_000;

const LOG_TABLES = [
  `CREATE TABLE IF NOT EXISTS repository (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    repo_id TEXT NOT NULL,
    repo_key TEXT NOT NULL,
    log_id TEXT NOT NULL,
    last_seq INTEGER NOT NULL,
    state_fingerprint TEXT NOT NULL,
    capacity_band TEXT NOT NULL DEFAULT 'normal'
  )`,
  `CREATE TABLE IF NOT EXISTS log (
    seq INTEGER PRIMARY KEY,
    digest TEXT NOT NULL UNIQUE,
    ingested_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS manifests (
    seq INTEGER NOT NULL,
    part INTEGER NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY (seq, part)
  )`,
  `CREATE TABLE IF NOT EXISTS blobs (
    sha256 TEXT PRIMARY KEY,
    size INTEGER NOT NULL,
    tier TEXT NOT NULL CHECK (tier IN ('inline', 'r2')),
    status TEXT NOT NULL CHECK (status IN ('uploading', 'ready', 'deleting')),
    uploaded_at INTEGER NOT NULL,
    orphan INTEGER NOT NULL DEFAULT 1
  )`,
  `CREATE INDEX IF NOT EXISTS blobs_orphans ON blobs (uploaded_at) WHERE orphan = 1`,
  `CREATE TABLE IF NOT EXISTS inline_blobs (sha256 TEXT PRIMARY KEY, bytes BLOB NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS gc_stage_tombstones (
    digest TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL,
    reason TEXT NOT NULL
  ) WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS checkpoints (
    version INTEGER PRIMARY KEY,
    digest TEXT NOT NULL,
    at_seq INTEGER NOT NULL,
    issued_at INTEGER NOT NULL,
    json TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS outbox (
    seq INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    digest TEXT NOT NULL,
    changed_refs TEXT NOT NULL,
    state_fingerprint TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    settled_at INTEGER
  )`,
  `CREATE INDEX IF NOT EXISTS outbox_pending ON outbox (next_attempt_at) WHERE settled_at IS NULL`,
  `CREATE INDEX IF NOT EXISTS outbox_settled ON outbox (settled_at) WHERE settled_at IS NOT NULL`,
  `CREATE TABLE IF NOT EXISTS telemetry (
    start_ms INTEGER PRIMARY KEY,
    reads INTEGER NOT NULL,
    writes INTEGER NOT NULL,
    bytes_in INTEGER NOT NULL,
    refusals TEXT NOT NULL,
    partial INTEGER NOT NULL
  )`,
];

const LOG_TABLE_NAMES = [
  "repository",
  "log",
  "manifests",
  "blobs",
  "inline_blobs",
  "gc_stage_tombstones",
  "checkpoints",
  "outbox",
  "telemetry",
];

interface Projection {
  readonly name: string;
  readonly columns: string;
  readonly withoutRowid?: true;
  readonly indexes?: readonly string[];
}

const PROJECTIONS: readonly Projection[] = [
  {
    name: "entries",
    columns: `
      seq INTEGER PRIMARY KEY,
      digest TEXT NOT NULL UNIQUE,
      kind TEXT NOT NULL,
      signed_at INTEGER NOT NULL,
      ref TEXT,
      topic TEXT,
      series TEXT,
      delegation TEXT,
      delta_depth INTEGER NOT NULL DEFAULT 0,
      durable_seq INTEGER`,
    indexes: ["kind, seq", "ref, seq", "topic, seq"],
  },
  { name: "authors", columns: "key_id TEXT, seq INTEGER, PRIMARY KEY (key_id, seq)", withoutRowid: true, indexes: ["seq"] },
  { name: "links", columns: "target TEXT, seq INTEGER, PRIMARY KEY (target, seq)", withoutRowid: true, indexes: ["seq"] },
  {
    name: "external_targets",
    columns: "repo_id TEXT, digest TEXT, seq INTEGER, PRIMARY KEY (repo_id, digest, seq)",
    withoutRowid: true,
    indexes: ["seq"],
  },
  {
    name: "governance",
    columns: `
      id INTEGER PRIMARY KEY CHECK (id = 1),
      active_policy TEXT NOT NULL,
      governance_run TEXT NOT NULL,
      records_run TEXT NOT NULL`,
  },
  { name: "refs", columns: "name TEXT PRIMARY KEY, mode TEXT NOT NULL CHECK (mode IN ('tree', 'log')), head TEXT", withoutRowid: true },
  {
    name: "stages",
    columns: `
      digest TEXT PRIMARY KEY,
      seq INTEGER NOT NULL,
      target_ref TEXT NOT NULL,
      signer TEXT NOT NULL,
      issuer TEXT,
      ingested_at INTEGER NOT NULL,
      expires_at INTEGER,
      durable INTEGER NOT NULL DEFAULT 0,
      promoted_by TEXT,
      integrated_by TEXT`,
    withoutRowid: true,
    indexes: ["durable, expires_at", "durable, ingested_at", "durable, signer", "durable, issuer", "promoted_by, seq"],
  },
  {
    name: "lineage",
    columns: "stage TEXT, ancestor TEXT, PRIMARY KEY (stage, ancestor)",
    withoutRowid: true,
    indexes: ["ancestor"],
  },
  {
    name: "lanes",
    columns: "topic TEXT, series TEXT, head TEXT NOT NULL, length INTEGER NOT NULL, PRIMARY KEY (topic, series)",
    withoutRowid: true,
  },
  {
    // One row for each material of the signer: one key can decide under several IDs and profiles (§6.3, §8.8).
    name: "decisions",
    columns: `
      target TEXT,
      material TEXT,
      signed_at INTEGER,
      digest TEXT,
      PRIMARY KEY (target, material, signed_at, digest)`,
    withoutRowid: true,
  },
  { name: "revoked_materials", columns: "material TEXT PRIMARY KEY, by_digest TEXT NOT NULL, seq INTEGER NOT NULL", withoutRowid: true },
  { name: "revoked_delegations", columns: "digest TEXT PRIMARY KEY, by_digest TEXT NOT NULL, seq INTEGER NOT NULL", withoutRowid: true },
  { name: "open_ephemerals", columns: "stage TEXT, record TEXT, PRIMARY KEY (stage, record)", withoutRowid: true, indexes: ["record"] },
  { name: "durable_order", columns: "idx INTEGER PRIMARY KEY, digest TEXT NOT NULL UNIQUE, run TEXT NOT NULL" },
  { name: "fingerprints", columns: "idx INTEGER PRIMARY KEY, seq INTEGER NOT NULL UNIQUE, json TEXT NOT NULL" },
  { name: "trees", columns: "digest TEXT, part INTEGER, bytes BLOB NOT NULL, PRIMARY KEY (digest, part)" },
  /** Blobs that a durable artifact names. They are kept for good (§13.2). */
  { name: "retained_blobs", columns: "sha256 TEXT PRIMARY KEY", withoutRowid: true },
  /** Blobs that only artifacts that are not durable name. */
  { name: "open_blobs", columns: "sha256 TEXT, seq INTEGER, PRIMARY KEY (sha256, seq)", withoutRowid: true, indexes: ["seq"] },
];

export const PROJECTION_NAMES: readonly string[] = PROJECTIONS.map(({ name }) => name);

/** The prefix of the projections in use. */
export const LIVE = "p_";
/** The prefix of the projections that a rebuild fills. */
export const SHADOW = "s_";

/** Drops everything a repository stores. Call it inside a transaction. */
export function dropSchema(sql: SqlStorage): void {
  dropSearchTables(sql);
  dropProjections(sql, LIVE);
  dropProjections(sql, SHADOW);
  for (const name of [...LOG_TABLE_NAMES, "alias"]) sql.exec(`DROP TABLE IF EXISTS ${name}`);
}

export function createLogTables(sql: SqlStorage): void {
  for (const statement of LOG_TABLES) sql.exec(statement);
}

export function createProjections(sql: SqlStorage, prefix: string): void {
  for (const { name, columns, withoutRowid } of PROJECTIONS) {
    sql.exec(`CREATE TABLE IF NOT EXISTS ${prefix}${name} (${columns})${withoutRowid ? " WITHOUT ROWID" : ""}`);
  }
}

/** Index names are global in SQLite, so the indexes of a shadow set are made only after it is renamed. */
export function createProjectionIndexes(sql: SqlStorage): void {
  for (const { name, indexes = [] } of PROJECTIONS) {
    for (const [i, columns] of indexes.entries()) {
      sql.exec(`CREATE INDEX IF NOT EXISTS ${LIVE}${name}_${i} ON ${LIVE}${name} (${columns})`);
    }
  }
}

export function dropProjections(sql: SqlStorage, prefix: string): void {
  for (const { name } of PROJECTIONS) sql.exec(`DROP TABLE IF EXISTS ${prefix}${name}`);
}

/** Replaces the live projections with the shadow set. Call it inside a transaction. */
export function swapProjections(sql: SqlStorage): void {
  dropProjections(sql, LIVE);
  for (const { name } of PROJECTIONS) sql.exec(`ALTER TABLE ${SHADOW}${name} RENAME TO ${LIVE}${name}`);
  createProjectionIndexes(sql);
}

/** The names of the projections whose rows differ between the live and the shadow set. */
export function divergentProjections(sql: SqlStorage): readonly string[] {
  const differs = (from: string, to: string): boolean =>
    sql.exec(`SELECT 1 FROM (SELECT * FROM ${from} EXCEPT SELECT * FROM ${to}) LIMIT 1`).toArray().length > 0;
  return PROJECTION_NAMES.filter((name) => {
    const [live, shadow] = [LIVE + name, SHADOW + name];
    return differs(live, shadow) || differs(shadow, live);
  });
}

export function createSchema(sql: SqlStorage): void {
  createLogTables(sql);
  createProjections(sql, LIVE);
  createProjectionIndexes(sql);
  createSearchTables(sql);
}

/** The full-text index (§21.1). It is derived too, and is rebuilt in place. */
export function createSearchTables(sql: SqlStorage): void {
  sql.exec(`CREATE TABLE IF NOT EXISTS search_docs (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('file', 'record')),
    key TEXT NOT NULL,
    UNIQUE (kind, key)
  )`);
  sql.exec("CREATE TABLE IF NOT EXISTS search_pending (sha256 TEXT PRIMARY KEY) WITHOUT ROWID");
  sql.exec("CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(text, tokenize = 'unicode61')");
}

export function dropSearchTables(sql: SqlStorage): void {
  for (const name of ["search_fts", "search_docs", "search_pending"]) sql.exec(`DROP TABLE IF EXISTS ${name}`);
}
