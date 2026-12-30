import { extractApprovalAssurance, type ApprovalArtifact } from "@bedstone/core";

/**
 * Bedstone DO SQLite Schema:
 * - Authoritative tables: artifacts, inline_blobs
 * - Derived projection tables: refs, files, stages, tickets, notes, alerts, approvals, policy_state, search_fts (FTS5)
 * - Outbox table: event_outbox
 */

export const SCHEMA_STATEMENTS: readonly string[] = [
  // Authoritative append-only artifact log
  `CREATE TABLE IF NOT EXISTS artifacts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    digest TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    parent_digests TEXT NOT NULL,
    raw_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,

  // Authoritative inline blobs (<= 64 KiB)
  `CREATE TABLE IF NOT EXISTS inline_blobs (
    sha256 TEXT PRIMARY KEY,
    bytes BLOB NOT NULL
  )`,

  // Standalone PUT /blobs upload tracking for orphan blob GC
  `CREATE TABLE IF NOT EXISTS uploaded_blobs (
    sha256 TEXT PRIMARY KEY,
    storage TEXT NOT NULL,
    size INTEGER NOT NULL,
    uploaded_at INTEGER NOT NULL
  )`,

  // Derived projection: ref heads
  `CREATE TABLE IF NOT EXISTS refs (
    ref TEXT PRIMARY KEY,
    head_digest TEXT NOT NULL,
    tree_digest TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,

  // Derived projection: materialized file trees per ref
  `CREATE TABLE IF NOT EXISTS files (
    ref TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    mode TEXT NOT NULL,
    PRIMARY KEY (ref, path)
  )`,

  // Derived projection: staged proposals
  `CREATE TABLE IF NOT EXISTS stages (
    digest TEXT PRIMARY KEY,
    stage_id TEXT NOT NULL,
    base_commit TEXT NOT NULL,
    policy_ref TEXT NOT NULL,
    tree_json TEXT NOT NULL,
    tree_digest TEXT NOT NULL,
    summary TEXT NOT NULL,
    author_ids_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    ingested_at INTEGER,
    ttl_ms INTEGER,
    target_ref TEXT,
    status TEXT NOT NULL,
    promoted_by_digest TEXT
  )`,

  // Derived projection: materialized review tickets
  `CREATE TABLE IF NOT EXISTS tickets (
    ticket_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    fields_json TEXT NOT NULL,
    linked_digests_json TEXT NOT NULL,
    comments_json TEXT NOT NULL,
    deltas_json TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  )`,

  // Derived projection: tech notes
  `CREATE TABLE IF NOT EXISTS notes (
    digest TEXT PRIMARY KEY,
    policy_ref TEXT NOT NULL,
    title TEXT,
    body TEXT NOT NULL,
    target_digests_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    author_ids_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,

  // Derived projection: alerts
  `CREATE TABLE IF NOT EXISTS alerts (
    digest TEXT PRIMARY KEY,
    policy_ref TEXT NOT NULL,
    severity TEXT NOT NULL,
    code TEXT NOT NULL,
    message TEXT NOT NULL,
    target_digests_json TEXT NOT NULL,
    evidence_ref TEXT,
    resolves_alert TEXT,
    resolved INTEGER NOT NULL,
    resolved_by_digest TEXT,
    author_ids_json TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,

  // Derived projection: standalone approvals
  `CREATE TABLE IF NOT EXISTS approvals (
    digest TEXT PRIMARY KEY,
    policy_ref TEXT NOT NULL,
    target_digest TEXT NOT NULL,
    decision TEXT NOT NULL,
    scope TEXT,
    comment TEXT,
    approver_ids_json TEXT NOT NULL,
    algorithm TEXT,
    device_bound INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  )`,

  // Derived projection: singleton repository identity and constant-size policy head metadata
  `CREATE TABLE IF NOT EXISTS policy_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    bedstone_id TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    allowed_origins_json TEXT NOT NULL,
    inception_digest TEXT NOT NULL,
    active_policy_json TEXT NOT NULL,
    active_policy_digest TEXT NOT NULL,
    policy_by_ref_json TEXT NOT NULL,
    policy_digest_by_ref_json TEXT NOT NULL,
    expected_artifact_count INTEGER NOT NULL DEFAULT 0,
    checkpoint_version INTEGER NOT NULL DEFAULT 0,
    latest_checkpoint_digest TEXT,
    latest_checkpoint_json TEXT
  )`,

  // Derived projection: deduplicated policy snapshots keyed by inception/policy artifact digest
  `CREATE TABLE IF NOT EXISTS policies (
    digest TEXT PRIMARY KEY,
    policy_json TEXT NOT NULL
  )`,

  // Derived projection: normalized mapping from each artifact digest to its governing policy digest
  `CREATE TABLE IF NOT EXISTS artifact_policies (
    artifact_digest TEXT PRIMARY KEY,
    policy_digest TEXT NOT NULL
  )`,

  // Derived projection: verified 1-hop delegation attribution per delegated artifact
  `CREATE TABLE IF NOT EXISTS artifact_delegations (
    artifact_digest TEXT PRIMARY KEY,
    issuer_id TEXT NOT NULL,
    delegate_id TEXT NOT NULL,
    cert_digest TEXT NOT NULL,
    claims_json TEXT
  )`,

  // Derived projection: FTS5 full-text search index over files, tickets, notes, alerts, stages
  `CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(
    entity_kind,
    entity_id,
    ref,
    title,
    body,
    tokenize = 'unicode61'
  )`,

  // Explicit tombstones for garbage-collected stage digests (prevents replay of deleted stages)
  `CREATE TABLE IF NOT EXISTS gc_stage_tombstones (
    digest TEXT PRIMARY KEY,
    deleted_at INTEGER NOT NULL,
    reason TEXT NOT NULL
  )`,

  // Transactional Claim-Check outbox
  `CREATE TABLE IF NOT EXISTS event_outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bedstone_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    digest TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    ref TEXT,
    actor_key_id TEXT NOT NULL,
    delegation_json TEXT,
    summary TEXT NOT NULL,
    occurred_at INTEGER NOT NULL,
    delivered_at INTEGER,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    dead_lettered_at INTEGER
  )`,

  `CREATE INDEX IF NOT EXISTS idx_files_sha256 ON files(sha256)`,
  `CREATE INDEX IF NOT EXISTS idx_stages_status ON stages(status)`,
  `CREATE INDEX IF NOT EXISTS idx_artifact_policies_policy_digest ON artifact_policies(policy_digest)`,
  `CREATE INDEX IF NOT EXISTS idx_artifact_delegations_issuer_id ON artifact_delegations(issuer_id)`,
  `CREATE INDEX IF NOT EXISTS idx_outbox_undelivered ON event_outbox(delivered_at, id)`,
  `CREATE INDEX IF NOT EXISTS idx_approvals_target_digest ON approvals(target_digest)`,
  `CREATE INDEX IF NOT EXISTS idx_uploaded_blobs_uploaded_at ON uploaded_blobs(uploaded_at)`,
];

export function initializeSchema(sql: SqlStorage): void {
  for (const stmt of SCHEMA_STATEMENTS) {
    sql.exec(stmt);
  }
  const stageCols = sql
    .exec<{ name: string }>("PRAGMA table_info(stages)")
    .toArray()
    .map((c) => c.name);
  if (!stageCols.includes("ingested_at")) {
    sql.exec("ALTER TABLE stages ADD COLUMN ingested_at INTEGER");
    sql.exec(
      "UPDATE stages SET ingested_at = COALESCE((SELECT a.created_at FROM artifacts a WHERE a.digest = stages.digest), created_at) WHERE ingested_at IS NULL",
    );
  }
  const psCols = sql
    .exec<{ name: string }>("PRAGMA table_info(policy_state)")
    .toArray()
    .map((c) => c.name);
  if (!psCols.includes("expected_artifact_count")) {
    sql.exec(
      "ALTER TABLE policy_state ADD COLUMN expected_artifact_count INTEGER NOT NULL DEFAULT 0",
    );
    sql.exec(
      "UPDATE policy_state SET expected_artifact_count = (SELECT COUNT(*) FROM artifacts) WHERE id = 1",
    );
  }
  if (!psCols.includes("checkpoint_version")) {
    sql.exec(
      "ALTER TABLE policy_state ADD COLUMN checkpoint_version INTEGER NOT NULL DEFAULT 0",
    );
  }
  if (!psCols.includes("latest_checkpoint_digest")) {
    sql.exec(
      "ALTER TABLE policy_state ADD COLUMN latest_checkpoint_digest TEXT",
    );
  }
  if (!psCols.includes("latest_checkpoint_json")) {
    sql.exec(
      "ALTER TABLE policy_state ADD COLUMN latest_checkpoint_json TEXT",
    );
  }
  const outboxCols = sql
    .exec<{ name: string }>("PRAGMA table_info(event_outbox)")
    .toArray()
    .map((c) => c.name);
  if (!outboxCols.includes("attempts")) {
    sql.exec(
      "ALTER TABLE event_outbox ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0",
    );
  }
  if (!outboxCols.includes("last_error")) {
    sql.exec("ALTER TABLE event_outbox ADD COLUMN last_error TEXT");
  }
  if (!outboxCols.includes("dead_lettered_at")) {
    sql.exec("ALTER TABLE event_outbox ADD COLUMN dead_lettered_at INTEGER");
  }
  if (!outboxCols.includes("delegation_json")) {
    sql.exec("ALTER TABLE event_outbox ADD COLUMN delegation_json TEXT");
  }
  const approvalCols = sql
    .exec<{ name: string }>("PRAGMA table_info(approvals)")
    .toArray()
    .map((c) => c.name);
  let migratedApprovals = false;
  if (!approvalCols.includes("algorithm")) {
    sql.exec("ALTER TABLE approvals ADD COLUMN algorithm TEXT");
    migratedApprovals = true;
  }
  if (!approvalCols.includes("device_bound")) {
    sql.exec(
      "ALTER TABLE approvals ADD COLUMN device_bound INTEGER NOT NULL DEFAULT 0",
    );
    migratedApprovals = true;
  }
  if (migratedApprovals) {
    const rows = sql
      .exec<{ digest: string; raw_json: string }>(
        "SELECT a.digest, a.raw_json FROM approvals ap JOIN artifacts a ON a.digest = ap.digest WHERE ap.algorithm IS NULL",
      )
      .toArray();
    for (const row of rows) {
      try {
        const parsed = JSON.parse(row.raw_json) as ApprovalArtifact;
        if (parsed.kind === "approval") {
          const assurance = extractApprovalAssurance(parsed);
          sql.exec(
            "UPDATE approvals SET algorithm = ?, device_bound = ? WHERE digest = ?",
            assurance.algorithm,
            assurance.deviceBound ? 1 : 0,
            row.digest,
          );
        }
      } catch {
        // Leave NULL for verifyAndRebuild() to detect and repair
      }
    }
  }
}

export function toExactArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function sqlBlobToUint8Array(value: ArrayBuffer | Uint8Array): Uint8Array {
  if (value instanceof Uint8Array) {
    return new Uint8Array(value);
  }
  return new Uint8Array(value);
}
