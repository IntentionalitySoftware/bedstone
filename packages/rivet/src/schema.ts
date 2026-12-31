import {
  type SignedArtifact,
} from "@bedstone/core";

export function computeStageExpiresAt(
  createdAt: number,
  ingestedAt: number | null | undefined,
  ttlMs: number | null | undefined,
): number | null {
  if (ttlMs === null || ttlMs === undefined) return null;
  const base =
    ingestedAt !== null && ingestedAt !== undefined
      ? Math.min(createdAt, ingestedAt)
      : createdAt;
  return base + ttlMs;
}

export function computeStageProtectedRefs(
  artifact: SignedArtifact,
): Set<string> {
  const refs = new Set<string>();
  if (artifact.kind !== "inception") {
    for (const p of artifact.parents) {
      refs.add(p);
    }
  }
  if (artifact.kind === "stage") {
    refs.add(artifact.base_commit);
  }
  if (artifact.kind === "promote") {
    refs.add(artifact.stage_digest);
  }
  return refs;
}

/**
 * Per-actor SQLite schema:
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

  // Authoritative inline blobs (<= inlineBlobMaxBytes, default 256 KiB)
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
    expires_at INTEGER,
    protected_count INTEGER NOT NULL DEFAULT 0,
    primary_signer_id TEXT,
    issuer_id TEXT,
    multi_signer INTEGER NOT NULL DEFAULT 0,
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

  // Derived projection: O(1) rowid lookup table for search_fts deletes without full FTS5 scans
  `CREATE TABLE IF NOT EXISTS search_fts_keys (
    entity_kind TEXT NOT NULL,
    ref TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    fts_rowid INTEGER NOT NULL,
    PRIMARY KEY (entity_kind, ref, entity_id)
  )`,

  // Host-operational storage band hysteresis state (strictly outside signed history, bundles, checkpoints, and explain)
  `CREATE TABLE IF NOT EXISTS host_resource_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    capacity_band TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,

  // Host-operational bounded observer telemetry tables (strictly outside signed history, bundles, checkpoints, projections, and explain)
  `CREATE TABLE IF NOT EXISTS telemetry_windows (
    window_start_ms INTEGER PRIMARY KEY,
    window_end_ms INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL,
    verified_submissions INTEGER NOT NULL DEFAULT 0,
    admitted_stages INTEGER NOT NULL DEFAULT 0,
    exact_retries INTEGER NOT NULL DEFAULT 0,
    bytes_ingested INTEGER NOT NULL DEFAULT 0,
    rate_limited INTEGER NOT NULL DEFAULT 0,
    pre_auth_refusals INTEGER NOT NULL DEFAULT 0,
    refusals_payload_too_large INTEGER NOT NULL DEFAULT 0,
    refusals_rate_limited INTEGER NOT NULL DEFAULT 0,
    refusals_capacity_exceeded INTEGER NOT NULL DEFAULT 0,
    refusals_auth_failed INTEGER NOT NULL DEFAULT 0,
    refusals_protocol_rejected INTEGER NOT NULL DEFAULT 0,
    tracked_signers_count INTEGER NOT NULL DEFAULT 0,
    tracked_issuers_count INTEGER NOT NULL DEFAULT 0,
    tracked_groups_count INTEGER NOT NULL DEFAULT 0,
    tracked_group_signers_count INTEGER NOT NULL DEFAULT 0,
    tracked_group_issuers_count INTEGER NOT NULL DEFAULT 0,
    partial INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
  )`,

  `CREATE TABLE IF NOT EXISTS telemetry_window_signers (
    window_start_ms INTEGER NOT NULL,
    signer_id TEXT NOT NULL,
    PRIMARY KEY (window_start_ms, signer_id)
  )`,

  `CREATE TABLE IF NOT EXISTS telemetry_window_issuers (
    window_start_ms INTEGER NOT NULL,
    issuer_id TEXT NOT NULL,
    PRIMARY KEY (window_start_ms, issuer_id)
  )`,

  `CREATE TABLE IF NOT EXISTS telemetry_proposal_groups (
    window_start_ms INTEGER NOT NULL,
    group_key TEXT NOT NULL,
    target_ref TEXT,
    base_commit TEXT NOT NULL,
    policy_digest TEXT NOT NULL,
    tree_digest TEXT NOT NULL,
    admitted_stages INTEGER NOT NULL DEFAULT 0,
    distinct_signers_count INTEGER NOT NULL DEFAULT 0,
    distinct_issuers_count INTEGER NOT NULL DEFAULT 0,
    exact_retries INTEGER NOT NULL DEFAULT 0,
    partial INTEGER NOT NULL DEFAULT 0,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    PRIMARY KEY (window_start_ms, group_key)
  )`,

  `CREATE TABLE IF NOT EXISTS telemetry_group_actors (
    window_start_ms INTEGER NOT NULL,
    group_key TEXT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    PRIMARY KEY (window_start_ms, group_key, actor_kind, actor_id)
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
  `CREATE INDEX IF NOT EXISTS idx_stages_open_expires ON stages(status, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_stages_open_alarm ON stages(status, protected_count, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_stages_open_signer ON stages(status, primary_signer_id)`,
  `CREATE INDEX IF NOT EXISTS idx_stages_open_issuer ON stages(status, issuer_id)`,
  `CREATE INDEX IF NOT EXISTS idx_stages_open_multi ON stages(status, multi_signer) WHERE status = 'open' AND multi_signer = 1`,
];

/** Every statement is idempotent; RivetKit runs them all in one transaction each time the actor starts. */
export async function initializeSchema(db: {
  execute(query: string): Promise<unknown>;
}): Promise<void> {
  for (const statement of SCHEMA_STATEMENTS) {
    await db.execute(statement);
  }
}
