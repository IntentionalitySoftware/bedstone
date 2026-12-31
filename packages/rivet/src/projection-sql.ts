import {
  canonicalizeJcs,
  compareUtf16CodeUnits,
  diffTrees,
  err,
  extractApprovalAssurance,
  ok,
  verifyProjectionIntegrity,
  type AlertProjection,
  type AlertSeverity,
  type ApprovalDecision,
  type ApprovalProjection,
  type BedstoneError,
  type FileEntry,
  type FileTree,
  type NoteProjection,
  type Policy,
  type RepoProjection,
  type Result,
  type SignedArtifact,
  type StageProjection,
  type TicketComment,
  type TicketFieldValue,
  type TicketProjection,
  type TicketStatus,
  type VerifiedArtifactEntry,
  type VerifiedDelegationAttribution,
  type VerifiedRepoState,
} from "@bedstone/core";
import { readInlineBlob } from "./blobs.js";
import type { SqlExecutor } from "./sql.js";
import { computeStageExpiresAt, computeStageProtectedRefs } from "./schema.js";
import {
  INLINE_BLOB_MAX_BYTES,
  MAX_SEARCH_QUERY_CHARS,
  type RefsSummaryResponse,
  type RepoStateResponse,
  type RepoStateWithoutTreesResponse,
  type SearchEntityKind,
  type SearchHit,
  type SearchRequest,
  type SearchResponse,
} from "./types.js";

const FTS_MAX_TEXT_DECODE_BYTES = 262_144;
export const FTS_MAX_BODY_CHARS = 65_536;

export function truncateFtsBody(text: string): string {
  return text.length > FTS_MAX_BODY_CHARS
    ? text.slice(0, FTS_MAX_BODY_CHARS)
    : text;
}

function setOwn<T>(record: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(record, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

export interface FtsRow {
  readonly entity_kind: SearchEntityKind;
  readonly entity_id: string;
  readonly ref: string;
  readonly title: string;
  readonly body: string;
}

export function decodeSearchableText(bytes: Uint8Array | undefined | null): string {
  if (!bytes || bytes.byteLength === 0) return "";
  const slice =
    bytes.byteLength > FTS_MAX_TEXT_DECODE_BYTES
      ? bytes.subarray(0, FTS_MAX_TEXT_DECODE_BYTES)
      : bytes;
  // Treat buffers containing NUL bytes as binary
  for (let i = 0; i < Math.min(slice.byteLength, 4096); i++) {
    if (slice[i] === 0) return "";
  }
  try {
    const decoder = new TextDecoder("utf-8", {
      fatal: bytes.byteLength <= FTS_MAX_TEXT_DECODE_BYTES,
      ignoreBOM: false,
    });
    const text = decoder.decode(slice);
    return text.length > FTS_MAX_BODY_CHARS
      ? text.slice(0, FTS_MAX_BODY_CHARS)
      : text;
  } catch {
    return "";
  }
}

function ticketFtsBody(ticket: TicketProjection): string {
  const parts: string[] = [ticket.status];
  for (const [k, v] of Object.entries(ticket.fields)) {
    parts.push(`${k}=${String(v)}`);
  }
  for (const c of ticket.comments) {
    parts.push(c.body);
  }
  return truncateFtsBody(parts.join(" "));
}

function noteFtsBody(note: NoteProjection): string {
  const raw =
    note.tags.length > 0 ? `${note.body} ${note.tags.join(" ")}` : note.body;
  return truncateFtsBody(raw);
}

function alertFtsBody(alert: AlertProjection): string {
  return truncateFtsBody(`${alert.severity} ${alert.message}`);
}

function stageFtsBody(summary: string): string {
  return truncateFtsBody(summary);
}

/**
 * Deterministic FTS5 body builder for file entries:
 * - Inline blobs (present in inline_blobs): full-text UTF-8 indexed (bounded by FTS_MAX_BODY_CHARS).
 * - External blobs (absent from inline_blobs): metadata-only indexing without pulling their payloads into SQLite FTS5.
 */
export function buildFileFtsBody(
  entry: FileEntry,
  bytes: Uint8Array | undefined | null,
): string {
  if (bytes === undefined || bytes === null) {
    return `external blob size=${entry.size} mode=${entry.mode} sha256=${entry.sha256}`;
  }
  return decodeSearchableText(bytes);
}

export async function buildExpectedFtsRows(
  state: VerifiedRepoState,
  blobs: ReadonlyMap<string, Uint8Array>,
  sql?: SqlExecutor,
): Promise<FtsRow[]> {
  const rows: FtsRow[] = [];

  for (const [ref, tree] of Object.entries(state.trees)) {
    const paths = Object.keys(tree).sort();
    for (const path of paths) {
      const entry = tree[path]!;
      const bytes = sql
        ? (await readInlineBlob(sql, entry.sha256)) ?? blobs.get(entry.sha256) ?? null
        : entry.size <= INLINE_BLOB_MAX_BYTES
          ? blobs.get(entry.sha256) ?? null
          : null;
      rows.push({
        entity_kind: "file",
        entity_id: path,
        ref,
        title: path,
        body: buildFileFtsBody(entry, bytes),
      });
    }
  }

  for (const ticketId of Object.keys(state.tickets).sort()) {
    const t = state.tickets[ticketId]!;
    rows.push({
      entity_kind: "ticket",
      entity_id: t.ticketId,
      ref: "",
      title: t.title,
      body: ticketFtsBody(t),
    });
  }

  for (const note of state.notes) {
    rows.push({
      entity_kind: "note",
      entity_id: note.digest,
      ref: "",
      title: note.title ?? "",
      body: noteFtsBody(note),
    });
  }

  for (const digest of Object.keys(state.alerts).sort()) {
    const alert = state.alerts[digest]!;
    rows.push({
      entity_kind: "alert",
      entity_id: alert.digest,
      ref: "",
      title: alert.code,
      body: alertFtsBody(alert),
    });
  }

  for (const digest of Object.keys(state.stages).sort()) {
    const stage = state.stages[digest]!;
    rows.push({
      entity_kind: "stage",
      entity_id: stage.digest,
      ref: stage.targetRef ?? "",
      title: stage.stageId,
      body: stageFtsBody(stage.summary),
    });
  }

  return rows;
}

export async function insertFtsRow(sql: SqlExecutor, row: FtsRow): Promise<void> {
  await sql.exec(
    "INSERT INTO search_fts (entity_kind, entity_id, ref, title, body) VALUES (?, ?, ?, ?, ?)",
    row.entity_kind,
    row.entity_id,
    row.ref,
    row.title,
    row.body,
  );
  const ftsRowId = (await sql
    .exec<{ id: number }>("SELECT last_insert_rowid() AS id"))[0]?.id;
  if (ftsRowId !== undefined) {
    await sql.exec(
      "INSERT OR REPLACE INTO search_fts_keys (entity_kind, ref, entity_id, fts_rowid) VALUES (?, ?, ?, ?)",
      row.entity_kind,
      row.ref,
      row.entity_id,
      ftsRowId,
    );
  }
}

/**
 * O(1) indexed FTS5 row deletion using search_fts_keys -> DELETE FROM search_fts WHERE rowid = ?.
 * Eliminates the O(M) full FTS5 table scan on file/ticket/stage updates and GC.
 */
export async function deleteFtsRow(
  sql: SqlExecutor,
  entityKind: SearchEntityKind,
  ref: string,
  entityId: string,
): Promise<void> {
  const keyRow = (await sql
    .exec<{ fts_rowid: number }>(
      "SELECT fts_rowid FROM search_fts_keys WHERE entity_kind = ? AND ref = ? AND entity_id = ? LIMIT 1",
      entityKind,
      ref,
      entityId,
    ))[0];
  if (keyRow !== undefined) {
    await sql.exec("DELETE FROM search_fts WHERE rowid = ?", keyRow.fts_rowid);
    await sql.exec(
      "DELETE FROM search_fts_keys WHERE entity_kind = ? AND ref = ? AND entity_id = ?",
      entityKind,
      ref,
      entityId,
    );
  }
}

function resolveTreeDigestForRef(
  state: VerifiedRepoState,
  headDigest: string,
): string {
  let cursor: string | undefined = headDigest;
  const visited = new Set<string>();
  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    const entry: VerifiedArtifactEntry | undefined = state.artifactByDigest[cursor];
    if (!entry) break;
    const art: SignedArtifact = entry.artifact;
    if (
      art.kind === "commit" ||
      art.kind === "promote" ||
      art.kind === "stage"
    ) {
      return art.tree_digest;
    }
    if (art.kind === "inception") {
      return art.tree_digest ?? "";
    }
    cursor = art.parents[0];
  }
  return "";
}

/**
 * Drops and deterministically rebuilds all derived projection tables + search_fts
 * from a verified repository state. Must be called inside a transaction.
 */
export interface PreservedCheckpointState {
  readonly checkpointVersion: number;
  readonly latestCheckpointDigest: string | null;
  readonly latestCheckpointJson: string | null;
}

export async function rebuildDerivedProjections(
  sql: SqlExecutor,
  state: VerifiedRepoState,
  blobs: ReadonlyMap<string, Uint8Array>,
  stageIngestedAt?: ReadonlyMap<string, number>,
  checkpointOverride?: PreservedCheckpointState,
): Promise<void> {
  let preservedCheckpoint: PreservedCheckpointState = checkpointOverride ?? {
    checkpointVersion: 0,
    latestCheckpointDigest: null,
    latestCheckpointJson: null,
  };
  if (checkpointOverride === undefined) {
    try {
      const existingCp = (await sql
        .exec<{
          checkpoint_version: number;
          latest_checkpoint_digest: string | null;
          latest_checkpoint_json: string | null;
        }>(
          "SELECT checkpoint_version, latest_checkpoint_digest, latest_checkpoint_json FROM policy_state WHERE id = 1",
        ))[0];
      if (existingCp) {
        preservedCheckpoint = {
          checkpointVersion: existingCp.checkpoint_version ?? 0,
          latestCheckpointDigest: existingCp.latest_checkpoint_digest ?? null,
          latestCheckpointJson: existingCp.latest_checkpoint_json ?? null,
        };
      }
    } catch {
      // ignore if policy_state had no rows
    }
  }

  await sql.exec("DELETE FROM refs");
  await sql.exec("DELETE FROM files");
  await sql.exec("DELETE FROM stages");
  await sql.exec("DELETE FROM tickets");
  await sql.exec("DELETE FROM notes");
  await sql.exec("DELETE FROM alerts");
  await sql.exec("DELETE FROM approvals");
  await sql.exec("DELETE FROM policy_state");
  await sql.exec("DELETE FROM policies");
  await sql.exec("DELETE FROM artifact_policies");
  await sql.exec("DELETE FROM artifact_delegations");
  await sql.exec("DELETE FROM search_fts");
  await sql.exec("DELETE FROM search_fts_keys");

  await sql.exec(
    `INSERT INTO policy_state (
      id, bedstone_id, rp_id, allowed_origins_json, inception_digest,
      active_policy_json, active_policy_digest,
      policy_by_ref_json, policy_digest_by_ref_json,
      expected_artifact_count,
      checkpoint_version, latest_checkpoint_digest, latest_checkpoint_json
    ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    state.bedstoneId,
    state.rpId,
    JSON.stringify(state.allowedOrigins),
    state.inceptionDigest,
    JSON.stringify(state.activePolicy),
    state.activePolicyDigest,
    JSON.stringify(state.policyByRef),
    JSON.stringify(state.policyDigestByRef),
    state.artifacts.length,
    preservedCheckpoint.checkpointVersion,
    preservedCheckpoint.latestCheckpointDigest,
    preservedCheckpoint.latestCheckpointJson,
  );

  const insertedPolicies = new Set<string>();
  const upsertPolicy = async (pDigest: string, policy: Policy) => {
    if (insertedPolicies.has(pDigest)) return;
    insertedPolicies.add(pDigest);
    await sql.exec(
      "INSERT OR REPLACE INTO policies (digest, policy_json) VALUES (?, ?)",
      pDigest,
      JSON.stringify(policy),
    );
  };
  await upsertPolicy(state.activePolicyDigest, state.activePolicy);
  for (const [artDigest, pDigest] of Object.entries(state.policyDigestAtArtifact)) {
    const policy = Object.hasOwn(state.policyAtArtifact, artDigest)
      ? state.policyAtArtifact[artDigest]
      : undefined;
    if (policy) {
      await upsertPolicy(pDigest, policy);
    }
    await sql.exec(
      "INSERT INTO artifact_policies (artifact_digest, policy_digest) VALUES (?, ?)",
      artDigest,
      pDigest,
    );
  }

  for (const artEntry of state.artifacts) {
    if (artEntry.delegation !== undefined) {
      await recordArtifactDelegation(sql, artEntry.digest, artEntry.delegation);
    }
  }

  for (const [ref, headDigest] of Object.entries(state.refs)) {
    const headEntry = state.artifactByDigest[headDigest];
    const updatedAt = headEntry ? headEntry.artifact.signed_at : 0;
    const treeDigest = resolveTreeDigestForRef(state, headDigest);
    await sql.exec(
      "INSERT INTO refs (ref, head_digest, tree_digest, updated_at) VALUES (?, ?, ?, ?)",
      ref,
      headDigest,
      treeDigest,
      updatedAt,
    );

    const tree = state.trees[ref] ?? {};
    for (const [path, fileEntry] of Object.entries(tree)) {
      await sql.exec(
        "INSERT INTO files (ref, path, sha256, size, mode) VALUES (?, ?, ?, ?, ?)",
        ref,
        path,
        fileEntry.sha256,
        fileEntry.size,
        fileEntry.mode,
      );
    }
  }

  const protectedCounts = new Map<string, number>();
  for (const artEntry of state.artifacts) {
    for (const refDigest of computeStageProtectedRefs(artEntry.artifact)) {
      protectedCounts.set(refDigest, (protectedCounts.get(refDigest) ?? 0) + 1);
    }
  }

  for (const stage of Object.values(state.stages)) {
    const ingestedAt = stageIngestedAt?.get(stage.digest) ?? stage.signedAt;
    const expiresAt = computeStageExpiresAt(
      stage.signedAt,
      ingestedAt,
      stage.ttlMs,
    );
    const primarySignerId = stage.authorIds[0] ?? null;
    const issuerId = stage.delegation?.issuerId ?? null;
    const multiSigner = stage.authorIds.length > 1 ? 1 : 0;
    const protectedCount = protectedCounts.get(stage.digest) ?? 0;
    await sql.exec(
      `INSERT INTO stages (
        digest, stage_id, base_commit, policy_ref, tree_json, tree_digest, summary,
        author_ids_json, created_at, ingested_at, ttl_ms, expires_at, protected_count,
        primary_signer_id, issuer_id, multi_signer, target_ref, status, promoted_by_digest
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      stage.digest,
      stage.stageId,
      stage.baseCommit,
      stage.policyRef,
      JSON.stringify(stage.tree),
      stage.treeDigest,
      stage.summary,
      JSON.stringify(stage.authorIds),
      stage.signedAt,
      ingestedAt,
      stage.ttlMs ?? null,
      expiresAt,
      protectedCount,
      primarySignerId,
      issuerId,
      multiSigner,
      stage.targetRef ?? null,
      stage.status,
      stage.promotedByDigest ?? null,
    );
  }

  for (const ticket of Object.values(state.tickets)) {
    await sql.exec(
      `INSERT INTO tickets (
        ticket_id, title, status, fields_json, linked_digests_json,
        comments_json, deltas_json, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ticket.ticketId,
      ticket.title,
      ticket.status,
      JSON.stringify(ticket.fields),
      JSON.stringify(ticket.linkedDigests),
      JSON.stringify(ticket.comments),
      JSON.stringify(ticket.deltas),
      ticket.createdAt,
      ticket.updatedAt,
    );
  }

  for (const note of state.notes) {
    await sql.exec(
      `INSERT INTO notes (
        digest, policy_ref, title, body, target_digests_json, tags_json, author_ids_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      note.digest,
      note.policyRef,
      note.title ?? null,
      note.body,
      JSON.stringify(note.targetDigests),
      JSON.stringify(note.tags),
      JSON.stringify(note.authorIds),
      note.signedAt,
    );
  }

  for (const alert of Object.values(state.alerts)) {
    await sql.exec(
      `INSERT INTO alerts (
        digest, policy_ref, severity, code, message, target_digests_json,
        evidence_ref, resolves_alert, resolved, resolved_by_digest,
        author_ids_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      alert.digest,
      alert.policyRef,
      alert.severity,
      alert.code,
      alert.message,
      JSON.stringify(alert.targetDigests),
      alert.evidenceRef ?? null,
      alert.resolvesAlert ?? null,
      alert.resolved ? 1 : 0,
      alert.resolvedByDigest ?? null,
      JSON.stringify(alert.authorIds),
      alert.signedAt,
    );
  }

  for (const approval of state.approvals) {
    await sql.exec(
      `INSERT INTO approvals (
        digest, policy_ref, target_digest, decision, scope, comment, approver_ids_json, algorithm, device_bound, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      approval.digest,
      approval.policyRef,
      approval.targetDigest,
      approval.decision,
      approval.scope ?? null,
      approval.comment ?? null,
      JSON.stringify(approval.approverIds),
      approval.algorithm,
      approval.deviceBound ? 1 : 0,
      approval.signedAt,
    );
  }

  const ftsRows = await buildExpectedFtsRows(state, blobs, sql);
  for (const row of ftsRows) {
    await insertFtsRow(sql, row);
  }
}

/**
 * Incrementally applies ONLY added, modified, and removed paths from diffTrees(prevTree, nextTree)
 * to `files` and `search_fts` inside a transaction.
 */
export async function applyRefTreeDiffAndFts(
  sql: SqlExecutor,
  ref: string,
  prevTree: FileTree,
  nextTree: FileTree,
  blobs: ReadonlyMap<string, Uint8Array>,
): Promise<void> {
  const diff = diffTrees(prevTree, nextTree);
  for (const change of diff.entries) {
    if (change.kind === "removed") {
      await sql.exec("DELETE FROM files WHERE ref = ? AND path = ?", ref, change.path);
      await deleteFtsRow(sql, "file", ref, change.path);
      continue;
    }

    const entry = change.after!;
    if (change.kind === "added") {
      await sql.exec(
        "INSERT INTO files (ref, path, sha256, size, mode) VALUES (?, ?, ?, ?, ?)",
        ref,
        change.path,
        entry.sha256,
        entry.size,
        entry.mode,
      );
    } else {
      await sql.exec(
        "UPDATE files SET sha256 = ?, size = ?, mode = ? WHERE ref = ? AND path = ?",
        entry.sha256,
        entry.size,
        entry.mode,
        ref,
        change.path,
      );
      await deleteFtsRow(sql, "file", ref, change.path);
    }

    const bytes =
      blobs.get(entry.sha256) ?? (await readInlineBlob(sql, entry.sha256));
    await insertFtsRow(sql, {
      entity_kind: "file",
      entity_id: change.path,
      ref,
      title: change.path,
      body: buildFileFtsBody(entry, bytes),
    });
  }
}

async function recordArtifactDelegation(
  sql: SqlExecutor,
  artifactDigest: string,
  delegation: VerifiedDelegationAttribution,
): Promise<void> {
  await sql.exec(
    `INSERT OR REPLACE INTO artifact_delegations (
      artifact_digest, issuer_id, delegate_id, cert_digest, claims_json
    ) VALUES (?, ?, ?, ?, ?)`,
    artifactDigest,
    delegation.issuerId,
    delegation.delegateId,
    delegation.certDigest,
    delegation.claims !== undefined ? JSON.stringify(delegation.claims) : null,
  );
}

async function recordArtifactPolicy(
  sql: SqlExecutor,
  artifactDigest: string,
  policyDigest: string,
  policy?: Policy,
): Promise<void> {
  if (policy !== undefined) {
    await sql.exec(
      "INSERT OR IGNORE INTO policies (digest, policy_json) VALUES (?, ?)",
      policyDigest,
      JSON.stringify(policy),
    );
  }
  await sql.exec(
    "INSERT OR REPLACE INTO artifact_policies (artifact_digest, policy_digest) VALUES (?, ?)",
    artifactDigest,
    policyDigest,
  );
}

async function updatePolicyRefHead(
  sql: SqlExecutor,
  refUpdate: {
    readonly ref: string;
    readonly policy: Policy;
    readonly policyDigest: string;
    readonly updateActive: boolean;
  },
): Promise<void> {
  const row = (await sql
    .exec<{
      active_policy_json: string;
      active_policy_digest: string;
      policy_by_ref_json: string;
      policy_digest_by_ref_json: string;
    }>(
      `SELECT active_policy_json, active_policy_digest,
              policy_by_ref_json, policy_digest_by_ref_json
       FROM policy_state WHERE id = 1`,
    ))[0];
  if (!row) return;

  const policyByRef = JSON.parse(row.policy_by_ref_json) as Record<string, Policy>;
  const policyDigestByRef = JSON.parse(
    row.policy_digest_by_ref_json,
  ) as Record<string, string>;
  setOwn(policyByRef, refUpdate.ref, refUpdate.policy);
  setOwn(policyDigestByRef, refUpdate.ref, refUpdate.policyDigest);

  let activePolicyJson = row.active_policy_json;
  let activePolicyDigest = row.active_policy_digest;
  if (refUpdate.updateActive) {
    activePolicyJson = JSON.stringify(refUpdate.policy);
    activePolicyDigest = refUpdate.policyDigest;
  }

  await sql.exec(
    `UPDATE policy_state
     SET active_policy_json = ?,
         active_policy_digest = ?,
         policy_by_ref_json = ?,
         policy_digest_by_ref_json = ?
     WHERE id = 1`,
    activePolicyJson,
    activePolicyDigest,
    JSON.stringify(policyByRef),
    JSON.stringify(policyDigestByRef),
  );
}

export interface ApplyVerifiedArtifactInput {
  readonly entry: VerifiedArtifactEntry;
  readonly bedstoneId: string;
  readonly artifactPolicy: Policy;
  readonly artifactPolicyDigest: string;
  /** Present on commit/promote and on policy creating a brand-new ref. */
  readonly treeUpdate?: {
    readonly prevTree: FileTree;
    readonly nextTree: FileTree;
    readonly treeDigest: string;
  };
  /** Host ingest timestamp (ms) recorded on stages for TTL expiration independent of signed_at. */
  readonly ingestedAt?: number;
  /** Required only for inception to seed initial projection tables. */
  readonly inceptionState?: VerifiedRepoState;
}

/**
 * Incrementally applies a newly verified artifact against LIVE SQLite projection rows
 * inside a transaction, avoiding any stale pre-await snapshot overwrites.
 */
export async function applyVerifiedArtifact(
  sql: SqlExecutor,
  input: ApplyVerifiedArtifactInput,
  blobs: ReadonlyMap<string, Uint8Array>,
): Promise<boolean> {
  const { entry, artifactPolicy, artifactPolicyDigest, treeUpdate } = input;
  const { artifact, digest, verifiedSigners, delegation } = entry;

  if (delegation !== undefined && artifact.kind !== "inception") {
    await recordArtifactDelegation(sql, digest, delegation);
  }
  let protectedStagesChanged = false;
  if (artifact.kind !== "inception") {
    for (const refDigest of computeStageProtectedRefs(artifact)) {
      const updated = await sql.exec(
        "UPDATE stages SET protected_count = protected_count + 1 WHERE digest = ? RETURNING digest",
        refDigest,
      );
      if (updated.length > 0) {
        protectedStagesChanged = true;
      }
    }
  }

  switch (artifact.kind) {
    case "inception": {
      await rebuildDerivedProjections(sql, input.inceptionState!, blobs);
      return false;
    }

    case "policy": {
      const existingRef = (await sql
        .exec<{ ref: string; tree_digest: string }>(
          "SELECT ref, tree_digest FROM refs WHERE ref = ?",
          artifact.ref,
        ))[0];
      const treeDigest = existingRef
        ? existingRef.tree_digest
        : treeUpdate?.treeDigest ?? "";
      await sql.exec(
        `INSERT INTO refs (ref, head_digest, tree_digest, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(ref) DO UPDATE SET
           head_digest = excluded.head_digest,
           tree_digest = excluded.tree_digest,
           updated_at = excluded.updated_at`,
        artifact.ref,
        digest,
        treeDigest,
        artifact.signed_at,
      );
      if (!existingRef && treeUpdate) {
        await applyRefTreeDiffAndFts(sql, artifact.ref, {}, treeUpdate.nextTree, blobs);
      }
      await sql.exec(
        "INSERT OR REPLACE INTO policies (digest, policy_json) VALUES (?, ?)",
        digest,
        JSON.stringify(artifact.policy),
      );
      await sql.exec(
        "INSERT OR REPLACE INTO artifact_policies (artifact_digest, policy_digest) VALUES (?, ?)",
        digest,
        digest,
      );
      await updatePolicyRefHead(sql, {
        ref: artifact.ref,
        policy: artifact.policy,
        policyDigest: digest,
        updateActive: artifact.ref === "main" || artifact.ref === "policy",
      });
      break;
    }

    case "commit": {
      await sql.exec(
        `INSERT INTO refs (ref, head_digest, tree_digest, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(ref) DO UPDATE SET
           head_digest = excluded.head_digest,
           tree_digest = excluded.tree_digest,
           updated_at = excluded.updated_at`,
        artifact.ref,
        digest,
        artifact.tree_digest,
        artifact.signed_at,
      );
      await applyRefTreeDiffAndFts(
        sql,
        artifact.ref,
        treeUpdate?.prevTree ?? {},
        artifact.tree,
        blobs,
      );
      await recordArtifactPolicy(sql, digest, artifactPolicyDigest, artifactPolicy);
      await updatePolicyRefHead(sql, {
        ref: artifact.ref,
        policy: artifactPolicy,
        policyDigest: artifactPolicyDigest,
        updateActive: false,
      });
      break;
    }

    case "stage": {
      const ingestedAt = input.ingestedAt ?? artifact.signed_at;
      const expiresAt = computeStageExpiresAt(
        artifact.signed_at,
        ingestedAt,
        artifact.ttl_ms,
      );
      const primarySignerId = verifiedSigners[0] ?? null;
      const issuerId = delegation?.issuerId ?? null;
      const multiSigner = verifiedSigners.length > 1 ? 1 : 0;
      await sql.exec(
        `INSERT INTO stages (
          digest, stage_id, base_commit, policy_ref, tree_json, tree_digest, summary,
          author_ids_json, created_at, ingested_at, ttl_ms, expires_at, protected_count,
          primary_signer_id, issuer_id, multi_signer, target_ref, status, promoted_by_digest
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, 'open', NULL)`,
        digest,
        artifact.stage_id,
        artifact.base_commit,
        artifact.policy_ref,
        JSON.stringify(artifact.tree),
        artifact.tree_digest,
        artifact.summary,
        JSON.stringify(verifiedSigners),
        artifact.signed_at,
        ingestedAt,
        artifact.ttl_ms ?? null,
        expiresAt,
        primarySignerId,
        issuerId,
        multiSigner,
        artifact.target_ref ?? null,
      );
      await recordArtifactPolicy(sql, digest, artifact.policy_ref);
      await insertFtsRow(sql, {
        entity_kind: "stage",
        entity_id: digest,
        ref: artifact.target_ref ?? "",
        title: artifact.stage_id,
        body: stageFtsBody(artifact.summary),
      });
      break;
    }

    case "promote": {
      const parentDigest = artifact.parents[0]!;
      await sql.exec(
        `INSERT INTO refs (ref, head_digest, tree_digest, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(ref) DO UPDATE SET
           head_digest = excluded.head_digest,
           tree_digest = excluded.tree_digest,
           updated_at = excluded.updated_at`,
        artifact.ref,
        digest,
        artifact.tree_digest,
        artifact.signed_at,
      );
      await applyRefTreeDiffAndFts(
        sql,
        artifact.ref,
        treeUpdate?.prevTree ?? {},
        treeUpdate?.nextTree ?? {},
        blobs,
      );
      await sql.exec(
        "UPDATE stages SET status = 'promoted', promoted_by_digest = ? WHERE digest = ?",
        digest,
        artifact.stage_digest,
      );
      await sql.exec(
        `UPDATE stages
         SET status = 'superseded'
         WHERE digest != ?
           AND status = 'open'
           AND base_commit = ?
           AND (target_ref IS NULL OR target_ref = ?)`,
        artifact.stage_digest,
        parentDigest,
        artifact.ref,
      );
      await recordArtifactPolicy(sql, digest, artifactPolicyDigest, artifactPolicy);
      await updatePolicyRefHead(sql, {
        ref: artifact.ref,
        policy: artifactPolicy,
        policyDigest: artifactPolicyDigest,
        updateActive: false,
      });
      break;
    }

    case "ticket_delta": {
      const existingRow = (await sql
        .exec<{
          title: string;
          status: string;
          fields_json: string;
          linked_digests_json: string;
          comments_json: string;
          deltas_json: string;
          created_at: number;
        }>(
          `SELECT title, status, fields_json, linked_digests_json, comments_json, deltas_json, created_at
           FROM tickets WHERE ticket_id = ?`,
          artifact.ticket_id,
        ))[0];

      const mergedFields: Record<string, TicketFieldValue> = {};
      if (existingRow) {
        const parsedFields = JSON.parse(existingRow.fields_json) as Record<
          string,
          TicketFieldValue
        >;
        for (const [k, v] of Object.entries(parsedFields)) {
          setOwn(mergedFields, k, v);
        }
      }
      if (artifact.fields) {
        for (const [k, v] of Object.entries(artifact.fields)) {
          setOwn(mergedFields, k, v);
        }
      }
      const linkedSet = new Set<string>(
        existingRow ? (JSON.parse(existingRow.linked_digests_json) as string[]) : [],
      );
      if (artifact.linked_digests) {
        for (const d of artifact.linked_digests) {
          linkedSet.add(d);
        }
      }
      const comments: TicketComment[] = existingRow
        ? (JSON.parse(existingRow.comments_json) as TicketComment[])
        : [];
      if (artifact.comment !== undefined) {
        comments.push({
          digest,
          authorIds: [...verifiedSigners],
          body: artifact.comment,
          signedAt: artifact.signed_at,
          ...(delegation !== undefined ? { delegation } : {}),
        });
      }
      const deltas: string[] = existingRow
        ? (JSON.parse(existingRow.deltas_json) as string[])
        : [];
      deltas.push(digest);

      const ticket: TicketProjection = {
        ticketId: artifact.ticket_id,
        title: artifact.title ?? existingRow?.title ?? artifact.ticket_id,
        status: (artifact.status ?? existingRow?.status ?? "open") as TicketStatus,
        fields: mergedFields,
        linkedDigests: Array.from(linkedSet),
        comments,
        deltas,
        createdAt: existingRow?.created_at ?? artifact.signed_at,
        updatedAt: artifact.signed_at,
      };

      await sql.exec(
        `INSERT INTO tickets (
          ticket_id, title, status, fields_json, linked_digests_json,
          comments_json, deltas_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(ticket_id) DO UPDATE SET
          title = excluded.title,
          status = excluded.status,
          fields_json = excluded.fields_json,
          linked_digests_json = excluded.linked_digests_json,
          comments_json = excluded.comments_json,
          deltas_json = excluded.deltas_json,
          updated_at = excluded.updated_at`,
        ticket.ticketId,
        ticket.title,
        ticket.status,
        JSON.stringify(ticket.fields),
        JSON.stringify(ticket.linkedDigests),
        JSON.stringify(ticket.comments),
        JSON.stringify(ticket.deltas),
        ticket.createdAt,
        ticket.updatedAt,
      );
      await recordArtifactPolicy(sql, digest, artifact.policy_ref);
      await deleteFtsRow(sql, "ticket", "", ticket.ticketId);
      await insertFtsRow(sql, {
        entity_kind: "ticket",
        entity_id: ticket.ticketId,
        ref: "",
        title: ticket.title,
        body: ticketFtsBody(ticket),
      });
      break;
    }

    case "note": {
      const note: NoteProjection = {
        digest,
        policyRef: artifact.policy_ref,
        ...(artifact.title !== undefined ? { title: artifact.title } : {}),
        body: artifact.body,
        targetDigests: [...(artifact.target_digests ?? [])],
        tags: [...(artifact.tags ?? [])],
        authorIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
      };
      await sql.exec(
        `INSERT INTO notes (
          digest, policy_ref, title, body, target_digests_json, tags_json, author_ids_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        note.digest,
        note.policyRef,
        note.title ?? null,
        note.body,
        JSON.stringify(note.targetDigests),
        JSON.stringify(note.tags),
        JSON.stringify(note.authorIds),
        note.signedAt,
      );
      await recordArtifactPolicy(sql, digest, artifact.policy_ref);
      await insertFtsRow(sql, {
        entity_kind: "note",
        entity_id: note.digest,
        ref: "",
        title: note.title ?? "",
        body: noteFtsBody(note),
      });
      break;
    }

    case "alert": {
      const alert: AlertProjection = {
        digest,
        policyRef: artifact.policy_ref,
        severity: artifact.severity,
        code: artifact.code,
        message: artifact.message,
        targetDigests: [...artifact.target_digests],
        ...(artifact.evidence_ref !== undefined
          ? { evidenceRef: artifact.evidence_ref }
          : {}),
        ...(artifact.resolves_alert !== undefined
          ? { resolvesAlert: artifact.resolves_alert }
          : {}),
        resolved: false,
        authorIds: [...verifiedSigners],
        signedAt: artifact.signed_at,
      };
      await sql.exec(
        `INSERT INTO alerts (
          digest, policy_ref, severity, code, message, target_digests_json,
          evidence_ref, resolves_alert, resolved, resolved_by_digest,
          author_ids_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?)`,
        alert.digest,
        alert.policyRef,
        alert.severity,
        alert.code,
        alert.message,
        JSON.stringify(alert.targetDigests),
        alert.evidenceRef ?? null,
        alert.resolvesAlert ?? null,
        JSON.stringify(alert.authorIds),
        alert.signedAt,
      );
      if (artifact.resolves_alert !== undefined) {
        await sql.exec(
          "UPDATE alerts SET resolved = 1, resolved_by_digest = ? WHERE digest = ?",
          digest,
          artifact.resolves_alert,
        );
      }
      await recordArtifactPolicy(sql, digest, artifact.policy_ref);
      await insertFtsRow(sql, {
        entity_kind: "alert",
        entity_id: alert.digest,
        ref: "",
        title: alert.code,
        body: alertFtsBody(alert),
      });
      break;
    }

    case "approval": {
      const assurance = extractApprovalAssurance(artifact);
      await sql.exec(
        `INSERT INTO approvals (
          digest, policy_ref, target_digest, decision, scope, comment, approver_ids_json, algorithm, device_bound, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        digest,
        artifact.policy_ref,
        artifact.target_digest,
        artifact.decision,
        artifact.scope ?? null,
        artifact.comment ?? null,
        JSON.stringify(verifiedSigners),
        assurance.algorithm,
        assurance.deviceBound ? 1 : 0,
        artifact.signed_at,
      );
      await recordArtifactPolicy(sql, digest, artifact.policy_ref);
      break;
    }
  }
  return protectedStagesChanged;
}

export interface SnapshotProjectionResult {
  readonly projection: Partial<RepoProjection>;
  readonly inceptionDigest: string | null;
  readonly parseCorruptionFields: readonly string[];
}

/**
 * Reads the current derived projection tables from SQLite for V7 divergence comparison
 * or getState() queries. Tolerates corrupted JSON in derived tables by recording them
 * in parseCorruptionFields so verifyAndRebuild() can detect and repair them.
 */
export async function readDerivedProjection(
  sql: SqlExecutor,
  options?: { readonly includeTrees?: boolean },
): Promise<SnapshotProjectionResult> {
  const includeTrees = options?.includeTrees !== false;
  const corruptFields: string[] = [];

  const policyRow = (await sql
    .exec<{
      bedstone_id: string;
      rp_id: string;
      allowed_origins_json: string;
      inception_digest: string;
      active_policy_json: string;
      active_policy_digest: string;
      policy_by_ref_json: string;
      policy_digest_by_ref_json: string;
    }>(
      `SELECT bedstone_id, rp_id, allowed_origins_json, inception_digest,
              active_policy_json, active_policy_digest,
              policy_by_ref_json, policy_digest_by_ref_json
       FROM policy_state WHERE id = 1`,
    ))[0];

  const projection: Record<string, unknown> = {};
  let inceptionDigest: string | null = null;

  if (policyRow) {
    projection["bedstoneId"] = policyRow.bedstone_id;
    projection["rpId"] = policyRow.rp_id;
    projection["activePolicyDigest"] = policyRow.active_policy_digest;
    inceptionDigest = policyRow.inception_digest;
    try {
      projection["allowedOrigins"] = JSON.parse(
        policyRow.allowed_origins_json,
      ) as string[];
    } catch {
      corruptFields.push("allowedOrigins");
    }
    try {
      projection["activePolicy"] = JSON.parse(policyRow.active_policy_json) as Policy;
    } catch {
      corruptFields.push("activePolicy");
    }
    try {
      projection["policyByRef"] = JSON.parse(policyRow.policy_by_ref_json) as Record<
        string,
        Policy
      >;
    } catch {
      corruptFields.push("policyByRef");
    }
    try {
      projection["policyDigestByRef"] = JSON.parse(
        policyRow.policy_digest_by_ref_json,
      ) as Record<string, string>;
    } catch {
      corruptFields.push("policyDigestByRef");
    }

    const policiesByDigest = new Map<string, Policy>();
    let policiesCorrupt = false;
    try {
      for (const pRow of await sql
        .exec<{ digest: string; policy_json: string }>(
          "SELECT digest, policy_json FROM policies",
        )) {
        policiesByDigest.set(pRow.digest, JSON.parse(pRow.policy_json) as Policy);
      }
    } catch {
      policiesCorrupt = true;
    }

    const policyAtArtifact: Record<string, Policy> = {};
    const policyDigestAtArtifact: Record<string, string> = {};
    let missingReferencedPolicy = false;
    try {
      for (const apRow of await sql
        .exec<{ artifact_digest: string; policy_digest: string }>(
          "SELECT artifact_digest, policy_digest FROM artifact_policies",
        )) {
        setOwn(policyDigestAtArtifact, apRow.artifact_digest, apRow.policy_digest);
        const resolved = policiesByDigest.get(apRow.policy_digest);
        if (resolved !== undefined) {
          setOwn(policyAtArtifact, apRow.artifact_digest, resolved);
        } else {
          missingReferencedPolicy = true;
        }
      }
      projection["policyDigestAtArtifact"] = policyDigestAtArtifact;
      if (policiesCorrupt || missingReferencedPolicy) {
        corruptFields.push("policyAtArtifact");
      } else {
        projection["policyAtArtifact"] = policyAtArtifact;
      }
    } catch {
      corruptFields.push("policyAtArtifact");
      corruptFields.push("policyDigestAtArtifact");
    }
  } else {
    corruptFields.push("policy_state");
  }

  const refs: Record<string, string> = {};
  const trees: Record<string, Record<string, { sha256: string; size: number; mode: string }>> = {};
  for (const r of await sql
    .exec<{ ref: string; head_digest: string }>("SELECT ref, head_digest FROM refs")) {
    setOwn(refs, r.ref, r.head_digest);
    if (includeTrees) {
      setOwn(trees, r.ref, {});
    }
  }
  if (includeTrees) {
    for (const f of await sql
      .exec<{ ref: string; path: string; sha256: string; size: number; mode: string }>(
        "SELECT ref, path, sha256, size, mode FROM files",
      )) {
      if (!Object.hasOwn(trees, f.ref)) {
        setOwn(trees, f.ref, {});
      }
      setOwn(trees[f.ref]!, f.path, {
        sha256: f.sha256,
        size: f.size,
        mode: f.mode,
      });
    }
    projection["trees"] = trees;
  }
  projection["refs"] = refs;

  const delegationsByDigest = new Map<string, VerifiedDelegationAttribution>();
  try {
    for (const d of await sql
      .exec<{
        artifact_digest: string;
        issuer_id: string;
        delegate_id: string;
        cert_digest: string;
        claims_json: string | null;
      }>("SELECT artifact_digest, issuer_id, delegate_id, cert_digest, claims_json FROM artifact_delegations")) {
      const claims =
        d.claims_json !== null
          ? (JSON.parse(d.claims_json) as Readonly<Record<string, string>>)
          : undefined;
      delegationsByDigest.set(d.artifact_digest, {
        issuerId: d.issuer_id,
        delegateId: d.delegate_id,
        certDigest: d.cert_digest,
        ...(claims !== undefined ? { claims } : {}),
      });
    }
  } catch {
    corruptFields.push("artifact_delegations");
  }

  const stages: Record<string, StageProjection> = {};
  try {
    for (const s of await sql
      .exec<{
        digest: string;
        stage_id: string;
        base_commit: string;
        policy_ref: string;
        tree_json: string;
        tree_digest: string;
        summary: string;
        author_ids_json: string;
        created_at: number;
        ttl_ms: number | null;
        target_ref: string | null;
        status: string;
        promoted_by_digest: string | null;
      }>("SELECT * FROM stages")) {
      const del = delegationsByDigest.get(s.digest);
      stages[s.digest] = {
        digest: s.digest,
        stageId: s.stage_id,
        baseCommit: s.base_commit,
        policyRef: s.policy_ref,
        tree: JSON.parse(s.tree_json) as FileTree,
        treeDigest: s.tree_digest,
        summary: s.summary,
        authorIds: JSON.parse(s.author_ids_json) as string[],
        signedAt: s.created_at,
        ...(s.ttl_ms !== null ? { ttlMs: s.ttl_ms } : {}),
        ...(s.target_ref !== null ? { targetRef: s.target_ref } : {}),
        status: s.status as StageProjection["status"],
        ...(s.promoted_by_digest !== null
          ? { promotedByDigest: s.promoted_by_digest }
          : {}),
        ...(del !== undefined ? { delegation: del } : {}),
      };
    }
    projection["stages"] = stages;
  } catch {
    corruptFields.push("stages");
  }

  const tickets: Record<string, TicketProjection> = {};
  try {
    for (const t of await sql
      .exec<{
        ticket_id: string;
        title: string;
        status: string;
        fields_json: string;
        linked_digests_json: string;
        comments_json: string;
        deltas_json: string;
        created_at: number;
        updated_at: number;
      }>("SELECT * FROM tickets")) {
      const deltas = JSON.parse(t.deltas_json) as string[];
      const lastDelta = deltas.length > 0 ? deltas[deltas.length - 1] : undefined;
      const lastDel =
        lastDelta !== undefined ? delegationsByDigest.get(lastDelta) : undefined;
      setOwn(tickets, t.ticket_id, {
        ticketId: t.ticket_id,
        title: t.title,
        status: t.status as TicketStatus,
        fields: JSON.parse(t.fields_json) as Record<string, TicketFieldValue>,
        linkedDigests: JSON.parse(t.linked_digests_json) as string[],
        comments: JSON.parse(t.comments_json) as TicketComment[],
        deltas,
        ...(lastDelta !== undefined ? { lastDeltaDigest: lastDelta } : {}),
        createdAt: t.created_at,
        updatedAt: t.updated_at,
        ...(lastDel !== undefined ? { delegation: lastDel } : {}),
      });
    }
    projection["tickets"] = tickets;
  } catch {
    corruptFields.push("tickets");
  }

  const notes: NoteProjection[] = [];
  try {
    for (const n of await sql
      .exec<{
        digest: string;
        policy_ref: string;
        title: string | null;
        body: string;
        target_digests_json: string;
        tags_json: string;
        author_ids_json: string;
        created_at: number;
      }>("SELECT * FROM notes ORDER BY rowid ASC")) {
      const del = delegationsByDigest.get(n.digest);
      notes.push({
        digest: n.digest,
        policyRef: n.policy_ref,
        ...(n.title !== null ? { title: n.title } : {}),
        body: n.body,
        targetDigests: JSON.parse(n.target_digests_json) as string[],
        tags: JSON.parse(n.tags_json) as string[],
        authorIds: JSON.parse(n.author_ids_json) as string[],
        signedAt: n.created_at,
        ...(del !== undefined ? { delegation: del } : {}),
      });
    }
    projection["notes"] = notes;
  } catch {
    corruptFields.push("notes");
  }

  const alerts: Record<string, AlertProjection> = {};
  try {
    for (const a of await sql
      .exec<{
        digest: string;
        policy_ref: string;
        severity: string;
        code: string;
        message: string;
        target_digests_json: string;
        evidence_ref: string | null;
        resolves_alert: string | null;
        resolved: number;
        resolved_by_digest: string | null;
        author_ids_json: string;
        created_at: number;
      }>("SELECT * FROM alerts")) {
      const del = delegationsByDigest.get(a.digest);
      alerts[a.digest] = {
        digest: a.digest,
        policyRef: a.policy_ref,
        severity: a.severity as AlertSeverity,
        code: a.code,
        message: a.message,
        targetDigests: JSON.parse(a.target_digests_json) as string[],
        ...(a.evidence_ref !== null ? { evidenceRef: a.evidence_ref } : {}),
        ...(a.resolves_alert !== null ? { resolvesAlert: a.resolves_alert } : {}),
        resolved: a.resolved !== 0,
        ...(a.resolved_by_digest !== null
          ? { resolvedByDigest: a.resolved_by_digest }
          : {}),
        authorIds: JSON.parse(a.author_ids_json) as string[],
        signedAt: a.created_at,
        ...(del !== undefined ? { delegation: del } : {}),
      };
    }
    projection["alerts"] = alerts;
  } catch {
    corruptFields.push("alerts");
  }

  const approvals: ApprovalProjection[] = [];
  try {
    let approvalsCorrupt = false;
    for (const ap of await sql
      .exec<{
        digest: string;
        policy_ref: string;
        target_digest: string;
        decision: string;
        scope: string | null;
        comment: string | null;
        approver_ids_json: string;
        algorithm: string | null;
        device_bound: number;
        created_at: number;
      }>("SELECT ap.digest, ap.policy_ref, ap.target_digest, ap.decision, ap.scope, ap.comment, ap.approver_ids_json, ap.algorithm, ap.device_bound, ap.created_at FROM approvals ap JOIN artifacts a ON a.digest = ap.digest ORDER BY a.seq ASC")) {
      if (ap.algorithm !== "ed25519" && ap.algorithm !== "webauthn-es256") {
        approvalsCorrupt = true;
        continue;
      }
      approvals.push({
        digest: ap.digest,
        policyRef: ap.policy_ref,
        targetDigest: ap.target_digest,
        decision: ap.decision as ApprovalDecision,
        ...(ap.scope !== null ? { scope: ap.scope } : {}),
        ...(ap.comment !== null ? { comment: ap.comment } : {}),
        approverIds: JSON.parse(ap.approver_ids_json) as string[],
        algorithm: ap.algorithm,
        deviceBound: ap.device_bound !== 0,
        signedAt: ap.created_at,
      });
    }
    if (approvalsCorrupt) {
      corruptFields.push("approvals");
    } else {
      projection["approvals"] = approvals;
    }
  } catch {
    corruptFields.push("approvals");
  }

  return {
    projection: projection as Partial<RepoProjection>,
    inceptionDigest,
    parseCorruptionFields: corruptFields,
  };
}

const CHECKED_PROJECTION_FIELDS: readonly (keyof RepoProjection)[] = [
  "bedstoneId",
  "rpId",
  "allowedOrigins",
  "refs",
  "trees",
  "activePolicy",
  "activePolicyDigest",
  "policyByRef",
  "policyDigestByRef",
  "policyAtArtifact",
  "policyDigestAtArtifact",
  "stages",
  "tickets",
  "notes",
  "alerts",
  "approvals",
];

/**
 * Compares the current SQLite derived tables + search_fts against a verified RepoProjection
 * using @bedstone/core's verifyProjectionIntegrity and canonical FTS5 row comparison.
 */
export async function detectProjectionDivergence(
  sql: SqlExecutor,
  verified: VerifiedRepoState,
  blobs: ReadonlyMap<string, Uint8Array>,
  stageIngestedAt?: ReadonlyMap<string, number>,
): Promise<readonly string[]> {
  const snapshot = await readDerivedProjection(sql);
  const divergent = new Set<string>(snapshot.parseCorruptionFields);

  for (const field of CHECKED_PROJECTION_FIELDS) {
    if (divergent.has(field)) continue;
    const claimedValue = snapshot.projection[field];
    if (claimedValue === undefined) {
      divergent.add(field);
      continue;
    }
    const check = verifyProjectionIntegrity(verified, {
      [field]: claimedValue,
    } as Partial<RepoProjection>);
    if (!check.ok) {
      divergent.add(field);
    }
  }

  // Also detect artifact_delegations divergence
  if (!divergent.has("artifact_delegations")) {
    const expectedDelegations: Record<string, VerifiedDelegationAttribution> = {};
    for (const artEntry of verified.artifacts) {
      if (artEntry.delegation !== undefined) {
        setOwn(expectedDelegations, artEntry.digest, artEntry.delegation);
      }
    }
    const actualDelegations: Record<string, VerifiedDelegationAttribution> = {};
    try {
      for (const row of await sql
        .exec<{
          artifact_digest: string;
          issuer_id: string;
          delegate_id: string;
          cert_digest: string;
          claims_json: string | null;
        }>("SELECT artifact_digest, issuer_id, delegate_id, cert_digest, claims_json FROM artifact_delegations")) {
        const claims =
          row.claims_json !== null
            ? (JSON.parse(row.claims_json) as Readonly<Record<string, string>>)
            : undefined;
        setOwn(actualDelegations, row.artifact_digest, {
          issuerId: row.issuer_id,
          delegateId: row.delegate_id,
          certDigest: row.cert_digest,
          ...(claims !== undefined ? { claims } : {}),
        });
      }
      const expDelJcs = canonicalizeJcs(expectedDelegations);
      const actDelJcs = canonicalizeJcs(actualDelegations);
      if (!expDelJcs.ok || !actDelJcs.ok || expDelJcs.value !== actDelJcs.value) {
        divergent.add("artifact_delegations");
      }
    } catch {
      divergent.add("artifact_delegations");
    }
  }

  // Also detect search_fts divergence
  const expectedFts = await buildExpectedFtsRows(verified, blobs, sql);
  const actualFtsRows = await sql
    .exec<{
      entity_kind: string;
      entity_id: string;
      ref: string;
      title: string;
      body: string;
    }>(
      "SELECT entity_kind, entity_id, ref, title, body FROM search_fts ORDER BY entity_kind, ref, entity_id, title, body",
    );
  const ftsSortKey = (row: {
    entity_kind: string;
    ref: string;
    entity_id: string;
    title: string;
    body: string;
  }): string =>
    `${row.entity_kind}\u0000${row.ref}\u0000${row.entity_id}\u0000${row.title}\u0000${row.body}`;
  const sortedExpectedFts = [...expectedFts].sort((a, b) =>
    compareUtf16CodeUnits(ftsSortKey(a), ftsSortKey(b)),
  );
  const sortedActualFts = [...actualFtsRows].sort((a, b) =>
    compareUtf16CodeUnits(ftsSortKey(a), ftsSortKey(b)),
  );
  const expJcs = canonicalizeJcs(sortedExpectedFts);
  const actJcs = canonicalizeJcs(sortedActualFts);
  if (!expJcs.ok || !actJcs.ok || expJcs.value !== actJcs.value) {
    divergent.add("search_fts");
  }

  // Verify search_fts_keys matches search_fts rowids
  if (!divergent.has("search_fts")) {
    try {
      const ftsRowIds = await sql
        .exec<{
          rowid: number;
          entity_kind: string;
          ref: string;
          entity_id: string;
        }>(
          "SELECT rowid, entity_kind, ref, entity_id FROM search_fts ORDER BY entity_kind, ref, entity_id",
        );
      const keyRows = await sql
        .exec<{
          fts_rowid: number;
          entity_kind: string;
          ref: string;
          entity_id: string;
        }>(
          "SELECT fts_rowid, entity_kind, ref, entity_id FROM search_fts_keys ORDER BY entity_kind, ref, entity_id",
        );
      if (
        ftsRowIds.length !== keyRows.length ||
        ftsRowIds.some((r, idx) => {
          const k = keyRows[idx]!;
          return (
            r.rowid !== k.fts_rowid ||
            r.entity_kind !== k.entity_kind ||
            r.ref !== k.ref ||
            r.entity_id !== k.entity_id
          );
        })
      ) {
        divergent.add("search_fts");
      }
    } catch {
      divergent.add("search_fts");
    }
  }

  // Verify indexed stage expiry / protection / signer columns match authoritative artifacts
  if (!divergent.has("stages")) {
    try {
      const expectedProtected = new Map<string, number>();
      for (const artEntry of verified.artifacts) {
        for (const refDigest of computeStageProtectedRefs(artEntry.artifact)) {
          expectedProtected.set(
            refDigest,
            (expectedProtected.get(refDigest) ?? 0) + 1,
          );
        }
      }
      const actualStageMeta = await sql
        .exec<{
          digest: string;
          ingested_at: number | null;
          expires_at: number | null;
          protected_count: number;
          primary_signer_id: string | null;
          issuer_id: string | null;
          multi_signer: number;
        }>(
          "SELECT digest, ingested_at, expires_at, protected_count, primary_signer_id, issuer_id, multi_signer FROM stages",
        );
      for (const row of actualStageMeta) {
        const expStage = Object.hasOwn(verified.stages, row.digest)
          ? verified.stages[row.digest]
          : undefined;
        if (!expStage) {
          divergent.add("stages");
          break;
        }
        const ingestedAt =
          stageIngestedAt?.get(row.digest) ?? row.ingested_at ?? expStage.signedAt;
        const expExpiresAt = computeStageExpiresAt(
          expStage.signedAt,
          ingestedAt,
          expStage.ttlMs,
        );
        const expProt = expectedProtected.get(row.digest) ?? 0;
        const expPrimary = expStage.authorIds[0] ?? null;
        const expIssuer = expStage.delegation?.issuerId ?? null;
        const expMulti = expStage.authorIds.length > 1 ? 1 : 0;
        if (
          row.expires_at !== expExpiresAt ||
          row.protected_count !== expProt ||
          row.primary_signer_id !== expPrimary ||
          row.issuer_id !== expIssuer ||
          row.multi_signer !== expMulti
        ) {
          divergent.add("stages");
          break;
        }
      }
    } catch {
      divergent.add("stages");
    }
  }

  return Array.from(divergent);
}

export function readRepoStateResponse(
  sql: SqlExecutor,
  options?: { readonly includeTrees?: true },
): Promise<Result<RepoStateResponse, BedstoneError>>;
export function readRepoStateResponse(
  sql: SqlExecutor,
  options: { readonly includeTrees: false },
): Promise<Result<RepoStateWithoutTreesResponse, BedstoneError>>;
export function readRepoStateResponse(
  sql: SqlExecutor,
  options?: { readonly includeTrees?: boolean },
): Promise<Result<RepoStateResponse | RepoStateWithoutTreesResponse, BedstoneError>>;
export async function readRepoStateResponse(
  sql: SqlExecutor,
  options?: { readonly includeTrees?: boolean },
): Promise<Result<RepoStateResponse | RepoStateWithoutTreesResponse, BedstoneError>> {
  const includeTrees = options?.includeTrees !== false;
  const snapshot = await readDerivedProjection(sql, { includeTrees });
  if (
    snapshot.parseCorruptionFields.length > 0 ||
    !snapshot.inceptionDigest ||
    !snapshot.projection.bedstoneId ||
    !snapshot.projection.rpId ||
    !snapshot.projection.allowedOrigins ||
    !snapshot.projection.activePolicy ||
    !snapshot.projection.activePolicyDigest
  ) {
    const count =
      (await sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts"))[0]
        ?.cnt ?? 0;
    if (count === 0) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }
    return err({
      code: "CorruptProjection",
      message: `Derived projection tables are corrupt or incomplete (${snapshot.parseCorruptionFields.join(", ")}); run verifyAndRebuild()`,
      field: snapshot.parseCorruptionFields[0],
    });
  }

  const artifactCount =
    (await sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts"))[0]
      ?.cnt ?? 0;
  const pendingOutboxCount =
    (await sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL",
      ))[0]?.cnt ?? 0;

  const base: RepoStateWithoutTreesResponse = {
    bedstoneId: snapshot.projection.bedstoneId,
    rpId: snapshot.projection.rpId,
    allowedOrigins: snapshot.projection.allowedOrigins,
    inceptionDigest: snapshot.inceptionDigest,
    refs: snapshot.projection.refs ?? {},
    activePolicy: snapshot.projection.activePolicy,
    activePolicyDigest: snapshot.projection.activePolicyDigest,
    policyByRef: snapshot.projection.policyByRef ?? {},
    stages: snapshot.projection.stages ?? {},
    tickets: snapshot.projection.tickets ?? {},
    notes: snapshot.projection.notes ?? [],
    alerts: snapshot.projection.alerts ?? {},
    approvals: snapshot.projection.approvals ?? [],
    artifactCount,
    pendingOutboxCount,
  };

  if (!includeTrees) {
    return ok(base);
  }

  return ok({
    ...base,
    trees: snapshot.projection.trees ?? {},
  });
}

/**
 * Lightweight cold-bootstrap summary: reads policy_state, refs, and indexed entity counts
 * without loading file trees, stage trees, or full policy JSON payloads.
 */
export async function readRefsSummary(
  sql: SqlExecutor,
): Promise<Result<RefsSummaryResponse, BedstoneError>> {
  const policyRow = (await sql
    .exec<{
      bedstone_id: string;
      rp_id: string;
      allowed_origins_json: string;
      inception_digest: string;
      active_policy_digest: string;
    }>(
      `SELECT bedstone_id, rp_id, allowed_origins_json, inception_digest, active_policy_digest
       FROM policy_state WHERE id = 1`,
    ))[0];

  if (!policyRow) {
    const count =
      (await sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts"))[0]
        ?.cnt ?? 0;
    if (count === 0) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }
    return err({
      code: "CorruptProjection",
      message: "Derived policy_state projection is missing; run verifyAndRebuild()",
      field: "policy_state",
    });
  }

  let allowedOrigins: string[];
  try {
    allowedOrigins = JSON.parse(policyRow.allowed_origins_json) as string[];
  } catch {
    return err({
      code: "CorruptProjection",
      message: "Derived allowedOrigins projection is corrupt; run verifyAndRebuild()",
      field: "allowedOrigins",
    });
  }

  const refs: Record<string, string> = {};
  const filesCountByRef: Record<string, number> = {};
  for (const r of await sql
    .exec<{ ref: string; head_digest: string }>(
      "SELECT ref, head_digest FROM refs ORDER BY ref ASC",
    )) {
    setOwn(refs, r.ref, r.head_digest);
    setOwn(filesCountByRef, r.ref, 0);
  }

  for (const fc of await sql
    .exec<{ ref: string; cnt: number }>(
      "SELECT ref, COUNT(*) AS cnt FROM files GROUP BY ref",
    )) {
    setOwn(filesCountByRef, fc.ref, fc.cnt);
  }

  const artifactCount =
    (await sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts"))[0]
      ?.cnt ?? 0;
  const openStagesCount =
    (await sql
      .exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM stages WHERE status = 'open'",
      ))[0]?.cnt ?? 0;
  const ticketsCount =
    (await sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM tickets"))[0]
      ?.cnt ?? 0;
  const notesCount =
    (await sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM notes"))[0]
      ?.cnt ?? 0;
  const alertsCount =
    (await sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM alerts"))[0]
      ?.cnt ?? 0;
  const approvalsCount =
    (await sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM approvals"))[0]?.cnt ?? 0;

  return ok({
    bedstoneId: policyRow.bedstone_id,
    inceptionDigest: policyRow.inception_digest,
    rpId: policyRow.rp_id,
    allowedOrigins,
    refs,
    activePolicyDigest: policyRow.active_policy_digest,
    artifactCount,
    filesCountByRef,
    openStagesCount,
    ticketsCount,
    notesCount,
    alertsCount,
    approvalsCount,
  });
}

export async function querySearchFts(
  sql: SqlExecutor,
  req: SearchRequest,
): Promise<Result<SearchResponse, BedstoneError>> {
  if (req.query.length > MAX_SEARCH_QUERY_CHARS) {
    return err({
      code: "InvalidManifest",
      message: `Search query exceeds maximum length of ${MAX_SEARCH_QUERY_CHARS} characters`,
      path: "query",
    });
  }
  const trimmed = req.query.trim();
  if (trimmed.length === 0) {
    return ok({ query: req.query, hits: [] });
  }
  const limit = Math.min(Math.max(Math.trunc(req.limit ?? 25), 1), 200);

  const clauses: string[] = ["search_fts MATCH ?"];
  const params: unknown[] = [trimmed];
  if (req.kind !== undefined) {
    clauses.push("entity_kind = ?");
    params.push(req.kind);
  }
  if (req.ref !== undefined) {
    clauses.push("ref = ?");
    params.push(req.ref);
  }
  params.push(limit);

  try {
    const rows = await sql
      .exec<{
        entity_kind: string;
        entity_id: string;
        ref: string;
        title: string;
        snippet: string;
        rank: number;
      }>(
        `SELECT entity_kind, entity_id, ref, title,
                snippet(search_fts, 4, '[', ']', '...', 16) AS snippet,
                bm25(search_fts) AS rank
         FROM search_fts
         WHERE ${clauses.join(" AND ")}
         ORDER BY rank ASC
         LIMIT ?`,
        ...params,
      );

    const hits: SearchHit[] = rows.map((r) => ({
      entityKind: r.entity_kind as SearchEntityKind,
      entityId: r.entity_id,
      ...(r.ref.length > 0 ? { ref: r.ref } : {}),
      title: r.title,
      snippet: r.snippet,
      rank: r.rank,
    }));

    return ok({ query: req.query, hits });
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Invalid FTS5 search query",
      path: "query",
    });
  }
}
