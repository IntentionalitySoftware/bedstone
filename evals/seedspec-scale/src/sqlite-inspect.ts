import { readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export interface SqliteStorageBreakdown {
  readonly sqliteFilePath: string | null;
  readonly sqliteDiskBytes: number;
  readonly sqliteMainBytes: number;
  readonly sqliteWalBytes: number;
  readonly sqlitePageCount: number;
  readonly sqlitePageSize: number;
  readonly sqliteLogicalBytes: number;
  readonly sqliteFreelistBytes: number;
  readonly r2FileCount: number;
  readonly r2DiskBytes: number;
  readonly tables: {
    readonly artifactsCount: number;
    readonly artifactsRawJsonBytes: number;
    readonly artifactsMaxRawJsonBytes: number;
    readonly artifactsByKind: Record<string, { readonly count: number; readonly rawJsonBytes: number }>;
    readonly inlineBlobsCount: number;
    readonly inlineBlobsBytes: number;
    readonly filesCount: number;
    readonly filesEstBytes: number;
    readonly stagesCount: number;
    readonly stagesTreeJsonBytes: number;
    readonly ticketsCount: number;
    readonly notesCount: number;
    readonly outboxCount: number;
    readonly policyStateBytes: number;
    readonly policyAtArtifactJsonBytes: number;
    readonly searchFtsShadowBytes: number;
  };
}

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (e.isFile()) {
      out.push(full);
    }
  }
  return out;
}

/**
 * Inspects a Miniflare/workerd persistent state directory to measure exact DO SQLite DB
 * size on disk, per-table byte breakdown (via Node 24's built-in node:sqlite), and
 * exact R2 spillover storage on disk.
 */
export function inspectPersistDirectory(persistDir: string): SqliteStorageBreakdown {
  const allFiles = walkFiles(persistDir);
  let sqliteFilePath: string | null = null;
  let sqliteMainBytes = 0;
  let sqliteWalBytes = 0;
  let sqliteShmBytes = 0;
  let r2FileCount = 0;
  let r2DiskBytes = 0;

  for (const f of allFiles) {
    const st = statSync(f);
    if (f.includes("/do/") && f.endsWith(".sqlite")) {
      // Pick the largest DO sqlite file (the active repo DO)
      if (st.size >= sqliteMainBytes) {
        sqliteFilePath = f;
        sqliteMainBytes = st.size;
      }
    } else if (f.includes("/do/") && f.endsWith(".sqlite-wal")) {
      sqliteWalBytes += st.size;
    } else if (f.includes("/do/") && f.endsWith(".sqlite-shm")) {
      sqliteShmBytes += st.size;
    } else if (f.includes("/r2/") && f.includes("/blobs/")) {
      r2FileCount++;
      r2DiskBytes += st.size;
    }
  }

  const emptyTables: SqliteStorageBreakdown["tables"] = {
    artifactsCount: 0,
    artifactsRawJsonBytes: 0,
    artifactsMaxRawJsonBytes: 0,
    artifactsByKind: {},
    inlineBlobsCount: 0,
    inlineBlobsBytes: 0,
    filesCount: 0,
    filesEstBytes: 0,
    stagesCount: 0,
    stagesTreeJsonBytes: 0,
    ticketsCount: 0,
    notesCount: 0,
    outboxCount: 0,
    policyStateBytes: 0,
    policyAtArtifactJsonBytes: 0,
    searchFtsShadowBytes: 0,
  };

  if (!sqliteFilePath) {
    return {
      sqliteFilePath: null,
      sqliteDiskBytes: sqliteMainBytes + sqliteWalBytes + sqliteShmBytes,
      sqliteMainBytes,
      sqliteWalBytes,
      sqlitePageCount: 0,
      sqlitePageSize: 0,
      sqliteLogicalBytes: 0,
      sqliteFreelistBytes: 0,
      r2FileCount,
      r2DiskBytes,
      tables: emptyTables,
    };
  }

  const db = new DatabaseSync(sqliteFilePath, { readOnly: true });
  try {
    const pageCount =
      (db.prepare("PRAGMA page_count").get() as { page_count?: number } | undefined)?.page_count ?? 0;
    const pageSize =
      (db.prepare("PRAGMA page_size").get() as { page_size?: number } | undefined)?.page_size ?? 4096;
    const freelistCount =
      (db.prepare("PRAGMA freelist_count").get() as { freelist_count?: number } | undefined)
        ?.freelist_count ?? 0;

    const artAgg = db
      .prepare(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(LENGTH(CAST(raw_json AS BLOB))), 0) AS bytes, COALESCE(MAX(LENGTH(CAST(raw_json AS BLOB))), 0) AS max_bytes FROM artifacts",
      )
      .get() as { cnt: number; bytes: number; max_bytes: number };

    const kindRows = db
      .prepare(
        "SELECT kind, COUNT(*) AS cnt, COALESCE(SUM(LENGTH(CAST(raw_json AS BLOB))), 0) AS bytes FROM artifacts GROUP BY kind",
      )
      .all() as { kind: string; cnt: number; bytes: number }[];
    const artifactsByKind: Record<string, { readonly count: number; readonly rawJsonBytes: number }> = {};
    for (const r of kindRows) {
      artifactsByKind[r.kind] = { count: r.cnt, rawJsonBytes: r.bytes };
    }

    const blobAgg = db
      .prepare("SELECT COUNT(*) AS cnt, COALESCE(SUM(LENGTH(bytes)), 0) AS bytes FROM inline_blobs")
      .get() as { cnt: number; bytes: number };

    const filesAgg = db
      .prepare(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(LENGTH(ref) + LENGTH(path) + LENGTH(sha256) + LENGTH(mode) + 8), 0) AS bytes FROM files",
      )
      .get() as { cnt: number; bytes: number };

    const stagesAgg = db
      .prepare(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(LENGTH(CAST(tree_json AS BLOB))), 0) AS bytes FROM stages",
      )
      .get() as { cnt: number; bytes: number };

    const ticketsCount =
      (db.prepare("SELECT COUNT(*) AS cnt FROM tickets").get() as { cnt: number }).cnt;
    const notesCount =
      (db.prepare("SELECT COUNT(*) AS cnt FROM notes").get() as { cnt: number }).cnt;
    const outboxCount =
      (db.prepare("SELECT COUNT(*) AS cnt FROM event_outbox").get() as { cnt: number }).cnt;

    const psCols = new Set(
      (db.prepare("PRAGMA table_info(policy_state)").all() as { name: string }[]).map(
        (c) => c.name,
      ),
    );
    let policyStateBytes = 0;
    let policyAtArtifactJsonBytes = 0;
    if (psCols.has("policy_at_artifact_json")) {
      const psRow = db
        .prepare(
          `SELECT
            COALESCE(LENGTH(CAST(active_policy_json AS BLOB)), 0) +
            COALESCE(LENGTH(CAST(policy_by_ref_json AS BLOB)), 0) +
            COALESCE(LENGTH(CAST(policy_digest_by_ref_json AS BLOB)), 0) +
            COALESCE(LENGTH(CAST(policy_at_artifact_json AS BLOB)), 0) +
            COALESCE(LENGTH(CAST(policy_digest_at_artifact_json AS BLOB)), 0) AS total_bytes,
            COALESCE(LENGTH(CAST(policy_at_artifact_json AS BLOB)), 0) AS paa_bytes
          FROM policy_state WHERE id = 1`,
        )
        .get() as { total_bytes: number; paa_bytes: number } | undefined;
      policyStateBytes = psRow?.total_bytes ?? 0;
      policyAtArtifactJsonBytes = psRow?.paa_bytes ?? 0;
    } else {
      const psRow = db
        .prepare(
          `SELECT
            COALESCE(LENGTH(CAST(active_policy_json AS BLOB)), 0) +
            COALESCE(LENGTH(CAST(policy_by_ref_json AS BLOB)), 0) +
            COALESCE(LENGTH(CAST(policy_digest_by_ref_json AS BLOB)), 0) AS total_bytes
          FROM policy_state WHERE id = 1`,
        )
        .get() as { total_bytes: number } | undefined;
      let normalizedBytes = 0;
      try {
        const polRow = db
          .prepare(
            "SELECT COALESCE(SUM(LENGTH(digest) + LENGTH(CAST(policy_json AS BLOB))), 0) AS bytes FROM policies",
          )
          .get() as { bytes: number };
        const apRow = db
          .prepare(
            "SELECT COALESCE(SUM(LENGTH(artifact_digest) + LENGTH(policy_digest)), 0) AS bytes FROM artifact_policies",
          )
          .get() as { bytes: number };
        normalizedBytes = polRow.bytes + apRow.bytes;
      } catch {
        normalizedBytes = 0;
      }
      policyStateBytes = (psRow?.total_bytes ?? 0) + normalizedBytes;
      policyAtArtifactJsonBytes = normalizedBytes;
    }

    // Sum FTS5 shadow table payload bytes (data + content + idx + docsize)
    let searchFtsShadowBytes = 0;
    try {
      const d = db
        .prepare("SELECT COALESCE(SUM(LENGTH(block)), 0) AS b FROM search_fts_data")
        .get() as { b: number };
      const c = db
        .prepare(
          "SELECT COALESCE(SUM(LENGTH(COALESCE(c0,'')) + LENGTH(COALESCE(c1,'')) + LENGTH(COALESCE(c2,'')) + LENGTH(COALESCE(c3,'')) + LENGTH(COALESCE(c4,''))), 0) AS b FROM search_fts_content",
        )
        .get() as { b: number };
      const idx = db
        .prepare("SELECT COALESCE(SUM(LENGTH(segid) + LENGTH(term) + LENGTH(pgno)), 0) AS b FROM search_fts_idx")
        .get() as { b: number };
      const ds = db
        .prepare("SELECT COALESCE(SUM(LENGTH(sz)), 0) AS b FROM search_fts_docsize")
        .get() as { b: number };
      searchFtsShadowBytes = d.b + c.b + idx.b + ds.b;
    } catch {
      searchFtsShadowBytes = 0;
    }

    return {
      sqliteFilePath,
      sqliteDiskBytes: sqliteMainBytes + sqliteWalBytes + sqliteShmBytes,
      sqliteMainBytes,
      sqliteWalBytes,
      sqlitePageCount: pageCount,
      sqlitePageSize: pageSize,
      sqliteLogicalBytes: pageCount * pageSize,
      sqliteFreelistBytes: freelistCount * pageSize,
      r2FileCount,
      r2DiskBytes,
      tables: {
        artifactsCount: artAgg.cnt,
        artifactsRawJsonBytes: artAgg.bytes,
        artifactsMaxRawJsonBytes: artAgg.max_bytes,
        artifactsByKind,
        inlineBlobsCount: blobAgg.cnt,
        inlineBlobsBytes: blobAgg.bytes,
        filesCount: filesAgg.cnt,
        filesEstBytes: filesAgg.bytes,
        stagesCount: stagesAgg.cnt,
        stagesTreeJsonBytes: stagesAgg.bytes,
        ticketsCount,
        notesCount,
        outboxCount,
        policyStateBytes,
        policyAtArtifactJsonBytes,
        searchFtsShadowBytes,
      },
    };
  } finally {
    db.close();
  }
}
