import { isDigest, isTreePath, prefixCovers, utf8Decode, type FileTree, type RecordArtifact } from "@bedstone/core";
import { compareCodeUnits } from "@bedstone/core";
import type { BlobStore } from "./blobs.js";
import { decodeCursor, encodeCursor, invalid, refuse, type Query } from "./http.js";
import { createSearchTables, dropSearchTables } from "./schema.js";
import type { Store } from "./store.js";

const MAX_QUERY = 4_096;
const MAX_TERMS = 32;
const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 100;
const SNIPPET = 256;
const SNIPPET_LEAD = 64;
/** How much file text one call adds to the index, so that no single request or alarm runs long. */
const INDEX_BATCH_BYTES = 4 * 1024 * 1024;
const KINDS = ["file", "record"] as const;

export interface SearchResult {
  readonly digest: string;
  readonly hits: readonly (
    | { readonly kind: "file"; readonly path: string; readonly sha256: string; readonly snippet: string }
    | {
        readonly kind: "record";
        readonly digest: string;
        readonly seq: number;
        readonly topic: string;
        readonly series?: string;
        readonly snippet: string;
      }
  )[];
  readonly nextCursor?: string;
  readonly partial: boolean;
}

/** The text of a file, or undefined when it is binary. */
function textOf(bytes: Uint8Array | undefined): string | undefined {
  if (!bytes || bytes.includes(0)) return undefined;
  const text = utf8Decode(bytes);
  return text.ok ? text.value : undefined;
}

/** The text of a record: its topic, its series, and every string in its payload. */
function recordText({ topic, series, payload }: RecordArtifact): string {
  const parts: string[] = [topic, ...(series !== undefined ? [series] : [])];
  const visit = (value: unknown): void => {
    if (typeof value === "string") parts.push(value);
    else if (typeof value === "object" && value !== null) Object.values(value).forEach(visit);
  };
  visit(payload);
  return parts.join("\n");
}

function addDocument(sql: SqlStorage, kind: (typeof KINDS)[number], key: string, text: string): void {
  sql.exec("INSERT OR IGNORE INTO search_docs (kind, key) VALUES (?, ?)", kind, key);
  const { id } = sql.exec<{ id: number }>("SELECT id FROM search_docs WHERE kind = ? AND key = ?", kind, key).one();
  sql.exec("INSERT OR REPLACE INTO search_fts (rowid, text) VALUES (?, ?)", id, text);
}

export function indexRecord(sql: SqlStorage, digest: string, record: RecordArtifact): void {
  addDocument(sql, "record", digest, recordText(record));
}

export function removeRecord(sql: SqlStorage, digest: string): void {
  const [row] = sql.exec<{ id: number }>("SELECT id FROM search_docs WHERE kind = 'record' AND key = ?", digest).toArray();
  if (!row) return;
  sql.exec("DELETE FROM search_fts WHERE rowid = ?", row.id);
  sql.exec("DELETE FROM search_docs WHERE id = ?", row.id);
}

/**
 * Indexes files that were queued when a durable artifact first named them. Only files held in SQLite are indexed: a
 * binary file, or one large enough for object storage, is left out, and a search that reaches it says so. Returns whether
 * files are left in the queue.
 */
export function indexPendingFiles(sql: SqlStorage, blobs: BlobStore): boolean {
  let indexed = 0;
  for (const { sha256 } of sql.exec<{ sha256: string }>("SELECT sha256 FROM search_pending LIMIT 1000").toArray()) {
    if (indexed >= INDEX_BATCH_BYTES) return true;
    const text = textOf(blobs.inlineBytes(sha256));
    if (text !== undefined) addDocument(sql, "file", sha256, text);
    sql.exec("DELETE FROM search_pending WHERE sha256 = ?", sha256);
    indexed += text?.length ?? 0;
  }
  return sql.exec("SELECT 1 FROM search_pending LIMIT 1").toArray().length > 0;
}

/** Empties the index and queues everything for it again. */
export function resetSearch(store: Store): void {
  dropSearchTables(store.sql);
  createSearchTables(store.sql);
  store.run(
    `INSERT INTO search_pending SELECT sha256 FROM $retained_blobs
     WHERE sha256 IN (SELECT sha256 FROM blobs WHERE tier = 'inline')`,
  );
}

/** A query for FTS5 that finds every document with all the terms. Quotes make each character literal. */
function matchExpression(terms: readonly string[]): string | undefined {
  // FTS5 takes a NUL for the end of the query. No indexed text has one, so the literal check refuses such a term.
  const words = terms.filter((term) => /[\p{L}\p{N}]/u.test(term) && !term.includes("\0"));
  return words.length === 0 ? undefined : words.map((term) => `"${term.replaceAll('"', '""')}"`).join(" AND ");
}

/** A piece of the text around the first term, or undefined when some term does not occur literally. */
function snippetOf(text: string, terms: readonly string[]): string | undefined {
  const folded = text.toLowerCase();
  const places = terms.map((term) => folded.indexOf(term));
  if (places.includes(-1)) return undefined;
  const start = Math.max(0, Math.min(...places) - SNIPPET_LEAD);
  return text.slice(start, start + SNIPPET).toWellFormed();
}

function parseKinds(value: string | undefined): readonly string[] {
  if (value === undefined) return KINDS;
  const kinds = value.split(",");
  const isValid = kinds.every((kind) => (KINDS as readonly string[]).includes(kind)) && new Set(kinds).size === kinds.length;
  return isValid ? kinds : refuse(invalid("kinds lists file, record, or both", "kinds"));
}

/** Full-text search over the files of one tree and the records of the log (§21.1). */
export function search(store: Store, blobs: BlobStore, digest: string, tree: FileTree, query: Query): SearchResult {
  const q = query.required("q");
  const terms = [...new Set(q.toLowerCase().split(/\s+/u).filter((term) => term !== ""))];
  if (q.length > MAX_QUERY || terms.length === 0) refuse(invalid(`q is 1 to ${MAX_QUERY} code units with a term`, "q"));
  if (terms.length > MAX_TERMS) refuse(invalid(`q has at most ${MAX_TERMS} terms`, "q"));
  const pathPrefix = query.text("pathPrefix");
  if (pathPrefix !== undefined && !isTreePath(pathPrefix)) refuse(invalid("pathPrefix is a path prefix", "pathPrefix"));
  const kinds = parseKinds(query.text("kinds"));
  const limit = query.integer("limit", 1, MAX_LIMIT) ?? DEFAULT_LIMIT;
  const cursor = query.text("cursor");
  const [cursorDigest, cursorKind, after] = cursor === undefined ? [] : decodeCursor(cursor);
  const isCursor =
    isDigest(cursorDigest) &&
    ((cursorKind === "file" && typeof after === "string") || (cursorKind === "record" && Number.isSafeInteger(after)));
  if (cursor !== undefined && !isCursor) refuse(invalid("The cursor is malformed", "cursor"));
  if (cursor !== undefined && cursorDigest !== digest) {
    refuse({ code: "CursorStale", message: "The cursor is for another artifact than the request names" });
  }

  const match = matchExpression(terms);
  const matching = (kind: string): ReadonlySet<string> =>
    new Set(
      store.sql
        .exec<{ key: string }>(
          "SELECT doc.key FROM search_fts AS fts JOIN search_docs AS doc ON doc.id = fts.rowid WHERE fts.text MATCH ? AND doc.kind = ?",
          match!,
          kind,
        )
        .toArray()
        .map(({ key }) => key),
    );
  const hits: SearchResult["hits"][number][] = [];
  const page = (partial: boolean, nextCursor?: string): SearchResult => ({
    digest,
    hits,
    ...(nextCursor !== undefined ? { nextCursor } : {}),
    partial,
  });

  const searched = kinds.includes("file")
    ? Object.keys(tree)
        .filter((path) => pathPrefix === undefined || prefixCovers(pathPrefix, path))
        .sort(compareCodeUnits)
    : [];
  const indexed = new Set(
    store.sql
      .exec<{ sha256: string }>(
        "SELECT key AS sha256 FROM search_docs WHERE kind = 'file' AND key IN (SELECT value FROM json_each(?))",
        JSON.stringify([...new Set(searched.map((path) => tree[path]!.sha256))]),
      )
      .toArray()
      .map(({ sha256 }) => sha256),
  );
  // Without a term that the index knows, nothing was searched.
  const partial = match === undefined || searched.some((path) => !indexed.has(tree[path]!.sha256));
  if (match === undefined) return page(partial);

  if (searched.length > 0 && cursorKind !== "record") {
    const found = matching("file");
    for (const path of searched) {
      const { sha256 } = tree[path]!;
      if (!found.has(sha256) || (typeof after === "string" && compareCodeUnits(path, after) <= 0)) continue;
      const snippet = snippetOf(textOf(blobs.inlineBytes(sha256)) ?? "", terms);
      if (snippet === undefined) continue;
      const last = hits.at(-1);
      if (hits.length === limit && last?.kind === "file") return page(partial, encodeCursor([digest, "file", last.path]));
      hits.push({ kind: "file", path, sha256, snippet });
    }
  }
  if (kinds.includes("record") && pathPrefix === undefined) {
    const before = typeof after === "number" ? after : Number.POSITIVE_INFINITY;
    const found = [...matching("record")]
      .flatMap((key) => store.getEntry(key) ?? [])
      .filter(({ seq }) => seq < before)
      .sort((a, b) => b.seq - a.seq);
    let lastSeq = Number.MAX_SAFE_INTEGER;
    for (const entry of found) {
      const record = entry.artifact as RecordArtifact;
      const snippet = snippetOf(recordText(record), terms);
      if (snippet === undefined) continue;
      if (hits.length === limit) return page(partial, encodeCursor([digest, "record", lastSeq]));
      lastSeq = entry.seq;
      const { topic, series } = record;
      hits.push({ kind: "record", digest: entry.digest, seq: entry.seq, topic, ...(series !== undefined ? { series } : {}), snippet });
    }
  }
  return page(partial);
}
