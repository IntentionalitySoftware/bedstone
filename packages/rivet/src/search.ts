import { bytesToBase64Url, canonicalizeJcs, compareCodeUnits, base64UrlToBytes, ok, prefixCovers, utf8Decode, utf8Encode, type FileTree, type RecordArtifact, type RepositoryState, type Result } from "@bedstone/core";
import { searchableText, type RepositoryBlobs } from "./blobs.js";
import { invalidRequest, refuse } from "./errors.js";
import type { BedstoneDatabase } from "./sql.js";

export type SearchHit =
  | { readonly kind: "file"; readonly path: string; readonly sha256: string; readonly snippet: string }
  | {
      readonly kind: "record";
      readonly digest: string;
      readonly seq: number;
      readonly topic: string;
      readonly series?: string;
      readonly snippet: string;
    };

export interface SearchPage {
  /** The artifact whose tree was searched. */
  readonly digest: string;
  /** Files by path, then records from new to old. */
  readonly hits: readonly SearchHit[];
  readonly nextCursor?: string;
  /** Some file could not be searched: it is binary, or too large to be indexed. */
  readonly partial: boolean;
}

/** Where a page ended: the artifact it searched, and the last file or record it looked at. */
type Position = readonly [digest: string, kind: "file", path: string] | readonly [digest: string, kind: "record", seq: number];

const SNIPPET = 256;
const SNIPPET_LEAD = 64;
/** How many candidates one page reads. A page that reaches this ends early with a cursor. */
const MAX_CANDIDATES = 500;

/** Opaque cursors: canonical JSON in base64url. */
export function encodeCursor(position: readonly unknown[]): string {
  return bytesToBase64Url(utf8Encode(JSON.stringify(position)));
}

export function decodeCursor(cursor: string): readonly unknown[] | undefined {
  const bytes = base64UrlToBytes(cursor);
  const json = bytes.ok ? utf8Decode(bytes.value) : bytes;
  if (!json.ok) return undefined;
  try {
    const value: unknown = JSON.parse(json.value);
    return Array.isArray(value) ? value : undefined;
  } catch {
    return undefined;
  }
}

/** What a search of records reads. */
export function recordText({ topic, series, payload }: RecordArtifact): string {
  const json = canonicalizeJcs(payload);
  return [topic, series ?? "", json.ok ? json.value : ""].join("\n");
}

/** The part of a text around the first term, or undefined when some term does not occur in it. */
function snippetOf(text: string, terms: readonly string[]): string | undefined {
  const folded = text.toLowerCase();
  const found = terms.map((term) => folded.indexOf(term));
  if (found.includes(-1)) return undefined;
  const start = Math.max(0, Math.min(...found) - SNIPPET_LEAD);
  return text.slice(start, start + SNIPPET).toWellFormed();
}

function readPosition(cursor: string | undefined, digest: string): Result<Position | undefined> {
  if (cursor === undefined) return ok(undefined);
  const position = decodeCursor(cursor);
  const [of, kind, at] = position ?? [];
  if (position?.length !== 3 || !(kind === "file" ? typeof at === "string" : kind === "record" && Number.isSafeInteger(at))) {
    return invalidRequest("The cursor is not one that this host returned", "cursor");
  }
  return of === digest
    ? ok(position as unknown as Position)
    : refuse("CursorStale", "The ref has moved since the cursor was returned");
}

/** Full-text search over the files of one tree and the records of the log. Hits come from FTS5 and are then checked literally. */
export async function search(
  { sql, blobs }: { readonly sql: BedstoneDatabase; readonly blobs: RepositoryBlobs },
  state: RepositoryState,
  input: {
    readonly q: string;
    readonly digest: string;
    readonly tree: FileTree;
    readonly pathPrefix?: string;
    readonly kinds: readonly string[];
    readonly limit: number;
    readonly cursor?: string;
  },
): Promise<Result<SearchPage>> {
  const { digest, tree, pathPrefix, limit } = input;
  const terms = input.q.toLowerCase().split(/\s+/u).filter(Boolean);
  if (terms.length === 0) return invalidRequest("q has at least one term", "q");
  const start = readPosition(input.cursor, digest);
  if (!start.ok) return start;
  const from = start.value;

  const paths = input.kinds.includes("file")
    ? Object.keys(tree).filter((path) => pathPrefix === undefined || prefixCovers(pathPrefix, path)).sort(compareCodeUnits)
    : [];
  const distinct = new Set(paths.map((path) => tree[path]!.sha256));
  const [indexed] = await sql.exec<{ n: number }>(
    "SELECT COUNT(*) AS n FROM blobs WHERE indexed = 1 AND sha256 IN (SELECT value FROM json_each(?))",
    JSON.stringify([...distinct]),
  );
  // FTS5 drops punctuation, so a term without a letter or digit matches nothing there. The literal check covers it.
  const tokens = terms.filter((term) => /[\p{L}\p{N}\p{Co}]/u.test(term) && !term.includes("\0"));
  const query = tokens.map((term) => `"${term.replaceAll('"', '""')}"`).join(" ");
  const partial = indexed!.n < distinct.size || tokens.length === 0;
  const hits: SearchHit[] = [];
  const page = (next?: Position): Result<SearchPage> =>
    ok({ digest, hits, ...(next ? { nextCursor: encodeCursor(next) } : {}), partial });
  if (tokens.length === 0) return page();

  let candidates = 0;
  let last = from;
  const isFull = (): boolean => hits.length === limit || candidates === MAX_CANDIDATES;
  if (from?.[1] !== "record" && paths.length > 0) {
    const rows = await sql.exec<{ sha256: string }>(
      "SELECT blobs.sha256 FROM blob_search JOIN blobs ON blobs.id = blob_search.rowid WHERE blob_search MATCH ?",
      query,
    );
    const matching = new Set(rows.map(({ sha256 }) => sha256));
    for (const path of paths) {
      const { sha256 } = tree[path]!;
      if (!matching.has(sha256) || (from && compareCodeUnits(path, from[2] as string) <= 0)) continue;
      if (isFull()) return page(last);
      candidates++;
      last = [digest, "file", path];
      const bytes = await blobs.get(sha256);
      const snippet = bytes && snippetOf(searchableText(bytes) ?? "", terms);
      if (snippet !== undefined) hits.push({ kind: "file", path, sha256, snippet });
    }
  }
  if (input.kinds.includes("record") && pathPrefix === undefined) {
    const rows = await sql.exec<{ seq: number }>(
      "SELECT rowid AS seq FROM record_search WHERE record_search MATCH ? AND rowid < ? ORDER BY rowid DESC LIMIT ?",
      query,
      from?.[1] === "record" ? from[2] : Number.MAX_SAFE_INTEGER,
      MAX_CANDIDATES + 1,
    );
    const bySeq = new Map(rows.map(({ seq }) => [seq, undefined as undefined | RepositoryState["log"][number]]));
    for (const entry of state.log) if (bySeq.has(entry.seq)) bySeq.set(entry.seq, entry);
    for (const [seq, entry] of bySeq) {
      if (isFull()) return page(last);
      candidates++;
      last = [digest, "record", seq];
      if (entry?.artifact.kind !== "record") continue;
      const { topic, series } = entry.artifact;
      const snippet = snippetOf(recordText(entry.artifact), terms);
      if (snippet === undefined) continue;
      hits.push({ kind: "record", digest: entry.digest, seq, topic, ...(series !== undefined ? { series } : {}), snippet });
    }
  }
  return page();
}
