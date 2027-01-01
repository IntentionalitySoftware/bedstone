import { compareCodeUnits, isTreePath, ok, prefixCovers, resolveTree, utf8Decode, type Subject } from "@bedstone/core";
import { command } from "../args.js";
import { answer, openReader, resolveSubject, type Repo } from "../repo.js";
import { fail, type CliResult } from "../result.js";

const MAX_QUERY = 4096;
const MAX_SNIPPET = 256;
const CONTEXT_BEFORE = 64;
/** A file above this size is skipped and makes the result partial. */
const MAX_SEARCHED_BYTES = 1_048_576;
const KINDS = ["file", "record"];

type Hit =
  | { readonly kind: "file"; readonly path: string; readonly sha256: string; readonly snippet: string }
  | {
      readonly kind: "record";
      readonly digest: string;
      readonly seq: number;
      readonly topic: string;
      readonly series?: string;
      readonly snippet: string;
    };

interface SearchResult {
  readonly digest: string;
  readonly hits: readonly Hit[];
  readonly nextCursor?: string;
  readonly partial: boolean;
}

interface SearchQuery {
  readonly terms: readonly string[];
  readonly subject: Subject;
  readonly pathPrefix: string | undefined;
  readonly kinds: readonly string[];
  readonly limit: number;
  readonly offset: number;
}

/** The text around the first term when every term occurs, without regard to case. */
function match(text: string, terms: readonly string[]): string | undefined {
  const folded = text.toLowerCase();
  const places = terms.map((term) => folded.indexOf(term));
  if (places.includes(-1)) return undefined;
  const start = Math.max(0, Math.min(...places) - CONTEXT_BEFORE);
  // A cut can split a surrogate pair, which JSON output could not represent.
  return text.slice(start, start + MAX_SNIPPET).toWellFormed();
}

function textOf(bytes: Uint8Array): string | undefined {
  const text = bytes.includes(0) ? undefined : utf8Decode(bytes);
  return text?.ok ? text.value : undefined;
}

/** Searches a verified log by scanning it. Files come first by path, then records by `seq`. */
async function searchRepo({ state, blobs }: Repo, query: SearchQuery): Promise<CliResult<SearchResult>> {
  const { terms, subject, pathPrefix, kinds, limit, offset } = query;
  const digest = "ref" in subject ? state.getRef(subject.ref)?.head : subject.digest;
  if (digest === undefined) return { ok: false, error: { code: "NotFound", message: "The ref has no head" } };
  const tree = resolveTree(state, digest);
  if (!tree.ok) return tree;
  const hits: Hit[] = [];
  let partial = false;
  const wanted = offset + limit + 1;
  if (kinds.includes("file")) {
    for (const [path, { sha256, size }] of Object.entries(tree.value).sort(([a], [b]) => compareCodeUnits(a, b))) {
      if (hits.length === wanted) break;
      if (pathPrefix !== undefined && !prefixCovers(pathPrefix, path)) continue;
      const bytes = size <= MAX_SEARCHED_BYTES ? await blobs.get(sha256) : undefined;
      const text = bytes ? textOf(bytes) : undefined;
      if (text === undefined) partial = true;
      const snippet = text !== undefined ? match(text, terms) : undefined;
      if (snippet !== undefined) hits.push({ kind: "file", path, sha256, snippet });
    }
  }
  if (kinds.includes("record") && pathPrefix === undefined) {
    for (const { digest: recordDigest, seq, artifact } of state.log) {
      if (hits.length === wanted) break;
      if (artifact.kind !== "record") continue;
      const { topic, series, payload } = artifact;
      const snippet = match(JSON.stringify(payload), terms);
      if (snippet !== undefined) hits.push({ kind: "record", digest: recordDigest, seq, topic, ...(series !== undefined ? { series } : {}), snippet });
    }
  }
  return ok({
    digest,
    hits: hits.slice(offset, offset + limit),
    ...(hits.length > offset + limit ? { nextCursor: String(offset + limit) } : {}),
    partial,
  });
}

function renderHits({ hits, nextCursor, partial }: SearchResult): readonly string[] {
  return [
    ...hits.flatMap((hit) => [
      hit.kind === "file" ? `${hit.path} (${hit.sha256})` : `record ${hit.seq} ${hit.digest} ${hit.topic}${hit.series !== undefined ? `/${hit.series}` : ""}`,
      `  ${hit.snippet}`,
    ]),
    ...(hits.length === 0 ? ["(no hits)"] : []),
    ...(nextCursor !== undefined ? [`More: --cursor ${nextCursor}`] : []),
    ...(partial ? ["Some files were not searched: they are binary, too large, or not available"] : []),
  ];
}

export const search = command({
  summary: "Search the text of a tree and of the records",
  usage: `search <query> [--ref <name> | --digest <digest>] [--path-prefix <prefix>] [--kinds file,record]
       [--limit <n>] [--cursor <cursor>]`,
  options: { ref: "text", digest: "text", "path-prefix": "text", kinds: "csv", limit: "integer", cursor: "text" },
  async run(context, values, positionals) {
    const q = positionals.join(" ");
    const terms = q.split(/\s+/).filter((term) => term !== "");
    if (terms.length === 0 || q.length > MAX_QUERY) return fail(`Name what to search for, in at most ${MAX_QUERY} characters`);
    const { limit = 20, kinds = KINDS, cursor } = values;
    if (limit < 1 || limit > 100) return fail("--limit takes 1 to 100");
    if (kinds.length === 0 || kinds.some((kind) => !KINDS.includes(kind))) return fail("--kinds takes file and record");
    const pathPrefix = values["path-prefix"]?.replace(/\/+$/, "");
    if (pathPrefix !== undefined && !isTreePath(pathPrefix)) return fail(`"${pathPrefix}" is not a path prefix`);
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const ref = values.digest === undefined ? (values.ref ?? "main") : values.ref;
    const subject = await resolveSubject(reader.value, values.digest, ref);
    if (!subject.ok) return subject;
    return answer<SearchResult>(
      reader.value,
      { path: "/search", query: { q, ...subject.value, pathPrefix, kinds: values.kinds ? kinds.join(",") : undefined, limit, cursor } },
      (repo) => {
        const offset = Number(cursor ?? 0);
        if (!Number.isSafeInteger(offset) || offset < 0) return fail("--cursor takes the cursor of the page before");
        return searchRepo(repo, { terms: terms.map((term) => term.toLowerCase()), subject: subject.value, pathPrefix, kinds, limit, offset });
      },
      renderHits,
    );
  },
});
