import {
  blame,
  bytesToBase64Url,
  changes,
  compareCodeUnits,
  diff,
  encodeBundleLines,
  evaluateStageGates,
  explainArtifact,
  isDigest,
  isTreePath,
  logEntries,
  logLengthOf,
  prefixCovers,
  resolveTree,
  stateFingerprintAt,
  computeStateFingerprint,
  timeline,
  utf8Encode,
  type BedstoneError,
  type Checkpoint,
  type ExplainStatus,
  type FileEntry,
  type FileTree,
  type StageArtifact,
  type StateFingerprint,
  type Subject,
  type TimelineFilter,
} from "@bedstone/core";
import { mapConcurrently, type BlobStore } from "./blobs.js";
import {
  decodeCursor,
  encodeCursor,
  invalid,
  must,
  notFound,
  Query,
  refuse,
  successBody,
  validatedResponse,
  valueResponse,
  type Reuse,
} from "./http.js";
import { EDGE_KEY_HEADER, EDGE_SIZE_HEADER } from "./types.js";
import type { ResourceLimits } from "./resources.js";
import { search } from "./search.js";
import type { Store } from "./store.js";
import { confineRead } from "./access.js";
import type { TokenClaims } from "./tokens.js";

/** What the read routes need from the host. */
export interface ReadContext {
  readonly store: Store;
  readonly blobs: BlobStore;
  readonly limits: ResourceLimits;
  readonly logId: string;
  readonly lastSeq: number;
  readonly nowMs: number;
  /** Runs work that awaits until no artifact is accepted or collected while it runs. */
  readonly consistently: <T>(work: () => Promise<T>) => Promise<T>;
  /** The Worker asks where a large blob is, to serve it from its cache. */
  readonly edgeLookup: boolean;
  /** Holds bytes of a response in the memory budget until `release`. */
  readonly reserve: (bytes: number) => () => void;
  /** Keeps collection away from stages that a bundle in progress includes. */
  readonly pinStages: () => () => void;
}

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 1_000;
const DEFAULT_FILES = 256;
const MAX_INLINE_FILES = 256;
const MAX_INLINE_BYTES = 1_048_576;
const MAX_INLINE_PAGE_BYTES = 4_194_304;
const EXPORT_CHUNK_BYTES = 65_536;
/** A reader that takes nothing of a bundle for this long is dropped, so that it does not hold collection back. */
const EXPORT_STALL_MS = 60_000;

/** The error for a digest that a read names and the host does not hold (§21.1). */
export function missing(store: Store, digest: string): BedstoneError {
  const collected = store.row("SELECT 1 FROM gc_stage_tombstones WHERE digest = ?", digest);
  return collected
    ? { code: "StageCollected", message: `Stage ${digest} was collected`, digest }
    : notFound(`No artifact ${digest}`);
}

function requireHeld(store: Store, digest: string): void {
  if (!store.getEntry(digest)) refuse(missing(store, digest));
}

/** The digest a subject names. */
function resolve(store: Store, subject: Subject): string {
  if ("digest" in subject) {
    requireHeld(store, subject.digest);
    return subject.digest;
  }
  return store.getRef(subject.ref)?.head ?? refuse(notFound(`Ref ${subject.ref} has no head`));
}

/** The tree of an artifact, with the errors of `resolveTree` (§18). */
export function treeOfSubject(store: Store, digest: string): FileTree {
  const { artifact } = store.entry(digest);
  const isTree = artifact.kind === "inception" || ("refMode" in artifact && artifact.refMode === "tree");
  return isTree ? store.getTree(digest)! : must(resolveTree(store, digest));
}

function sortedPaths(tree: FileTree, prefix: string | undefined): readonly string[] {
  return Object.keys(tree)
    .filter((path) => prefix === undefined || prefixCovers(prefix, path))
    .sort(compareCodeUnits);
}

type ReadRoute = (context: ReadContext, request: Request, query: Query, claims: TokenClaims) => Response | Promise<Response>;

const getState: ReadRoute = ({ store }, request) => {
  const fingerprint = computeStateFingerprint(store);
  return validatedResponse(request, { tag: fingerprint.stateFingerprint, reuse: "revalidate" }, () =>
    successBody({
      repoId: store.repoId,
      activePolicyDigest: store.activePolicyDigest,
      activePolicy: store.activePolicy,
      refs: [...store.refs].map(([ref, { mode, head }]) => ({
        ref,
        mode,
        ...(head !== undefined ? { head } : {}),
        ...(mode === "log" ? { logLength: logLengthOf(store, ref) } : {}),
      })),
      lanes: [...store.lanes.values()],
      fingerprint,
    }),
  );
};

const getFingerprint: ReadRoute = ({ store, logId, lastSeq }, request, query) => {
  const atSeq = query.integer("atSeq", 1) ?? lastSeq;
  if (atSeq > lastSeq) refuse({ code: "CursorStale", message: `The log ends at seq ${lastSeq}` });
  const fingerprint: StateFingerprint = must(stateFingerprintAt(store, atSeq));
  return validatedResponse(
    request,
    { tag: `${fingerprint.stateFingerprint}/${logId}/${atSeq}`, reuse: "revalidate" },
    () => successBody({ fingerprint, logId, atSeq }),
  );
};

const getRefs: ReadRoute = ({ store }, _request, _query, { refs: listed }) =>
  valueResponse({
    activePolicyDigest: store.activePolicyDigest,
    refs: [...store.refs]
      .filter(([ref]) => listed === undefined || listed.includes(ref))
      .map(([ref, { mode, head }]) => ({ ref, mode, ...(head !== undefined ? { head } : {}) })),
  });

/** A page of the files of a tree, before their content is read. */
function filePage(
  tree: FileTree,
  paths: readonly string[],
  limit: number,
  inline: number | undefined,
): { readonly page: readonly (FileEntry & { readonly path: string })[]; readonly more: boolean; readonly bytes: number } {
  const page: (FileEntry & { path: string })[] = [];
  let bytes = 0;
  for (const path of paths) {
    const { sha256, size, mode } = tree[path]!;
    const carried = inline !== undefined && size <= inline ? size : 0;
    if (page.length === limit || bytes + carried > MAX_INLINE_PAGE_BYTES) return { page, more: true, bytes };
    bytes += carried;
    page.push({ path, sha256, size, mode });
  }
  return { page, more: false, bytes };
}

const listFiles: ReadRoute = (context, request, query) => {
  const { store, blobs } = context;
  const subject = query.subject();
  const prefix = query.text("prefix");
  if (prefix !== undefined && !isTreePath(prefix)) refuse(invalid("prefix is a path prefix", "prefix"));
  const inline = query.integer("inline", 1, MAX_INLINE_BYTES);
  const limit = query.integer("limit", 1, inline === undefined ? MAX_LIMIT : MAX_INLINE_FILES) ?? DEFAULT_FILES;
  const cursor = query.text("cursor");
  const [cursorDigest, after] = cursor === undefined ? [] : decodeCursor(cursor);
  if (cursor !== undefined && (!isDigest(cursorDigest) || typeof after !== "string")) {
    refuse(invalid("The cursor is malformed", "cursor"));
  }
  const digest = resolve(store, subject);
  const tree = treeOfSubject(store, digest);
  if (cursor !== undefined && cursorDigest !== digest) {
    refuse({ code: "CursorStale", message: "The cursor is for another artifact than the request names" });
  }
  return validatedResponse(request, { tag: digest, reuse: "ref" in subject ? "revalidate" : "immutable" }, async () => {
    const paths = sortedPaths(tree, prefix).filter((path) => after === undefined || compareCodeUnits(path, after as string) > 0);
    const { page, more, bytes } = filePage(tree, paths, limit, inline);
    const release = context.reserve(bytes);
    try {
      const files = await mapConcurrently(page, async (file) => {
        if (inline === undefined || file.size > inline) return file;
        return { ...file, bytes: bytesToBase64Url(must(await blobs.read(file.sha256))) };
      });
      const { artifact } = store.entry(digest);
      return successBody({
        digest,
        ...("ref" in subject ? { ref: subject.ref } : {}),
        treeDigest: "treeDigest" in artifact ? artifact.treeDigest : undefined,
        files,
        ...(more ? { nextCursor: encodeCursor([digest, page.at(-1)!.path]) } : {}),
      });
    } finally {
      release();
    }
  });
};

/** One file of a tree, resolved and not yet read. */
export interface ResolvedFile {
  readonly digest: string;
  readonly file: FileEntry;
}

export function resolveFile(store: Store, subject: Subject, path: string): ResolvedFile {
  const digest = resolve(store, subject);
  const tree = treeOfSubject(store, digest);
  return Object.hasOwn(tree, path) ? { digest, file: tree[path]! } : refuse(notFound("The tree has no such file"));
}

async function readBody({ blobs, reserve }: ReadContext, sha256: string, size: number): Promise<Uint8Array> {
  const release = reserve(size);
  try {
    return must(await blobs.read(sha256));
  } finally {
    release();
  }
}

const OCTETS = "application/octet-stream";

/** The bytes of a blob, or for the Worker the place of one that is in object storage. */
function blobResponse(
  context: ReadContext,
  request: Request,
  { sha256, size }: { readonly sha256: string; readonly size: number },
  reuse: Reuse,
  headers: Readonly<Record<string, string>> = {},
): Promise<Response> {
  const { blobs, edgeLookup } = context;
  const isElsewhere = edgeLookup && blobs.lookup(sha256)?.tier === "r2";
  const place: Readonly<Record<string, string>> = isElsewhere ? { [EDGE_KEY_HEADER]: blobs.key(sha256), [EDGE_SIZE_HEADER]: String(size) } : {};
  return validatedResponse(request, { tag: sha256, reuse, type: OCTETS, headers: { ...headers, ...place } }, () =>
    isElsewhere ? "" : readBody(context, sha256, size),
  );
}

export function getFile(context: ReadContext, request: Request, query: Query, path: string): Promise<Response> {
  const subject = query.subject();
  const { digest, file } = resolveFile(context.store, subject, path);
  return blobResponse(context, request, file, "ref" in subject ? "revalidate" : "immutable", {
    "x-bedstone-mode": file.mode,
    "x-bedstone-digest": digest,
  });
}

export function getBlob(context: ReadContext, request: Request, sha256: string): Promise<Response> {
  const known = context.blobs.lookup(sha256) ?? refuse(notFound(`No blob ${sha256}`));
  return blobResponse(context, request, { sha256, size: known.size }, "immutable");
}

export function getArtifact({ store }: ReadContext, request: Request, digest: string): Promise<Response> {
  const entry = store.getEntry(digest) ?? refuse(missing(store, digest));
  return validatedResponse(
    request,
    { tag: digest, reuse: "immutable" },
    // The manifest is served as it is stored, and is not parsed.
    () => `{"ok":true,"value":{"seq":${entry.seq},"digest":"${digest}","manifest":${store.manifestText(entry.seq)}}}`,
  );
}

const getLog: ReadRoute = ({ store }, _request, query) => {
  const ref = query.ref("ref") ?? query.required("ref");
  const [start, end] = [query.integer("start"), query.integer("end")];
  return valueResponse(
    must(logEntries(store, ref, start ?? Number(query.required("start")), end ?? Number(query.required("end")))),
  );
};

const OPEN_STATUSES: readonly ExplainStatus[] = [
  "integrated",
  "superseded",
  "expired",
  "head_advanced",
  "rejected",
  "awaiting_approval",
  "ready_to_promote",
];

/** The status `explain` gives an open stage (§19.3), from indexes instead of a walk over the log. */
export function openStageStatus(store: Store, digest: string, seq: number, stage: StageArtifact, asOfMs: number): ExplainStatus {
  const { targetRef, refMode, baseCommit, ttlMs, signedAt } = stage;
  if (store.stages.get(digest)!.integratedBy !== undefined) return "integrated";
  const superseded =
    refMode === "tree" &&
    store.row(
      `SELECT 1 FROM $links AS link JOIN $entries AS entry ON entry.seq = link.seq
       WHERE link.target = ? AND entry.kind = 'promote' AND entry.ref = ? AND entry.seq > ?`,
      baseCommit,
      targetRef,
      seq,
    );
  if (superseded) return "superseded";
  if (ttlMs !== undefined && signedAt + ttlMs <= asOfMs) return "expired";
  const head = store.getRef(targetRef)?.head;
  if (refMode === "tree" && head !== undefined && head !== baseCommit) return "head_advanced";
  const { rejected, ready } = must(evaluateStageGates(store, digest, asOfMs));
  if (rejected) return "rejected";
  return ready ? "ready_to_promote" : "awaiting_approval";
}

const getStages: ReadRoute = ({ store, nowMs }, _request, query) => {
  const asOfMs = query.integer("asOfMs") ?? nowMs;
  const limit = query.integer("limit", 1, MAX_LIMIT) ?? DEFAULT_LIMIT;
  const wanted = query.text("status");
  if (wanted !== undefined && !OPEN_STATUSES.includes(wanted as ExplainStatus)) {
    refuse(invalid("status is a status of an open stage", "status"));
  }
  const includeManifest = query.flag("includeManifest");
  const bindings: SqlStorageValue[] = [query.integer("afterSeq") ?? 0];
  const conditions = ["stage.promoted_by IS NULL", "stage.seq > ?"];
  const where = (condition: string, value: string | undefined): void => {
    if (value === undefined) return;
    conditions.push(condition);
    bindings.push(value);
  };
  where("stage.target_ref = ?", query.ref("targetRef"));
  where("entry.delegation = ?", query.digest("delegation"));
  where("stage.seq IN (SELECT seq FROM $authors WHERE key_id = ?)", query.text("authorKeyId"));
  const rows = store.rows<{ digest: string; seq: number; durable: number }>(
    `SELECT stage.digest, stage.seq, stage.durable FROM $stages AS stage JOIN $entries AS entry ON entry.seq = stage.seq
     WHERE ${conditions.join(" AND ")} ORDER BY stage.seq`,
    ...bindings,
  );
  const stages: object[] = [];
  let last = 0;
  for (const { digest, seq, durable } of rows) {
    const stage = store.entry(digest).artifact as StageArtifact;
    const status = openStageStatus(store, digest, seq, stage, asOfMs);
    if (wanted !== undefined && status !== wanted) continue;
    if (stages.length === limit) return valueResponse({ asOfMs, stages, nextAfterSeq: last });
    last = seq;
    const { stageId, ttlMs, sourceStages } = stage;
    const [described] = must(timeline(store.restrictedTo([seq]))).entries;
    stages.push({
      digest,
      seq,
      signedAt: stage.signedAt,
      targetRef: stage.targetRef,
      refMode: stage.refMode,
      baseCommit: stage.baseCommit,
      ...(stage.refMode === "tree" ? { treeDigest: stage.treeDigest } : { entriesDigest: stage.entriesDigest }),
      summary: stage.summary,
      ...(stageId !== undefined ? { stageId } : {}),
      ...(ttlMs !== undefined ? { ttlMs } : {}),
      ...(sourceStages ? { sourceStages } : {}),
      authorKeyIds: described!.authorKeyIds,
      ...(described!.delegation ? { delegation: described!.delegation } : {}),
      durable: durable === 1,
      status,
      ...(includeManifest ? { manifest: stage } : {}),
    });
  }
  return valueResponse({ asOfMs, stages });
};

export function getStageGates({ store, nowMs }: ReadContext, query: Query, digest: string): Response {
  const asOfMs = query.integer("asOfMs") ?? nowMs;
  requireHeld(store, digest);
  return valueResponse(must(evaluateStageGates(store, digest, asOfMs)));
}

function parseExternalTarget(value: string | undefined): TimelineFilter["externalTarget"] {
  if (value === undefined) return undefined;
  const split = value.indexOf("/");
  return split === -1 ? { repoId: value } : { repoId: value.slice(0, split), digest: value.slice(split + 1) };
}

/** Finds one page of matches with indexes, and lets core filter, describe, and page them. */
const getTimeline: ReadRoute = ({ store }, _request, query) => {
  const filter = query.given({
    ref: query.text("ref"),
    kind: query.text("kind"),
    topic: query.text("topic"),
    series: query.text("series"),
    authorKeyId: query.text("authorKeyId"),
    targetDigest: query.text("targetDigest"),
    externalTarget: parseExternalTarget(query.text("externalTarget")),
    sinceSeq: query.integer("sinceSeq"),
    beforeSeq: query.integer("beforeSeq"),
    order: query.text("order"),
    limit: query.integer("limit", 1, MAX_LIMIT),
  }) as TimelineFilter;
  must(timeline(store.restrictedTo([]), filter));

  const conditions: string[] = [];
  const bindings: SqlStorageValue[] = [];
  const where = (condition: string, ...values: readonly (string | number | undefined)[]): void => {
    if (values.includes(undefined)) return;
    conditions.push(condition);
    bindings.push(...(values as (string | number)[]));
  };
  where("seq > ?", filter.sinceSeq);
  where("seq < ?", filter.beforeSeq);
  where("ref = ?", filter.ref);
  where("kind = ?", filter.kind);
  where("topic = ?", filter.topic);
  where("series = ?", filter.series);
  where("seq IN (SELECT seq FROM $authors WHERE key_id = ?)", filter.authorKeyId);
  where("seq IN (SELECT seq FROM $links WHERE target = ?)", filter.targetDigest);
  const { externalTarget, order = "asc", limit = DEFAULT_LIMIT } = filter;
  where("seq IN (SELECT seq FROM $external_targets WHERE repo_id = ?)", externalTarget?.repoId);
  where(
    "seq IN (SELECT seq FROM $external_targets WHERE repo_id = ? AND digest = ?)",
    externalTarget?.repoId,
    externalTarget?.digest,
  );
  // One more match than the page holds is enough for core to know that there is a next page.
  const rows = store.rows<{ seq: number }>(
    `SELECT seq FROM $entries ${conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : ""}
     ORDER BY seq ${order === "asc" ? "ASC" : "DESC"} LIMIT ?`,
    ...bindings,
    limit + 1,
  );
  return valueResponse(must(timeline(store.restrictedTo(rows.map(({ seq }) => seq)), filter)));
};

const getDiff: ReadRoute = async ({ store, blobs, consistently }, _request, query) => {
  const content = query.flag("content");
  const named = [query.digest("from") ?? query.required("from"), query.digest("to") ?? query.required("to")] as const;
  const maxEntries = query.integer("maxEntries", 1);
  const bounds = query.given({
    maxChanges: query.integer("maxChanges", 1),
    maxJsonBytes: query.integer("maxJsonBytes", 1),
    maxTextPatchBytes: query.integer("maxTextPatchBytes", 1),
  });
  if (content ? maxEntries !== undefined : Object.keys(bounds).length > 0) {
    refuse(invalid("The bound does not apply to this form of diff"));
  }
  for (const digest of named) requireHeld(store, digest);
  if (!content) return valueResponse(must(diff(store, ...named, query.given({ maxEntries }))));
  return valueResponse(must(await consistently(() => changes(store, ...named, { bounds, blobs: blobs.source() }))));
};

const getBlame: ReadRoute = ({ store }, _request, query) => {
  const subject = query.subject();
  const path = query.text("path");
  const [start, end] = [query.integer("start"), query.integer("end")];
  if (path === undefined ? start === undefined || end === undefined : start !== undefined || end !== undefined) {
    refuse(invalid("Either path, or start and end, is required"));
  }
  resolve(store, subject);
  return valueResponse(must(blame(store, subject, path ?? { start: start!, end: end! })));
};

const getExplain: ReadRoute = async ({ store, blobs, nowMs, consistently }, _request, query) => {
  const subject = query.subject();
  const bounds = query.given({
    maxChanges: query.integer("maxChanges", 1),
    maxJsonBytes: query.integer("maxJsonBytes", 1),
    maxTextPatchBytes: query.integer("maxTextPatchBytes", 1),
  });
  const asOfMs = query.integer("asOfMs") ?? nowMs;
  const explained = await consistently(async () => {
    resolve(store, subject);
    return explainArtifact({ state: store.scan(), subject, asOfMs, source: "remote", bounds, blobs: blobs.source() });
  });
  return valueResponse(must(explained));
};

interface CheckpointRow extends Record<string, SqlStorageValue> {
  readonly digest: string;
  readonly at_seq: number;
  readonly json: string;
}

function placed({ digest, at_seq, json }: CheckpointRow): { checkpoint: Checkpoint; digest: string; atSeq: number } {
  return { checkpoint: JSON.parse(json) as Checkpoint, digest, atSeq: at_seq };
}

const getCheckpoint: ReadRoute = ({ store }) => {
  const latest = store.row<CheckpointRow>("SELECT digest, at_seq, json FROM checkpoints ORDER BY version DESC LIMIT 1");
  return valueResponse(placed(latest ?? refuse(notFound("The repository has no checkpoint"))));
};

const getCheckpoints: ReadRoute = ({ store }, _request, query) => {
  const afterVersion = query.integer("afterVersion") ?? Number(query.required("afterVersion"));
  const limit = query.integer("limit", 1, MAX_LIMIT) ?? DEFAULT_LIMIT;
  const rows = store.rows<CheckpointRow>(
    "SELECT digest, at_seq, json FROM checkpoints WHERE version > ? ORDER BY version LIMIT ?",
    afterVersion,
    limit + 1,
  );
  const checkpoints = rows.slice(0, limit).map(placed);
  return valueResponse({
    checkpoints,
    ...(rows.length > limit ? { nextAfterVersion: checkpoints.at(-1)!.checkpoint.checkpointVersion } : {}),
  });
};

/** Streams a bundle (§16.6). Stages that are not durable stay pinned until the reader is done. */
const getBundle: ReadRoute = async (context, _request, query) => {
  const { store, blobs, logId, lastSeq } = context;
  const sinceSeq = query.integer("sinceSeq") ?? 0;
  const baseStateFingerprint = query.text("baseStateFingerprint");
  const withoutBlobs = query.text("blobs");
  if (withoutBlobs !== undefined && withoutBlobs !== "none") refuse(invalid("blobs is none, or absent", "blobs"));
  const after = query.integer("checkpointsAfter");
  if (sinceSeq > 0) {
    if (baseStateFingerprint === undefined) refuse(invalid("A delta needs baseStateFingerprint", "baseStateFingerprint"));
    if (query.required("logId") !== logId) refuse({ code: "CursorStale", message: "The cursor is for another log" });
    if (sinceSeq > lastSeq) refuse({ code: "CursorStale", message: `The log ends at seq ${lastSeq}` });
  }
  const checkpoints = store
    .rows<CheckpointRow>(
      `SELECT digest, at_seq, json FROM checkpoints WHERE at_seq <= ?
       AND ${after === undefined ? "version = (SELECT MAX(version) FROM checkpoints WHERE at_seq <= ?)" : "version > ?"}
       ORDER BY version`,
      lastSeq,
      after ?? lastSeq,
    )
    .map(placed)
    // A checkpoint from before the cursor says nothing about the delta, and a bundle may not end with one (§16.3).
    .filter(({ atSeq }, _i, all) => all.at(-1)!.atSeq >= sinceSeq && atSeq <= lastSeq);

  // Ahead of a full export, every blob it will ask for is known. A delta reads its few blobs one at a time.
  const upcoming =
    withoutBlobs === undefined && sinceSeq === 0
      ? store.rows<{ sha256: string }>(
          "SELECT sha256 FROM $retained_blobs UNION SELECT sha256 FROM $open_blobs ORDER BY sha256",
        ).map(({ sha256 }) => sha256)
      : [];
  const source = blobs.source(upcoming);
  const unpin = context.pinStages();
  const lines = encodeBundleLines(store.scan(), {
    logId,
    toSeq: lastSeq,
    sinceSeq,
    ...(sinceSeq > 0 ? { baseStateFingerprint: baseStateFingerprint! } : {}),
    blobs: withoutBlobs === undefined ? source : "none",
    checkpoints,
  });
  const nextLine = async (): Promise<string | undefined> => {
    const line = await lines.next();
    if (line.done) return undefined;
    return line.value.ok ? line.value.value : refuse(source.failure ?? line.value.error);
  };

  // The header is the first line and carries every refusal that depends on the cursor. The second line fixes which
  // artifacts are in the bundle. Both come before the response begins, so those refusals still have a status.
  let first: string;
  try {
    first = (await nextLine())! + ((await nextLine()) ?? "");
  } catch (cause) {
    unpin();
    throw cause;
  }
  let stalled: ReturnType<typeof setTimeout> | undefined;
  const finish = (): void => {
    clearTimeout(stalled ?? null);
    unpin();
    void lines.return();
  };
  const body = new ReadableStream<Uint8Array>({
    start: (controller) => controller.enqueue(utf8Encode(first)),
    async pull(controller) {
      clearTimeout(stalled ?? null);
      try {
        let chunk = "";
        while (chunk.length < EXPORT_CHUNK_BYTES) {
          const line = await nextLine();
          if (line === undefined) {
            if (chunk !== "") controller.enqueue(utf8Encode(chunk));
            controller.close();
            return finish();
          }
          chunk += line;
        }
        controller.enqueue(utf8Encode(chunk));
        stalled = setTimeout(() => {
          controller.error(new Error("The reader of the bundle stalled"));
          finish();
        }, EXPORT_STALL_MS);
      } catch (cause) {
        // The reader sees a bundle without an end record, which it reports as truncated (§16.3).
        finish();
        controller.error(cause);
      }
    },
    cancel: finish,
  });
  return new Response(body, { headers: { "content-type": "application/x-ndjson", "cache-control": "no-store" } });
};

const getSearch: ReadRoute = ({ store, blobs }, _request, query) => {
  const [digest, ref] = [query.digest("digest"), query.ref("ref")];
  if (digest !== undefined && ref !== undefined) refuse(invalid("At most one of digest and ref is allowed"));
  const subject = resolve(store, digest !== undefined ? { digest } : { ref: ref ?? "main" });
  return valueResponse(search(store, blobs, subject, treeOfSubject(store, subject), query));
};

const TIMELINE_PARAMETERS = [
  "ref", "kind", "topic", "series", "authorKeyId", "targetDigest", "externalTarget",
  "sinceSeq", "beforeSeq", "order", "limit",
];
const CHANGE_BOUNDS = ["maxChanges", "maxJsonBytes", "maxTextPatchBytes"];

/** The read routes with a fixed path, each with the parameters it knows. */
const ROUTES: Readonly<Record<string, readonly [ReadRoute, readonly string[]]>> = {
  "/state": [getState, []],
  "/fingerprint": [getFingerprint, ["atSeq"]],
  "/refs": [getRefs, []],
  "/files": [listFiles, ["ref", "digest", "prefix", "inline", "limit", "cursor"]],
  "/log": [getLog, ["ref", "start", "end"]],
  "/stages": [
    getStages,
    ["targetRef", "authorKeyId", "delegation", "status", "asOfMs", "afterSeq", "limit", "includeManifest"],
  ],
  "/timeline": [getTimeline, TIMELINE_PARAMETERS],
  "/diff": [getDiff, ["from", "to", "content", "maxEntries", ...CHANGE_BOUNDS]],
  "/blame": [getBlame, ["ref", "digest", "path", "start", "end"]],
  "/explain": [getExplain, ["ref", "digest", "asOfMs", ...CHANGE_BOUNDS]],
  "/search": [getSearch, ["q", "ref", "digest", "pathPrefix", "kinds", "limit", "cursor"]],
  "/bundle": [getBundle, ["sinceSeq", "logId", "baseStateFingerprint", "checkpointsAfter", "blobs"]],
  "/checkpoint": [getCheckpoint, []],
  "/checkpoints": [getCheckpoints, ["afterVersion", "limit"]],
};

function requireDigest(value: string): string {
  return isDigest(value) ? value : refuse(invalid("Expected a 64-character lowercase hex digest in the path"));
}

/** Answers a `GET` under the base of a repository. The caller has the `read` scope. */
export async function handleRead(context: ReadContext, request: Request, url: URL, route: string, claims: TokenClaims): Promise<Response> {
  const fixed = Object.hasOwn(ROUTES, route) ? ROUTES[route] : undefined;
  if (fixed) {
    const query = new Query(url, fixed[1]);
    confineRead(claims, route, query);
    return fixed[0](context, request, query, claims);
  }
  const [, collection, ...rest] = route.split("/");
  const path = rest.join("/");
  if (collection === "files" && path !== "") {
    const query = new Query(url, ["ref", "digest"]);
    confineRead(claims, "/files/*", query, path);
    return getFile(context, request, query, path);
  }
  const gates = /^([^/]+)\/gates$/.exec(path);
  if (collection === "stages" && gates) {
    const query = new Query(url, ["asOfMs"]);
    confineRead(claims, "/stages/*", query);
    return getStageGates(context, query, requireDigest(gates[1]!));
  }
  if ((collection === "artifacts" || collection === "blobs") && rest.length === 1) {
    confineRead(claims, `/${collection}/*`, new Query(url, []));
    return (collection === "artifacts" ? getArtifact : getBlob)(context, request, requireDigest(path));
  }
  return refuse(notFound("The host has no such route"));
}
