import { resolve } from "node:path";
import {
  blame as blameSubject,
  bytesToBase64Url,
  changes as contentChanges,
  compareCodeUnits,
  base64UrlToBytes,
  diff as structuralDiff,
  diffTrees,
  digestJson,
  digestSigned,
  evaluateStageGates,
  explainArtifact,
  isTreePath,
  logEntries,
  logLengthOf,
  ok,
  prefixCovers,
  resolveTree,
  sha256Hex,
  stateFingerprintAt,
  timeline as readTimeline,
  type AppendedEntry,
  type Artifact,
  type ArtifactKind,
  type Blame,
  type DelegationAttribution,
  type StageArtifact,
  type Change,
  type FileEntry,
  type JsonValue,
  type LogDiff,
  type PathEntry,
  type StateFingerprint,
  type Subject,
  type Timeline,
  type TreeChanges,
  type TreeContentChanges,
  type TreeDiff,
} from "@bedstone/core";
import { command, type OptionSpec, type Values } from "../args.js";
import type { Context } from "../context.js";
import { answer, defined, openReader, openRepo, renderValue, resolveDigest, resolveSubject, type Reader, type Repo } from "../repo.js";
import { fail, type CliResult, type Output } from "../result.js";
import { scanDirectory } from "../tree.js";
import { splitArtifactName } from "./init.js";

/** One artifact as a host and a bundle give it (§21.1). */
interface ArtifactRecord {
  readonly seq: number;
  readonly digest: string;
  readonly manifest: Artifact;
}

export const show = command({
  summary: "Print one artifact with its signatures",
  usage: "show <digest>",
  options: {},
  async run(context, _values, [text, ...rest]) {
    if (text === undefined || rest.length > 0) return fail("Name one artifact: show <digest>");
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const digest = await resolveDigest(reader.value, text);
    if (!digest.ok) return digest;
    const shown = await answer<ArtifactRecord>(reader.value, { path: `/artifacts/${digest.value}` }, ({ state }) => {
      const entry = state.getEntry(digest.value);
      return entry
        ? ok({ seq: entry.seq, digest: entry.digest, manifest: entry.artifact })
        : { ok: false, error: { code: "NotFound", message: `No artifact ${digest.value}` } };
    });
    if (!shown.ok) return shown;
    // A digest names exactly one artifact, so a host cannot answer with another one unnoticed.
    const actual = await digestSigned((shown.value.value as ArtifactRecord).manifest);
    return actual.ok && actual.value === digest.value
      ? shown
      : { ok: false, error: { code: "DigestMismatch", message: "The host sent another artifact", expected: digest.value } };
  },
});

interface ListedFile extends PathEntry {
  readonly bytes?: string;
}
interface FileList {
  readonly digest: string;
  readonly ref?: string;
  readonly treeDigest: string;
  readonly files: readonly ListedFile[];
  readonly nextCursor?: string;
}

const MAX_INLINE_BYTES = 1_048_576;

async function listFiles(
  { state, blobs }: Repo,
  subject: Subject,
  prefix: string | undefined,
  inline: number | undefined,
): Promise<CliResult<FileList>> {
  const ref = "ref" in subject ? subject.ref : undefined;
  const digest = "ref" in subject ? state.getRef(subject.ref)?.head : subject.digest;
  if (digest === undefined) return { ok: false, error: { code: "NotFound", message: `Ref ${ref} has no head` } };
  const tree = resolveTree(state, digest);
  if (!tree.ok) return tree;
  const treeDigest = await digestJson(tree.value);
  if (!treeDigest.ok) return treeDigest;
  const files: ListedFile[] = [];
  for (const [path, entry] of Object.entries(tree.value).sort(([a], [b]) => compareCodeUnits(a, b))) {
    if (prefix !== undefined && !prefixCovers(prefix, path)) continue;
    const { sha256, size, mode } = entry;
    if (inline === undefined || size > inline) {
      files.push({ path, sha256, size, mode });
      continue;
    }
    const bytes = await blobs.get(sha256);
    if (!bytes) return { ok: false, error: { code: "BlobUnavailable", message: `Blob ${sha256} is not available`, sha256 } };
    files.push({ path, sha256, size, mode, bytes: bytesToBase64Url(bytes) });
  }
  return ok({ digest, ...(ref !== undefined ? { ref } : {}), treeDigest: treeDigest.value, files });
}

/** Reads every page. The first is by ref and the rest by digest, so a ref that moves cannot mix two trees. */
async function fetchFiles(
  { host }: Reader & { readonly repo?: undefined },
  subject: Subject,
  prefix: string | undefined,
  inline: number | undefined,
): Promise<CliResult<FileList>> {
  const limit = inline === undefined ? 1000 : 256;
  const files: ListedFile[] = [];
  let first: FileList | undefined;
  for (let cursor: string | undefined, query: object = subject; ; ) {
    const page = await host.get("/files", { ...query, prefix, inline, limit, cursor });
    if (!page.ok) return page;
    const list = page.value as unknown as FileList;
    first ??= list;
    for (const file of list.files) {
      const bytes = file.bytes !== undefined ? base64UrlToBytes(file.bytes) : undefined;
      if (bytes && (!bytes.ok || (await sha256Hex(bytes.value)) !== file.sha256)) {
        return { ok: false, error: { code: "DigestMismatch", message: `The host sent other bytes for "${file.path}"` } };
      }
      files.push(file);
    }
    if (list.nextCursor === undefined) break;
    if (list.files.length === 0 || list.nextCursor === cursor) return fail("The file list of the host does not advance");
    cursor = list.nextCursor;
    query = { digest: first.digest };
  }
  const { nextCursor: _, ...head } = first;
  return ok({ ...head, files });
}

export const files = command({
  summary: "List the files of a tree",
  usage: "files (<digest> | --ref <name>) [--prefix <prefix>] [--inline <max bytes>]",
  options: { ref: "text", prefix: "text", inline: "integer" },
  async run(context, { ref, prefix: given, inline }, [text, ...rest]) {
    if (rest.length > 0) return fail("files takes one digest");
    const prefix = given?.replace(/\/+$/, "") || undefined;
    if (prefix !== undefined && !isTreePath(prefix)) return fail(`"${prefix}" is not a path prefix`);
    if (inline !== undefined && (inline < 1 || inline > MAX_INLINE_BYTES)) return fail(`--inline takes 1 to ${MAX_INLINE_BYTES}`);
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const subject = await resolveSubject(reader.value, text, text === undefined ? (ref ?? "main") : ref);
    if (!subject.ok) return subject;
    const listed = reader.value.repo
      ? await listFiles(reader.value.repo, subject.value, prefix, inline)
      : await fetchFiles(reader.value, subject.value, prefix, inline);
    if (!listed.ok) return listed;
    const { digest, files: found } = listed.value;
    return ok({
      value: listed.value,
      lines: [`${found.length} files in ${digest}`, ...found.map(({ path, sha256, size, mode }) => `  ${mode} ${sha256} ${size} ${path}`)],
    });
  },
});

export const fingerprint = command({
  summary: "Print the state fingerprint, or compare it with an expected one",
  usage: "fingerprint [--at-seq <n>] [--expect <fingerprint>]",
  options: { "at-seq": "integer", expect: "text" },
  async run(context, { "at-seq": atSeq, expect }, positionals) {
    if (positionals.length > 0) return fail("fingerprint takes no arguments, only options");
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    interface Position {
      readonly fingerprint: StateFingerprint;
      readonly logId: string;
      readonly atSeq: number;
    }
    const printed = await answer<Position>(reader.value, { path: "/fingerprint", query: { atSeq } }, ({ state, logId, lastSeq }) => {
      const position = atSeq ?? lastSeq;
      if (position > lastSeq) return { ok: false, error: { code: "CursorStale", message: `The log ends at seq ${lastSeq}` } };
      const values = stateFingerprintAt(state, position);
      return values.ok ? ok({ fingerprint: values.value, logId, atSeq: position }) : values;
    });
    if (!printed.ok || expect === undefined) return printed;
    const actual = (printed.value.value as Position).fingerprint.stateFingerprint;
    if (actual === expect) return printed;
    return ok({ ...printed.value, lines: [...printed.value.lines, `MISMATCH: expected ${expect}, found ${actual}`], exitCode: 1 });
  },
});

interface RefList {
  readonly activePolicyDigest: string;
  readonly refs: readonly { readonly ref: string; readonly mode: string; readonly head?: string }[];
}

function listRefs({ state }: Repo): RefList {
  const refs = [...state.refs].sort(([a], [b]) => compareCodeUnits(a, b)).map(([ref, { mode, head }]) => ({ ref, mode, ...(head !== undefined ? { head } : {}) }));
  return { activePolicyDigest: state.activePolicyDigest, refs };
}

function renderRefs(refs: RefList["refs"], indent = ""): readonly string[] {
  return refs.map(({ ref, mode, head }) => `${indent}${ref} (${mode}) ${head ?? "(no head)"}`);
}

export const refs = command({
  summary: "List the refs with their modes and heads",
  usage: "refs",
  options: {},
  async run(context) {
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    return answer<RefList>(reader.value, { path: "/refs" }, (repo) => ok(listRefs(repo)), (list) => [
      `policy ${list.activePolicyDigest}`,
      ...renderRefs(list.refs),
    ]);
  },
});

export const inspect = command({
  summary: "Summarize a verified copy of the log: refs, lanes, open stages, fingerprint",
  usage: "inspect",
  options: {},
  async run(context) {
    const opened = await openRepo(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const { state, logId, lastSeq } = repo;
    const counts: Partial<Record<ArtifactKind, number>> = {};
    for (const { artifact } of state.log) counts[artifact.kind] = (counts[artifact.kind] ?? 0) + 1;
    const value = {
      repoId: state.repoId,
      rpId: state.rpId,
      logId,
      lastSeq,
      ...listRefs(repo),
      artifactCounts: counts,
      openStages: [...state.stages.values()].filter(({ promotedBy }) => promotedBy === undefined).length,
      lanes: [...state.lanes.values()].sort((a, b) => compareCodeUnits(a.topic, b.topic) || compareCodeUnits(a.series, b.series)),
      stateFingerprint: state.fingerprints.at(-1)!.values.stateFingerprint,
    };
    return ok({ value, lines: renderValue(value) });
  },
});

export const timeline = command({
  summary: "List artifacts in log order, newest first with --order desc",
  usage: `timeline [--ref <name>] [--kind <kind>] [--topic <topic>] [--series <series>] [--author-key-id <id>]
       [--target-digest <digest>] [--external-target <repoId>[/<digest>]] [--since-seq <n>] [--before-seq <n>]
       [--order asc|desc] [--limit <n>]`,
  options: {
    ref: "text",
    kind: "text",
    topic: "text",
    series: "text",
    "author-key-id": "text",
    "target-digest": "text",
    "external-target": "text",
    "since-seq": "integer",
    "before-seq": "integer",
    order: "text",
    limit: "integer",
  },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("timeline takes no arguments, only options");
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const target = values["target-digest"] !== undefined ? await resolveDigest(reader.value, values["target-digest"]) : undefined;
    if (target && !target.ok) return target;
    const shared = {
      ref: values.ref,
      kind: values.kind,
      topic: values.topic,
      series: values.series,
      authorKeyId: values["author-key-id"],
      targetDigest: target?.value,
      sinceSeq: values["since-seq"],
      beforeSeq: values["before-seq"],
      order: values.order,
      limit: values.limit,
    };
    const external = values["external-target"];
    const [repoId, digest] = splitArtifactName(external ?? "");
    const externalTarget = external !== undefined ? { repoId, ...(digest !== undefined ? { digest } : {}) } : undefined;
    return answer<Timeline>(
      reader.value,
      { path: "/timeline", query: { ...shared, externalTarget: external } },
      // Core refuses a kind or an order that does not exist.
      ({ state }) => readTimeline(state, defined({ ...shared, externalTarget }) as never),
      renderTimeline,
    );
  },
});

function renderTimeline({ entries, nextSinceSeq, nextBeforeSeq }: Timeline): readonly string[] {
  const lines = entries.map((entry) => {
    const what = [
      entry.ref,
      entry.topic !== undefined ? `${entry.topic}${entry.series !== undefined ? `/${entry.series}` : ""}` : undefined,
      entry.decision !== undefined ? `${entry.decision}${entry.scope !== undefined ? ` [${entry.scope}]` : ""}` : undefined,
      `by ${entry.authorKeyIds.join(", ")}`,
      entry.durable ? undefined : "(not durable)",
    ];
    return `${entry.seq} ${entry.digest} ${entry.kind} ${what.filter((part) => part !== undefined).join(" ")}`;
  });
  return [
    ...(lines.length > 0 ? lines : ["(no entries)"]),
    ...(nextSinceSeq !== undefined ? [`More: --since-seq ${nextSinceSeq}`] : []),
    ...(nextBeforeSeq !== undefined ? [`More: --before-seq ${nextBeforeSeq}`] : []),
  ];
}

export const log = command({
  summary: "List the entries of a log ref",
  usage: "log --ref <name> [--start <n>] [--end <n>]",
  options: { ref: "text", start: "integer", end: "integer" },
  async run(context, { ref, start = 0, end: given }, positionals) {
    if (ref === undefined || positionals.length > 0) return fail("Name a log ref: log --ref <name>");
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const end = given !== undefined ? ok(given) : await lengthOfLog(reader.value, ref);
    if (!end.ok) return end;
    return answer<readonly AppendedEntry[]>(
      reader.value,
      { path: "/log", query: { ref, start, end: end.value } },
      ({ state }) => logEntries(state, ref, start, end.value),
      (entries) => entries.map(({ index, sha256, size, type, appendedBy }) => `${index} ${sha256} ${size} ${type ?? "-"} by ${appendedBy}`),
    );
  },
});

/** The number of entries on a log ref, which its head states. Zero for any other ref. */
async function lengthOfLog(reader: Reader, ref: string): Promise<CliResult<number>> {
  if (reader.repo) return ok(reader.repo.state.getRef(ref)?.mode === "log" ? logLengthOf(reader.repo.state, ref) : 0);
  const head = await resolveDigest(reader, `ref:${ref}`);
  if (!head.ok) return head;
  const record = await reader.host.get(`/artifacts/${head.value}`);
  if (!record.ok) return record;
  const { manifest } = record.value as unknown as ArtifactRecord;
  return ok("logLength" in manifest ? manifest.logLength : 0);
}

const DIFF = {
  content: "flag",
  "work-tree": "text",
  "max-entries": "integer",
  "max-changes": "integer",
  "max-json-bytes": "integer",
  "max-text-patch-bytes": "integer",
} as const satisfies OptionSpec;
const DIFF_BOUNDS = "[--max-changes <n>] [--max-json-bytes <n>] [--max-text-patch-bytes <n>]";

async function runDiff(
  context: Context,
  values: Values<Omit<typeof DIFF, "content" | "work-tree">>,
  positionals: readonly string[],
  content: boolean,
): Promise<CliResult<Output>> {
  const [fromText, toText, ...rest] = positionals;
  if (fromText === undefined || toText === undefined || rest.length > 0) return fail("Name two artifacts: <from> <to>");
  const reader = await openReader(context);
  if (!reader.ok) return reader;
  const from = await resolveDigest(reader.value, fromText);
  if (!from.ok) return from;
  const to = await resolveDigest(reader.value, toText);
  if (!to.ok) return to;
  const ends = { from: from.value, to: to.value };
  const structural = defined({ maxEntries: values["max-entries"] });
  const bounds = defined({
    maxChanges: values["max-changes"],
    maxJsonBytes: values["max-json-bytes"],
    maxTextPatchBytes: values["max-text-patch-bytes"],
  });
  if (content) {
    if (structural.maxEntries !== undefined) return fail("--max-entries does not apply to content changes");
    return answer<TreeContentChanges>(
      reader.value,
      { path: "/diff", query: { ...ends, content: true, ...bounds } },
      ({ state, blobs }) => contentChanges(state, ends.from, ends.to, { bounds, blobs }),
      (found) => [`${found.from} -> ${found.to}`, ...renderChanges(found.changes), ...(found.truncated ? ["(truncated)"] : [])],
    );
  }
  if (Object.keys(bounds).length > 0) return fail("--max-changes, --max-json-bytes, and --max-text-patch-bytes need --content");
  return answer<TreeDiff | LogDiff>(
    reader.value,
    { path: "/diff", query: { ...ends, ...structural } },
    ({ state }) => structuralDiff(state, ends.from, ends.to, structural),
    (found) =>
      found.mode === "tree"
        ? [`${found.from} -> ${found.to}`, ...renderTreeChanges(found)]
        : [
            `${found.ref}: ${found.fromLength} -> ${found.toLength} entries`,
            ...found.appended.map(({ index, sha256, size }) => `  + ${index} ${sha256} ${size}`),
            ...(found.truncated ? ["(truncated)"] : []),
          ],
  );
}

function renderTreeChanges({ added, modified, deleted, stats }: TreeChanges): readonly string[] {
  const describe = ({ size, mode }: FileEntry): string => `${size} bytes, ${mode}`;
  return [
    ...added.map((file) => `  A ${file.path} (${describe(file)})`),
    ...modified.map(({ path, before, after }) => `  M ${path} (${describe(before)} -> ${describe(after)})`),
    ...deleted.map((file) => `  D ${file.path} (${describe(file)})`),
    `${stats.added} added, ${stats.modified} modified, ${stats.deleted} deleted, ${stats.unchanged} unchanged`,
  ];
}

/** Renders content changes. Each line of a patch stays one line of output. */
export function renderChanges(changes: readonly Change[], indent = "  "): readonly string[] {
  const show = (value: JsonValue | undefined): string => (value === undefined ? "(absent)" : JSON.stringify(value));
  return changes.flatMap(({ path, pointer, before, after, patch, omittedReason, beforeMode, afterMode, beforeSha256, afterSha256 }) => {
    const mode = beforeMode !== undefined || afterMode !== undefined ? ` mode ${beforeMode ?? "-"} -> ${afterMode ?? "-"}` : "";
    const verb = beforeSha256 === undefined ? "A" : afterSha256 === undefined ? "D" : "M";
    if (omittedReason !== undefined) return [`${indent}${verb} ${path}${mode} (${omittedReason})`];
    if (pointer !== undefined) return [`${indent}${verb} ${path}${mode} ${pointer || "/"}: ${show(before)} -> ${show(after)}`];
    return [`${indent}${verb} ${path}${mode}`, ...(patch?.split("\n").map((line) => `${indent}  | ${line}`) ?? [])];
  });
}

export const diff = command({
  summary: "Compare the content of two artifacts",
  usage: `diff [--content] [--max-entries <n>] ${DIFF_BOUNDS} <from> <to>
  diff --work-tree <dir> <from>`,
  options: DIFF,
  async run(context, values, positionals) {
    if (values["work-tree"] === undefined) return runDiff(context, values, positionals, values.content);
    const [text, ...rest] = positionals;
    if (text === undefined || rest.length > 0 || values.content) return fail("Name one artifact: diff --work-tree <dir> <from>");
    const opened = await openRepo(context);
    if (!opened.ok) return opened;
    const from = await resolveDigest({ repo: opened.value }, text);
    if (!from.ok) return from;
    const tree = resolveTree(opened.value.state, from.value);
    if (!tree.ok) return tree;
    const workTree = resolve(context.io.cwd, values["work-tree"]);
    const scanned = await scanDirectory(workTree, { allowPrivateKeys: true });
    if (!scanned.ok) return scanned;
    const found = diffTrees(tree.value, scanned.value.tree);
    return ok({ value: { from: from.value, workTree, ...found }, lines: [`${from.value} -> ${workTree}`, ...renderTreeChanges(found)] });
  },
});

export const changes = command({
  summary: "Show what changed inside each file, as diff --content does",
  usage: `changes ${DIFF_BOUNDS} <from> <to>`,
  options: { "max-changes": "integer", "max-json-bytes": "integer", "max-text-patch-bytes": "integer" },
  run: (context, values, positionals) => runDiff(context, { ...values, "max-entries": undefined }, positionals, true),
});

const RANGE = /^([0-9]{1,15}):([0-9]{1,15})$/;

export const blame = command({
  summary: "Find what introduced each path or log entry, and who answers for it",
  usage: "blame (<digest> | --ref <name>) <path | start:end>",
  options: { ref: "text" },
  async run(context, { ref }, positionals) {
    const [target = "", text] = ref !== undefined ? positionals : [positionals[1], positionals[0]];
    if (positionals.length !== (ref !== undefined ? 1 : 2)) return fail("Name an artifact and a path: blame (<digest> | --ref <name>) <path | start:end>");
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const subject = await resolveSubject(reader.value, text, ref);
    if (!subject.ok) return subject;
    const range = RANGE.exec(target);
    const wanted = range ? { start: Number(range[1]), end: Number(range[2]) } : target.replace(/(?<=.)\/+$/, "");
    return answer<Blame>(
      reader.value,
      { path: "/blame", query: { ...subject.value, ...(typeof wanted === "string" ? { path: wanted } : wanted) } },
      ({ state }) => blameSubject(state, subject.value, wanted),
      renderBlame,
    );
  },
});

function renderBlame({ lines, truncated }: Blame): readonly string[] {
  return [
    ...lines.map((line) => {
      const { origin, stage, authorKeyIds, delegation, promoterKeyIds } = line;
      const via = delegation ? ` under ${delegation.issuerKeyId}` : "";
      const landed = promoterKeyIds ? `, promoted by ${promoterKeyIds.join(", ")}` : "";
      return `${"path" in line ? line.path : line.index} ${stage?.digest ?? origin.digest} by ${authorKeyIds.join(", ")}${via}${landed}`;
    }),
    ...(truncated ? ["(truncated)"] : []),
  ];
}

interface StageSummary extends Pick<StageArtifact, "signedAt" | "targetRef" | "refMode" | "baseCommit" | "summary" | "stageId" | "ttlMs" | "sourceStages"> {
  readonly digest: string;
  readonly seq: number;
  readonly treeDigest?: string;
  readonly entriesDigest?: string;
  readonly authorKeyIds: readonly string[];
  readonly delegation?: Omit<DelegationAttribution, "claims">;
  readonly durable: boolean;
  readonly status: string;
  readonly manifest?: StageArtifact;
}
interface StageList {
  readonly asOfMs: number;
  readonly stages: readonly StageSummary[];
  readonly nextAfterSeq?: number;
}

const OPEN_STAGE_STATUSES = ["integrated", "superseded", "expired", "head_advanced", "rejected", "awaiting_approval", "ready_to_promote"];
const MAX_PAGE = 1000;

interface StageFilter {
  readonly targetRef?: string;
  readonly authorKeyId?: string;
  readonly delegation?: string;
  readonly status?: string;
  readonly afterSeq?: number;
  readonly includeManifest?: true;
}

/** The open stages that match, in ascending `seq` (§21.1). */
async function listStages({ state, source }: Repo, asOfMs: number, filter: StageFilter, limit: number): Promise<CliResult<StageList>> {
  const stages: StageSummary[] = [];
  for (const { digest, seq, artifact } of state.log) {
    if (artifact.kind !== "stage" || state.stages.get(digest)?.promotedBy !== undefined) continue;
    if (filter.afterSeq !== undefined && seq <= filter.afterSeq) continue;
    if (filter.targetRef !== undefined && artifact.targetRef !== filter.targetRef) continue;
    const explained = await explainArtifact({ state, subject: { digest }, asOfMs, source, bounds: { maxChanges: 1 } });
    if (!explained.ok) return explained;
    const { status, durable, subject } = explained.value;
    const { authorKeyIds, delegation: attribution } = subject;
    if (filter.authorKeyId !== undefined && !authorKeyIds.includes(filter.authorKeyId)) continue;
    if (filter.delegation !== undefined && attribution?.delegationDigest !== filter.delegation) continue;
    if (filter.status !== undefined && status !== filter.status) continue;
    if (stages.length === limit) return ok({ asOfMs, stages, nextAfterSeq: stages.at(-1)!.seq });
    const { signedAt, targetRef, refMode, baseCommit, summary, stageId, ttlMs, sourceStages } = artifact;
    const delegation = attribution && {
      delegationDigest: attribution.delegationDigest,
      issuerKeyId: attribution.issuerKeyId,
      delegateKeyId: attribution.delegateKeyId,
    };
    stages.push({
      digest,
      seq,
      signedAt,
      targetRef,
      refMode,
      baseCommit,
      ...(artifact.refMode === "tree" ? { treeDigest: artifact.treeDigest } : { entriesDigest: artifact.entriesDigest }),
      summary,
      ...defined({ stageId, ttlMs, sourceStages }),
      authorKeyIds,
      ...(delegation ? { delegation } : {}),
      durable,
      status,
      ...(filter.includeManifest ? { manifest: artifact } : {}),
    });
  }
  return ok({ asOfMs, stages });
}

async function fetchStages({ host }: Reader & { readonly repo?: undefined }, asOfMs: number, filter: StageFilter, limit: number | undefined): Promise<CliResult<StageList>> {
  const stages: StageSummary[] = [];
  for (let afterSeq = filter.afterSeq; ; ) {
    const page = await host.get("/stages", { ...filter, asOfMs, limit: limit ?? MAX_PAGE, afterSeq });
    if (!page.ok) return page;
    const list = page.value as unknown as StageList;
    if (limit !== undefined) return ok(list);
    stages.push(...list.stages);
    if (list.nextAfterSeq === undefined) return ok({ asOfMs: list.asOfMs, stages });
    if (list.nextAfterSeq <= (afterSeq ?? 0)) return fail("The stage list of the host does not advance");
    afterSeq = list.nextAfterSeq;
  }
}

export const stages = command({
  summary: "List the stages that are not promoted, with their standing",
  usage: `stages [--target-ref <name>] [--author-key-id <id>] [--delegation <digest>] [--status <status>]
       [--after-seq <n>] [--limit <n>] [--include-manifest] [--as-of-ms <ms>]`,
  options: {
    "target-ref": "text",
    "author-key-id": "text",
    delegation: "text",
    status: "text",
    "after-seq": "integer",
    limit: "integer",
    "include-manifest": "flag",
    "as-of-ms": "integer",
  },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("stages takes no arguments, only options");
    const { status, limit } = values;
    if (status !== undefined && !OPEN_STAGE_STATUSES.includes(status)) return fail(`--status is one of ${OPEN_STAGE_STATUSES.join(", ")}`);
    if (limit !== undefined && (limit < 1 || limit > MAX_PAGE)) return fail(`--limit takes 1 to ${MAX_PAGE}`);
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const delegation = values.delegation !== undefined ? await resolveDigest(reader.value, values.delegation) : undefined;
    if (delegation && !delegation.ok) return delegation;
    const asOfMs = values["as-of-ms"] ?? context.io.now();
    const filter: StageFilter = defined({
      targetRef: values["target-ref"],
      authorKeyId: values["author-key-id"],
      delegation: delegation?.value,
      status,
      afterSeq: values["after-seq"],
      includeManifest: values["include-manifest"] ? (true as const) : undefined,
    });
    const listed = reader.value.repo
      ? await listStages(reader.value.repo, asOfMs, filter, limit ?? Number.POSITIVE_INFINITY)
      : await fetchStages(reader.value, asOfMs, filter, limit);
    if (!listed.ok) return listed;
    const { stages: found, nextAfterSeq } = listed.value;
    const lines = found.map((item) => `${item.seq} ${item.digest} ${item.status} ${item.targetRef} by ${item.authorKeyIds.join(", ")}: ${item.summary}`);
    return ok({
      value: listed.value,
      lines: [...(lines.length > 0 ? lines : ["(no open stages)"]), ...(nextAfterSeq !== undefined ? [`More: --after-seq ${nextAfterSeq}`] : [])],
    });
  },
});

export const gates = command({
  summary: "Evaluate the approval gates of an open stage",
  usage: "gates <stage> [--as-of-ms <ms>]",
  options: { "as-of-ms": "integer" },
  async run(context, values, [text, ...rest]) {
    if (text === undefined || rest.length > 0) return fail("Name one stage: gates <stage>");
    const reader = await openReader(context);
    if (!reader.ok) return reader;
    const stage = await resolveDigest(reader.value, text);
    if (!stage.ok) return stage;
    const asOfMs = values["as-of-ms"] ?? context.io.now();
    return answer(reader.value, { path: `/stages/${stage.value}/gates`, query: { asOfMs } }, ({ state }) =>
      evaluateStageGates(state, stage.value, asOfMs),
    );
  },
});
