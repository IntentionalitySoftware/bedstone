import { defined, integer, isObject, object } from "./checks.js";
import { diffTrees } from "./diff.js";
import { compareCodeUnits, sha256Hex, utf8Decode, utf8Encode } from "./encoding.js";
import { err, invalid, ok, type PlainError, type Result } from "./errors.js";
import { inspectJson } from "./json-inspect.js";
import { resolveTree, type ArtifactStore } from "./state.js";
import { parseStrictJson, type JsonValue } from "./strict-json.js";
import type { BlobSource, FileEntry, FileTree } from "./types.js";

const MAX_FILE_JSON_DEPTH = 32;
const MAX_INDEXED_ARRAY = 64;
const CONTEXT_LINES = 3;
/** An absent side of a change counts as this mode. */
const REGULAR_FILE_MODE = "100644";

export interface ChangeBounds {
  readonly maxChanges: number;
  readonly maxJsonBytes: number;
  readonly maxTextPatchBytes: number;
}

/** What `changes` and `explainArtifact` use for a bound that is not given (§19.1). */
export const DEFAULT_CHANGE_BOUNDS: ChangeBounds = { maxChanges: 256, maxJsonBytes: 65_536, maxTextPatchBytes: 16_384 };
const boundsShape = object({}, { maxChanges: integer(1), maxJsonBytes: integer(1), maxTextPatchBytes: integer(1) });

/** Checks the bounds of §19.1 and fills in their defaults. */
export function changeBounds(bounds: Partial<ChangeBounds> = {}): Result<ChangeBounds, PlainError> {
  const given = defined(bounds);
  const malformed = boundsShape(given, "bounds");
  return malformed ? err(invalid(malformed.message, malformed.path)) : ok({ ...DEFAULT_CHANGE_BOUNDS, ...given });
}

/** One difference in one file (§19.4). */
export interface Change {
  readonly path: string;
  /** An RFC 6901 JSON Pointer. Present on JSON changes. */
  readonly pointer?: string;
  readonly before?: JsonValue;
  readonly after?: JsonValue;
  /** One unified hunk. Present on text changes. */
  readonly patch?: string;
  readonly beforeSha256?: string;
  readonly afterSha256?: string;
  readonly beforeMode?: string;
  readonly afterMode?: string;
  readonly omittedReason?: "binary" | "oversized" | "blob_unavailable";
}

export interface EvidenceGap {
  readonly code: "blob_unavailable";
  readonly path: string;
  readonly sha256: string;
  readonly message: string;
}

export interface ContentChanges {
  readonly changes: readonly Change[];
  readonly evidenceGaps: readonly EvidenceGap[];
  readonly truncated: boolean;
}

/** The result of §18.4. */
export interface TreeContentChanges extends ContentChanges {
  readonly from: string;
  readonly to: string;
}

/** Lists what changed inside each file between the trees of any two artifacts that have one (§18.4). */
export async function changes(
  store: ArtifactStore,
  from: string,
  to: string,
  options: { readonly bounds?: Partial<ChangeBounds>; readonly blobs?: BlobSource } = {},
): Promise<Result<TreeContentChanges, PlainError>> {
  const bounds = changeBounds(options.bounds);
  if (!bounds.ok) return bounds;
  const before = resolveTree(store, from);
  const after = resolveTree(store, to);
  const failures = [before, after].flatMap((tree) => (tree.ok ? [] : [tree.error]));
  const first = (["NotFound", "InvalidManifest"] as const)
    .map((code) => failures.find((failure) => failure.code === code))
    .find((failure) => failure !== undefined);
  if (first) return err(first);
  if (!before.ok) return before;
  if (!after.ok) return after;
  const described = await describeChanges(before.value, after.value, options.blobs, bounds.value);
  return described.ok ? ok({ from, to, ...described.value }) : described;
}

/** One difference between two JSON values, as rule 6 of §19.4 finds them. */
export type JsonDifference = Required<Pick<Change, "pointer">> & Pick<Change, "before" | "after">;

/** Every difference between two JSON values, in the order of §19.4 rule 6. */
export function jsonDifferences(before: JsonValue, after: JsonValue, cap = Number.POSITIVE_INFINITY): readonly JsonDifference[] {
  const differences: JsonDifference[] = [];
  collectPointers("", before, after, cap, differences);
  return differences;
}

type Detail = Pick<Change, "pointer" | "before" | "after" | "patch" | "omittedReason">;

interface Side {
  readonly entry: FileEntry | undefined;
  /** Undefined when the side is absent. */
  readonly text: string | undefined;
}

const OVERSIZED: readonly Detail[] = [{ omittedReason: "oversized" }];

function describeSides(before: FileEntry | undefined, after: FileEntry | undefined): Omit<Change, "path"> {
  const modeChanged = (before?.mode ?? REGULAR_FILE_MODE) !== (after?.mode ?? REGULAR_FILE_MODE);
  return {
    ...(before ? { beforeSha256: before.sha256 } : {}),
    ...(after ? { afterSha256: after.sha256 } : {}),
    ...(modeChanged && before ? { beforeMode: before.mode } : {}),
    ...(modeChanged && after ? { afterMode: after.mode } : {}),
  };
}

/** Reads a blob and checks it against its tree entry. Returns undefined when it is not available. */
async function readBlob(
  path: string,
  { sha256, size }: FileEntry,
  blobs: BlobSource | undefined,
): Promise<Result<Uint8Array | undefined, PlainError>> {
  const bytes = await blobs?.get(sha256);
  if (!bytes) return ok(undefined);
  return bytes.length === size && (await sha256Hex(bytes)) === sha256
    ? ok(bytes)
    : err({ code: "DigestMismatch", message: `The blob of ${path} does not match its tree entry`, digest: sha256 });
}

/** The text of a file without a leading byte-order mark, or undefined for a binary file. */
function textOf(bytes: Uint8Array): string | undefined {
  if (bytes.includes(0)) return undefined;
  const text = utf8Decode(bytes);
  return text.ok ? text.value.replace(/^\ufeff/, "") : undefined;
}

/** Lists what changed between two trees, file by file, within the bounds (§19.4). */
export async function describeChanges(
  before: FileTree,
  after: FileTree,
  blobs: BlobSource | undefined,
  bounds: ChangeBounds,
): Promise<Result<ContentChanges, PlainError>> {
  const { added, modified, deleted } = diffTrees(before, after);
  const files = [
    ...added.map(({ path, sha256, size, mode }) => ({ path, before: undefined, after: { sha256, size, mode } })),
    ...modified,
    ...deleted.map(({ path, sha256, size, mode }) => ({ path, before: { sha256, size, mode }, after: undefined })),
  ].sort((a, b) => compareCodeUnits(a.path, b.path));

  const changes: Change[] = [];
  const evidenceGaps: EvidenceGap[] = [];
  let truncated = false;
  for (const { path, before: old, after: now } of files) {
    if (changes.length >= bounds.maxChanges) return ok({ changes, evidenceGaps, truncated: true });
    const sides = describeSides(old, now);
    if (old && now && old.sha256 === now.sha256 && old.size === now.size) {
      changes.push({ path, ...sides });
      continue;
    }
    const isJson = path.toLowerCase().endsWith(".json");
    const limit = isJson ? bounds.maxJsonBytes : bounds.maxTextPatchBytes;
    if ([old, now].some((entry) => entry && entry.size > limit)) {
      changes.push({ path, ...sides, omittedReason: "oversized" });
      truncated = true;
      continue;
    }
    const read: { readonly entry: FileEntry; readonly bytes: Uint8Array | undefined }[] = [];
    for (const entry of [old, now]) {
      if (!entry) continue;
      const bytes = await readBlob(path, entry, blobs);
      if (!bytes.ok) return bytes;
      read.push({ entry, bytes: bytes.value });
    }
    const missing = read.filter(({ bytes }) => !bytes);
    if (missing.length > 0) {
      changes.push({ path, ...sides, omittedReason: "blob_unavailable" });
      for (const { entry } of missing) {
        const message = `Blob content for "${path}" is unavailable; only file hashes are reported.`;
        evidenceGaps.push({ code: "blob_unavailable", path, sha256: entry.sha256, message });
      }
      continue;
    }
    const texts = read.map(({ bytes }) => textOf(bytes!));
    if (texts.includes(undefined)) {
      changes.push({ path, ...sides, omittedReason: "binary" });
      continue;
    }
    const oldSide: Side = { entry: old, text: old && texts[0] };
    const nowSide: Side = { entry: now, text: now && texts.at(-1) };
    const details = (isJson ? compareJson(oldSide, nowSide, bounds) : undefined) ?? compareText(oldSide, nowSide, bounds);
    const room = bounds.maxChanges - changes.length;
    for (const detail of details.slice(0, room)) changes.push({ path, ...sides, ...detail });
    truncated ||= details === OVERSIZED || details.length > room;
  }
  return ok({ changes, evidenceGaps, truncated });
}

/** Compares two files as JSON, or returns undefined when either has to be treated as text (rules 6 to 9). */
function compareJson(before: Side, after: Side, bounds: ChangeBounds): readonly Detail[] | undefined {
  const present = [before, after].filter((side) => side.entry);
  const inspected = present.map(({ text }) => inspectJson(text!));
  if (inspected.some((json) => json && json.depth > MAX_FILE_JSON_DEPTH)) return OVERSIZED;
  if (!inspected.every((json) => json?.lossless)) return undefined;
  const values = present.map(({ text }) => {
    const parsed = parseStrictJson(text!);
    if (!parsed.ok) throw new Error(parsed.error.message);
    return parsed.value;
  });
  if (!before.entry) return [{ pointer: "", after: values[0]! }];
  if (!after.entry) return [{ pointer: "", before: values[0]! }];
  const [old, now] = values as [JsonValue, JsonValue];
  if (jsonEqual(old, now)) {
    return before.text === after.text
      ? [{ pointer: "", before: old, after: now }]
      : boundedPatch(before.text!, after.text!, bounds);
  }
  // One more than the cap is enough to know that the result is truncated.
  return jsonDifferences(old, now, bounds.maxChanges + 1);
}

function jsonEqual(a: JsonValue, b: JsonValue): boolean {
  if (a === b) return true;
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((item, i) => jsonEqual(item, b[i]!));
  }
  if (!isObject(a) || !isObject(b)) return false;
  const names = Object.keys(a);
  return (
    names.length === Object.keys(b).length &&
    names.every((name) => Object.hasOwn(b, name) && jsonEqual(a[name] as JsonValue, b[name] as JsonValue))
  );
}

function collectPointers(pointer: string, before: JsonValue, after: JsonValue, cap: number, out: JsonDifference[]): void {
  if (out.length >= cap || jsonEqual(before, after)) return;
  const compareMembers = (names: readonly string[]): void => {
    for (const name of names) {
      if (out.length >= cap) return;
      const at = `${pointer}/${name.replaceAll("~", "~0").replaceAll("/", "~1")}`;
      const old = (before as Readonly<Record<string, JsonValue>>)[name];
      const now = (after as Readonly<Record<string, JsonValue>>)[name];
      const had = Object.hasOwn(before as object, name);
      const has = Object.hasOwn(after as object, name);
      if (had && has) collectPointers(at, old!, now!, cap, out);
      else out.push({ pointer: at, ...(had ? { before: old! } : { after: now! }) });
    }
  };
  if (Array.isArray(before) && Array.isArray(after)) {
    const length = Math.max(before.length, after.length);
    if (length <= MAX_INDEXED_ARRAY) return compareMembers(Array.from({ length }, (_, i) => String(i)));
  } else if (isObject(before) && isObject(after)) {
    const names = new Set([...Object.keys(before), ...Object.keys(after)]);
    return compareMembers([...names].sort(compareCodeUnits));
  }
  out.push({ pointer, before, after });
}

/** Rule 8: one unified hunk, when both files and the patch are within the text limit. */
function compareText(before: Side, after: Side, bounds: ChangeBounds): readonly Detail[] {
  const oversized = [before, after].some(({ entry }) => entry && entry.size > bounds.maxTextPatchBytes);
  return oversized ? OVERSIZED : boundedPatch(before.text ?? "", after.text ?? "", bounds);
}

function boundedPatch(before: string, after: string, { maxTextPatchBytes }: ChangeBounds): readonly Detail[] {
  const patch = unifiedHunk(linesOf(before), linesOf(after));
  return utf8Encode(patch).length > maxTextPatchBytes ? OVERSIZED : [{ patch }];
}

function linesOf(text: string): readonly string[] {
  return text === "" ? [] : (text.endsWith("\n") ? text.slice(0, -1) : text).split("\n");
}

function unifiedHunk(before: readonly string[], after: readonly string[]): string {
  const shorter = Math.min(before.length, after.length);
  let prefix = 0;
  while (prefix < shorter && before[prefix] === after[prefix]) prefix++;
  let suffix = 0;
  while (suffix < shorter - prefix && before.at(-1 - suffix) === after.at(-1 - suffix)) suffix++;
  const removed = before.slice(prefix, before.length - suffix);
  const inserted = after.slice(prefix, after.length - suffix);
  const start = Math.max(0, prefix - CONTEXT_LINES);
  const leading = before.slice(start, prefix);
  const trailing = before.slice(before.length - suffix).slice(0, CONTEXT_LINES);
  const context = leading.length + trailing.length;
  return [
    `@@ -${start + 1},${context + removed.length} +${start + 1},${context + inserted.length} @@`,
    ...leading.map((line) => ` ${line}`),
    ...removed.map((line) => `-${line}`),
    ...inserted.map((line) => `+${line}`),
    ...trailing.map((line) => ` ${line}`),
  ].join("\n");
}
