import { defined, integer, object, own, type Check } from "./checks.js";
import { compareCodeUnits } from "./encoding.js";
import { err, invalid, ok, type PlainError, type Result } from "./errors.js";
import { isTreePath, prefixCovers } from "./grammar.js";
import {
  attributionOf,
  authorKeyIds,
  baseOf,
  entriesOf,
  isContent,
  modeOf,
  notFound,
  refOf,
  requireEntry,
  resolveSubject,
  treeOf,
  treeWriterOf,
  type ArtifactStore,
  type ContentArtifact,
} from "./state.js";
import { sameFile } from "./trees.js";
import type {
  ArtifactKind,
  DelegationAttribution,
  FileEntry,
  FileTree,
  LogCommitArtifact,
  LogEntry,
  LogPromoteArtifact,
  StageArtifact,
  Subject,
} from "./types.js";

const DEFAULT_MAX_ENTRIES = 1000;
const MAX_ENTRIES = 10_000;
const DEFAULT_MAX_STEPS = 100_000;
const MAX_STEPS = 1_000_000;

export interface PathEntry extends FileEntry {
  readonly path: string;
}

export interface TreeChanges {
  readonly added: readonly PathEntry[];
  readonly modified: readonly { readonly path: string; readonly before: FileEntry; readonly after: FileEntry }[];
  readonly deleted: readonly PathEntry[];
  readonly stats: {
    readonly added: number;
    readonly modified: number;
    readonly deleted: number;
    readonly unchanged: number;
  };
}

export interface TreeDiff extends TreeChanges {
  readonly mode: "tree";
  readonly from: string;
  readonly to: string;
}

export interface AppendedEntry extends LogEntry {
  readonly index: number;
  readonly appendedBy: string;
}

export interface LogDiff {
  readonly mode: "log";
  readonly ref: string;
  readonly from: string;
  readonly to: string;
  readonly fromLength: number;
  readonly toLength: number;
  readonly truncated: boolean;
  readonly appended: readonly AppendedEntry[];
}

/** Compares two file trees path by path (§18.1). */
export function diffTrees(before: FileTree, after: FileTree): TreeChanges {
  const added: PathEntry[] = [];
  const modified: TreeChanges["modified"][number][] = [];
  const deleted: PathEntry[] = [];
  let unchanged = 0;
  const paths = new Set([...Object.keys(before), ...Object.keys(after)]);
  for (const path of [...paths].sort(compareCodeUnits)) {
    const old = own(before, path);
    const now = own(after, path);
    if (old && now) {
      if (sameFile(old, now)) unchanged++;
      else modified.push({ path, before: old, after: now });
    } else if (now) {
      added.push({ path, ...now });
    } else {
      deleted.push({ path, ...old! });
    }
  }
  const stats = { added: added.length, modified: modified.length, deleted: deleted.length, unchanged };
  return { added, modified, deleted, stats };
}

type StoreEntry = NonNullable<ReturnType<ArtifactStore["getEntry"]>>;
type LogArtifact = LogCommitArtifact | LogPromoteArtifact;

function checkBounds(bounds: unknown, shape: Check): PlainError | undefined {
  const malformed = shape(defined(bounds), "bounds");
  return malformed && invalid(malformed.message, malformed.path);
}

const diffBounds = object({}, { maxEntries: integer(1, MAX_ENTRIES) });

/** Compares two artifacts that carry content (§18.1). */
export function diff(
  store: ArtifactStore,
  from: string,
  to: string,
  bounds: { readonly maxEntries?: number } = {},
): Result<TreeDiff | LogDiff> {
  const malformed = checkBounds(bounds, diffBounds);
  if (malformed) return err(malformed);
  const artifacts: (ContentArtifact | StageArtifact)[] = [];
  for (const digest of [from, to]) {
    const artifact = store.getEntry(digest)?.artifact;
    if (!artifact) return err(notFound(`No artifact ${digest}`));
    if (isContent(artifact) || artifact.kind === "stage") artifacts.push(artifact);
  }
  const [before, after] = artifacts;
  if (!before || !after) return err(invalid("Only an inception, commit, promote, or stage can be compared"));
  if (modeOf(before) !== modeOf(after)) {
    return err({ code: "RefModeMismatch", message: "A tree artifact cannot be compared with a log artifact" });
  }
  return modeOf(before) === "tree"
    ? ok({ mode: "tree", from, to, ...diffTrees(treeOf(store, before), treeOf(store, after)) })
    : diffLogs(store, { from, to, before, after }, bounds.maxEntries ?? DEFAULT_MAX_ENTRIES);
}

function diffLogs(
  store: ArtifactStore,
  { from, to, before, after }: Record<"from" | "to", string> & Record<"before" | "after", ContentArtifact | StageArtifact>,
  maxEntries: number,
): Result<LogDiff> {
  const unrelated = err({ code: "BindingMismatch" as const, message: "The second artifact does not extend the first" });
  if (before.kind === "stage" || !("logLength" in before)) return unrelated;
  const { ref, logLength: fromLength } = before;
  const sources: { readonly digest: string; readonly entries: readonly LogEntry[] }[] = [];
  let toLength: number;
  if (after.kind === "stage") {
    if (after.targetRef !== ref) return unrelated;
    const entries = entriesOf(store, after);
    toLength = fromLength + entries.length;
    sources.push({ digest: to, entries });
  } else {
    toLength = (after as LogArtifact).logLength;
    let at = to;
    while (at !== from) {
      const artifact = store.getEntry(at)!.artifact as LogArtifact;
      const [parent] = artifact.parents;
      // Every artifact on a log ref appends at least one entry, so an ancestor is always shorter.
      if (artifact.ref !== ref || artifact.logLength <= fromLength || parent === undefined) return unrelated;
      sources.unshift({ digest: at, entries: entriesOf(store, artifact) });
      at = parent;
    }
  }
  const appended: AppendedEntry[] = [];
  for (const { digest, entries } of sources) {
    for (const entry of entries.slice(0, maxEntries - appended.length)) {
      appended.push({ index: fromLength + appended.length, ...entry, appendedBy: digest });
    }
  }
  return ok({
    mode: "log",
    ref,
    from,
    to,
    fromLength,
    toLength,
    truncated: toLength - fromLength > maxEntries,
    appended,
  });
}

const MAX_LOG_RANGE = 10_000;
const rangeShape = object({ start: integer(), end: integer() });

/** Entries of a log ref with indices from `start` up to, and not including, `end` (§12.4). */
export function logEntries(
  store: ArtifactStore,
  ref: string,
  start: number,
  end: number,
): Result<readonly AppendedEntry[]> {
  const malformed = rangeShape({ start, end }, "range");
  if (malformed) return err(invalid(malformed.message, malformed.path));
  if (start > end || end - start > MAX_LOG_RANGE) return err(invalid(`A range holds 0 to ${MAX_LOG_RANGE} entries`));
  const established = store.getRef(ref);
  if (established?.head === undefined) return err(notFound(`Ref ${ref} has no head`));
  if (established.mode !== "log") return err({ code: "RefModeMismatch", message: `${ref} is not a log ref`, ref });
  const out: AppendedEntry[] = [];
  let at: string | undefined = established.head;
  let last = (store.getEntry(at)!.artifact as LogArtifact).logLength;
  if (end > last) return err(invalid("The range ends after the last entry", "end"));
  while (at !== undefined && last > start) {
    const artifact = store.getEntry(at)!.artifact as LogArtifact;
    const entries = entriesOf(store, artifact);
    const first = last - entries.length;
    for (let index = Math.min(last, end) - 1; index >= Math.max(first, start); index--) {
      out.push({ index, ...entries[index - first]!, appendedBy: at });
    }
    last = first;
    at = artifact.parents[0];
  }
  return ok(out.reverse());
}

/** Where a path or an entry came from, and who is responsible for it (§18.2). */
export interface Provenance {
  readonly origin: {
    readonly digest: string;
    readonly kind: ArtifactKind;
    readonly seq: number;
    readonly signedAt: number;
    readonly ref: string;
  };
  readonly sourceStages: readonly string[];
  readonly stage?: { readonly digest: string; readonly seq: number; readonly signedAt: number };
  readonly authorKeyIds: readonly string[];
  readonly promoterKeyIds?: readonly string[];
  readonly delegation?: DelegationAttribution;
}

interface BlameOf<Mode, Line> {
  readonly mode: Mode;
  readonly subject: string;
  readonly ref?: string;
  readonly truncated: boolean;
  readonly lines: readonly (Line & Provenance)[];
}
export type TreeBlame = BlameOf<"tree", PathEntry>;
export type LogBlame = BlameOf<"log", LogEntry & { readonly index: number }>;
export type Blame = TreeBlame | LogBlame;

/** The moves a call may still make. `take` returns false when none are left. */
class StepBudget {
  constructor(private left: number) {}

  take(): boolean {
    return this.left-- > 0;
  }
}

const blameBounds = object({}, { maxEntries: integer(1, MAX_ENTRIES), maxSteps: integer(1, MAX_STEPS) });

/** Attributes paths or log entries of a content artifact to what introduced them (§18.2). */
export function blame(
  store: ArtifactStore,
  subject: Subject,
  pathOrRange: string | { readonly start: number; readonly end: number },
  bounds: { readonly maxEntries?: number; readonly maxSteps?: number } = {},
): Result<Blame> {
  const malformed = checkBounds(bounds, blameBounds);
  if (malformed) return err(malformed);
  const resolved = resolveSubject(store, subject);
  if (!resolved.ok) return resolved;
  const entry = store.getEntry(resolved.value.digest)!;
  const { artifact } = entry;
  if (!isContent(artifact)) return err(invalid(`A ${artifact.kind} has no content to attribute`, "subject"));
  const { ref } = resolved.value;
  const head = { subject: entry.digest, ...(ref !== undefined ? { ref } : {}) };
  const maxEntries = bounds.maxEntries ?? DEFAULT_MAX_ENTRIES;
  const budget = new StepBudget(bounds.maxSteps ?? DEFAULT_MAX_STEPS);

  if (modeOf(artifact) === "tree") {
    const tree = treeOf(store, artifact);
    const covered = coveredPaths(tree, pathOrRange);
    if (!covered) return err(invalid("Expected a path, a path prefix, or an empty string", "pathOrRange"));
    const wanted = covered.map((path) => ({ path, ...tree[path]! }));
    return ok({ mode: "tree", ...head, ...resolveLines(wanted, maxEntries, (line) => blamePath(store, entry, line.path, budget)) });
  }

  const log = artifact as LogArtifact;
  const badRange = rangeShape(pathOrRange, "pathOrRange");
  if (badRange) return err(invalid(badRange.message, badRange.path));
  const { start, end } = pathOrRange as { start: number; end: number };
  if (start > end || end > log.logLength) return err(invalid("The range is outside the log", "pathOrRange"));
  const indices = Array.from({ length: Math.min(end - start, maxEntries + 1) }, (_, i) => ({ index: start + i }));
  return ok({
    mode: "log",
    ...head,
    ...resolveLines(indices, maxEntries, ({ index }) => blameIndex(store, entry, index, budget)),
  });
}

function coveredPaths(tree: FileTree, wanted: unknown): readonly string[] | undefined {
  if (typeof wanted !== "string") return undefined;
  if (Object.hasOwn(tree, wanted)) return [wanted];
  if (wanted !== "" && !isTreePath(wanted)) return undefined;
  return Object.keys(tree)
    .filter((path) => wanted === "" || prefixCovers(wanted, path))
    .sort(compareCodeUnits);
}

/** Resolves lines in order until the entry bound or the step budget ends the result. */
function resolveLines<T, L>(
  wanted: readonly T[],
  maxEntries: number,
  resolve: (line: T) => L | undefined,
): { readonly truncated: boolean; readonly lines: readonly (T & L)[] } {
  const lines: (T & L)[] = [];
  for (const line of wanted) {
    const found = lines.length < maxEntries ? resolve(line) : undefined;
    if (!found) return { truncated: true, lines };
    lines.push({ ...line, ...found });
  }
  return { truncated: false, lines };
}

/** What an artifact itself writes at a path: a file, nothing, or "inherited" for what its base tree has. */
function fileWrittenBy(
  writer: ReturnType<typeof treeWriterOf>,
  path: string,
): FileEntry | undefined | "inherited" {
  if (writer.kind === "inception") return own(writer.tree, path);
  if (writer.refMode === "log") return undefined;
  const { tree, treeDelta } = writer;
  if (tree) return own(tree, path);
  return own(treeDelta!.set ?? {}, path) ?? (treeDelta!.remove?.includes(path) ? undefined : "inherited");
}

/** The entry at one path of an artifact's tree, without building the tree. */
function fileAt(store: ArtifactStore, artifact: ContentArtifact | StageArtifact, path: string): FileEntry | undefined {
  for (let at = artifact; ; ) {
    const writer = treeWriterOf(store, at);
    const file = fileWrittenBy(writer, path);
    if (file !== "inherited") return file;
    at = store.getEntry(baseOf(writer as Exclude<typeof writer, { kind: "inception" }>))!.artifact as ContentArtifact;
  }
}

function blamePath(store: ArtifactStore, subject: StoreEntry, path: string, budget: StepBudget): Provenance | undefined {
  const fileIn = (artifact: ContentArtifact | StageArtifact): FileEntry | undefined => fileAt(store, artifact, path);
  let origin = subject;
  const file = fileIn(subject.artifact as ContentArtifact);
  for (;;) {
    const { artifact } = origin;
    const parent = "parents" in artifact ? store.getEntry(artifact.parents[0]!)! : undefined;
    // A delta is always against the first parent, so a path it does not name is the same there.
    const inherited = fileWrittenBy(treeWriterOf(store, artifact as ContentArtifact), path) === "inherited";
    if (!parent || !(inherited || sameFile(fileIn(parent.artifact as ContentArtifact), file))) break;
    if (!budget.take()) return undefined;
    origin = parent;
  }
  if (origin.artifact.kind !== "promote") return provenance(store, origin);
  let stage = requireEntry(store, origin.artifact.sourceStages[0]!, "stage");
  for (;;) {
    const source = (stage.artifact.sourceStages ?? [])
      .map((digest) => requireEntry(store, digest, "stage"))
      .find(({ artifact }) => {
        const base = store.getEntry(artifact.baseCommit)!.artifact as ContentArtifact;
        return sameFile(fileIn(artifact), file) && !sameFile(fileIn(base), file);
      });
    if (!source) return provenance(store, origin, stage);
    if (!budget.take()) return undefined;
    stage = source;
  }
}

function blameIndex(
  store: ArtifactStore,
  subject: StoreEntry,
  index: number,
  budget: StepBudget,
): (LogEntry & Provenance) | undefined {
  let origin = subject;
  for (;;) {
    const artifact = origin.artifact as LogArtifact;
    const entries = entriesOf(store, artifact);
    const first = artifact.logLength - entries.length;
    if (index >= first) {
      const stage = artifact.kind === "promote" ? stageAt(store, artifact, index - first) : undefined;
      return { ...entries[index - first]!, ...provenance(store, origin, stage) };
    }
    if (!budget.take()) return undefined;
    origin = store.getEntry(artifact.parents[0]!)!;
  }
}

/** The source stage whose entries include an offset into what a promotion appended. */
function stageAt(store: ArtifactStore, promote: LogPromoteArtifact, offset: number): StoreEntry {
  let end = 0;
  for (const digest of promote.sourceStages) {
    const stage = requireEntry(store, digest, "stage");
    end += entriesOf(store, stage.artifact).length;
    if (offset < end) return stage;
  }
  throw new Error("The offset is outside what the promotion appended");
}

function provenance(store: ArtifactStore, origin: StoreEntry, stage?: StoreEntry): Provenance {
  const landed = origin.artifact as ContentArtifact;
  const attributed = (stage ?? origin).artifact;
  const delegation = attributionOf(store, attributed);
  return {
    origin: {
      digest: origin.digest,
      kind: landed.kind,
      seq: origin.seq,
      signedAt: landed.signedAt,
      ref: refOf(landed),
    },
    sourceStages: landed.kind === "promote" ? landed.sourceStages : [],
    ...(stage ? { stage: { digest: stage.digest, seq: stage.seq, signedAt: stage.artifact.signedAt } } : {}),
    authorKeyIds: authorKeyIds(attributed),
    ...(landed.kind === "promote" ? { promoterKeyIds: authorKeyIds(landed) } : {}),
    ...(delegation ? { delegation } : {}),
  };
}
