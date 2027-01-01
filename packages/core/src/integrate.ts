import { completeTree } from "./artifacts.js";
import { diffTrees, type TreeChanges } from "./diff.js";
import { setMember } from "./strict-json.js";
import { digestJson } from "./encoding.js";
import { err, invalid, ok, type PlainError, type Result } from "./errors.js";
import { LIMITS, digest, longText, timestamp } from "./grammar.js";
import { integer, list, object } from "./checks.js";
import { authorKeyIds, entryOf, isTreeArtifact, notFound, treeOf, type ContentArtifact, type RepositoryState } from "./state.js";
import { PROTOCOL_VERSION, type BlobSource, type FileEntry, type FileTree, type TreeStageArtifact } from "./types.js";

/** One stage offered for integration. */
export interface IntegrationCandidate {
  readonly stageDigest: string;
  readonly baseCommit: string;
  readonly baseTree: FileTree;
  readonly tree: FileTree;
  readonly authorKeyIds: readonly string[];
}

export interface IntegrateInput {
  readonly ref: string;
  /** The current head of the ref. */
  readonly head: { readonly digest: string; readonly tree: FileTree };
  readonly candidates: readonly IntegrationCandidate[];
  readonly diffTrees: (before: FileTree, after: FileTree) => TreeChanges;
  readonly readBlob: BlobSource["get"];
}

export interface IntegrationConflict {
  readonly path: string;
  readonly stageDigests: readonly string[];
  readonly reason: string;
}

export interface IntegrateOutput {
  readonly tree: FileTree;
  /** The candidates that were integrated, in order. */
  readonly sourceStages: readonly string[];
  readonly newBlobs: Readonly<Record<string, Uint8Array>>;
  readonly conflicts: readonly IntegrationConflict[];
  /** An unsigned draft that the caller may complete, sign, and append as a `record`. */
  readonly conflictRecord?: {
    readonly topic: "alert";
    readonly schema?: string;
    readonly targetDigests: readonly string[];
    readonly payload: Readonly<Record<string, unknown>>;
  };
}

/**
 * Merges stages into one tree (§18.3). It runs outside the verifier, must be a deterministic function
 * of its input, and is never given signing keys.
 */
export interface Integrator {
  readonly name: string;
  integrate(input: IntegrateInput): Result<IntegrateOutput> | Promise<Result<IntegrateOutput>>;
}

/** The head of a tree ref, which is what an integrated stage is based on. */
function treeHead(
  state: RepositoryState,
  ref: string,
): Result<{ readonly digest: string; readonly tree: FileTree }, PlainError> {
  const established = state.getRef(ref);
  if (established?.head === undefined) return err(notFound(`Ref ${ref} has no head`));
  const { artifact } = state.getEntry(established.head)!;
  return isTreeArtifact(artifact)
    ? ok({ digest: established.head, tree: treeOf(state, artifact as ContentArtifact) })
    : err({ code: "RefModeMismatch", message: "A log ref needs no integration", ref });
}

const sourcesShape = list(digest, { min: 1, max: LIMITS.sourceStages });
const draftShape = object({ signedAt: timestamp, summary: longText }, { ttlMs: integer(1, LIMITS.durationMs) });

/** The stages at these digests, which are distinct, 1 to 64, and all for `ref`. */
function sourceStagesOf(
  state: RepositoryState,
  ref: string,
  stageDigests: readonly string[],
): Result<readonly TreeStageArtifact[], PlainError> {
  const malformed = sourcesShape(stageDigests, "sourceStages");
  if (malformed) return err(invalid(malformed.message, malformed.path));
  const stages: TreeStageArtifact[] = [];
  for (const stageDigest of stageDigests) {
    if (!state.getEntry(stageDigest)) return err(notFound(`No artifact ${stageDigest}`));
    const stage = entryOf(state, stageDigest, "stage")?.artifact;
    if (stage?.targetRef !== ref) {
      return err({ code: "BindingMismatch", message: `${stageDigest} is not a stage for ${ref}` });
    }
    stages.push(stage as TreeStageArtifact);
  }
  return ok(stages);
}

/** Gathers what an integrator needs from a verified state. */
export function buildIntegrateInput(
  state: RepositoryState,
  ref: string,
  stageDigests: readonly string[],
  blobs?: BlobSource,
): Result<IntegrateInput> {
  const head = treeHead(state, ref);
  if (!head.ok) return head;
  const stages = sourceStagesOf(state, ref, stageDigests);
  if (!stages.ok) return stages;
  const candidates = stages.value.map((stage, i): IntegrationCandidate => ({
    stageDigest: stageDigests[i]!,
    baseCommit: stage.baseCommit,
    baseTree: treeOf(state, state.getEntry(stage.baseCommit)!.artifact as ContentArtifact),
    tree: treeOf(state, stage),
    authorKeyIds: authorKeyIds(stage),
  }));
  return ok({ ref, head: head.value, candidates, diffTrees, readBlob: (sha256) => blobs?.get(sha256) });
}

/** An integrated stage that still needs its `signers` and their signatures. */
export type IntegratedStageDraft = Omit<TreeStageArtifact, "signers" | "signatures">;

/**
 * Turns what an integrator produced into a stage on the current head of `ref` (§18.3). It refuses
 * what would make a stage that no verifier accepts.
 */
export async function buildIntegratedStage(
  state: RepositoryState,
  ref: string,
  output: Pick<IntegrateOutput, "tree" | "sourceStages">,
  options: { readonly signedAt: number; readonly summary: string; readonly ttlMs?: number },
): Promise<Result<IntegratedStageDraft>> {
  const head = treeHead(state, ref);
  if (!head.ok) return head;
  const { signedAt, summary, ttlMs } = options;
  const malformed = draftShape({ signedAt, summary, ttlMs }, "options");
  if (malformed) return err(invalid(malformed.message, malformed.path));
  const { tree, sourceStages } = output;
  const stages = sourceStagesOf(state, ref, sourceStages);
  if (!stages.ok) return stages;
  const lineage = new Set(sourceStages.flatMap((source) => [source, ...state.stages.get(source)!.lineage]));
  if (lineage.size > LIMITS.lineage) {
    return err({ code: "BindingMismatch", message: `The lineage of a stage has at most ${LIMITS.lineage} stages` });
  }
  // An integrator is the caller's own code, so its tree is checked like the tree of any artifact (§5.3).
  const badTree = completeTree(tree, "output.tree");
  if (badTree) return err(invalid(badTree.message, badTree.path));
  const treeDigest = await digestJson(tree);
  if (!treeDigest.ok) return treeDigest;
  return ok({
    version: PROTOCOL_VERSION,
    kind: "stage",
    repoId: state.repoId,
    policyRef: state.activePolicyDigest,
    signedAt,
    targetRef: ref,
    refMode: "tree",
    baseCommit: head.value.digest,
    tree,
    treeDigest: treeDigest.value,
    sourceStages,
    summary,
    ...(ttlMs !== undefined ? { ttlMs } : {}),
  });
}

function parentsOf(path: string): readonly string[] {
  const parents: string[] = [];
  for (let at = path.indexOf("/"); at !== -1; at = path.indexOf("/", at + 1)) parents.push(path.slice(0, at));
  return parents;
}

/** A set of paths that also answers whether a path is inside, or contains, one of them. */
class TouchedPaths {
  /** The stages that touched each path. The set is empty when only the head did. */
  private readonly paths = new Map<string, Set<string>>();
  /** The same for everything inside each directory. */
  private readonly parents = new Map<string, Set<string>>();

  /** `by` is the stage that touched the path, or undefined for the head. */
  add(path: string, by?: string): void {
    const touch = (map: Map<string, Set<string>>, at: string): void => {
      const stages = map.get(at) ?? new Set();
      if (by !== undefined) stages.add(by);
      map.set(at, stages);
    };
    touch(this.paths, path);
    for (const parent of parentsOf(path)) touch(this.parents, parent);
  }

  /** The stages that touched an overlapping path, which may be none when only the head did. */
  overlapping(path: string): readonly string[] | undefined {
    const hits = [...[path, ...parentsOf(path)].map((at) => this.paths.get(at)), this.parents.get(path)];
    const touched = hits.filter((stages) => stages !== undefined);
    return touched.length === 0 ? undefined : [...new Set(touched.flatMap((stages) => [...stages]))];
  }
}

function touchedPaths({ added, modified, deleted }: TreeChanges): readonly string[] {
  return [...added, ...modified, ...deleted].map(({ path }) => path);
}

/**
 * Integrates the stages whose changes do not overlap with what the head changed since their base, or
 * with a stage accepted before them (§18.3). A path overlaps with itself and with any path inside it.
 */
export const disjointPaths: Integrator = {
  name: "disjointPaths",
  integrate({ head, candidates, diffTrees: compare }) {
    const merged = new Map<string, FileEntry>(Object.entries(head.tree));
    const accepted: { readonly path: string; readonly by: string }[] = [];
    const sourceStages: string[] = [];
    const conflicts: IntegrationConflict[] = [];
    for (const { stageDigest, baseTree, tree } of candidates) {
      const touched = new TouchedPaths();
      for (const path of touchedPaths(compare(baseTree, head.tree))) touched.add(path);
      for (const { path, by } of accepted) touched.add(path, by);
      const changes = compare(baseTree, tree);
      const overlaps = touchedPaths(changes).flatMap((path) => {
        const others = touched.overlapping(path);
        return others ? [{ path, stageDigests: [...others, stageDigest], reason: "overlapping_paths" }] : [];
      });
      if (overlaps.length > 0) {
        conflicts.push(...overlaps);
        continue;
      }
      for (const { path } of changes.deleted) merged.delete(path);
      for (const { path, sha256, size, mode } of changes.added) merged.set(path, { sha256, size, mode });
      for (const { path, after } of changes.modified) merged.set(path, after);
      accepted.push(...touchedPaths(changes).map((path) => ({ path, by: stageDigest })));
      sourceStages.push(stageDigest);
    }
    const tree = {};
    for (const [path, entry] of merged) setMember(tree, path, entry);
    return ok({ tree, sourceStages, newBlobs: {}, conflicts });
  },
};
