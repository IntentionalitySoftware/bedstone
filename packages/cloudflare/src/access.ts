import { changedPaths, isDigest, isTreePath, prefixCovers, type Artifact, type FileTree } from "@bedstone/core";
import { refuse, type Query } from "./http.js";
import type { Store } from "./store.js";
import { forbidden, isConfined, type Scope, type TokenClaims } from "./tokens.js";

/** Refuses a token that has none of the scopes that a request accepts. */
export function requireScope({ scopes }: TokenClaims, ...accepted: readonly Scope[]): void {
  if (!accepted.some((scope) => scopes.includes(scope))) {
    refuse(forbidden(`The access token lacks the scope ${accepted.join(" or ")}`));
  }
}

function outside(): never {
  return refuse(forbidden("The access token is confined, and the request is not known to be inside"));
}

function covers(prefixes: readonly string[] | undefined, path: string | undefined): boolean {
  return prefixes === undefined || (path !== undefined && prefixes.some((prefix) => prefixCovers(prefix, path)));
}

function lists(refs: readonly string[] | undefined, ref: string | undefined): boolean {
  return ref !== undefined && (refs === undefined || refs.includes(ref));
}

/** The read routes that a confined token may use, each with what it must name (§21.8). */
export function confineRead(claims: TokenClaims, route: string, query: Query, path?: string): void {
  if (!isConfined(claims)) return;
  const { refs, pathPrefixes } = claims;
  const allowed = ((): boolean => {
    switch (route) {
      case "/files":
        return lists(refs, query.text("ref")) && covers(pathPrefixes, query.text("prefix"));
      case "/files/*":
        return lists(refs, query.text("ref")) && covers(pathPrefixes, path);
      case "/blame":
        return lists(refs, query.text("ref")) && covers(pathPrefixes, query.text("path"));
      case "/log":
        return lists(refs, query.text("ref")) && pathPrefixes === undefined;
      case "/stages":
        return lists(refs, query.text("targetRef")) && pathPrefixes === undefined;
      case "/refs":
      case "/fingerprint":
      case "/resources":
        return true;
      default:
        return false;
    }
  })();
  if (!allowed) outside();
}

/** Anything a confined token may never do. */
export function requireUnconfined(claims: TokenClaims): void {
  if (isConfined(claims)) outside();
}

type Loose = Readonly<Record<string, unknown>>;

/**
 * Checks a submission of a confined token before any verification step runs. The artifact is only parsed, so every
 * member may be missing or malformed. Whatever cannot be shown to be inside is refused, and a digest that the
 * repository does not hold is refused in the same way, so the answer does not say whether it exists.
 */
export function confineSubmission(claims: TokenClaims, artifact: Loose, store: Store | undefined): void {
  if (!isConfined(claims)) return;
  const { refs, pathPrefixes } = claims;
  const { kind } = artifact;
  if (!store) return outside();
  if (kind === "stage" || kind === "commit" || kind === "promote") {
    const ref = artifact[kind === "stage" ? "targetRef" : "ref"];
    if (typeof ref !== "string" || !lists(refs, ref)) return outside();
    if (pathPrefixes === undefined) return;
    const paths = submittedPaths(artifact, ref, refs, store);
    return paths?.every((path) => covers(pathPrefixes, path)) ? undefined : outside();
  }
  if (kind === "approval" || kind === "record") {
    if (pathPrefixes !== undefined) return outside();
    const targets = kind === "approval" ? [artifact["targetDigest"]] : artifact["targetDigests"];
    const isInside = (digest: unknown): boolean => {
      const target = isDigest(digest) ? store.getEntry(digest)?.artifact : undefined;
      return lists(refs, target && refOfContent(target));
    };
    return Array.isArray(targets) && targets.length > 0 && targets.every(isInside) ? undefined : outside();
  }
  return outside();
}

function refOfContent(artifact: Artifact): string | undefined {
  if (artifact.kind === "stage") return artifact.targetRef;
  return artifact.kind === "commit" || artifact.kind === "promote" ? artifact.ref : undefined;
}

const isObject = (value: unknown): value is Loose => typeof value === "object" && value !== null && !Array.isArray(value);

/**
 * The tree that a submission changes: that of a tree-mode inception, commit, or promotion on a listed ref. A digest on
 * another ref is as unknown to the token as one that the repository does not hold.
 */
function baseTree(store: Store, refs: readonly string[] | undefined, digest: unknown): FileTree | undefined {
  const base = isDigest(digest) ? store.getEntry(digest)?.artifact : undefined;
  if (base?.kind !== "inception" && base?.kind !== "commit" && base?.kind !== "promote") return undefined;
  if (base.kind !== "inception" && base.refMode !== "tree") return undefined;
  return lists(refs, base.kind === "inception" ? "main" : base.ref) ? store.getTree(digest as string) : undefined;
}

/** The tree of an open or promoted tree-mode stage for this ref. */
function stageTree(store: Store, ref: string, digest: unknown): FileTree | undefined {
  const stage = isDigest(digest) ? store.getEntry(digest)?.artifact : undefined;
  return stage?.kind === "stage" && stage.refMode === "tree" && stage.targetRef === ref ? store.getTree(digest as string) : undefined;
}

/** The paths that a tree-mode stage, commit, or promotion changes, or undefined when they cannot be told. */
function submittedPaths(artifact: Loose, ref: string, refs: readonly string[] | undefined, store: Store): readonly string[] | undefined {
  if (artifact["refMode"] !== "tree") return undefined;
  const first = (name: string): unknown => (Array.isArray(artifact[name]) ? (artifact[name] as unknown[])[0] : undefined);
  const before = baseTree(store, refs, artifact["kind"] === "stage" ? artifact["baseCommit"] : first("parents"));
  if (!before) return undefined;
  const { tree, treeDelta } = artifact;
  if (artifact["kind"] === "promote") {
    const after = stageTree(store, ref, first("sourceStages"));
    return after && changedPaths(before, after);
  }
  if (isObject(tree)) return Object.values(tree).every(isObject) ? changedPaths(before, tree as unknown as FileTree) : undefined;
  if (!isObject(treeDelta)) return undefined;
  const { set = {}, remove = [] } = treeDelta;
  if (!isObject(set) || !Object.values(set).every(isObject) || !Array.isArray(remove) || !remove.every(isTreePath)) {
    return undefined;
  }
  // A file that the delta writes again unchanged is not a change, so only the named paths are compared.
  const named = (of: Loose): FileTree =>
    Object.fromEntries(Object.keys(set).flatMap((path) => (Object.hasOwn(of, path) ? [[path, of[path]]] : []))) as FileTree;
  return [...changedPaths(named(before as unknown as Loose), named(set)), ...remove];
}
