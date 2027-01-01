import { own } from "./checks.js";
import { compareCodeUnits, utf8Encode } from "./encoding.js";
import { setMember } from "./strict-json.js";
import type { FileEntry, FileTree, TreeDelta } from "./types.js";

/** What each file adds to the path metadata of a tree, beyond its path (§5.3). */
const ENTRY_METADATA_BYTES = 102;

export function sameFile(a: FileEntry | undefined, b: FileEntry | undefined): boolean {
  return a !== undefined && b !== undefined && a.sha256 === b.sha256 && a.size === b.size && a.mode === b.mode;
}

/** A path that has another file of the tree as a parent, which no tree may hold (§5.3). */
export function fileInsideFile(tree: FileTree): string | undefined {
  return Object.keys(tree).find((path) => {
    for (let at = path.indexOf("/"); at !== -1; at = path.indexOf("/", at + 1)) {
      if (Object.hasOwn(tree, path.slice(0, at))) return true;
    }
    return false;
  });
}

/** Paths that are added, removed, or changed between two trees (§4.6). */
export function changedPaths(before: FileTree, after: FileTree): readonly string[] {
  const removed = Object.keys(before).filter((path) => !Object.hasOwn(after, path));
  return [...removed, ...Object.keys(after).filter((path) => !sameFile(own(before, path), after[path]))];
}

/** The size that the protocol limits for a tree written as a delta (§5.3). */
export function pathMetadataBytes(tree: FileTree): number {
  return Object.keys(tree).reduce((total, path) => total + utf8Encode(path).length + ENTRY_METADATA_BYTES, 0);
}

/** Reconstructs a tree from its base tree and deltas, oldest first (§5.3). */
export function applyTreeDeltas(base: FileTree, deltas: readonly TreeDelta[]): FileTree {
  if (deltas.length === 0) return base;
  const tree: Record<string, FileEntry> = { ...base };
  for (const { set, remove = [] } of deltas) {
    for (const path of remove) delete tree[path];
    for (const [path, entry] of Object.entries(set ?? {})) setMember(tree, path, entry);
  }
  return tree;
}

/** The delta that turns one tree into another, or undefined when they are equal (§5.3). */
export function treeDeltaBetween(base: FileTree, tree: FileTree): TreeDelta | undefined {
  const paths = changedPaths(base, tree);
  const set = Object.fromEntries(paths.flatMap((path) => (Object.hasOwn(tree, path) ? [[path, tree[path]!]] : [])));
  const remove = paths.filter((path) => !Object.hasOwn(tree, path)).sort(compareCodeUnits);
  if (paths.length === 0) return undefined;
  return { ...(Object.keys(set).length > 0 ? { set } : {}), ...(remove.length > 0 ? { remove } : {}) };
}
