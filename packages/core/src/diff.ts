import { compareUtf16CodeUnits } from "./jcs.js";
import type { FileEntry, FileTree } from "./types.js";

export type FileDiffKind = "added" | "removed" | "modified";

export interface FileDiffEntry {
  readonly path: string;
  readonly kind: FileDiffKind;
  readonly before?: FileEntry;
  readonly after?: FileEntry;
}

export interface TreeDiffStats {
  readonly added: number;
  readonly removed: number;
  readonly modified: number;
  readonly unchanged: number;
}

export interface TreeDiff {
  readonly added: readonly FileDiffEntry[];
  readonly removed: readonly FileDiffEntry[];
  readonly modified: readonly FileDiffEntry[];
  readonly entries: readonly FileDiffEntry[];
  readonly stats: TreeDiffStats;
}

function entriesEqual(a: FileEntry, b: FileEntry): boolean {
  return a.sha256 === b.sha256 && a.size === b.size && a.mode === b.mode;
}

/**
 * Computes a deterministic structured diff between two FileTrees,
 * ordered by RFC 8785 UTF-16 code unit path order.
 */
export function diffTrees(before: FileTree, after: FileTree): TreeDiff {
  const pathSet = new Set<string>();
  for (const p of Object.keys(before)) {
    pathSet.add(p);
  }
  for (const p of Object.keys(after)) {
    pathSet.add(p);
  }
  const sortedPaths = Array.from(pathSet).sort(compareUtf16CodeUnits);

  const added: FileDiffEntry[] = [];
  const removed: FileDiffEntry[] = [];
  const modified: FileDiffEntry[] = [];
  const entries: FileDiffEntry[] = [];
  let unchanged = 0;

  for (const path of sortedPaths) {
    const prev = Object.hasOwn(before, path) ? before[path] : undefined;
    const next = Object.hasOwn(after, path) ? after[path] : undefined;
    if (prev === undefined && next !== undefined) {
      const entry: FileDiffEntry = { path, kind: "added", after: next };
      added.push(entry);
      entries.push(entry);
    } else if (prev !== undefined && next === undefined) {
      const entry: FileDiffEntry = { path, kind: "removed", before: prev };
      removed.push(entry);
      entries.push(entry);
    } else if (prev !== undefined && next !== undefined) {
      if (entriesEqual(prev, next)) {
        unchanged++;
      } else {
        const entry: FileDiffEntry = {
          path,
          kind: "modified",
          before: prev,
          after: next,
        };
        modified.push(entry);
        entries.push(entry);
      }
    }
  }

  return {
    added,
    removed,
    modified,
    entries,
    stats: {
      added: added.length,
      removed: removed.length,
      modified: modified.length,
      unchanged,
    },
  };
}
