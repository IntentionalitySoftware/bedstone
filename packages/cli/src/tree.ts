import { readdir, readFile, stat } from "node:fs/promises";
import { join, relative, resolve, sep } from "node:path";
import {
  compareUtf16CodeUnits,
  err,
  ok,
  sha256Hex,
  validateFileTree,
  type BedstoneError,
  type FileEntry,
  type FileTree,
  type Result,
} from "@bedstone/core";

const IGNORED_DIRS = new Set([".bedstone", ".git", "node_modules"]);

export interface ScannedTree {
  readonly tree: FileTree;
  readonly blobs: ReadonlyMap<string, Uint8Array>;
}

function toPosixPath(relPath: string): string {
  return sep === "/" ? relPath : relPath.split(sep).join("/");
}

function posixModeFromStat(mode: number): string {
  return (mode & 0o111) !== 0 ? "100755" : "100644";
}

export async function scanDirectoryTree(
  dirPath: string,
): Promise<Result<ScannedTree, BedstoneError>> {
  const root = resolve(dirPath);
  try {
    const rootInfo = await stat(root);
    if (!rootInfo.isDirectory()) {
      return err({
        code: "InvalidManifest",
        message: `Directory path "${root}" is not a directory`,
      });
    }
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Directory not found: "${root}"`,
    });
  }

  const collected: Array<{ path: string; entry: FileEntry; bytes: Uint8Array }> = [];

  async function walk(current: string): Promise<void> {
    const entries = await readdir(current, { withFileTypes: true });
    for (const d of entries) {
      if (d.isDirectory() && IGNORED_DIRS.has(d.name)) {
        continue;
      }
      const full = join(current, d.name);
      if (d.isDirectory()) {
        await walk(full);
      } else if (d.isFile()) {
        const info = await stat(full);
        const buf = await readFile(full);
        const bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
        const sha = await sha256Hex(bytes);
        const rel = toPosixPath(relative(root, full));
        collected.push({
          path: rel,
          entry: {
            sha256: sha,
            size: bytes.byteLength,
            mode: posixModeFromStat(info.mode),
          },
          bytes,
        });
      }
    }
  }

  await walk(root);
  collected.sort((a, b) => compareUtf16CodeUnits(a.path, b.path));

  const mutableTree: Record<string, FileEntry> = {};
  const blobs = new Map<string, Uint8Array>();
  for (const item of collected) {
    mutableTree[item.path] = item.entry;
    blobs.set(item.entry.sha256, item.bytes);
  }

  const validated = validateFileTree(mutableTree, "tree");
  if (!validated.ok) {
    return validated;
  }

  return ok({ tree: validated.value, blobs });
}

export async function overlayFilesOntoTree(
  baseTree: FileTree,
  fileSpecs: readonly string[],
  removals: readonly string[],
  baseDir: string,
  cwd: string,
): Promise<Result<ScannedTree, BedstoneError>> {
  const mutableTree: Record<string, FileEntry> = { ...baseTree };
  const blobs = new Map<string, Uint8Array>();
  const resolvedBase = resolve(baseDir);

  for (const rem of removals) {
    delete mutableTree[rem];
  }

  for (const spec of fileSpecs) {
    let repoPath: string;
    let localPath: string;
    const eqIdx = spec.indexOf("=");
    if (eqIdx > 0) {
      repoPath = spec.slice(0, eqIdx);
      localPath = resolve(cwd, spec.slice(eqIdx + 1));
    } else {
      localPath = resolve(cwd, spec);
      const relToBase = toPosixPath(relative(resolvedBase, localPath));
      if (!relToBase.startsWith("..") && relToBase.length > 0) {
        repoPath = relToBase;
      } else {
        repoPath = toPosixPath(spec).replace(/^\.\//, "");
      }
    }

    let info;
    let buf: Buffer;
    try {
      info = await stat(localPath);
      if (!info.isFile()) {
        return err({
          code: "InvalidManifest",
          message: `Path "${localPath}" is not a regular file`,
        });
      }
      buf = await readFile(localPath);
    } catch {
      return err({
        code: "InvalidManifest",
        message: `File not found: "${localPath}"`,
      });
    }

    const bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    const sha = await sha256Hex(bytes);
    mutableTree[repoPath] = {
      sha256: sha,
      size: bytes.byteLength,
      mode: posixModeFromStat(info.mode),
    };
    blobs.set(sha, bytes);
  }

  // Re-sort keys deterministically
  const sorted: Record<string, FileEntry> = {};
  for (const p of Object.keys(mutableTree).sort(compareUtf16CodeUnits)) {
    sorted[p] = mutableTree[p]!;
  }

  const validated = validateFileTree(sorted, "tree");
  if (!validated.ok) {
    return validated;
  }

  return ok({ tree: validated.value, blobs });
}
