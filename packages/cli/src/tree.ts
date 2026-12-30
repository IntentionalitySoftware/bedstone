import { constants as fsConstants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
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

export interface ScanTreeOptions {
  readonly maxFileBytes?: number;
}

function toPosixPath(relPath: string): string {
  return sep === "/" ? relPath : relPath.split(sep).join("/");
}

function posixModeFromStat(mode: number): string {
  return (mode & 0o111) !== 0 ? "100755" : "100644";
}

async function readRegularFileNoFollow(
  filePath: string,
  maxFileBytes?: number,
): Promise<Result<{ readonly mode: number; readonly bytes: Uint8Array }, BedstoneError>> {
  let info;
  try {
    info = await lstat(filePath);
  } catch {
    return err({
      code: "InvalidManifest",
      message: `File not found: "${filePath}"`,
    });
  }
  if (info.isSymbolicLink()) {
    return err({
      code: "InvalidManifest",
      message: `Refusing to stage symlink file "${filePath}"`,
    });
  }
  if (!info.isFile()) {
    return err({
      code: "InvalidManifest",
      message: `Path "${filePath}" is not a regular file`,
    });
  }
  if (maxFileBytes !== undefined && info.size > maxFileBytes) {
    return err({
      code: "InvalidManifest",
      message: `File "${filePath}" (${info.size} bytes) exceeds maximum allowed single-blob upload limit of ${maxFileBytes} bytes`,
      path: filePath,
    });
  }
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(filePath, fsConstants.O_RDONLY | noFollow);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException | null)?.code;
    if (code === "ELOOP") {
      return err({
        code: "InvalidManifest",
        message: `Refusing to stage symlink file "${filePath}"`,
      });
    }
    return err({
      code: "InvalidManifest",
      message: `File not found: "${filePath}"`,
    });
  }
  try {
    const fstat = await handle.stat();
    if (!fstat.isFile()) {
      return err({
        code: "InvalidManifest",
        message: `Path "${filePath}" is not a regular file`,
      });
    }
    if (maxFileBytes !== undefined && fstat.size > maxFileBytes) {
      return err({
        code: "InvalidManifest",
        message: `File "${filePath}" (${fstat.size} bytes) exceeds maximum allowed single-blob upload limit of ${maxFileBytes} bytes`,
        path: filePath,
      });
    }
    const buf = await handle.readFile();
    return ok({
      mode: fstat.mode,
      bytes: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength),
    });
  } finally {
    await handle.close();
  }
}

export async function scanDirectoryTree(
  dirPath: string,
  options?: ScanTreeOptions,
): Promise<Result<ScannedTree, BedstoneError>> {
  const root = resolve(dirPath);
  try {
    const rootInfo = await lstat(root);
    if (rootInfo.isSymbolicLink()) {
      return err({
        code: "InvalidManifest",
        message: `Refusing to scan symlink directory "${root}"`,
      });
    }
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
  const maxFileBytes = options?.maxFileBytes;
  let limitError: BedstoneError | null = null;

  async function walk(current: string): Promise<void> {
    if (limitError !== null) return;
    const entries = await readdir(current, { withFileTypes: true });
    for (const d of entries) {
      if (limitError !== null) return;
      if (d.isSymbolicLink()) {
        continue;
      }
      if (d.isDirectory() && IGNORED_DIRS.has(d.name)) {
        continue;
      }
      const full = join(current, d.name);
      if (d.isDirectory()) {
        const dirInfo = await lstat(full);
        if (dirInfo.isSymbolicLink() || !dirInfo.isDirectory()) {
          continue;
        }
        await walk(full);
      } else if (d.isFile()) {
        const readRes = await readRegularFileNoFollow(full, maxFileBytes);
        if (!readRes.ok) {
          if (
            maxFileBytes !== undefined &&
            readRes.error.code === "InvalidManifest" &&
            readRes.error.path === full
          ) {
            limitError = readRes.error;
            return;
          }
          continue;
        }
        const { mode, bytes } = readRes.value;
        const sha = await sha256Hex(bytes);
        const rel = toPosixPath(relative(root, full));
        collected.push({
          path: rel,
          entry: {
            sha256: sha,
            size: bytes.byteLength,
            mode: posixModeFromStat(mode),
          },
          bytes,
        });
      }
    }
  }

  await walk(root);
  if (limitError !== null) {
    return err(limitError);
  }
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
  options?: ScanTreeOptions,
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

    const readRes = await readRegularFileNoFollow(localPath, options?.maxFileBytes);
    if (!readRes.ok) {
      return readRes;
    }
    const { mode, bytes } = readRes.value;
    const sha = await sha256Hex(bytes);
    mutableTree[repoPath] = {
      sha256: sha,
      size: bytes.byteLength,
      mode: posixModeFromStat(mode),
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
