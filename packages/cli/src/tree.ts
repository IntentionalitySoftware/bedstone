import { lstat, readdir } from "node:fs/promises";
import { join, relative, resolve, sep } from "node:path";
import { compareCodeUnits, isTreePath, ok, sha256Hex, type FileEntry, type FileTree } from "@bedstone/core";
import { readRegularFile } from "./files.js";
import { refusePrivateKey } from "./private-keys.js";
import { fail, reasonOf, type CliResult } from "./result.js";

const IGNORED_DIRECTORIES = new Set([".bedstone", ".git", "node_modules"]);

/** A file tree with the bytes of every file that was read from disk to build it. */
export interface ScannedTree {
  readonly tree: FileTree;
  readonly blobs: ReadonlyMap<string, Uint8Array>;
}

export interface ScanOptions {
  readonly maxFileBytes?: number;
  /** Take files that hold a private key as well. */
  readonly allowPrivateKeys?: boolean;
}

class TreeScan {
  private readonly files: Map<string, FileEntry>;
  private readonly blobs = new Map<string, Uint8Array>();

  constructor(
    base: FileTree,
    private readonly options: ScanOptions,
  ) {
    this.files = new Map(Object.entries(base));
  }

  async add(path: string, file: string): Promise<CliResult<void>> {
    if (!isTreePath(path)) return fail(`"${path}" cannot be a path in a file tree`);
    const read = await readRegularFile(file, "file", this.options.maxFileBytes);
    if (!read.ok) return read;
    if (!read.value) return fail(`There is no file "${file}"`);
    const { bytes, mode } = read.value;
    const refused = refusePrivateKey(file, bytes, this.options.allowPrivateKeys === true);
    if (refused) return refused;
    const sha256 = await sha256Hex(bytes);
    this.files.set(path, { sha256, size: bytes.length, mode: (mode & 0o111) !== 0 ? "100755" : "100644" });
    this.blobs.set(sha256, bytes);
    return ok(undefined);
  }

  remove(path: string): boolean {
    return this.files.delete(path);
  }

  async addDirectory(root: string, directory: string): Promise<CliResult<void>> {
    let entries;
    try {
      entries = await readdir(directory, { withFileTypes: true });
    } catch (cause) {
      return fail(`Cannot read the directory "${directory}": ${reasonOf(cause)}`);
    }
    for (const entry of entries) {
      const full = join(directory, entry.name);
      // A symlink is neither a directory nor a file here, so nothing outside the root is ever read.
      if (entry.isDirectory() && !IGNORED_DIRECTORIES.has(entry.name)) {
        const added = await this.addDirectory(root, full);
        if (!added.ok) return added;
      } else if (entry.isFile()) {
        const added = await this.add(toTreePath(relative(root, full)), full);
        if (!added.ok) return added;
      }
    }
    return ok(undefined);
  }

  finish(): ScannedTree {
    const sorted = [...this.files].sort(([a], [b]) => compareCodeUnits(a, b));
    return { tree: Object.fromEntries(sorted), blobs: this.blobs };
  }
}

function toTreePath(path: string): string {
  return sep === "/" ? path : path.split(sep).join("/");
}

/** Reads a directory as a complete tree. Symlinks, `.git`, `.bedstone`, and `node_modules` are left out. */
export async function scanDirectory(path: string, options: ScanOptions = {}): Promise<CliResult<ScannedTree>> {
  const scan = new TreeScan({}, options);
  const root = resolve(path);
  const info = await lstat(root).catch(() => undefined);
  if (info?.isSymbolicLink()) return fail(`Refusing to read the directory "${root}" because it is a symlink`);
  const added = await scan.addDirectory(root, root);
  return added.ok ? ok(scan.finish()) : added;
}

export interface Overlay extends ScanOptions {
  /** Each is a path, or `<path in the tree>=<path on disk>`. */
  readonly files: readonly string[];
  readonly removals: readonly string[];
  /** Paths on disk that are inside this directory are named relative to it. */
  readonly root: string;
  readonly cwd: string;
}

/** Applies single files and removals to a base tree. */
export async function overlayFiles(
  base: FileTree,
  { files, removals, root, cwd, ...options }: Overlay,
): Promise<CliResult<ScannedTree>> {
  const scan = new TreeScan(base, options);
  for (const path of removals) {
    if (!scan.remove(path)) return fail(`"${path}" is not in the base tree`);
  }
  for (const spec of files) {
    const at = spec.indexOf("=");
    const file = resolve(cwd, at > 0 ? spec.slice(at + 1) : spec);
    const inside = toTreePath(relative(resolve(root), file));
    const path = at > 0 ? spec.slice(0, at) : inside;
    if (at <= 0 && inside.startsWith("../")) return fail(`"${spec}" is outside ${root}: pass <path in the tree>=${spec}`);
    const added = await scan.add(path, file);
    if (!added.ok) return added;
  }
  return ok(scan.finish());
}
