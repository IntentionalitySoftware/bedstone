import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, readdir, rename, rm, type FileHandle } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import type { BedstoneBlobStore, BlobStoreHead } from "./blob-store.js";

const KEY_SEGMENT_RE = /^[A-Za-z0-9:_-]+$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
/** Holds files that are still being written. No key can name it, because key segments never contain a dot. */
const TEMPORARY_DIRECTORY = ".tmp";
/** A temporary file this old belongs to a process that died; no write takes this long. */
const ABANDONED_AFTER_MS = 60 * 60 * 1000;

function hasCode(error: unknown, code: string): boolean {
  return (error as { code?: unknown } | null)?.code === code;
}

/** Gives every segment its own name, also on file systems that ignore case or reserve `:`. */
function encodeSegment(segment: string): string {
  return segment.replace(
    /[^a-z0-9_-]/g,
    (char) => `%${char.charCodeAt(0).toString(16).padStart(2, "0")}`,
  );
}

async function syncDirectory(path: string): Promise<void> {
  const directory = await open(path, "r");
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}

/**
 * Keeps blobs as files under one directory, for a single machine or a shared volume. Actors can move between machines,
 * so every machine that runs the actor must see the same directory. Only the user that runs the actor can read the
 * files, and a symbolic link anywhere below the directory is refused.
 */
export class FsBlobStore implements BedstoneBlobStore {
  private readonly root: string;
  /** Directories known to exist on disk even after a power loss. */
  private readonly durableDirectories = new Set<string>();
  private abandonedFilesRemoved: Promise<void> | null = null;

  constructor(directory: string) {
    this.root = resolve(directory);
  }

  private locate(key: string): { readonly directories: readonly string[]; readonly path: string } {
    const segments = key.split("/");
    if (!segments.every((segment) => KEY_SEGMENT_RE.test(segment))) {
      throw new Error("FsBlobStore refuses a key with unsafe path segments");
    }
    const sha256 = segments.pop()!;
    if (!SHA256_RE.test(sha256)) {
      throw new Error("FsBlobStore refuses a key that does not end in a SHA-256 digest");
    }
    const directories: string[] = [];
    let parent = this.root;
    for (const segment of segments) {
      parent = join(parent, encodeSegment(segment));
      directories.push(parent);
    }
    return { directories, path: join(parent, sha256) };
  }

  /** Whether every directory exists. Throws when one of them is a link or a file. */
  private async directoriesExist(directories: readonly string[]): Promise<boolean> {
    for (const path of directories) {
      try {
        if (!(await lstat(path)).isDirectory()) {
          throw new Error("FsBlobStore refuses a path that is not a plain directory");
        }
      } catch (error) {
        if (hasCode(error, "ENOENT")) return false;
        throw error;
      }
    }
    return true;
  }

  /** Creates a directory and syncs its parent, without which a power loss could take the new entry away again. */
  private async ensureDirectory(path: string, parent: string): Promise<void> {
    if ((await this.directoriesExist([path])) && this.durableDirectories.has(path)) return;
    try {
      await mkdir(path, { mode: 0o700 });
    } catch (error) {
      if (!hasCode(error, "EEXIST")) throw error;
    }
    await syncDirectory(parent);
    this.durableDirectories.add(path);
  }

  private async ensureRoot(): Promise<void> {
    const firstCreated = await mkdir(this.root, { recursive: true, mode: 0o700 });
    if (firstCreated === undefined) return;
    for (let path = this.root; path.length >= firstCreated.length; path = dirname(path)) {
      await syncDirectory(dirname(path));
    }
  }

  private async removeAbandonedFiles(temporary: string): Promise<void> {
    for (const name of await readdir(temporary)) {
      const path = join(temporary, name);
      try {
        if (Date.now() - (await lstat(path)).mtimeMs > ABANDONED_AFTER_MS) {
          await rm(path, { force: true });
        }
      } catch (error) {
        if (!hasCode(error, "ENOENT")) throw error;
      }
    }
  }

  private async openBlob(key: string): Promise<FileHandle | null> {
    const { directories, path } = this.locate(key);
    if (!(await this.directoriesExist(directories))) return null;
    let file: FileHandle;
    try {
      file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (error) {
      if (hasCode(error, "ENOENT")) return null;
      throw error;
    }
    return file;
  }

  private async describe(file: FileHandle): Promise<{ size: number; version: string }> {
    const info = await file.stat({ bigint: true });
    return {
      size: Number(info.size),
      version: `${info.ino}-${info.mtimeNs}-${info.ctimeNs}`,
    };
  }

  async get(key: string): Promise<{ bytes: Uint8Array; version: string } | null> {
    const file = await this.openBlob(key);
    if (file === null) return null;
    try {
      const { version } = await this.describe(file);
      return { bytes: new Uint8Array(await file.readFile()), version };
    } finally {
      await file.close();
    }
  }

  /** Writes to a temporary file, syncs it, and renames it, so a crash never leaves a partial blob under its key. */
  async put(key: string, bytes: Uint8Array): Promise<{ version?: string }> {
    const { directories, path } = this.locate(key);
    await this.ensureRoot();
    const temporaryDirectory = join(this.root, TEMPORARY_DIRECTORY);
    await this.ensureDirectory(temporaryDirectory, this.root);
    // Leftovers cost disk space but nothing else, so a failed sweep must not fail the write.
    this.abandonedFilesRemoved ??= this.removeAbandonedFiles(temporaryDirectory).catch(() => {});
    await this.abandonedFilesRemoved;
    let parent = this.root;
    for (const directory of directories) {
      await this.ensureDirectory(directory, parent);
      parent = directory;
    }

    const temporary = join(temporaryDirectory, randomUUID());
    try {
      const file = await open(temporary, "wx", 0o600);
      try {
        await file.writeFile(bytes);
        await file.sync();
      } finally {
        await file.close();
      }
      await rename(temporary, path);
      await syncDirectory(parent);
    } catch (error) {
      await rm(temporary, { force: true });
      throw error;
    }
    const version = (await this.head(key))?.version;
    return version === undefined ? {} : { version };
  }

  async head(key: string): Promise<BlobStoreHead | null> {
    const file = await this.openBlob(key);
    if (file === null) return null;
    try {
      return await this.describe(file);
    } finally {
      await file.close();
    }
  }

  async delete(key: string): Promise<void> {
    const { directories, path } = this.locate(key);
    if (await this.directoriesExist(directories)) await rm(path, { force: true });
  }
}
