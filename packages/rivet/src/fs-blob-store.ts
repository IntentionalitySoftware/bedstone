import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, rm, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import type { BedstoneBlobStore, BlobStoreHead } from "./blob-store.js";

const KEY_SEGMENT_RE = /^[A-Za-z0-9:_-]+$/;

function isNotFound(error: unknown): boolean {
  return (error as { code?: unknown } | null)?.code === "ENOENT";
}

/**
 * Keeps blobs as files under one directory, for a single machine or a shared volume. Actors can move between machines,
 * so every machine that runs the actor must see the same directory.
 */
export class FsBlobStore implements BedstoneBlobStore {
  private readonly root: string;

  constructor(directory: string) {
    this.root = resolve(directory);
  }

  private pathFor(key: string): string {
    const segments = key.split("/");
    if (!segments.every((segment) => KEY_SEGMENT_RE.test(segment))) {
      throw new Error("FsBlobStore refuses a key with unsafe path segments");
    }
    return join(this.root, ...segments.map((segment) => segment.replaceAll(":", "_")));
  }

  async get(key: string): Promise<{ bytes: Uint8Array; version: string } | null> {
    const path = this.pathFor(key);
    try {
      const head = await this.head(key);
      if (head === null) return null;
      return { bytes: new Uint8Array(await readFile(path)), version: head.version! };
    } catch (error) {
      if (isNotFound(error)) return null;
      throw error;
    }
  }

  /** Writes to a temporary file, syncs it, and renames it, so a crash never leaves a partial blob under its key. */
  async put(key: string, bytes: Uint8Array): Promise<{ version?: string }> {
    const path = this.pathFor(key);
    const temporary = `${path}.${randomUUID()}.tmp`;
    await mkdir(dirname(path), { recursive: true });
    try {
      const file = await open(temporary, "wx");
      try {
        await file.writeFile(bytes);
        await file.sync();
      } finally {
        await file.close();
      }
      await rename(temporary, path);
      const directory = await open(dirname(path), "r");
      try {
        await directory.sync();
      } finally {
        await directory.close();
      }
    } catch (error) {
      await rm(temporary, { force: true });
      throw error;
    }
    const version = (await this.head(key))?.version;
    return version === undefined ? {} : { version };
  }

  async head(key: string): Promise<BlobStoreHead | null> {
    try {
      const info = await stat(this.pathFor(key), { bigint: true });
      return {
        size: Number(info.size),
        version: `${info.ino}-${info.mtimeNs}-${info.ctimeNs}`,
      };
    } catch (error) {
      if (isNotFound(error)) return null;
      throw error;
    }
  }

  async delete(key: string): Promise<void> {
    await rm(this.pathFor(key), { force: true });
  }
}
