export interface BlobStoreHead {
  readonly size: number;
  /**
   * Changes whenever the object is overwritten, such as an ETag. With it, the host skips re-reading blobs it has
   * already hashed; without it, the host reads and hashes the blob every time a tree references it.
   */
  readonly version?: string;
}

/**
 * External storage for blobs over `inlineBlobMaxBytes`. The host hashes everything it reads, so a store only has to be
 * durable: `put` must not resolve before the bytes would survive a crash.
 */
export interface BedstoneBlobStore {
  /** Resolves to null when the key does not exist. Throws on any other failure. */
  get(key: string): Promise<{ readonly bytes: Uint8Array; readonly version?: string } | null>;
  put(
    key: string,
    bytes: Uint8Array,
    metadata: { readonly sha256: string },
  ): Promise<{ readonly version?: string } | void>;
  /** Resolves to null when the key does not exist. Throws on any other failure. */
  head(key: string): Promise<BlobStoreHead | null>;
  /** Succeeds when the key does not exist. */
  delete(key: string): Promise<void>;
}

/** Keeps blobs in process memory. For tests and local development: everything is lost when the process exits. */
export class MemoryBlobStore implements BedstoneBlobStore {
  private readonly objects = new Map<string, { bytes: Uint8Array; version: string }>();
  private writes = 0;

  async get(key: string): Promise<{ bytes: Uint8Array; version: string } | null> {
    const object = this.objects.get(key);
    return object === undefined
      ? null
      : { bytes: object.bytes.slice(), version: object.version };
  }

  async put(key: string, bytes: Uint8Array): Promise<{ version: string }> {
    const version = String(++this.writes);
    this.objects.set(key, { bytes: bytes.slice(), version });
    return { version };
  }

  async head(key: string): Promise<{ size: number; version: string } | null> {
    const object = this.objects.get(key);
    return object === undefined
      ? null
      : { size: object.bytes.byteLength, version: object.version };
  }

  async delete(key: string): Promise<void> {
    this.objects.delete(key);
  }

  keys(): string[] {
    return Array.from(this.objects.keys());
  }
}
