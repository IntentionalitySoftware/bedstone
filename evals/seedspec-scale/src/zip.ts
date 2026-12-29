import { deflateRawSync } from "node:zlib";

/**
 * Minimal, standards-compliant ZIP archive builder (DEFLATE level 6, UTF-8 filenames, CRC-32)
 * using Node's built-in node:zlib. Used to measure honest, byte-exact zipped SeedSpec delivery
 * sizes (single-version and cumulative N-version) against unpacked Bedstone storage.
 */

const CRC32_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC32_TABLE[i] = c >>> 0;
}

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export interface ZipStats {
  readonly fileCount: number;
  readonly uncompressedBytes: number;
  readonly compressedPayloadBytes: number;
  readonly zipTotalBytes: number;
  readonly compressionRatio: number;
  readonly durationMs: number;
}

/**
 * Computes exact DEFLATE-6 ZIP archive byte size (headers + compressed data + central directory + EOCD)
 * without writing to disk.
 */
export function measureZipArchive(
  files: ReadonlyMap<string, Uint8Array>,
  level = 6,
): ZipStats {
  const start = performance.now();
  const sortedPaths = Array.from(files.keys()).sort();
  const encoder = new TextEncoder();

  let uncompressedBytes = 0;
  let compressedPayloadBytes = 0;
  let localSectionsBytes = 0;
  let centralDirBytes = 0;

  for (const path of sortedPaths) {
    const raw = files.get(path)!;
    const nameBytes = encoder.encode(path);
    const deflated = deflateRawSync(raw, { level });
    void crc32(raw);

    const useDeflate = deflated.byteLength < raw.byteLength;
    const compLen = useDeflate ? deflated.byteLength : raw.byteLength;

    uncompressedBytes += raw.byteLength;
    compressedPayloadBytes += compLen;
    localSectionsBytes += 30 + nameBytes.byteLength + compLen;
    centralDirBytes += 46 + nameBytes.byteLength;
  }

  const zipTotalBytes = localSectionsBytes + centralDirBytes + 22;
  const durationMs = performance.now() - start;
  return {
    fileCount: sortedPaths.length,
    uncompressedBytes,
    compressedPayloadBytes,
    zipTotalBytes,
    compressionRatio:
      uncompressedBytes > 0 ? zipTotalBytes / uncompressedBytes : 1,
    durationMs,
  };
}
