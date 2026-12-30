import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  compareUtf16CodeUnits,
  digestManifest,
  sha256Hex,
  utf8Decode,
} from "./jcs.js";
import {
  createMemoryBlobStore,
  createWebCryptoPort,
  type BlobStorePort,
  type CryptoPort,
} from "./ports.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import { computeCheckpointDigest } from "./checkpoint.js";
import {
  FORMAT_VERSION,
  formatBedstoneId,
  parseBedstoneId,
  type SignedArtifact,
  type SignedCheckpoint,
} from "./types.js";
import {
  isValidSha256Hex,
  parseStrictCanonicalJson,
  validateSignedArtifact,
  validateSignedCheckpoint,
} from "./validators.js";

export interface BundleHeaderRecord {
  readonly type: "bedstone_bundle";
  readonly format: typeof FORMAT_VERSION;
  readonly bedstone_id: string;
}

export interface BundleArtifactRecord {
  readonly type: "artifact";
  readonly digest: string;
  readonly manifest: SignedArtifact;
}

export interface BundleBlobRecord {
  readonly type: "blob";
  readonly sha256: string;
  readonly size: number;
  readonly bytes_b64u: string;
}

export interface BundleCheckpointRecord {
  readonly type: "checkpoint";
  readonly digest: string;
  readonly checkpoint: SignedCheckpoint;
}

export interface BundleEncodeInput {
  readonly artifacts: readonly SignedArtifact[];
  /** Optional blobs by sha256 map/record or BlobStorePort. Referenced tree blobs are automatically resolved when BlobStorePort is supplied. */
  readonly blobs?:
    | ReadonlyMap<string, Uint8Array>
    | Readonly<Record<string, Uint8Array>>
    | BlobStorePort;
  /** Optional trailing signed checkpoint record appended after blobs. */
  readonly checkpoint?: SignedCheckpoint;
  readonly crypto?: CryptoPort;
}

function isBlobStorePort(
  val:
    | ReadonlyMap<string, Uint8Array>
    | Readonly<Record<string, Uint8Array>>
    | BlobStorePort
    | undefined,
): val is BlobStorePort {
  return (
    val !== undefined &&
    !(val instanceof Map) &&
    typeof (val as BlobStorePort).get === "function" &&
    typeof (val as BlobStorePort).has === "function"
  );
}

function collectReferencedBlobHashes(
  artifacts: readonly SignedArtifact[],
): Set<string> {
  const hashes = new Set<string>();
  const addTree = (tree: Readonly<Record<string, { sha256: string }>> | undefined) => {
    if (!tree) return;
    for (const entry of Object.values(tree)) {
      hashes.add(entry.sha256);
    }
  };
  for (const a of artifacts) {
    if (a.kind === "inception") addTree(a.initial_tree);
    else if (a.kind === "commit" || a.kind === "stage") addTree(a.tree);
    else if (a.kind === "promote") addTree(a.tree);
  }
  return hashes;
}

/**
 * Deterministic streaming NDJSON + blob store encoder.
 * Yields newline-terminated RFC 8785 JCS lines: header, artifacts in order, then blobs sorted by sha256.
 */
export async function* encodeBundleStream(
  input: BundleEncodeInput,
): AsyncGenerator<Result<string, BedstoneError>> {
  const cryptoPort = input.crypto ?? createWebCryptoPort();

  if (!Array.isArray(input.artifacts) || input.artifacts.length === 0) {
    yield err({
      code: "InvalidManifest",
      message: "Cannot encode bundle without artifacts",
    });
    return;
  }

  const firstValidated = validateSignedArtifact(input.artifacts[0]);
  if (!firstValidated.ok) {
    yield firstValidated;
    return;
  }
  if (firstValidated.value.kind !== "inception") {
    yield err({
      code: "InvalidManifest",
      message: "First artifact in bundle must be inception",
    });
    return;
  }
  const inceptionDigestRes = await digestManifest(
    firstValidated.value as unknown as Record<string, unknown>,
    cryptoPort,
  );
  if (!inceptionDigestRes.ok) {
    yield inceptionDigestRes;
    return;
  }
  const bedstoneId = formatBedstoneId(inceptionDigestRes.value);

  const header: BundleHeaderRecord = {
    type: "bedstone_bundle",
    format: FORMAT_VERSION,
    bedstone_id: bedstoneId,
  };
  const headerJcs = canonicalizeJcs(header);
  if (!headerJcs.ok) {
    yield headerJcs;
    return;
  }
  yield ok(headerJcs.value + "\n");

  const validatedArtifacts: SignedArtifact[] = [];
  const seenArtifactDigests = new Set<string>();
  for (let i = 0; i < input.artifacts.length; i++) {
    const valRes = validateSignedArtifact(input.artifacts[i]);
    if (!valRes.ok) {
      yield valRes;
      return;
    }
    const artifact = valRes.value;
    validatedArtifacts.push(artifact);
    const digestRes =
      i === 0
        ? inceptionDigestRes
        : await digestManifest(
            artifact as unknown as Record<string, unknown>,
            cryptoPort,
          );
    if (!digestRes.ok) {
      yield digestRes;
      return;
    }
    if (seenArtifactDigests.has(digestRes.value)) {
      yield err({
        code: "BindingMismatch",
        message: `Duplicate artifact digest "${digestRes.value}" cannot be encoded into bundle`,
        artifactDigest: digestRes.value,
        field: "digest",
      });
      return;
    }
    seenArtifactDigests.add(digestRes.value);
    const record: BundleArtifactRecord = {
      type: "artifact",
      digest: digestRes.value,
      manifest: artifact,
    };
    const lineRes = canonicalizeJcs(record);
    if (!lineRes.ok) {
      yield lineRes;
      return;
    }
    yield ok(lineRes.value + "\n");
  }

  const encodeBlobLine = async (
    hash: string,
    bytes: Uint8Array,
  ): Promise<Result<string, BedstoneError>> => {
    const actualSha = await sha256Hex(bytes, cryptoPort);
    if (actualSha !== hash) {
      return err({
        code: "DigestMismatch",
        message: `Blob digest mismatch while encoding bundle for ${hash}`,
        expected: hash,
        actual: actualSha,
        target: `blob:${hash}`,
      });
    }
    const record: BundleBlobRecord = {
      type: "blob",
      sha256: hash,
      size: bytes.byteLength,
      bytes_b64u: bytesToBase64Url(bytes),
    };
    const lineRes = canonicalizeJcs(record);
    if (!lineRes.ok) {
      return lineRes;
    }
    return ok(lineRes.value + "\n");
  };

  // Stream blobs in deterministic sha256 order; when backed by BlobStorePort, fetch one blob at a time (O(1) RAM).
  if (isBlobStorePort(input.blobs)) {
    const sortedBlobHashes = Array.from(
      collectReferencedBlobHashes(validatedArtifacts),
    ).sort(compareUtf16CodeUnits);
    for (const hash of sortedBlobHashes) {
      const bytes = await input.blobs.get(hash);
      if (bytes === null) {
        continue;
      }
      const lineRes = await encodeBlobLine(hash, bytes);
      if (!lineRes.ok) {
        yield lineRes;
        return;
      }
      yield lineRes;
    }
  } else {
    const blobMap = new Map<string, Uint8Array>();
    if (input.blobs instanceof Map) {
      for (const [k, v] of input.blobs.entries()) {
        blobMap.set(k, v);
      }
    } else if (input.blobs !== undefined) {
      for (const [k, v] of Object.entries(input.blobs)) {
        blobMap.set(k, v);
      }
    }

    const sortedBlobHashes = Array.from(blobMap.keys()).sort(compareUtf16CodeUnits);
    for (const hash of sortedBlobHashes) {
      const bytes = blobMap.get(hash)!;
      const lineRes = await encodeBlobLine(hash, bytes);
      if (!lineRes.ok) {
        yield lineRes;
        return;
      }
      yield lineRes;
    }
  }

  if (input.checkpoint !== undefined) {
    const cpVal = validateSignedCheckpoint(input.checkpoint, "$.checkpoint");
    if (!cpVal.ok) {
      yield cpVal;
      return;
    }
    if (cpVal.value.bedstone_id !== bedstoneId) {
      yield err({
        code: "BindingMismatch",
        message: `Checkpoint bedstone_id "${cpVal.value.bedstone_id}" does not match bundle bedstone_id "${bedstoneId}"`,
        field: "checkpoint.bedstone_id",
        expected: bedstoneId,
        actual: cpVal.value.bedstone_id,
      });
      return;
    }
    const cpDigestRes = await computeCheckpointDigest(cpVal.value, cryptoPort);
    if (!cpDigestRes.ok) {
      yield cpDigestRes;
      return;
    }
    const cpRecord: BundleCheckpointRecord = {
      type: "checkpoint",
      digest: cpDigestRes.value,
      checkpoint: cpVal.value,
    };
    const cpLineRes = canonicalizeJcs(cpRecord);
    if (!cpLineRes.ok) {
      yield cpLineRes;
      return;
    }
    yield ok(cpLineRes.value + "\n");
  }
}

/**
 * Deterministic NDJSON bundle encoder returning the full UTF-8 NDJSON string.
 */
export async function encodeBundle(
  input: BundleEncodeInput,
): Promise<Result<string, BedstoneError>> {
  let out = "";
  for await (const chunk of encodeBundleStream(input)) {
    if (!chunk.ok) {
      return chunk;
    }
    out += chunk.value;
  }
  return ok(out);
}

export type BundleSource =
  | string
  | Uint8Array
  | AsyncIterable<string | Uint8Array>;

export interface DecodeBundleOptions {
  /** Optional external BlobStorePort to stream verified blobs into. */
  readonly blobs?: BlobStorePort;
  readonly crypto?: CryptoPort;
}

export interface DecodedArtifactRecord {
  readonly digest: string;
  readonly artifact: SignedArtifact;
  readonly rawJson: string;
}

export interface DecodedBundle {
  readonly bedstoneId: string;
  readonly artifacts: readonly SignedArtifact[];
  readonly records: readonly DecodedArtifactRecord[];
  readonly blobs: ReadonlyMap<string, Uint8Array>;
  readonly blobStore: BlobStorePort;
  readonly checkpoint?: SignedCheckpoint;
  readonly checkpointDigest?: string;
}

async function* iterateLines(
  source: BundleSource,
): AsyncGenerator<Result<string, BedstoneError>> {
  if (typeof source === "string") {
    const lines = source.split("\n");
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      if (i === lines.length - 1 && line.length === 0) {
        continue;
      }
      yield ok(line);
    }
    return;
  }

  if (source instanceof Uint8Array) {
    const decoded = utf8Decode(source);
    if (!decoded.ok) {
      yield decoded;
      return;
    }
    yield* iterateLines(decoded.value);
    return;
  }

  let buffer = "";
  const decoder = new TextDecoder("utf-8", { fatal: true });
  for await (const chunk of source) {
    if (typeof chunk === "string") {
      buffer += chunk;
    } else {
      try {
        buffer += decoder.decode(chunk, { stream: true });
      } catch {
        yield err({
          code: "InvalidManifest",
          message: "Invalid UTF-8 bytes in bundle stream",
        });
        return;
      }
    }
    let nl = buffer.indexOf("\n");
    while (nl !== -1) {
      yield ok(buffer.slice(0, nl));
      buffer = buffer.slice(nl + 1);
      nl = buffer.indexOf("\n");
    }
  }
  try {
    buffer += decoder.decode();
  } catch {
    yield err({
      code: "InvalidManifest",
      message: "Incomplete UTF-8 sequence at end of bundle stream",
    });
    return;
  }
  if (buffer.length > 0) {
    yield ok(buffer);
  }
}

/**
 * Decodes and cryptographically checks a streaming NDJSON Bedstone bundle:
 * - Enforces strict RFC 8785 JCS on every NDJSON line (tampered key order/whitespace -> DigestMismatch).
 * - Verifies every artifact digest against canonical JCS of its unsigned manifest (-> DigestMismatch).
 * - Verifies every blob's size and SHA-256 digest (-> DigestMismatch).
 */
export async function decodeBundle(
  source: BundleSource,
  options?: DecodeBundleOptions,
): Promise<Result<DecodedBundle, BedstoneError>> {
  const cryptoPort = options?.crypto ?? createWebCryptoPort();
  const memoryBlobs = createMemoryBlobStore();
  const targetBlobStore = options?.blobs ?? memoryBlobs;

  let header: BundleHeaderRecord | null = null;
  const artifacts: SignedArtifact[] = [];
  const records: DecodedArtifactRecord[] = [];
  const seenArtifactDigests = new Set<string>();
  const blobMap = new Map<string, Uint8Array>();
  let checkpoint: SignedCheckpoint | undefined;
  let checkpointDigest: string | undefined;

  let lineNo = 0;
  for await (const lineRes of iterateLines(source)) {
    if (!lineRes.ok) {
      return lineRes;
    }
    lineNo++;
    const line = lineRes.value;
    if (line.length === 0) {
      return err({
        code: "DigestMismatch",
        message: `Unexpected blank line at bundle line ${lineNo}`,
        target: `bundle:line:${lineNo}`,
      });
    }

    // Strict canonical JCS check on every NDJSON line
    const parsedRes = parseStrictCanonicalJson(line);
    if (!parsedRes.ok) {
      return parsedRes;
    }
    const obj = parsedRes.value;
    if (obj === null || typeof obj !== "object" || Array.isArray(obj)) {
      return err({
        code: "InvalidManifest",
        message: `Bundle line ${lineNo} must be a JSON object`,
      });
    }
    const rec = obj as Record<string, unknown>;

    if (lineNo === 1) {
      if (
        rec["type"] !== "bedstone_bundle" ||
        rec["format"] !== FORMAT_VERSION ||
        typeof rec["bedstone_id"] !== "string" ||
        parseBedstoneId(rec["bedstone_id"]) === null ||
        Object.keys(rec).length !== 3
      ) {
        return err({
          code: "InvalidManifest",
          message: "Invalid bedstone_bundle header on line 1",
        });
      }
      header = {
        type: "bedstone_bundle",
        format: FORMAT_VERSION,
        bedstone_id: rec["bedstone_id"],
      };
      continue;
    }

    if (checkpoint !== undefined) {
      return err({
        code: "InvalidManifest",
        message:
          rec["type"] === "checkpoint"
            ? `Duplicate checkpoint record at bundle line ${lineNo}`
            : `Unexpected "${String(rec["type"])}" record after trailing checkpoint at bundle line ${lineNo}`,
      });
    }

    if (rec["type"] === "artifact") {
      if (Object.keys(rec).length !== 3) {
        return err({
          code: "InvalidManifest",
          message: `Unexpected keys on artifact record at line ${lineNo}`,
        });
      }
      if (!isValidSha256Hex(rec["digest"])) {
        return err({
          code: "InvalidManifest",
          message: `Invalid artifact digest at line ${lineNo}`,
        });
      }
      const valRes = validateSignedArtifact(rec["manifest"]);
      if (!valRes.ok) {
        return valRes;
      }
      const computedDigestRes = await digestManifest(
        valRes.value as unknown as Record<string, unknown>,
        cryptoPort,
      );
      if (!computedDigestRes.ok) {
        return computedDigestRes;
      }
      if (computedDigestRes.value !== rec["digest"]) {
        return err({
          code: "DigestMismatch",
          message: `Artifact digest mismatch at line ${lineNo}`,
          expected: rec["digest"],
          actual: computedDigestRes.value,
          target: `artifact:${lineNo}`,
        });
      }
      if (artifacts.length === 0) {
        if (valRes.value.kind !== "inception") {
          return err({
            code: "InvalidManifest",
            message: "First artifact in bundle must be inception",
          });
        }
        const expectedId = formatBedstoneId(computedDigestRes.value);
        if (expectedId !== header!.bedstone_id) {
          return err({
            code: "DigestMismatch",
            message: "Bundle header bedstone_id does not match inception digest",
            expected: header!.bedstone_id,
            actual: expectedId,
            target: "inception",
          });
        }
      }
      if (seenArtifactDigests.has(computedDigestRes.value)) {
        return err({
          code: "BindingMismatch",
          message: `Duplicate artifact digest "${computedDigestRes.value}" at bundle line ${lineNo}`,
          artifactDigest: computedDigestRes.value,
          field: "digest",
        });
      }
      seenArtifactDigests.add(computedDigestRes.value);
      const rawManifestJcs = canonicalizeJcs(valRes.value);
      if (!rawManifestJcs.ok) {
        return rawManifestJcs;
      }
      artifacts.push(valRes.value);
      records.push({
        digest: computedDigestRes.value,
        artifact: valRes.value,
        rawJson: rawManifestJcs.value,
      });
      continue;
    }

    if (rec["type"] === "blob") {
      if (Object.keys(rec).length !== 4) {
        return err({
          code: "InvalidManifest",
          message: `Unexpected keys on blob record at line ${lineNo}`,
        });
      }
      if (
        !isValidSha256Hex(rec["sha256"]) ||
        typeof rec["size"] !== "number" ||
        !Number.isSafeInteger(rec["size"]) ||
        rec["size"] < 0 ||
        typeof rec["bytes_b64u"] !== "string"
      ) {
        return err({
          code: "InvalidManifest",
          message: `Invalid blob record fields at line ${lineNo}`,
        });
      }
      const bytesRes = base64UrlToBytes(rec["bytes_b64u"]);
      if (!bytesRes.ok) {
        return bytesRes;
      }
      if (bytesRes.value.byteLength !== rec["size"]) {
        return err({
          code: "DigestMismatch",
          message: `Blob size mismatch at line ${lineNo}`,
          expected: String(rec["size"]),
          actual: String(bytesRes.value.byteLength),
          target: `blob:${rec["sha256"]}`,
        });
      }
      const actualSha = await sha256Hex(bytesRes.value, cryptoPort);
      if (actualSha !== rec["sha256"]) {
        return err({
          code: "DigestMismatch",
          message: `Blob SHA-256 digest mismatch at line ${lineNo}`,
          expected: rec["sha256"],
          actual: actualSha,
          target: `blob:${rec["sha256"]}`,
        });
      }
      blobMap.set(rec["sha256"], bytesRes.value);
      await targetBlobStore.put(rec["sha256"], bytesRes.value);
      continue;
    }

    if (rec["type"] === "checkpoint") {
      if (artifacts.length === 0) {
        return err({
          code: "InvalidManifest",
          message: `Checkpoint record at line ${lineNo} cannot appear before artifacts`,
        });
      }
      if (Object.keys(rec).length !== 3) {
        return err({
          code: "InvalidManifest",
          message: `Unexpected keys on checkpoint record at line ${lineNo}`,
        });
      }
      if (!isValidSha256Hex(rec["digest"])) {
        return err({
          code: "InvalidManifest",
          message: `Invalid checkpoint digest at line ${lineNo}`,
        });
      }
      const cpVal = validateSignedCheckpoint(rec["checkpoint"], "$");
      if (!cpVal.ok) {
        return cpVal;
      }
      const computedCpDigestRes = await computeCheckpointDigest(
        cpVal.value,
        cryptoPort,
      );
      if (!computedCpDigestRes.ok) {
        return computedCpDigestRes;
      }
      if (computedCpDigestRes.value !== rec["digest"]) {
        return err({
          code: "DigestMismatch",
          message: `Checkpoint digest mismatch at line ${lineNo}`,
          expected: rec["digest"],
          actual: computedCpDigestRes.value,
          target: `checkpoint:${lineNo}`,
        });
      }
      if (cpVal.value.bedstone_id !== header!.bedstone_id) {
        return err({
          code: "BindingMismatch",
          message: `Checkpoint bedstone_id "${cpVal.value.bedstone_id}" does not match bundle header "${header!.bedstone_id}"`,
          artifactDigest: computedCpDigestRes.value,
          field: "checkpoint.bedstone_id",
          expected: header!.bedstone_id,
          actual: cpVal.value.bedstone_id,
        });
      }
      checkpoint = cpVal.value;
      checkpointDigest = computedCpDigestRes.value;
      continue;
    }

    return err({
      code: "InvalidManifest",
      message: `Unknown bundle record type "${String(rec["type"])}" at line ${lineNo}`,
    });
  }

  if (header === null || artifacts.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Bundle must contain a header and at least an inception artifact",
    });
  }

  return ok({
    bedstoneId: header.bedstone_id,
    artifacts,
    records,
    blobs: blobMap,
    blobStore: targetBlobStore,
    ...(checkpoint !== undefined ? { checkpoint, checkpointDigest } : {}),
  });
}
