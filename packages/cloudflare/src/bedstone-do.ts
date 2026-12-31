import { DurableObject } from "cloudflare:workers";
import {
  ARTIFACT_KINDS,
  base64UrlToBytes,
  bytesToHex,
  canonicalizeJcs,
  computeCheckpointDigest,
  computePermanentNonBranchDigest,
  createFixedClock,
  createSystemClock,
  createWebCryptoPort,
  diffTrees,
  digestManifest,
  encodeBundleStream,
  err,
  evaluateStageGatesWithContext,
  FORMAT_VERSION,
  formatBedstoneId,
  isValidSha256Hex,
  ok,
  parseStrictCanonicalJson,
  PERMANENT_NON_BRANCH_KINDS,
  sha256Hex,
  signCheckpoint,
  validateSignedArtifact,
  validateSignedCheckpoint,
  verifyArtifactIncremental,
  verifyCheckpoint,
  verifyRepository,
  type ArtifactKind,
  type ArtifactVerificationContext,
  type BedstoneError,
  type BlobStorePort,
  type CheckpointUnsigned,
  type ClockPort,
  type FileEntry,
  type FileTree,
  type Policy,
  type Result,
  type SignedArtifact,
  type SignedCheckpoint,
  type StageGateEvaluation,
  type StageProjection,
  type VerifiedArtifactEntry,
  type VerifiedDelegationAttribution,
  type VerifiedRepoState,
} from "@bedstone/core";
import {
  isContainmentPolicyChange,
  isSignerRevokedAt,
  verifyArtifactAdmission,
  withholdRoles,
} from "./admission.js";
import {
  callR2,
  createDoBlobStorePort,
  EDGE_BLOB_BEDSTONE_ID_HEADER,
  EDGE_BLOB_LOOKUP_HEADER,
  EDGE_BLOB_SIZE_HEADER,
  fetchVerifiedBlob,
  formatR2BlobKey,
  hasInlineBlobSync,
  mapWithConcurrency,
  putR2Blob,
  R2UnavailableError,
  readInlineBlobLengthSync,
  readInlineBlobSync,
  readR2Object,
  writeInlineBlobSync,
} from "./blobs.js";
import {
  buildArtifactSummary,
  buildClaimCheckEvent,
  createQueueOutboxEmitter,
  extractArtifactRef,
  outboxRowToClaimCheck,
  type OutboxRow,
} from "./events.js";
import {
  checkDeclaredBodySize,
  decodePathname,
  discardBody,
  invalidPathEncodingError,
  RequestBodyIntake,
} from "./ingress.js";
import {
  applyVerifiedArtifactSync,
  deleteFtsRowSync,
  detectProjectionDivergenceSync,
  FTS_MAX_BODY_CHARS,
  querySearchFtsSync,
  readRefsSummarySync,
  readRepoStateResponseSync,
  rebuildDerivedProjectionsSync,
  type PreservedCheckpointState,
} from "./projection-sql.js";
import {
  BoundedKeyedSlidingWindow,
  buildCapacityWarning,
  capacityExceededError,
  CF_MAX_OUTGOING_CONNECTIONS,
  checkArtifactPayloadBounds,
  computeCapacityBand,
  InFlightReservationManager,
  isCriticalWrite,
  isHostCapacityError,
  isSqliteFullError,
  isValidCapacityBand,
  MIN_INLINE_BLOB_MAX_BYTES,
  payloadTooLargeError,
  projectArtifactGrowthBytes,
  rateLimitedError,
  resolveResourceLimits,
  SlidingWindowCounter,
  storageCeilingBytes,
  utf8ByteLength,
  type BedstoneHostError,
  type BedstoneResourceLimits,
  type CapacityBand,
  type CapacityWarning,
  type InFlightReservation,
  type ResolvedBedstoneResourceLimits,
  type ResourceStatusResponse,
} from "./resources.js";
import {
  computeStageExpiresAt,
  computeStageProtectedRefs,
  initializeSchema,
} from "./schema.js";
import {
  classifyTelemetryRefusal,
  computeTelemetryWindowBounds,
  pruneExpiredTelemetrySync,
  purgeTelemetrySync,
  readProposalActivitySync,
  recordTelemetryBlobBytesSync,
  recordTelemetryNonStageExactRetrySync,
  recordTelemetryRefusalSync,
  recordTelemetryStageEventSync,
  TelemetryThresholdTracker,
  type GetProposalActivityRequest,
  type ProposalActivityResponse,
  type PurgeTelemetryResult,
  type TelemetryProposalGroupIdentity,
  type TelemetryRefusalCategory,
  type TelemetryThresholdHook,
  type TelemetryThresholdNotification,
} from "./telemetry.js";
import {
  areTokensRequired,
  extractBearerToken,
  fingerprintCapabilityToken,
  requiredScopeForArtifactKind,
  tokenVerifierConfigFromEnv,
  verifyCapabilityToken,
} from "./tokens.js";
import {
  bedstoneErrorToHttpStatus,
  DEFAULT_ORPHAN_BLOB_GRACE_MS,
  DEFAULT_OUTBOX_MAX_ATTEMPTS,
  DEFAULT_PENDING_OUTBOX_LIMIT,
  LIST_FILES_DEFAULT_LIMIT,
  LIST_FILES_MAX_INLINE_BYTES,
  LIST_FILES_MAX_INLINE_FILES,
  LIST_FILES_MAX_META_FILES,
  MAX_BLOB_MAP_ENTRIES,
  MAX_BLOB_REQUEST_BYTES,
  MAX_JSON_REQUEST_BYTES,
  MAX_PENDING_OUTBOX_LIMIT,
  MAX_SEARCH_QUERY_CHARS,
  type AdminRequest,
  type BedstoneEnv,
  type BedstoneOutboxEmitter,
  type CapabilityScope,
  type CapabilityTokenPayload,
  type CapabilityTokenVerifierConfig,
  type CheckpointSignerConfig,
  type ClaimCheckEvent,
  type DiffEndpointInfo,
  type DiffRequest,
  type DiffResponse,
  type DrainOutboxRequest,
  type DrainOutboxResult,
  type ExportBundleResponse,
  type GcStagesRequest,
  type GcStagesResult,
  type GetBlobRequest,
  type GetBlobResponse,
  type GetCheckpointResponse,
  type GetFileRequest,
  type GetFileResponse,
  type GetHistoryRequest,
  type GetPendingOutboxRequest,
  type GetStageGatesRequest,
  type GetStateRequest,
  type HistoryEntry,
  type HistoryResponse,
  type InceptionRequest,
  type ListedFileEntry,
  type ListFilesRequest,
  type ListFilesResponse,
  type PendingOutboxPage,
  type PutBlobRequest,
  type PutBlobResponse,
  type ReadRequest,
  type RefsSummaryResponse,
  type RepoStateResponse,
  type RepoStateWithoutTreesResponse,
  type SearchEntityKind,
  type SearchRequest,
  type SearchResponse,
  type SubmitArtifactRequest,
  type SubmitArtifactResponse,
  type VerifyAndRebuildResult,
} from "./types.js";

const MAX_SAFE_ALARM_MS = Date.UTC(2180, 0, 1);
const REF_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/;
const HEX_PREFIX_RE = /^[0-9a-f]{6,63}$/;
const STRICT_POS_INT_RE = /^[1-9]\d*$/;
const STRICT_NON_NEG_INT_RE = /^(?:0|[1-9]\d*)$/;
const RESERVED_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const ARTIFACT_KIND_SET = new Set<string>(ARTIFACT_KINDS);
const HISTORY_DEFAULT_LIMIT = 50;
const HISTORY_MAX_LIMIT = 500;

function isValidRefName(ref: string): boolean {
  return (
    REF_NAME_RE.test(ref) &&
    !ref.includes("..") &&
    !ref.includes("//") &&
    !ref.endsWith("/") &&
    !RESERVED_PROTO_KEYS.has(ref)
  );
}

function isValidNormalizedPath(filePath: string): boolean {
  if (filePath.length === 0 || filePath.startsWith("/") || filePath.endsWith("/")) {
    return false;
  }
  if (filePath.includes("\\") || filePath.includes("\0")) {
    return false;
  }
  for (let i = 0; i < filePath.length; i++) {
    if (filePath.charCodeAt(i) < 0x20) {
      return false;
    }
  }
  for (const seg of filePath.split("/")) {
    if (seg.length === 0 || seg === "." || seg === ".." || RESERVED_PROTO_KEYS.has(seg)) {
      return false;
    }
  }
  return true;
}

function validatePathPrefix(prefix: string): Result<string, BedstoneError> {
  if (prefix.length === 0) {
    return ok("");
  }
  if (prefix.startsWith("/") || prefix.includes("\\") || prefix.includes("\0") || prefix.includes("//")) {
    return err({
      code: "InvalidManifest",
      message: `Invalid file path prefix "${prefix}"`,
      path: "prefix",
    });
  }
  for (let i = 0; i < prefix.length; i++) {
    if (prefix.charCodeAt(i) < 0x20) {
      return err({
        code: "InvalidManifest",
        message: `Invalid control character in file path prefix "${prefix}"`,
        path: "prefix",
      });
    }
  }
  const trimmed = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  if (trimmed.length === 0) {
    return err({
      code: "InvalidManifest",
      message: `Invalid file path prefix "${prefix}"`,
      path: "prefix",
    });
  }
  for (const seg of trimmed.split("/")) {
    if (seg.length === 0 || seg === "." || seg === ".." || RESERVED_PROTO_KEYS.has(seg)) {
      return err({
        code: "InvalidManifest",
        message: `Invalid path segment "${seg}" in prefix "${prefix}"`,
        path: "prefix",
      });
    }
  }
  return ok(prefix);
}

/**
 * Computes the smallest string strictly greater than every string starting with `prefix`
 * in SQLite BINARY (UTF-8 byte / Unicode scalar value) collation order.
 */
function computePrefixUpperBound(prefix: string): string | null {
  const cps = Array.from(prefix, (ch) => ch.codePointAt(0)!);
  for (let i = cps.length - 1; i >= 0; i--) {
    const cp = cps[i]!;
    if (cp < 0x10ffff) {
      const next = cp === 0xd7ff ? 0xe000 : cp + 1;
      return String.fromCodePoint(...cps.slice(0, i)) + String.fromCodePoint(next);
    }
  }
  return null;
}

function bytesToBase64(bytes: Uint8Array): string {
  const CHUNK = 0x8000;
  const parts: string[] = [];
  for (let i = 0; i < bytes.byteLength; i += CHUNK) {
    parts.push(String.fromCharCode(...bytes.subarray(i, i + CHUNK)));
  }
  return btoa(parts.join(""));
}

function encodeInlineBlobContent(
  bytes: Uint8Array,
): { readonly encoding: "utf8" | "base64"; readonly content: string } {
  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] === 0) {
      return { encoding: "base64", content: bytesToBase64(bytes) };
    }
  }
  try {
    const content = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(bytes);
    return { encoding: "utf8", content };
  } catch {
    return { encoding: "base64", content: bytesToBase64(bytes) };
  }
}

function parseStrictPosIntParam(
  raw: string | null,
  paramName: string,
): Result<number | undefined, BedstoneError> {
  if (raw === null) return ok(undefined);
  if (!STRICT_POS_INT_RE.test(raw)) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a positive integer`,
      path: paramName,
    });
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a positive safe integer`,
      path: paramName,
    });
  }
  return ok(n);
}

function parseStrictNonNegIntParam(
  raw: string | null,
  paramName: string,
): Result<number | undefined, BedstoneError> {
  if (raw === null) return ok(undefined);
  if (!STRICT_NON_NEG_INT_RE.test(raw)) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a non-negative integer`,
      path: paramName,
    });
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 0) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a non-negative safe integer`,
      path: paramName,
    });
  }
  return ok(n);
}

function parseStrictBoolParam(
  raw: string | null,
  paramName: string,
  defaultValue: boolean,
): Result<boolean, BedstoneError> {
  if (raw === null) return ok(defaultValue);
  if (raw === "true") return ok(true);
  if (raw === "false") return ok(false);
  return err({
    code: "InvalidManifest",
    message: `Query parameter "${paramName}" must be "true" or "false"`,
    path: paramName,
  });
}

function parseEtagOpaque(raw: string): string | null {
  const trimmed = raw.trim();
  const body = trimmed.startsWith("W/") ? trimmed.slice(2) : trimmed;
  if (body.length >= 2 && body.startsWith('"') && body.endsWith('"')) {
    return body.slice(1, -1);
  }
  return null;
}

function ifNoneMatchMatches(request: Request, strongEtag: string): boolean {
  const header = request.headers.get("if-none-match");
  if (!header) return false;
  const target = parseEtagOpaque(strongEtag);
  if (target === null) return false;
  for (const part of header.split(",")) {
    const trimmed = part.trim();
    if (trimmed === "*") return true;
    const candidate = parseEtagOpaque(trimmed);
    if (candidate !== null && candidate === target) {
      return true;
    }
  }
  return false;
}

function extractArtifactMessage(artifact: SignedArtifact): string | undefined {
  switch (artifact.kind) {
    case "commit":
      return artifact.message;
    case "promote":
      return artifact.message;
    case "policy":
      return artifact.reason;
    case "stage":
      return artifact.summary;
    case "alert":
      return artifact.message;
    default:
      return undefined;
  }
}

interface PermanentNonBranchEntry {
  readonly kind: ArtifactKind;
  readonly digest: string;
}

interface StoredArtifactRow {
  readonly seq: number;
  readonly digest: string;
  readonly kind: string;
  readonly parent_digests: string;
  readonly raw_json: string;
  readonly created_at: number;
}

function collectArtifactTreeBlobHashes(artifact: SignedArtifact): Set<string> {
  const hashes = new Set<string>();
  const addTree = (tree: FileTree | undefined) => {
    if (!tree) return;
    for (const entry of Object.values(tree)) {
      hashes.add(entry.sha256);
    }
  };
  if (artifact.kind === "inception") addTree(artifact.initial_tree);
  else if (artifact.kind === "commit" || artifact.kind === "stage") {
    addTree(artifact.tree);
  } else if (artifact.kind === "promote") {
    addTree(artifact.tree);
  }
  return hashes;
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function resultToHttpResponse<T>(
  result: Result<T, BedstoneHostError>,
  okStatus = 200,
  extraHeaders?: Record<string, string>,
): Response {
  if (!result.ok) {
    const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
    if (isHostCapacityError(result.error)) {
      if (
        "retryAfterMs" in result.error &&
        result.error.retryAfterMs !== undefined
      ) {
        headers["retry-after"] = String(
          Math.max(1, Math.ceil(result.error.retryAfterMs / 1000)),
        );
      }
      if (result.error.capacityBand !== undefined) {
        headers["x-bedstone-capacity-band"] = result.error.capacityBand;
      }
    }
    return jsonResponse(
      result,
      bedstoneErrorToHttpStatus(result.error),
      Object.keys(headers).length > 0 ? headers : undefined,
    );
  }
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  if (
    result.value !== null &&
    typeof result.value === "object" &&
    "capacityWarning" in (result.value as Record<string, unknown>)
  ) {
    const warning = (
      result.value as { readonly capacityWarning?: CapacityWarning }
    ).capacityWarning;
    if (warning !== undefined) {
      headers["x-bedstone-capacity-band"] = warning.band;
      headers["x-bedstone-capacity-warning"] = warning.message;
    }
  }
  return jsonResponse(
    result,
    okStatus,
    Object.keys(headers).length > 0 ? headers : undefined,
  );
}

const MAX_REBUILD_ATTEMPTS = 5;
/** Failed passes after which a rebuild makes ordinary commits wait, so that steady writes cannot keep it from finishing. */
const REBUILD_ATTEMPTS_BEFORE_PAUSE = 2;
/** How long the Durable Object is kept running for one telemetry threshold callback. */
const TELEMETRY_HOOK_TIMEOUT_MS = 10_000;
const MAX_CHECKPOINT_TX_ATTEMPTS = 8;
/** Kinds whose validity can change when another artifact is committed; the rest depend only on facts the commit rechecks. */
const LOG_DEPENDENT_KINDS: ReadonlySet<ArtifactKind> = new Set<ArtifactKind>([
  "policy",
  "commit",
  "promote",
  "approval",
]);
/** How soon GC retries blobs that were pinned or that R2 failed to delete. */
const ORPHAN_RETRY_DELAY_MS = 30_000;
/** How soon GC retries after a pass that failed as a whole, such as on SQLITE_FULL. */
const BLOCKED_GC_RETRY_DELAY_MS = 60_000;
/** How long a GET /bundle response may go unread before it is dropped. */
const BUNDLE_READER_STALL_MS = 60_000;
const PERMANENT_NON_BRANCH_KIND_SET = new Set<string>(PERMANENT_NON_BRANCH_KINDS);
const ED25519_PKCS8_SEED_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function isCryptoKeyObject(val: unknown): val is CryptoKey {
  return (
    typeof val === "object" &&
    val !== null &&
    "type" in val &&
    "algorithm" in val &&
    "usages" in val
  );
}

async function importCheckpointEd25519PrivateKey(
  raw: CryptoKey | string,
): Promise<Result<CryptoKey, BedstoneHostError>> {
  if (isCryptoKeyObject(raw)) {
    return ok(raw);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Checkpoint Ed25519 private key must be non-empty",
    });
  }
  if (trimmed.startsWith("{")) {
    try {
      const jwk = JSON.parse(trimmed) as JsonWebKey;
      const key = await crypto.subtle.importKey(
        "jwk",
        jwk,
        "Ed25519",
        false,
        ["sign"],
      );
      return ok(key);
    } catch {
      return err({
        code: "InvalidManifest",
        message: "Invalid JWK for checkpoint Ed25519 private key",
      });
    }
  }
  const stripped = trimmed
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  const b64u = stripped.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const bytesRes = base64UrlToBytes(b64u);
  if (!bytesRes.ok) {
    return err({
      code: "InvalidManifest",
      message: "Invalid base64/base64url encoding for checkpoint Ed25519 private key",
    });
  }
  let pkcs8Bytes = bytesRes.value;
  if (pkcs8Bytes.byteLength === 32) {
    const wrapped = new Uint8Array(
      ED25519_PKCS8_SEED_PREFIX.byteLength + 32,
    );
    wrapped.set(ED25519_PKCS8_SEED_PREFIX, 0);
    wrapped.set(pkcs8Bytes, ED25519_PKCS8_SEED_PREFIX.byteLength);
    pkcs8Bytes = wrapped;
  }
  try {
    const key = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8Bytes,
      "Ed25519",
      false,
      ["sign"],
    );
    return ok(key);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Failed to import checkpoint Ed25519 private key",
    });
  }
}

function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** A blob whose bytes this DO has hashed. `r2Version` is absent for inline blobs and pins the exact R2 upload otherwise. */
interface VerifiedBlob {
  readonly size: number;
  readonly r2Version: string | undefined;
}
function decodeBase64UrlBlobMap(
  raw: unknown,
  maxTotalBytes: number = MAX_JSON_REQUEST_BYTES,
  maxEntries: number = MAX_BLOB_MAP_ENTRIES,
  capacityBand?: CapacityBand,
): Result<Record<string, Uint8Array> | undefined, BedstoneHostError> {
  if (raw === undefined) return ok(undefined);
  if (!isPlainJsonObject(raw)) {
    return err({
      code: "InvalidManifest",
      message: "blobs must be a plain object mapping sha256 digests to base64url strings",
      path: "blobs",
    });
  }
  const entries = Object.entries(raw);
  if (entries.length > maxEntries) {
    return err(
      payloadTooLargeError({
        resource: "blob_map_entries",
        limitBytes: maxTotalBytes,
        limitCount: maxEntries,
        capacityBand,
        message: `blobs map contains ${entries.length} entries, exceeding maximum of ${maxEntries} entries`,
        nextAction: "Upload blobs individually via PUT /blobs and submit a manifest-only POST /artifacts request",
      }),
    );
  }
  const out: Record<string, Uint8Array> = {};
  let totalDecodedBytes = 0;
  for (const [sha, b64u] of entries) {
    if (!isValidSha256Hex(sha) || typeof b64u !== "string") {
      return err({
        code: "InvalidManifest",
        message: `Invalid blob entry for "${sha}"`,
        path: `blobs.${sha}`,
      });
    }
    const approxBytes = Math.ceil((b64u.length * 3) / 4);
    if (totalDecodedBytes + approxBytes > maxTotalBytes) {
      return err(
        payloadTooLargeError({
          resource: "json_body",
          limitBytes: maxTotalBytes,
          actualBytes: totalDecodedBytes + approxBytes,
          capacityBand,
          message: `Decoded blobs payload exceeds maximum allowed size of ${maxTotalBytes} bytes`,
          nextAction: "Upload blobs individually via PUT /blobs and submit a manifest-only POST /artifacts request",
        }),
      );
    }
    const normalized = b64u.replace(/-/g, "+").replace(/_/g, "/");
    const pad =
      normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
    try {
      const bin = atob(normalized + pad);
      totalDecodedBytes += bin.length;
      if (totalDecodedBytes > maxTotalBytes) {
        return err(
          payloadTooLargeError({
            resource: "json_body",
            limitBytes: maxTotalBytes,
            actualBytes: totalDecodedBytes,
            capacityBand,
            message: `Decoded blobs payload exceeds maximum allowed size of ${maxTotalBytes} bytes`,
            nextAction: "Upload blobs individually via PUT /blobs and submit a manifest-only POST /artifacts request",
          }),
        );
      }
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      Object.defineProperty(out, sha, {
        value: bytes,
        writable: true,
        enumerable: true,
        configurable: true,
      });
    } catch {
      return err({
        code: "InvalidManifest",
        message: `Invalid base64url blob payload for ${sha}`,
        path: `blobs.${sha}`,
      });
    }
  }
  return ok(out);
}

/**
 * BedstoneDO — One SQLite-backed Durable Object per cryptographic artifact repository.
 *
 * Enforces:
 * - Authoritative append-only `artifacts` + `inline_blobs` tables
 * - Rebuildable derived projections (`refs`, `files`, `stages`, `tickets`, `notes`, `alerts`, `approvals`, `policy_state`, `search_fts`)
 * - Strict Async / Sync Transaction Seam (all crypto + R2 I/O completes before `ctx.storage.transactionSync`)
 * - R2 > inlineBlobMaxBytes (default 256 KiB) blob spillover with SHA-256 verification on read
 * - Scoped capability token verification on every entrypoint in addition to manifest cryptography
 * - Alarm-driven `gcStages()` and transactional Claim-Check `event_outbox`
 */
export class BedstoneDO extends DurableObject<BedstoneEnv> {
  private readonly sql: SqlStorage;
  private readonly cryptoPort = createWebCryptoPort();
  private clockPort: ClockPort = createSystemClock();
  private customOutboxEmitter: BedstoneOutboxEmitter | null = null;
  private customTokenVerifierConfig: CapabilityTokenVerifierConfig | null = null;
  private customCheckpointSigner: CheckpointSignerConfig | null = null;
  private cachedCheckpointKeyMaterial: string | null = null;
  private cachedCheckpointCryptoKey: CryptoKey | null = null;
  private readonly inFlightBlobs = new Map<string, number>();
  private readonly activeR2DeletePromises = new Map<string, Promise<void>>();

  /** Submissions whose signatures are still being checked; GC lets them take their blob pins before it plans. */
  private readonly pendingAdmissions = new Set<Promise<void>>();
  private readonly verifiedBlobSizes = new Map<string, VerifiedBlob>();
  private static readonly MAX_VERIFIED_BLOB_CACHE = 100_000;
  /** Mirror of committed permanent non-branch rows in seq order; null means "reload from SQLite on next use". */
  private permanentNonBranchCache: PermanentNonBranchEntry[] | null = null;
  private static readonly MAX_PERMANENT_NON_BRANCH_CACHE = 100_000;
  private customResourceLimits: BedstoneResourceLimits | null = null;
  private workerResourceLimits: BedstoneResourceLimits | null = null;
  private resolvedLimits: ResolvedBedstoneResourceLimits;
  private cachedCapacityBand: CapacityBand | null = null;
  private pendingOutboxCountCache: number | null = null;
  private elevatedCleanupRunning = false;
  private readonly reservations = new InFlightReservationManager();
  private readonly bodyIntake = new RequestBodyIntake(this.reservations);
  private readonly bundleReservations = new InFlightReservationManager();
  private readonly rebuildReservations = new InFlightReservationManager();
  /** Rebuilds that ordinary commits and GC wait for, because the log kept changing under them. */
  private readonly commitPauses = new Set<Promise<void>>();
  private readonly repoReadWindow = new SlidingWindowCounter();
  /** The next three are keyed by token, so one token holder can only ever use up their own allowance. */
  private readonly controlWindow = new BoundedKeyedSlidingWindow();
  private readonly unprovenWriteWindow = new BoundedKeyedSlidingWindow();
  private readonly replayWindow = new BoundedKeyedSlidingWindow();
  private readonly repoRequestWindow = new SlidingWindowCounter();
  private readonly repoWriteWindow = new SlidingWindowCounter();
  private readonly repoIngressBytesWindow = new SlidingWindowCounter();
  private readonly r2UploadBytesWindow = new SlidingWindowCounter();
  private readonly signerWriteWindow = new BoundedKeyedSlidingWindow();
  private readonly issuerWriteWindow = new BoundedKeyedSlidingWindow();
  private telemetryThresholdHook: TelemetryThresholdHook | null = null;
  private readonly telemetryThresholds = new TelemetryThresholdTracker();
  private readonly telemetryOverflowWindows = new Set<number>();

  constructor(ctx: DurableObjectState, env: BedstoneEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    initializeSchema(this.sql);
    this.resolvedLimits = resolveResourceLimits(
      null,
      env.BEDSTONE_RESOURCE_LIMITS,
    );
    try {
      this.refreshCapacityBandSync(this.clockPort.now());
    } catch {
      // Never fail DO construction on a near-full database
    }
  }

  /** Configures host resource limits for this Durable Object instance (pass null to reset to env/defaults). */
  setResourceLimits(limits: BedstoneResourceLimits | null): void {
    this.customResourceLimits = limits;
    this.applyResourceLimits();
  }

  /**
   * Handles a request under the limits given to `createBedstoneWorker({ resourceLimits })`. They arrive over RPC because
   * an HTTP client cannot call RPC methods, so no request header can change them.
   */
  async fetchWithResourceLimits(
    request: Request,
    limits: BedstoneResourceLimits,
  ): Promise<Response> {
    if (JSON.stringify(limits) !== JSON.stringify(this.workerResourceLimits)) {
      this.workerResourceLimits = limits;
      this.applyResourceLimits();
    }
    return this.fetch(request);
  }

  private applyResourceLimits(): void {
    const worker = this.workerResourceLimits;
    const custom = this.customResourceLimits;
    this.resolvedLimits = resolveResourceLimits(
      {
        ...worker,
        ...custom,
        bandThresholds: { ...worker?.bandThresholds, ...custom?.bandThresholds },
      },
      this.env.BEDSTONE_RESOURCE_LIMITS,
    );
    try {
      this.refreshCapacityBandSync(this.clockPort.now());
    } catch {
      // ignore persistence failure under SQLITE_FULL
    }
  }

  /** Returns the currently active resolved host resource limits. */
  getResourceLimits(): ResolvedBedstoneResourceLimits {
    return this.resolvedLimits;
  }

  private getDatabaseSizeBytesSync(): number {
    const raw = (this.sql as { readonly databaseSize?: unknown }).databaseSize;
    return typeof raw === "number" && Number.isFinite(raw) && raw >= 0
      ? raw
      : 0;
  }

  private readPersistedCapacityBandSync(): CapacityBand {
    if (this.cachedCapacityBand !== null) {
      return this.cachedCapacityBand;
    }
    try {
      const row = this.sql
        .exec<{ capacity_band: string }>(
          "SELECT capacity_band FROM host_resource_state WHERE id = 1",
        )
        .toArray()[0];
      if (row && isValidCapacityBand(row.capacity_band)) {
        this.cachedCapacityBand = row.capacity_band;
        return row.capacity_band;
      }
    } catch {
      // Default cleanly if table cannot be read
    }
    this.cachedCapacityBand = "normal";
    return "normal";
  }

  private persistCapacityBandSync(band: CapacityBand, nowMs: number): void {
    this.cachedCapacityBand = band;
    try {
      this.sql.exec(
        "INSERT OR REPLACE INTO host_resource_state (id, capacity_band, updated_at) VALUES (1, ?, ?)",
        band,
        nowMs,
      );
    } catch {
      // Never crash admission, reads, or GC if SQLite is full
    }
  }

  private refreshCapacityBandSync(nowMs: number): {
    readonly band: CapacityBand;
    readonly databaseSizeBytes: number;
    readonly utilizationRatio: number;
  } {
    const prevBand = this.readPersistedCapacityBandSync();
    const databaseSizeBytes = this.getDatabaseSizeBytesSync();
    const evaluated = computeCapacityBand(
      prevBand,
      databaseSizeBytes,
      this.resolvedLimits,
    );
    if (evaluated.band !== prevBand) {
      this.persistCapacityBandSync(evaluated.band, nowMs);
    } else {
      this.cachedCapacityBand = evaluated.band;
    }
    return {
      band: evaluated.band,
      databaseSizeBytes,
      utilizationRatio: evaluated.utilizationRatio,
    };
  }

  private getPendingOutboxCountSync(forceRefresh = false): number {
    if (!forceRefresh && this.pendingOutboxCountCache !== null) {
      return this.pendingOutboxCountCache;
    }
    const cnt =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL",
        )
        .toArray()[0]?.cnt ?? 0;
    this.pendingOutboxCountCache = cnt;
    return cnt;
  }

  private countOpenStagesRepoSync(): number {
    return (
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM stages WHERE status = 'open'",
        )
        .toArray()[0]?.cnt ?? 0
    );
  }

  private countOpenStagesForSignerSync(signerId: string): number {
    let count =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM stages WHERE status = 'open' AND primary_signer_id = ?",
          signerId,
        )
        .toArray()[0]?.cnt ?? 0;
    const multiRows = this.sql
      .exec<{ primary_signer_id: string | null; author_ids_json: string }>(
        "SELECT primary_signer_id, author_ids_json FROM stages WHERE status = 'open' AND multi_signer = 1",
      )
      .toArray();
    for (const row of multiRows) {
      if (row.primary_signer_id === signerId) continue;
      try {
        const authors = JSON.parse(row.author_ids_json) as string[];
        if (authors.includes(signerId)) count++;
      } catch {
        // ignore malformed json
      }
    }
    return count;
  }

  private countOpenStagesForIssuerSync(issuerId: string): number {
    return (
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM stages WHERE status = 'open' AND issuer_id = ?",
          issuerId,
        )
        .toArray()[0]?.cnt ?? 0
    );
  }

  private readOrphanSummarySync(storage: "inline" | "r2"): {
    readonly count: number;
    readonly bytes: number;
  } {
    const row = this.sql
      .exec<{ cnt: number; bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(size), 0) AS bytes FROM uploaded_blobs WHERE storage = ?",
        storage,
      )
      .toArray()[0];
    return {
      count: row?.cnt ?? 0,
      bytes: row?.bytes ?? 0,
    };
  }

  private readUploadedAtSync(sha256: string): number | null {
    return (
      this.sql
        .exec<{ uploaded_at: number }>(
          "SELECT uploaded_at FROM uploaded_blobs WHERE sha256 = ? LIMIT 1",
          sha256,
        )
        .toArray()[0]?.uploaded_at ?? null
    );
  }

  /**
   * Records an upload in `uploaded_blobs` before its bytes are stored. That table is the only list of stored blobs no
   * artifact references yet, so a row must exist for as long as such a blob does. Every upload gets a new timestamp,
   * which is how a later step can tell whether the row is still the one it wrote.
   */
  private trackUploadSync(
    sha256: string,
    storage: "inline" | "r2",
    size: number,
    nowMs: number,
  ): { readonly isNew: boolean; readonly uploadedAt: number } {
    const previous = this.readUploadedAtSync(sha256);
    const uploadedAt = Math.max(1, nowMs, (previous ?? 0) + 1);
    this.sql.exec(
      `INSERT INTO uploaded_blobs (sha256, storage, size, uploaded_at)
       VALUES (?, ?, ?, ?)
       ON CONFLICT(sha256) DO UPDATE SET
         storage = excluded.storage,
         size = excluded.size,
         uploaded_at = excluded.uploaded_at`,
      sha256,
      storage,
      size,
      uploadedAt,
    );
    return { isNew: previous === null || previous === 0, uploadedAt };
  }

  /** Keeps an unreferenced blob on the books with no grace period left, so the next GC pass deletes it. */
  private markReclaimableSync(
    sha256: string,
    storage: "inline" | "r2",
    size: number,
  ): void {
    this.sql.exec(
      `INSERT INTO uploaded_blobs (sha256, storage, size, uploaded_at)
       VALUES (?, ?, ?, 0)
       ON CONFLICT(sha256) DO UPDATE SET
         storage = excluded.storage,
         size = excluded.size,
         uploaded_at = 0`,
      sha256,
      storage,
      size,
    );
  }

  /** Gives up uploads whose write was refused or failed, unless someone else uploaded the same blob since. */
  private async abandonPendingUploads(
    uploads: ReadonlyMap<string, number>,
  ): Promise<void> {
    try {
      for (const [sha256, uploadedAt] of uploads) {
        this.sql.exec(
          "UPDATE uploaded_blobs SET uploaded_at = 0 WHERE sha256 = ? AND uploaded_at = ?",
          sha256,
          uploadedAt,
        );
      }
    } catch (error) {
      if (!isSqliteFullError(error)) throw error;
    }
    await this.scheduleNextAlarmBestEffort();
  }

  /**
   * Whether a blob belongs in R2. A blob that already has a tier stays there when inlineBlobMaxBytes changes; a second
   * copy in the other tier would change what full-text search indexes and outlive the first copy's cleanup.
   */
  private storesBlobInR2Sync(sha256: string, size: number): boolean {
    if (hasInlineBlobSync(this.sql, sha256)) return false;
    if (size > this.resolvedLimits.inlineBlobMaxBytes) return true;
    if (size <= MIN_INLINE_BLOB_MAX_BYTES) return false;
    return (
      this.sql
        .exec<{ found: number }>(
          `SELECT 1 AS found FROM files WHERE sha256 = ?
           UNION ALL
           SELECT 1 AS found FROM uploaded_blobs WHERE sha256 = ? AND storage = 'r2'
           LIMIT 1`,
          sha256,
          sha256,
        )
        .toArray().length > 0
    );
  }

  /** Changes whenever an artifact is committed or garbage-collected. */
  private readLogRevisionSync(): string {
    const row = this.sql
      .exec<{ seq: number | null; cnt: number | null }>(
        "SELECT (SELECT MAX(seq) FROM artifacts) AS seq, (SELECT expected_artifact_count FROM policy_state WHERE id = 1) AS cnt",
      )
      .toArray()[0];
    return `${row?.seq ?? 0}:${row?.cnt ?? 0}`;
  }

  /** Refuses an artifact that is already in the log, or that was collected from it and may not return. */
  private findRepeatedArtifactSync(artifactDigest: string): Result<void, BedstoneError> {
    const row = this.sql
      .exec<{ committed: number; collected: number }>(
        `SELECT EXISTS(SELECT 1 FROM artifacts WHERE digest = ?) AS committed,
                EXISTS(SELECT 1 FROM gc_stage_tombstones WHERE digest = ?) AS collected`,
        artifactDigest,
        artifactDigest,
      )
      .toArray()[0];
    if (!row?.committed && !row?.collected) return ok(undefined);
    return err({
      code: "BindingMismatch",
      message: row.committed
        ? `Artifact "${artifactDigest}" already exists in repository`
        : `Stage "${artifactDigest}" was previously garbage-collected and cannot be re-submitted`,
      artifactDigest,
      field: "digest",
    });
  }

  private async awaitCommitPauses(): Promise<void> {
    while (this.commitPauses.size > 0) await Promise.all(this.commitPauses);
  }

  /** Marks a submission as awaiting signature checks until the returned function is called (idempotent). */
  private beginAdmission(): () => void {
    let settle!: () => void;
    const pending = new Promise<void>((resolve) => {
      settle = resolve;
    });
    this.pendingAdmissions.add(pending);
    return () => {
      this.pendingAdmissions.delete(pending);
      settle();
    };
  }

  /** Charges one authenticated write to the shared repository windows, or refuses it without charging anything. */
  private chargeRepoWriteSync(
    nowMs: number,
    ingressBytes: number,
    capacityBand: CapacityBand,
  ): Result<void, BedstoneHostError> {
    const limits = this.resolvedLimits;
    const windowMs = limits.rateWindowMs;
    const requests = this.repoRequestWindow.check(
      nowMs,
      windowMs,
      1,
      limits.repoMaxRequestsPerWindow,
    );
    if (!requests.allowed) {
      return err(
        rateLimitedError({
          scope: "repository",
          retryAfterMs: requests.retryAfterMs,
          capacityBand,
          limitCount: limits.repoMaxRequestsPerWindow,
          message: `Repository request rate limit (${limits.repoMaxRequestsPerWindow} per ${windowMs}ms) exceeded`,
          nextAction: "Wait for retryAfterMs and retry with backoff",
        }),
      );
    }
    const writes = this.repoWriteWindow.check(
      nowMs,
      windowMs,
      1,
      limits.repoMaxWritesPerWindow,
    );
    if (!writes.allowed) {
      return err(
        rateLimitedError({
          scope: "repository",
          retryAfterMs: writes.retryAfterMs,
          capacityBand,
          limitCount: limits.repoMaxWritesPerWindow,
          message: `Repository write rate limit (${limits.repoMaxWritesPerWindow} per ${windowMs}ms) exceeded`,
          nextAction: "Wait for retryAfterMs and retry with backoff",
        }),
      );
    }
    const ingress = this.repoIngressBytesWindow.check(
      nowMs,
      windowMs,
      ingressBytes,
      limits.repoMaxIngressBytesPerWindow,
    );
    if (!ingress.allowed) {
      return err(
        rateLimitedError({
          scope: "repository",
          retryAfterMs: ingress.retryAfterMs,
          capacityBand,
          limitBytes: limits.repoMaxIngressBytesPerWindow,
          message: `Repository ingress byte budget (${limits.repoMaxIngressBytesPerWindow} bytes per ${windowMs}ms) exceeded`,
          nextAction:
            "Wait for retryAfterMs, deduplicate unchanged blobs, and retry",
        }),
      );
    }
    this.repoRequestWindow.record(nowMs, windowMs, 1);
    this.repoWriteWindow.record(nowMs, windowMs, 1);
    this.repoIngressBytesWindow.record(nowMs, windowMs, ingressBytes);
    return ok(undefined);
  }

  /** Takes one of the few slots for work that reads the whole repository; writers never compete for these. */
  private acquireHeavySlot(
    manager: InFlightReservationManager,
  ): Result<InFlightReservation, BedstoneHostError> {
    const limits = this.resolvedLimits;
    return manager.acquire(
      0,
      {
        ...limits,
        maxConcurrentOperations: Math.max(
          1,
          Math.floor(limits.maxConcurrentOperations / 8),
        ),
      },
      this.readPersistedCapacityBandSync(),
    );
  }

  private refuseSqliteFull(
    nowMs: number,
    message: string,
  ): Result<never, BedstoneHostError> {
    this.persistCapacityBandSync("critical", nowMs);
    return err(
      capacityExceededError({
        resource: "storage",
        capacityBand: "critical",
        retryable: false,
        limitBytes: this.resolvedLimits.operatingStorageBudgetBytes,
        message,
        nextAction:
          "Run POST /gc-stages and POST /drain-outbox or contact an operator to expand storage capacity",
      }),
    );
  }

  /** Reports an R2 failure as a retryable host condition instead of an exception or an invalid-artifact error. */
  private async withTypedR2Errors<T>(
    run: () => Promise<Result<T, BedstoneHostError>>,
  ): Promise<Result<T, BedstoneHostError>> {
    try {
      return await run();
    } catch (error) {
      if (!(error instanceof R2UnavailableError)) throw error;
      return err(
        capacityExceededError({
          resource: "r2_unavailable",
          capacityBand: this.readPersistedCapacityBandSync(),
          retryable: true,
          retryAfterMs: 1_000,
          message: `Blob storage is temporarily unavailable (${error.message})`,
          nextAction: "Retry the same request with backoff",
          httpStatus: 503,
        }),
      );
    }
  }

  private readActivePolicyQuickSync(): Policy | undefined {
    try {
      const row = this.sql
        .exec<{ active_policy_json: string }>(
          "SELECT active_policy_json FROM policy_state WHERE id = 1",
        )
        .toArray()[0];
      if (!row) return undefined;
      return JSON.parse(row.active_policy_json) as Policy;
    } catch {
      return undefined;
    }
  }

  private async maybeRunElevatedBoundedCleanup(nowMs: number): Promise<void> {
    if (this.elevatedCleanupRunning) return;
    const limits = this.resolvedLimits;
    const deliveredCutoff = nowMs - limits.deliveredOutboxRetentionMs;

    const hasExpiredOrSupersededStage =
      this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM stages WHERE status = 'superseded' OR (status = 'open' AND protected_count = 0 AND expires_at IS NOT NULL AND expires_at <= ?) LIMIT 1",
          nowMs,
        )
        .toArray().length > 0;

    const hasRejectedApproval =
      !hasExpiredOrSupersededStage &&
      this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM approvals WHERE decision = 'rejected' LIMIT 1",
        )
        .toArray().length > 0;

    const hasPrunableOutbox =
      deliveredCutoff >= 0 &&
      this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM event_outbox WHERE delivered_at IS NOT NULL AND delivered_at <= ? LIMIT 1",
          deliveredCutoff,
        )
        .toArray().length > 0;

    const hasExpiredOrphan =
      this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM uploaded_blobs WHERE uploaded_at <= ? LIMIT 1",
          nowMs - DEFAULT_ORPHAN_BLOB_GRACE_MS,
        )
        .toArray().length > 0;

    if (
      !hasExpiredOrSupersededStage &&
      !hasRejectedApproval &&
      !hasPrunableOutbox &&
      !hasExpiredOrphan
    ) {
      return;
    }

    this.elevatedCleanupRunning = true;
    try {
      await this.gcStagesInternal(nowMs, DEFAULT_ORPHAN_BLOB_GRACE_MS, {
        maxStages: limits.backgroundCleanupBatchSize,
        pruneDeliveredOutboxLimit: limits.backgroundCleanupOutboxBatchSize,
      });
    } catch {
      // Bounded background cleanup must never fail an already-committed write
    } finally {
      this.elevatedCleanupRunning = false;
    }
  }

  /**
   * Returns live host storage, capacity band, outbox, tombstone, and R2 orphan diagnostics.
   * Strictly host-operational: never included in exported bundles, checkpoints, or portable `explain`.
   */
  async getResourceStatus(
    req: ReadRequest = {},
  ): Promise<Result<ResourceStatusResponse, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: ["read", "telemetry"],
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const nowMs = this.resolveNowMs(req.nowMs);
    const bandState = this.refreshCapacityBandSync(nowMs);
    const limits = this.resolvedLimits;

    const openStagesCount = this.countOpenStagesRepoSync();
    const totalStagesCount =
      this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM stages")
        .toArray()[0]?.cnt ?? 0;
    const artifactCount =
      this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts")
        .toArray()[0]?.cnt ?? 0;
    const pendingOutboxCount = this.getPendingOutboxCountSync(true);
    const deliveredOutboxCount =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NOT NULL",
        )
        .toArray()[0]?.cnt ?? 0;
    const deadLetteredOutboxCount =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE dead_lettered_at IS NOT NULL AND delivered_at IS NULL",
        )
        .toArray()[0]?.cnt ?? 0;
    const tombstoneCount =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM gc_stage_tombstones",
        )
        .toArray()[0]?.cnt ?? 0;
    const inlineRow = this.sql
      .exec<{ cnt: number; bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(LENGTH(bytes)), 0) AS bytes FROM inline_blobs",
      )
      .toArray()[0];
    const orphanBlobCount =
      this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM uploaded_blobs")
        .toArray()[0]?.cnt ?? 0;
    const r2Orphans = this.readOrphanSummarySync("r2");
    let nextAlarmAt: number | null = null;
    try {
      nextAlarmAt = await this.ctx.storage.getAlarm();
    } catch {
      nextAlarmAt = null;
    }

    return ok({
      bedstoneId,
      databaseSizeBytes: bandState.databaseSizeBytes,
      operatingStorageBudgetBytes: limits.operatingStorageBudgetBytes,
      recoveryReserveBytes: limits.recoveryReserveBytes,
      utilizationRatio: bandState.utilizationRatio,
      capacityBand: bandState.band,
      limits,
      openStagesCount,
      totalStagesCount,
      artifactCount,
      pendingOutboxCount,
      deliveredOutboxCount,
      deadLetteredOutboxCount,
      tombstoneCount,
      inlineBlobCount: inlineRow?.cnt ?? 0,
      inlineBlobBytes: inlineRow?.bytes ?? 0,
      orphanBlobCount,
      r2OrphanCount: r2Orphans.count,
      r2OrphanBytes: r2Orphans.bytes,
      inFlightOperations: this.reservations.inFlightOperations,
      inFlightBytes: this.reservations.inFlightBytes,
      nextAlarmAt,
    });
  }

  /** Registers an optional bounded threshold notification hook for observer telemetry (never writes to event_outbox or signed history). */
  setTelemetryThresholdHook(hook: TelemetryThresholdHook | null): void {
    this.telemetryThresholdHook = hook;
  }

  /** Alias for setTelemetryThresholdHook(). */
  onTelemetryThreshold(hook: TelemetryThresholdHook | null): void {
    this.telemetryThresholdHook = hook;
  }

  private markTelemetryOverflowWindow(windowStartMs: number): void {
    this.telemetryOverflowWindows.add(windowStartMs);
    const maxWindows = Math.max(1, this.resolvedLimits.maxTelemetryWindows);
    if (this.telemetryOverflowWindows.size > maxWindows) {
      const sorted = Array.from(this.telemetryOverflowWindows).sort(
        (a, b) => a - b,
      );
      const excess = sorted.length - maxWindows;
      for (let i = 0; i < excess; i++) {
        this.telemetryOverflowWindows.delete(sorted[i]!);
      }
    }
  }

  private readLiveTelemetryStorageSnapshotSync(nowMs: number): {
    readonly bedstoneId: string | null;
    readonly capacityBand: CapacityBand;
    readonly outboxPending: number;
    readonly outboxDelivered: number;
    readonly tombstoneCount: number;
  } {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const bandState = this.refreshCapacityBandSync(nowMs);
    const outboxPending = this.getPendingOutboxCountSync(true);
    const outboxDelivered =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NOT NULL",
        )
        .toArray()[0]?.cnt ?? 0;
    const tombstoneCount =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM gc_stage_tombstones",
        )
        .toArray()[0]?.cnt ?? 0;
    return {
      bedstoneId,
      capacityBand: bandState.band,
      outboxPending,
      outboxDelivered,
      tombstoneCount,
    };
  }

  private notifyTelemetryThreshold(nowMs: number): void {
    const hook = this.telemetryThresholdHook;
    if (hook === null) return;
    let activity: ProposalActivityResponse;
    try {
      const snapshot = this.readLiveTelemetryStorageSnapshotSync(nowMs);
      activity = readProposalActivitySync(this.sql, {
        ...snapshot,
        nowMs,
        limits: this.resolvedLimits,
        inMemoryPartialWindows: this.telemetryOverflowWindows,
      });
    } catch {
      return;
    }
    const trigger = this.telemetryThresholds.evaluateAndClaim({
      activity,
      thresholds: hook.thresholds,
      nowMs,
      maxWindows: this.resolvedLimits.maxTelemetryWindows,
    });
    if (trigger === null) return;
    // Nobody waits for the callback: a slow one must not hold the request or its operation slot.
    this.ctx.waitUntil(
      this.callTelemetryHook(hook, {
        trigger,
        windowStartMs: activity.windowStartMs,
        windowEndMs: activity.windowEndMs,
        activity,
        triggeredAt: Math.trunc(nowMs),
      }),
    );
  }

  private async callTelemetryHook(
    hook: TelemetryThresholdHook,
    notification: TelemetryThresholdNotification,
  ): Promise<void> {
    let timer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        hook.onTelemetryThreshold(notification),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, TELEMETRY_HOOK_TIMEOUT_MS);
        }),
      ]);
    } catch {
      // Threshold notifications are strictly observational and must never fail writes or refusals.
    } finally {
      clearTimeout(timer);
    }
  }

  private async recordTelemetryRefusalAndNotify(
    nowMs: number,
    category: TelemetryRefusalCategory,
    preAuth: boolean,
  ): Promise<void> {
    const limits = this.resolvedLimits;
    const capacityBand = this.readPersistedCapacityBandSync();
    const bounds = computeTelemetryWindowBounds(
      nowMs,
      limits.telemetryWindowSeconds,
    );
    try {
      const res = this.ctx.storage.transactionSync(() =>
        recordTelemetryRefusalSync(this.sql, {
          nowMs,
          limits,
          capacityBand,
          category,
          preAuth,
        }),
      );
      if (res.skippedUnderCritical) {
        this.markTelemetryOverflowWindow(res.windowStartMs);
      }
    } catch {
      this.markTelemetryOverflowWindow(bounds.windowStartMs);
    }
    this.notifyTelemetryThreshold(nowMs);
  }

  private async recordTelemetryStageAndNotify(params: {
    readonly nowMs: number;
    readonly verifiedSigners: readonly string[];
    readonly issuerId?: string;
    readonly bytesIngested: number;
    readonly outcome: "admitted" | "exact_retry" | "refused";
    readonly refusalCategory?: TelemetryRefusalCategory;
    readonly group?: TelemetryProposalGroupIdentity;
  }): Promise<void> {
    const limits = this.resolvedLimits;
    const capacityBand = this.readPersistedCapacityBandSync();
    const bounds = computeTelemetryWindowBounds(
      params.nowMs,
      limits.telemetryWindowSeconds,
    );
    try {
      const res = this.ctx.storage.transactionSync(() =>
        recordTelemetryStageEventSync(this.sql, {
          ...params,
          limits,
          capacityBand,
        }),
      );
      if (res.skippedUnderCritical) {
        this.markTelemetryOverflowWindow(res.windowStartMs);
      }
    } catch {
      this.markTelemetryOverflowWindow(bounds.windowStartMs);
    }
    this.notifyTelemetryThreshold(params.nowMs);
  }

  private async recordTelemetryBlobBytesAndNotify(
    nowMs: number,
    bytes: number,
  ): Promise<void> {
    const limits = this.resolvedLimits;
    const capacityBand = this.readPersistedCapacityBandSync();
    const bounds = computeTelemetryWindowBounds(
      nowMs,
      limits.telemetryWindowSeconds,
    );
    try {
      const res = this.ctx.storage.transactionSync(() =>
        recordTelemetryBlobBytesSync(this.sql, {
          nowMs,
          limits,
          capacityBand,
          bytes,
        }),
      );
      if (res.skippedUnderCritical) {
        this.markTelemetryOverflowWindow(res.windowStartMs);
      }
    } catch {
      this.markTelemetryOverflowWindow(bounds.windowStartMs);
    }
  }

  private async recordTelemetryNonStageExactRetryAndNotify(
    nowMs: number,
    bytesIngested: number,
  ): Promise<void> {
    const limits = this.resolvedLimits;
    const capacityBand = this.readPersistedCapacityBandSync();
    const bounds = computeTelemetryWindowBounds(
      nowMs,
      limits.telemetryWindowSeconds,
    );
    try {
      const res = this.ctx.storage.transactionSync(() =>
        recordTelemetryNonStageExactRetrySync(this.sql, {
          nowMs,
          limits,
          capacityBand,
          bytesIngested,
        }),
      );
      if (res.skippedUnderCritical) {
        this.markTelemetryOverflowWindow(res.windowStartMs);
      }
    } catch {
      this.markTelemetryOverflowWindow(bounds.windowStartMs);
    }
  }

  private async tryRecordExactRetryForDigest(
    artifact: SignedArtifact,
    artifactDigest: string,
    canonicalJson: string,
    ingressBytes: number,
    nowMs: number,
  ): Promise<boolean> {
    let existingRawJson: string | undefined;
    try {
      existingRawJson = this.sql
        .exec<{ raw_json: string }>(
          "SELECT raw_json FROM artifacts WHERE digest = ? LIMIT 1",
          artifactDigest,
        )
        .toArray()[0]?.raw_json;
    } catch {
      return false;
    }
    if (existingRawJson === undefined || existingRawJson !== canonicalJson) {
      return false;
    }
    if (artifact.kind === "stage") {
      let verifiedSigners: string[] = [];
      let issuerId: string | undefined;
      let targetRef: string | null = artifact.target_ref ?? null;
      let baseCommit = artifact.base_commit;
      let policyDigest = artifact.policy_ref;
      let treeDigest = artifact.tree_digest;
      try {
        const stRow = this.sql
          .exec<{
            author_ids_json: string;
            issuer_id: string | null;
            target_ref: string | null;
            base_commit: string;
            policy_ref: string;
            tree_digest: string;
          }>(
            "SELECT author_ids_json, issuer_id, target_ref, base_commit, policy_ref, tree_digest FROM stages WHERE digest = ? LIMIT 1",
            artifactDigest,
          )
          .toArray()[0];
        if (stRow !== undefined) {
          try {
            const parsed = JSON.parse(stRow.author_ids_json) as unknown;
            if (Array.isArray(parsed)) {
              verifiedSigners = parsed.filter(
                (x): x is string => typeof x === "string",
              );
            }
          } catch {
            // fallback below
          }
          if (stRow.issuer_id !== null && stRow.issuer_id.length > 0) {
            issuerId = stRow.issuer_id;
          }
          targetRef = stRow.target_ref;
          baseCommit = stRow.base_commit;
          policyDigest = stRow.policy_ref;
          treeDigest = stRow.tree_digest;
        }
      } catch {
        // ignore read error; still record retry
      }
      await this.recordTelemetryStageAndNotify({
        nowMs,
        verifiedSigners,
        ...(issuerId !== undefined ? { issuerId } : {}),
        bytesIngested: ingressBytes,
        outcome: "exact_retry",
        group: {
          targetRef,
          baseCommit,
          policyDigest,
          treeDigest,
        },
      });
      return true;
    }
    await this.recordTelemetryNonStageExactRetryAndNotify(nowMs, ingressBytes);
    return true;
  }

  /**
   * Returns bounded observer telemetry (`proposal_activity`).
   * Separately authorized under the `telemetry` capability scope; strictly outside signed history, bundles, checkpoints, and explain.
   */
  async getProposalActivity(
    req: GetProposalActivityRequest = {},
  ): Promise<Result<ProposalActivityResponse, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "telemetry",
      meter: "control",
      expectedBedstoneId: bedstoneId ?? undefined,
      recordTelemetryOnFailure: false,
    });
    if (!authRes.ok) return authRes;

    if (
      req.windowSeconds !== undefined &&
      (!Number.isSafeInteger(req.windowSeconds) || req.windowSeconds < 1)
    ) {
      return err({
        code: "InvalidManifest",
        message: "getProposalActivity windowSeconds must be a positive safe integer",
        path: "windowSeconds",
      });
    }
    if (
      req.sinceMs !== undefined &&
      (!Number.isSafeInteger(req.sinceMs) || req.sinceMs < 0)
    ) {
      return err({
        code: "InvalidManifest",
        message: "getProposalActivity sinceMs must be a non-negative safe integer",
        path: "sinceMs",
      });
    }
    if (
      req.limit !== undefined &&
      (!Number.isSafeInteger(req.limit) || req.limit < 1)
    ) {
      return err({
        code: "InvalidManifest",
        message: "getProposalActivity limit must be a positive safe integer",
        path: "limit",
      });
    }

    const nowMs = this.resolveNowMs(req.nowMs);
    const snapshot = this.readLiveTelemetryStorageSnapshotSync(nowMs);
    return ok(
      readProposalActivitySync(this.sql, {
        ...snapshot,
        nowMs,
        limits: this.resolvedLimits,
        ...(req.windowSeconds !== undefined
          ? { windowSeconds: req.windowSeconds }
          : {}),
        ...(req.sinceMs !== undefined ? { sinceMs: req.sinceMs } : {}),
        ...(req.limit !== undefined ? { limit: req.limit } : {}),
        inMemoryPartialWindows: this.telemetryOverflowWindows,
      }),
    );
  }

  /**
   * Purges all bounded observer telemetry buckets.
   * Separately authorized under the `telemetry` capability scope; leaves signed history, bundles, checkpoints, and explain 100% byte-identical.
   */
  async purgeTelemetry(
    req: AdminRequest = {},
  ): Promise<Result<PurgeTelemetryResult, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "telemetry",
      meter: "control",
      expectedBedstoneId: bedstoneId ?? undefined,
      recordTelemetryOnFailure: false,
    });
    if (!authRes.ok) return authRes;

    const nowMs = this.resolveNowMs(req.nowMs);
    const purged = this.ctx.storage.transactionSync(() =>
      purgeTelemetrySync(this.sql, nowMs),
    );
    this.telemetryThresholds.clear();
    this.telemetryOverflowWindows.clear();
    return ok(purged);
  }

  /** Plugs in a host callback emitter for draining `event_outbox` without needing `CF_API_TOKEN`. */
  setOutboxEmitter(emitter: BedstoneOutboxEmitter | null): void {
    this.customOutboxEmitter = emitter;
  }

  /** Configures a custom capability token verifier (e.g., Ed25519 public key or multi-key resolver). */
  setTokenVerifierConfig(config: CapabilityTokenVerifierConfig | null): void {
    this.customTokenVerifierConfig = config;
  }

  /** Injects a host clock used for live ingestion V4 [notBefore, notAfter] checks, token expiry, and GC. */
  setClock(clock: ClockPort): void {
    this.clockPort = clock;
  }

  /** Configures a host Ed25519 signer used to emit GC-safe TUF-style checkpoints atomically on permanent writes. */
  setCheckpointSigner(config: CheckpointSignerConfig | null): void {
    this.customCheckpointSigner = config;
    this.cachedCheckpointKeyMaterial = null;
    this.cachedCheckpointCryptoKey = null;
  }

  private rememberVerifiedBlobSize(
    sha256: string,
    size: number,
    r2Version: string | undefined,
  ): void {
    if (
      !this.verifiedBlobSizes.has(sha256) &&
      this.verifiedBlobSizes.size >= BedstoneDO.MAX_VERIFIED_BLOB_CACHE
    ) {
      const oldestKey = this.verifiedBlobSizes.keys().next().value;
      if (oldestKey !== undefined) {
        this.verifiedBlobSizes.delete(oldestKey);
      }
    }
    this.verifiedBlobSizes.set(sha256, { size, r2Version });
  }

  private async resolveCheckpointCryptoKey(
    raw: CryptoKey | string,
  ): Promise<Result<CryptoKey, BedstoneHostError>> {
    if (typeof raw !== "string") {
      return importCheckpointEd25519PrivateKey(raw);
    }
    if (
      this.cachedCheckpointKeyMaterial === raw &&
      this.cachedCheckpointCryptoKey !== null
    ) {
      return ok(this.cachedCheckpointCryptoKey);
    }
    const keyRes = await importCheckpointEd25519PrivateKey(raw);
    if (!keyRes.ok) return keyRes;
    this.cachedCheckpointKeyMaterial = raw;
    this.cachedCheckpointCryptoKey = keyRes.value;
    return keyRes;
  }

  private getCheckpointSignerConfig(): CheckpointSignerConfig | null {
    if (this.customCheckpointSigner) {
      return this.customCheckpointSigner;
    }
    const privateKey = this.env.BEDSTONE_CHECKPOINT_ED25519_PRIVATE_KEY;
    const signerId = this.env.BEDSTONE_CHECKPOINT_SIGNER_ID;
    if (privateKey && signerId) {
      return { signerId, privateKey };
    }
    return null;
  }

  private readCheckpointMetaSync(): PreservedCheckpointState {
    const row = this.sql
      .exec<{
        checkpoint_version: number;
        latest_checkpoint_digest: string | null;
        latest_checkpoint_json: string | null;
      }>(
        "SELECT checkpoint_version, latest_checkpoint_digest, latest_checkpoint_json FROM policy_state WHERE id = 1",
      )
      .toArray()[0];
    if (!row) {
      return {
        checkpointVersion: 0,
        latestCheckpointDigest: null,
        latestCheckpointJson: null,
      };
    }
    return {
      checkpointVersion: row.checkpoint_version ?? 0,
      latestCheckpointDigest: row.latest_checkpoint_digest ?? null,
      latestCheckpointJson: row.latest_checkpoint_json ?? null,
    };
  }

  /**
   * Returns committed permanent non-branch entries in seq order, scanning `artifacts` only when cold.
   * The array is shared and grows on commit, so callers that await must copy it first.
   */
  private getPermanentNonBranchEntriesSync(): readonly PermanentNonBranchEntry[] {
    if (this.permanentNonBranchCache !== null) {
      return this.permanentNonBranchCache;
    }
    const entries = this.sql
      .exec<{ kind: string; digest: string }>(
        "SELECT kind, digest FROM artifacts WHERE kind IN ('ticket_delta', 'note', 'alert', 'approval') ORDER BY seq ASC",
      )
      .toArray()
      .map((r) => ({ kind: r.kind as ArtifactKind, digest: r.digest }));
    if (entries.length <= BedstoneDO.MAX_PERMANENT_NON_BRANCH_CACHE) {
      this.permanentNonBranchCache = entries;
    }
    return entries;
  }

  /** Must run synchronously after the committing transactionSync returns, never inside it. */
  private rememberCommittedPermanentNonBranch(entry: PermanentNonBranchEntry): void {
    if (this.permanentNonBranchCache === null) return;
    if (
      this.permanentNonBranchCache.length >=
      BedstoneDO.MAX_PERMANENT_NON_BRANCH_CACHE
    ) {
      this.permanentNonBranchCache = null;
      return;
    }
    this.permanentNonBranchCache.push(entry);
  }

  private resolveNowMs(overrideNowMs?: number): number {
    return overrideNowMs ?? this.clockPort.now();
  }

  private getTokenVerifierConfig(): CapabilityTokenVerifierConfig | null {
    if (this.customTokenVerifierConfig) {
      return this.customTokenVerifierConfig;
    }
    return tokenVerifierConfigFromEnv(this.env);
  }

  private isTokenRequired(): boolean {
    return areTokensRequired(this.env, this.getTokenVerifierConfig());
  }

  private getInitializedBedstoneIdSync(): string | null {
    const first = this.sql
      .exec<{ digest: string }>(
        "SELECT digest FROM artifacts ORDER BY seq ASC LIMIT 1",
      )
      .toArray()[0];
    return first ? formatBedstoneId(first.digest) : null;
  }

  private async authorize(params: {
    readonly token?: string;
    readonly requiredScope: CapabilityScope | readonly CapabilityScope[];
    readonly expectedBedstoneId?: string;
    /** Which request window pays for this call; `null` when the caller charges another one. */
    readonly meter: "read" | "control" | null;
    /** For creating a repository. Everything else needs one: without an inception, any repository's token would pass. */
    readonly allowUninitialized?: boolean;
    readonly recordTelemetryOnFailure?: boolean;
    readonly telemetryNowMs?: number;
  }): Promise<Result<CapabilityTokenPayload | null, BedstoneHostError>> {
    const recordAuthFailure = async () => {
      if (params.recordTelemetryOnFailure !== false) {
        await this.recordTelemetryRefusalAndNotify(
          params.telemetryNowMs ?? this.clockPort.now(),
          "AuthFailed",
          true,
        );
      }
    };
    const required = this.isTokenRequired();
    if (!required && params.token === undefined) {
      return this.chargeRequest(params.meter, null, undefined);
    }
    if (!params.token) {
      await recordAuthFailure();
      return err({
        code: "InsufficientRole",
        message: "Missing scoped capability token",
      });
    }
    const config = this.getTokenVerifierConfig();
    if (!config) {
      await recordAuthFailure();
      return err({
        code: "BindingMismatch",
        message: "Capability token verification keys are not configured",
        field: "capability_token",
      });
    }
    // Always enforce capability token expiry against the DO's own clock, never caller-supplied nowMs.
    const res = await verifyCapabilityToken(params.token, config, {
      expectedBedstoneId: params.expectedBedstoneId,
      // The object's own id is the hash of its name, so this holds for direct RPC as well as behind the Worker.
      expectedRepoKey: (repoKey) =>
        this.env.BEDSTONE_DO.idFromName(repoKey).equals(this.ctx.id),
      requireRepoKey: this.env.BEDSTONE_REQUIRE_REPO_KEY_BINDING === "true",
      requiredScope: params.requiredScope,
      nowMs: this.clockPort.now(),
    });
    if (!res.ok) {
      await recordAuthFailure();
      return res;
    }
    if (
      required &&
      params.expectedBedstoneId === undefined &&
      params.allowUninitialized !== true
    ) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }
    return this.chargeRequest(params.meter, res.value, params.token);
  }

  private async tokenKey(token: string | undefined): Promise<string> {
    return token === undefined ? "anonymous" : fingerprintCapabilityToken(token);
  }

  /**
   * Readers share one window, apart from writers, so they can never use up what writers need. Maintenance, telemetry,
   * and status calls by tokens without `read` have a window per token, so none of them can lock an operator out.
   */
  private async chargeRequest(
    meter: "read" | "control" | null,
    payload: CapabilityTokenPayload | null,
    token: string | undefined,
  ): Promise<Result<CapabilityTokenPayload | null, BedstoneHostError>> {
    if (meter === null) return ok(payload);
    const { rateWindowMs, repoMaxRequestsPerWindow: limit } = this.resolvedLimits;
    const nowMs = this.clockPort.now();
    const shared = meter === "read" && (payload === null || payload.scopes.includes("read"));
    const check = shared
      ? this.repoReadWindow.check(nowMs, rateWindowMs, 1, limit)
      : this.controlWindow.reserve(await this.tokenKey(token), nowMs, rateWindowMs, 1, limit);
    if (!check.allowed) {
      return err(
        rateLimitedError({
          scope: "repository",
          retryAfterMs: check.retryAfterMs,
          capacityBand: this.readPersistedCapacityBandSync(),
          limitCount: limit,
          message: `${shared ? "Repository read" : "Maintenance request"} rate limit (${limit} per ${rateWindowMs}ms) exceeded`,
          nextAction: "Wait for retryAfterMs and retry with backoff",
        }),
      );
    }
    if (shared) this.repoReadWindow.record(nowMs, rateWindowMs, 1);
    return ok(payload);
  }

  private pinInFlightBlobs(shas: Iterable<string>): () => void {
    const pinned = Array.from(new Set(shas));
    for (const sha of pinned) {
      this.inFlightBlobs.set(sha, (this.inFlightBlobs.get(sha) ?? 0) + 1);
    }
    return () => {
      for (const sha of pinned) {
        const next = (this.inFlightBlobs.get(sha) ?? 1) - 1;
        if (next <= 0) {
          this.inFlightBlobs.delete(sha);
        } else {
          this.inFlightBlobs.set(sha, next);
        }
      }
    };
  }

  private async awaitActiveR2Deletes(shas: Iterable<string>): Promise<void> {
    for (const sha of shas) {
      const active = this.activeR2DeletePromises.get(sha);
      if (active) {
        try {
          await active;
        } catch {
          // ignore delete error; caller will re-check / rewrite blob
        }
      }
    }
  }

  private isBlobReferencedSync(sha: string): boolean {
    const fileRow = this.sql
      .exec<{ found: number }>(
        "SELECT 1 AS found FROM files WHERE sha256 = ? LIMIT 1",
        sha,
      )
      .toArray()[0];
    if (fileRow) return true;

    const stageRows = this.sql
      .exec<{ tree_json: string }>("SELECT tree_json FROM stages")
      .toArray();
    for (const row of stageRows) {
      if (!row.tree_json.includes(sha)) continue;
      try {
        const tree = JSON.parse(row.tree_json) as FileTree;
        for (const entry of Object.values(tree)) {
          if (entry.sha256 === sha) return true;
        }
      } catch {
        // fail-safe: preserve blob if row cannot be parsed
        return true;
      }
    }

    const artifactRows = this.sql
      .exec<{ raw_json: string }>("SELECT raw_json FROM artifacts")
      .toArray();
    for (const row of artifactRows) {
      if (!row.raw_json.includes(sha)) continue;
      try {
        const art = JSON.parse(row.raw_json) as SignedArtifact;
        if (collectArtifactTreeBlobHashes(art).has(sha)) {
          return true;
        }
      } catch {
        // fail-safe: preserve blob if row cannot be parsed
        return true;
      }
    }

    return false;
  }

  private readAllArtifactRowsSync(): StoredArtifactRow[] {
    return this.sql
      .exec<{
        seq: number;
        digest: string;
        kind: string;
        parent_digests: string;
        raw_json: string;
        created_at: number;
      }>(
        "SELECT seq, digest, kind, parent_digests, raw_json, created_at FROM artifacts ORDER BY seq ASC",
      )
      .toArray();
  }

  private loadRefTreeSync(ref: string): FileTree | undefined {
    const refRow = this.sql
      .exec<{ ref: string }>("SELECT ref FROM refs WHERE ref = ? LIMIT 1", ref)
      .toArray()[0];
    if (!refRow) return undefined;
    const tree: Record<string, FileEntry> = {};
    for (const row of this.sql
      .exec<{ path: string; sha256: string; size: number; mode: string }>(
        "SELECT path, sha256, size, mode FROM files WHERE ref = ?",
        ref,
      )
      .toArray()) {
      Object.defineProperty(tree, row.path, {
        value: { sha256: row.sha256, size: row.size, mode: row.mode },
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    return tree;
  }

  private readArtifactDelegationByDigestSync(
    digest: string,
  ): VerifiedDelegationAttribution | undefined {
    const row = this.sql
      .exec<{
        issuer_id: string;
        delegate_id: string;
        cert_digest: string;
        claims_json: string | null;
      }>(
        "SELECT issuer_id, delegate_id, cert_digest, claims_json FROM artifact_delegations WHERE artifact_digest = ? LIMIT 1",
        digest,
      )
      .toArray()[0];
    if (!row) return undefined;
    try {
      const claims =
        row.claims_json !== null
          ? (JSON.parse(row.claims_json) as Readonly<Record<string, string>>)
          : undefined;
      return {
        issuerId: row.issuer_id,
        delegateId: row.delegate_id,
        certDigest: row.cert_digest,
        ...(claims !== undefined ? { claims } : {}),
      };
    } catch {
      return undefined;
    }
  }

  private readArtifactEntryByDigestSync(
    digest: string,
  ): VerifiedArtifactEntry | undefined {
    const row = this.sql
      .exec<{ seq: number; digest: string; raw_json: string }>(
        "SELECT seq, digest, raw_json FROM artifacts WHERE digest = ? LIMIT 1",
        digest,
      )
      .toArray()[0];
    if (!row) return undefined;
    const parsedRes = parseStrictCanonicalJson(row.raw_json);
    if (!parsedRes.ok) return undefined;
    const valRes = validateSignedArtifact(parsedRes.value);
    if (!valRes.ok) return undefined;
    const verifiedSigners = Array.from(
      new Set(valRes.value.signatures.map((s) => s.signer_id)),
    );
    const delegation = this.readArtifactDelegationByDigestSync(row.digest);
    return {
      seq: row.seq,
      digest: row.digest,
      artifact: valRes.value,
      verifiedSigners,
      ...(delegation !== undefined ? { delegation } : {}),
    };
  }

  private readStageProjectionByDigestSync(
    digest: string,
  ): StageProjection | undefined {
    const s = this.sql
      .exec<{
        digest: string;
        stage_id: string;
        base_commit: string;
        policy_ref: string;
        tree_json: string;
        tree_digest: string;
        summary: string;
        author_ids_json: string;
        created_at: number;
        ttl_ms: number | null;
        target_ref: string | null;
        status: string;
        promoted_by_digest: string | null;
      }>("SELECT * FROM stages WHERE digest = ? LIMIT 1", digest)
      .toArray()[0];
    if (!s) return undefined;
    const delegation = this.readArtifactDelegationByDigestSync(s.digest);
    try {
      return {
        digest: s.digest,
        stageId: s.stage_id,
        baseCommit: s.base_commit,
        policyRef: s.policy_ref,
        tree: JSON.parse(s.tree_json) as FileTree,
        treeDigest: s.tree_digest,
        summary: s.summary,
        authorIds: JSON.parse(s.author_ids_json) as string[],
        signedAt: s.created_at,
        ...(s.ttl_ms !== null ? { ttlMs: s.ttl_ms } : {}),
        ...(s.target_ref !== null ? { targetRef: s.target_ref } : {}),
        status: s.status as StageProjection["status"],
        ...(s.promoted_by_digest !== null
          ? { promotedByDigest: s.promoted_by_digest }
          : {}),
        ...(delegation !== undefined ? { delegation } : {}),
      };
    } catch {
      return undefined;
    }
  }

  private resolveAncestorTreeSync(startDigest: string): {
    readonly tree: FileTree;
    readonly treeDigest: string;
  } {
    let cursor: string | undefined = startDigest;
    const visited = new Set<string>();
    while (cursor !== undefined && !visited.has(cursor)) {
      visited.add(cursor);
      const entry = this.readArtifactEntryByDigestSync(cursor);
      if (!entry) break;
      const art = entry.artifact;
      if (art.kind === "inception") {
        return { tree: art.initial_tree ?? {}, treeDigest: art.tree_digest ?? "" };
      }
      if (art.kind === "commit" || art.kind === "stage") {
        return { tree: art.tree, treeDigest: art.tree_digest };
      }
      if (art.kind === "promote") {
        if (art.tree !== undefined) {
          return { tree: art.tree, treeDigest: art.tree_digest };
        }
        const st = this.readStageProjectionByDigestSync(art.stage_digest);
        return { tree: st?.tree ?? {}, treeDigest: art.tree_digest };
      }
      if (art.kind === "policy") {
        cursor = art.parents[0];
        continue;
      }
      break;
    }
    return { tree: {}, treeDigest: "" };
  }

  /**
   * Builds a lazy indexed ArtifactVerificationContext backed directly by DO SQLite tables
   * so submitArtifact() runs in O(1) for non-tree artifacts and O(changed files) for tree artifacts.
   */
  private createSqlVerificationContextSync(): Result<
    ArtifactVerificationContext | null,
    BedstoneError
  > {
    const ps = this.sql
      .exec<{
        bedstone_id: string;
        rp_id: string;
        allowed_origins_json: string;
        inception_digest: string;
        active_policy_json: string;
        active_policy_digest: string;
      }>(
        `SELECT bedstone_id, rp_id, allowed_origins_json, inception_digest, active_policy_json, active_policy_digest
         FROM policy_state WHERE id = 1`,
      )
      .toArray()[0];

    if (!ps) {
      const cnt =
        this.sql
          .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts")
          .toArray()[0]?.cnt ?? 0;
      if (cnt === 0) {
        return ok(null);
      }
      return err({
        code: "CorruptProjection",
        message:
          "Derived policy_state table is missing on an initialized repository; run verifyAndRebuild()",
        field: "policy_state",
      });
    }

    let allowedOrigins: string[];
    try {
      allowedOrigins = JSON.parse(ps.allowed_origins_json) as string[];
    } catch {
      return err({
        code: "CorruptProjection",
        message: "Corrupted allowed_origins_json in policy_state; run verifyAndRebuild()",
        field: "allowedOrigins",
      });
    }
    let activePolicy: Policy;
    try {
      activePolicy = JSON.parse(ps.active_policy_json) as Policy;
    } catch {
      return err({
        code: "CorruptProjection",
        message: "Corrupted active_policy_json in policy_state; run verifyAndRebuild()",
        field: "activePolicy",
      });
    }

    const artifactCache = new Map<string, VerifiedArtifactEntry | null>();
    const policyDigestCache = new Map<string, string | null>();
    const policyByDigestCache = new Map<string, Policy | null>();
    const refHeadCache = new Map<string, string | null>();
    const refTreeCache = new Map<string, FileTree | null>();
    const stageCache = new Map<string, StageProjection | null>();

    const getPolicyDigest = (digest: string): string | undefined => {
      if (policyDigestCache.has(digest)) {
        return policyDigestCache.get(digest) ?? undefined;
      }
      const row = this.sql
        .exec<{ policy_digest: string }>(
          "SELECT policy_digest FROM artifact_policies WHERE artifact_digest = ? LIMIT 1",
          digest,
        )
        .toArray()[0];
      const value = row?.policy_digest ?? null;
      policyDigestCache.set(digest, value);
      return value ?? undefined;
    };

    const getPolicyByDigest = (pDigest: string): Policy | undefined => {
      if (policyByDigestCache.has(pDigest)) {
        return policyByDigestCache.get(pDigest) ?? undefined;
      }
      const row = this.sql
        .exec<{ policy_json: string }>(
          "SELECT policy_json FROM policies WHERE digest = ? LIMIT 1",
          pDigest,
        )
        .toArray()[0];
      if (!row) {
        policyByDigestCache.set(pDigest, null);
        return undefined;
      }
      try {
        const parsed = JSON.parse(row.policy_json) as Policy;
        policyByDigestCache.set(pDigest, parsed);
        return parsed;
      } catch {
        policyByDigestCache.set(pDigest, null);
        return undefined;
      }
    };

    const ctx: ArtifactVerificationContext = {
      bedstoneId: ps.bedstone_id,
      rpId: ps.rp_id,
      allowedOrigins,
      activePolicy,
      activePolicyDigest: ps.active_policy_digest,
      inceptionDigest: ps.inception_digest,
      hasArtifact: (digest) => {
        if (artifactCache.has(digest)) {
          return artifactCache.get(digest) !== null;
        }
        const row = this.sql
          .exec<{ found: number }>(
            "SELECT 1 AS found FROM artifacts WHERE digest = ? LIMIT 1",
            digest,
          )
          .toArray()[0];
        return row !== undefined;
      },
      getArtifact: (digest) => {
        if (artifactCache.has(digest)) {
          return artifactCache.get(digest) ?? undefined;
        }
        const entry = this.readArtifactEntryByDigestSync(digest) ?? null;
        artifactCache.set(digest, entry);
        return entry ?? undefined;
      },
      getRefHead: (ref) => {
        if (refHeadCache.has(ref)) {
          return refHeadCache.get(ref) ?? undefined;
        }
        const row = this.sql
          .exec<{ head_digest: string }>(
            "SELECT head_digest FROM refs WHERE ref = ? LIMIT 1",
            ref,
          )
          .toArray()[0];
        const value = row?.head_digest ?? null;
        refHeadCache.set(ref, value);
        return value ?? undefined;
      },
      getRefTree: (ref) => {
        if (refTreeCache.has(ref)) {
          return refTreeCache.get(ref) ?? undefined;
        }
        const tree = this.loadRefTreeSync(ref) ?? null;
        refTreeCache.set(ref, tree);
        return tree ?? undefined;
      },
      getPolicyDigestAtArtifact: getPolicyDigest,
      getPolicyAtArtifact: (digest) => {
        const pDigest = getPolicyDigest(digest);
        if (!pDigest) return undefined;
        return getPolicyByDigest(pDigest);
      },
      getStage: (digest) => {
        if (stageCache.has(digest)) {
          return stageCache.get(digest) ?? undefined;
        }
        const stage = this.readStageProjectionByDigestSync(digest) ?? null;
        stageCache.set(digest, stage);
        return stage ?? undefined;
      },
      getApprovalDigestsForTarget: (targetDigest) =>
        this.sql
          .exec<{ digest: string }>(
            "SELECT ap.digest FROM approvals ap JOIN artifacts a ON a.digest = ap.digest WHERE ap.target_digest = ? ORDER BY a.seq ASC",
            targetDigest,
          )
          .toArray()
          .map((r) => r.digest),
      getTicketLastDelta: (ticketId) => {
        const row = this.sql
          .exec<{ deltas_json: string }>(
            "SELECT deltas_json FROM tickets WHERE ticket_id = ? LIMIT 1",
            ticketId,
          )
          .toArray()[0];
        if (!row) return undefined;
        try {
          const deltas = JSON.parse(row.deltas_json) as string[];
          return deltas.length > 0 ? deltas[deltas.length - 1] : undefined;
        } catch {
          return undefined;
        }
      },
    };

    return ok(ctx);
  }

  /**
   * O(1) indexed alarm scheduling for the next stage expiry (parent-protected open stages excluded) or the next
   * unreferenced blob that GC may delete. `overdueDelayMs` is how soon to run again for stages already past expiry.
   */
  private async scheduleNextStageAlarm(
    nowMs?: number,
    overdueDelayMs = 1_000,
  ): Promise<number | null> {
    const nextExpiry =
      this.sql
        .exec<{ next_expiry: number | null }>(
          "SELECT MIN(expires_at) AS next_expiry FROM stages WHERE status = 'open' AND protected_count = 0 AND expires_at IS NOT NULL",
        )
        .toArray()[0]?.next_expiry ?? null;
    const orphans = this.sql
      .exec<{ reclaimable: number; oldest: number | null }>(
        "SELECT EXISTS(SELECT 1 FROM uploaded_blobs WHERE uploaded_at = 0) AS reclaimable, (SELECT MIN(uploaded_at) FROM uploaded_blobs WHERE uploaded_at > 0) AS oldest",
      )
      .toArray()[0];

    const effectiveNow = Math.max(
      nowMs ?? this.clockPort.now(),
      this.clockPort.now(),
    );
    let next = Infinity;
    let overdue = false;
    const consider = (dueAt: number, overdueDelay: number) => {
      const isOverdue = dueAt <= effectiveNow;
      const at = isOverdue ? effectiveNow + overdueDelay : dueAt;
      if (at < next) {
        next = at;
        overdue = isOverdue;
      }
    };
    if (nextExpiry !== null) consider(nextExpiry, overdueDelayMs);
    if (orphans?.reclaimable) consider(0, Math.max(overdueDelayMs, ORPHAN_RETRY_DELAY_MS));
    if (orphans !== undefined && orphans.oldest !== null) {
      consider(orphans.oldest + DEFAULT_ORPHAN_BLOB_GRACE_MS, overdueDelayMs);
    }

    if (next === Infinity) {
      await this.ctx.storage.deleteAlarm();
      return null;
    }
    const scheduledAt = Math.min(next, MAX_SAFE_ALARM_MS);
    const current = await this.ctx.storage.getAlarm();
    // Steady traffic must not keep pushing overdue work into the future.
    if (
      current !== null &&
      (current === scheduledAt ||
        (overdue && current > effectiveNow && current < scheduledAt))
    ) {
      return current;
    }
    await this.ctx.storage.setAlarm(scheduledAt);
    return scheduledAt;
  }

  /** Alarm trouble must never fail or undo the write that needed the alarm; the next write or GC arms it again. */
  private async scheduleNextAlarmBestEffort(
    nowMs?: number,
    overdueDelayMs?: number,
  ): Promise<number | null> {
    try {
      return await this.scheduleNextStageAlarm(nowMs, overdueDelayMs);
    } catch {
      return null;
    }
  }
  /** Initializes a repository with its root `inception` artifact. */
  async inception(
    req: InceptionRequest,
  ): Promise<Result<SubmitArtifactResponse, BedstoneHostError>> {
    return this.submitArtifactInternal(
      {
        artifact: req.artifact,
        rawJson: req.rawJson,
        blobs: req.blobs,
        token: req.token,
        nowMs: req.nowMs,
      },
      undefined,
    );
  }

  /**
   * Submits and verifies any of the 9 Bedstone artifact kinds.
   * Performs ALL async work (capability token verify, R2 spillover writes, SHA-256 checks,
   * and WebCrypto V0-V6 verification via @bedstone/core) BEFORE opening `ctx.storage.transactionSync`.
   */
  async submitArtifact(
    req: SubmitArtifactRequest,
  ): Promise<Result<SubmitArtifactResponse, BedstoneHostError>> {
    return this.submitArtifactInternal(req, undefined);
  }

  private async submitArtifactInternal(
    req: SubmitArtifactRequest,
    externalReservation: InFlightReservation | undefined,
  ): Promise<Result<SubmitArtifactResponse, BedstoneHostError>> {
    const trace: {
      authPassed: boolean;
      authFailedRecorded: boolean;
      callerCanRead: boolean;
      artifact?: SignedArtifact;
      artifactDigest?: string;
      canonicalJson?: string;
      ingressBytes: number;
      verifiedSigners?: readonly string[];
      issuerId?: string;
      policyDigest?: string;
      treeDigest?: string;
      nowMs: number;
    } = {
      authPassed: externalReservation !== undefined,
      authFailedRecorded: false,
      callerCanRead: true,
      ingressBytes: 0,
      nowMs: this.resolveNowMs(req.nowMs),
    };

    let result = await this.withTypedR2Errors(() =>
      this.executeSubmitArtifact(req, externalReservation, trace),
    );
    if (!result.ok && !trace.callerCanRead) result = err(withholdRoles(result.error));

    if (result.ok) {
      if (
        trace.artifact?.kind === "stage" &&
        trace.verifiedSigners !== undefined &&
        trace.policyDigest !== undefined
      ) {
        await this.recordTelemetryStageAndNotify({
          nowMs: trace.nowMs,
          verifiedSigners: trace.verifiedSigners,
          ...(trace.issuerId !== undefined ? { issuerId: trace.issuerId } : {}),
          bytesIngested: trace.ingressBytes,
          outcome: "admitted",
          group: {
            targetRef: trace.artifact.target_ref ?? null,
            baseCommit: trace.artifact.base_commit,
            policyDigest: trace.policyDigest,
            treeDigest: trace.treeDigest ?? trace.artifact.tree_digest,
          },
        });
      }
      return result;
    }

    if (trace.authFailedRecorded) {
      return result;
    }

    if (
      result.error.code === "BindingMismatch" &&
      result.error.field === "digest" &&
      trace.artifact !== undefined &&
      trace.artifactDigest !== undefined &&
      trace.canonicalJson !== undefined
    ) {
      const recordedRetry = await this.tryRecordExactRetryForDigest(
        trace.artifact,
        trace.artifactDigest,
        trace.canonicalJson,
        trace.ingressBytes,
        trace.nowMs,
      );
      if (recordedRetry) {
        return result;
      }
    }

    const category = classifyTelemetryRefusal(result.error);
    if (
      trace.artifact?.kind === "stage" &&
      trace.verifiedSigners !== undefined
    ) {
      await this.recordTelemetryStageAndNotify({
        nowMs: trace.nowMs,
        verifiedSigners: trace.verifiedSigners,
        ...(trace.issuerId !== undefined ? { issuerId: trace.issuerId } : {}),
        bytesIngested: 0,
        outcome: "refused",
        refusalCategory: category,
      });
    } else {
      const preAuth = !trace.authPassed && this.isTokenRequired();
      await this.recordTelemetryRefusalAndNotify(
        trace.nowMs,
        category,
        preAuth,
      );
    }

    return result;
  }

  private async executeSubmitArtifact(
    req: SubmitArtifactRequest,
    externalReservation: InFlightReservation | undefined,
    trace: {
      authPassed: boolean;
      authFailedRecorded: boolean;
      callerCanRead: boolean;
      artifact?: SignedArtifact;
      artifactDigest?: string;
      canonicalJson?: string;
      ingressBytes: number;
      verifiedSigners?: readonly string[];
      issuerId?: string;
      policyDigest?: string;
      treeDigest?: string;
      nowMs: number;
    },
  ): Promise<Result<SubmitArtifactResponse, BedstoneHostError>> {
    const limits = this.resolvedLimits;
    const preNowMs = trace.nowMs;
    const currentBandHint = this.readPersistedCapacityBandSync();

    // Early direct-RPC / raw payload byte & map count bounds before parsing/hashing
    let rawJsonBytes = 0;
    if (req.rawJson !== undefined) {
      rawJsonBytes = utf8ByteLength(req.rawJson);
      if (rawJsonBytes > limits.maxJsonRequestBytes) {
        return err(
          payloadTooLargeError({
            resource: "json_body",
            limitBytes: limits.maxJsonRequestBytes,
            actualBytes: rawJsonBytes,
            capacityBand: currentBandHint,
            message: `rawJson payload (${rawJsonBytes} bytes) exceeds maximum allowed size of ${limits.maxJsonRequestBytes} bytes`,
            nextAction:
              "Upload large blobs separately via PUT /blobs and submit a smaller manifest",
          }),
        );
      }
    }
    let reqBlobsTotalBytes = 0;
    if (req.blobs !== undefined) {
      const entries = Object.entries(req.blobs);
      if (entries.length > limits.maxBlobMapEntries) {
        return err(
          payloadTooLargeError({
            resource: "blob_map_entries",
            limitBytes: limits.maxJsonRequestBytes,
            limitCount: limits.maxBlobMapEntries,
            capacityBand: currentBandHint,
            message: `blobs map contains ${entries.length} entries, exceeding maximum of ${limits.maxBlobMapEntries} entries`,
            nextAction:
              "Upload blobs individually via PUT /blobs and submit a manifest-only artifact",
          }),
        );
      }
      for (const [, rawBytes] of entries) {
        const len =
          rawBytes instanceof Uint8Array
            ? rawBytes.byteLength
            : new Uint8Array(rawBytes).byteLength;
        if (len > limits.maxBlobRequestBytes) {
          return err(
            payloadTooLargeError({
              resource: "blob_body",
              limitBytes: limits.maxBlobRequestBytes,
              actualBytes: len,
              capacityBand: currentBandHint,
              message: `Blob (${len} bytes) exceeds maximum allowed blob size of ${limits.maxBlobRequestBytes} bytes`,
              nextAction:
                "Reduce blob size below limitBytes or split large content into smaller files",
            }),
          );
        }
        reqBlobsTotalBytes += len;
        if (rawJsonBytes + reqBlobsTotalBytes > limits.maxJsonRequestBytes) {
          return err(
            payloadTooLargeError({
              resource: "json_body",
              limitBytes: limits.maxJsonRequestBytes,
              actualBytes: rawJsonBytes + reqBlobsTotalBytes,
              capacityBand: currentBandHint,
              message: `Combined artifact submission payload (${rawJsonBytes + reqBlobsTotalBytes} bytes) exceeds maximum allowed size of ${limits.maxJsonRequestBytes} bytes`,
              nextAction:
                "Upload blobs individually via PUT /blobs and submit a manifest-only artifact",
            }),
          );
        }
      }
    }

    let candidate: unknown = req.artifact;
    if (req.rawJson !== undefined) {
      const parsedRes = parseStrictCanonicalJson(req.rawJson);
      if (!parsedRes.ok) return parsedRes;
      candidate = parsedRes.value;
    }
    const valRes = validateSignedArtifact(candidate);
    if (!valRes.ok) return valRes;
    const artifact = valRes.value;

    const canonicalRes = canonicalizeJcs(artifact);
    if (!canonicalRes.ok) return canonicalRes;
    const canonicalJson = canonicalRes.value;

    // Enforce SQLite row ceiling, manifest bytes, tree file count, and path metadata bounds early
    const boundsRes = checkArtifactPayloadBounds(
      artifact,
      canonicalJson,
      limits,
      currentBandHint,
    );
    if (!boundsRes.ok) return boundsRes;
    const { manifestBytes } = boundsRes.value;

    let releaseBlobPins: () => void = () => {};
    let ownedReservation: InFlightReservation | null = null;
    const pendingUploads = new Map<string, number>();
    let committed = false;
    const endAdmission = this.beginAdmission();

    try {
      const digestRes = await digestManifest(
        artifact as unknown as Record<string, unknown>,
        this.cryptoPort,
      );
      if (!digestRes.ok) return digestRes;
      const artifactDigest = digestRes.value;
      trace.artifact = artifact;
      trace.artifactDigest = artifactDigest;
      trace.canonicalJson = canonicalJson;
      trace.ingressBytes = manifestBytes + reqBlobsTotalBytes;

      const existingBedstoneId = this.getInitializedBedstoneIdSync();
      const targetBedstoneId =
        artifact.kind === "inception"
          ? formatBedstoneId(artifactDigest)
          : existingBedstoneId ?? artifact.bedstone_id;

      const authRes = await this.authorize({
        token: req.token,
        requiredScope: requiredScopeForArtifactKind(artifact.kind),
        meter: null,
        expectedBedstoneId: targetBedstoneId,
        telemetryNowMs: preNowMs,
      });
      if (!authRes.ok) {
        trace.authFailedRecorded = true;
        return authRes;
      }
      trace.authPassed = true;
      const callerCanRead = authRes.value === null || authRes.value.scopes.includes("read");
      trace.callerCanRead = callerCanRead;

      const bandState = this.refreshCapacityBandSync(preNowMs);
      const ingressBytes = manifestBytes + reqBlobsTotalBytes;
      const clock =
        req.nowMs !== undefined
          ? createFixedClock(req.nowMs)
          : this.clockPort;
      const liveClockEnabled = req.enforceClockWindow !== false;
      const requireActivePolicyHead = req.requireActivePolicyHead ?? true;

      const sqlCtxRes = this.createSqlVerificationContextSync();
      if (!sqlCtxRes.ok) return sqlCtxRes;
      const sqlCtx = sqlCtxRes.value;
      if (artifact.kind === "inception" && sqlCtx !== null) {
        return err({
          code: "BindingMismatch",
          message:
            "Cannot append an inception artifact to an already initialized repository",
          artifactDigest,
          field: "kind",
        });
      }

      // Until the signatures verify, a submission may only spend its own token's allowance: no pins, no R2, no
      // shared window, and no error that describes repository state to a token without read access.
      // The allowance is taken before the check and given back after it, so concurrent forgeries cannot all slip through.
      // Policies have their own, so forged artifacts of other kinds never stop a revocation sent with the same token.
      const tokenKey = await this.tokenKey(authRes.value === null ? undefined : req.token);
      const isPriorityWrite = artifact.kind === "policy";
      const unprovenKey = isPriorityWrite ? `policy:${tokenKey}` : tokenKey;
      const unprovenCheck = this.unprovenWriteWindow.reserve(
        unprovenKey,
        preNowMs,
        limits.rateWindowMs,
        1,
        limits.repoMaxWritesPerWindow,
      );
      if (!unprovenCheck.allowed) {
        return err(
          rateLimitedError({
            scope: "repository",
            retryAfterMs: unprovenCheck.retryAfterMs,
            capacityBand: bandState.band,
            limitCount: limits.repoMaxWritesPerWindow,
            message: `This token submitted too many artifacts with unverifiable signatures (${limits.repoMaxWritesPerWindow} per ${limits.rateWindowMs}ms)`,
            nextAction: "Sign artifacts with a key registered in the active policy",
          }),
        );
      }
      const admissionRes = await verifyArtifactAdmission({
        artifact,
        artifactDigest,
        context: sqlCtx,
        requireActivePolicyHead,
        clockNowMs: liveClockEnabled ? clock.now() : undefined,
        expectedOrigin: this.env.BEDSTONE_EXPECTED_ORIGIN,
        callerCanRead,
        crypto: this.cryptoPort,
      });
      if (!admissionRes.ok) return admissionRes;
      this.unprovenWriteWindow.refund(unprovenKey, 1);

      // Anyone who has seen an artifact can send it again, so a repeat must not spend what new writes share.
      const repeatRes = this.findRepeatedArtifactSync(artifactDigest);
      if (!repeatRes.ok) {
        const replayCheck = this.replayWindow.reserve(
          tokenKey,
          preNowMs,
          limits.rateWindowMs,
          1,
          limits.repoMaxWritesPerWindow,
        );
        if (replayCheck.allowed) return repeatRes;
        return err(
          rateLimitedError({
            scope: "repository",
            retryAfterMs: replayCheck.retryAfterMs,
            capacityBand: bandState.band,
            limitCount: limits.repoMaxWritesPerWindow,
            message: `This token repeated too many artifacts that were already submitted (${limits.repoMaxWritesPerWindow} per ${limits.rateWindowMs}ms)`,
            nextAction: "Stop resubmitting artifacts that the repository already has",
          }),
        );
      }

      const candidateReferencedBlobs = collectArtifactTreeBlobHashes(artifact);
      if (artifact.kind === "promote" && artifact.tree === undefined) {
        const stage = sqlCtx?.getStage(artifact.stage_digest);
        for (const fileEntry of Object.values(stage?.tree ?? {})) {
          candidateReferencedBlobs.add(fileEntry.sha256);
        }
      }
      releaseBlobPins = this.pinInFlightBlobs(candidateReferencedBlobs);
      endAdmission();

      if (externalReservation === undefined) {
        const resAcquire = this.reservations.acquire(
          ingressBytes,
          limits,
          bandState.band,
          isPriorityWrite,
        );
        if (!resAcquire.ok) return resAcquire;
        ownedReservation = resAcquire.value;
      } else {
        const operationRes = externalReservation.beginOperation(
          limits,
          bandState.band,
          isPriorityWrite,
        );
        if (!operationRes.ok) return operationRes;
      }

      // Key containment is never refused by windows that other writers can fill, and never waits for a rebuild.
      const isContainment = isContainmentPolicyChange(artifact, sqlCtx?.activePolicy);
      if (!isContainment) {
        const chargeRes = this.chargeRepoWriteSync(
          preNowMs,
          ingressBytes,
          bandState.band,
        );
        if (!chargeRes.ok) return chargeRes;
      }
      // Pre-crypto storage band & outbox backpressure admission checks
      const activePolicyForAdmission =
        artifact.kind === "policy"
          ? this.readActivePolicyQuickSync()
          : undefined;
      const isCriticalAdmission =
        artifact.kind === "inception" ||
        isCriticalWrite(artifact, activePolicyForAdmission);

      if (bandState.band === "constrained" && artifact.kind === "stage") {
        return err(
          capacityExceededError({
            resource: "storage",
            capacityBand: "constrained",
            retryable: true,
            retryAfterMs: 5_000,
            limitBytes: limits.operatingStorageBudgetBytes,
            message:
              "Repository storage utilization is constrained; speculative stage submissions are temporarily paused",
            nextAction:
              "Complete or clean up existing stages via POST /gc-stages and drain delivered outbox events, then retry",
          }),
        );
      }
      if (bandState.band === "critical" && !isCriticalAdmission) {
        return err(
          capacityExceededError({
            resource: "storage",
            capacityBand: "critical",
            retryable: false,
            limitBytes: limits.operatingStorageBudgetBytes,
            message:
              "Repository storage utilization is critical; discretionary writes are paused to preserve recovery reserve",
            nextAction:
              "Run POST /gc-stages and POST /drain-outbox, or contact an operator to increase operatingStorageBudgetBytes",
          }),
        );
      }
      if (artifact.kind !== "inception" && !isCriticalAdmission) {
        const pendingOutbox = this.getPendingOutboxCountSync();
        if (pendingOutbox >= limits.maxPendingOutboxEvents) {
          return err(
            capacityExceededError({
              resource: "outbox_pending",
              capacityBand: bandState.band,
              retryable: true,
              retryAfterMs: 5_000,
              limitCount: limits.maxPendingOutboxEvents,
              currentCount: pendingOutbox,
              message: `Pending outbox backlog (${pendingOutbox}) reached host limit of ${limits.maxPendingOutboxEvents} undelivered events`,
              nextAction:
                "Drain pending outbox events via POST /drain-outbox before submitting additional writes",
            }),
          );
        }
      }
      if (artifact.kind === "stage") {
        const openRepoStages = this.countOpenStagesRepoSync();
        if (openRepoStages >= limits.maxOpenStagesPerRepo) {
          return err(
            capacityExceededError({
              resource: "open_stages_repo",
              capacityBand: bandState.band,
              retryable: true,
              retryAfterMs: 5_000,
              limitCount: limits.maxOpenStagesPerRepo,
              currentCount: openRepoStages,
              message: `Repository has ${openRepoStages} open stages, reaching host limit of ${limits.maxOpenStagesPerRepo}`,
              nextAction:
                "Promote, reject, or garbage-collect open stages via POST /gc-stages before staging new proposals",
            }),
          );
        }
      }

      await this.awaitActiveR2Deletes(candidateReferencedBlobs);

      const overlayBlobs = new Map<string, Uint8Array>();
      const inlineBlobsToCommit = new Map<string, Uint8Array>();
      const r2BlobsToCommit = new Map<string, Uint8Array>();
      if (req.blobs) {
        for (const [claimedSha, rawBytes] of Object.entries(req.blobs)) {
          // M-5: Ignore unreferenced blobs — never persist blobs not referenced by the artifact's tree.
          if (!candidateReferencedBlobs.has(claimedSha)) {
            continue;
          }
          const bytes =
            rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
          const actualSha = await sha256Hex(bytes, this.cryptoPort);
          if (claimedSha !== actualSha) {
            return err({
              code: "DigestMismatch",
              message: "Blob SHA-256 does not match expected sha256",
              expected: claimedSha,
              actual: actualSha,
              target: `blob:${claimedSha}`,
            });
          }
          overlayBlobs.set(actualSha, bytes);
          if (this.storesBlobInR2Sync(actualSha, bytes.byteLength)) {
            r2BlobsToCommit.set(actualSha, bytes);
          } else {
            inlineBlobsToCommit.set(actualSha, bytes);
          }
        }
      }
      const isTreeBearing =
        artifact.kind === "inception" ||
        artifact.kind === "commit" ||
        artifact.kind === "stage" ||
        artifact.kind === "promote";
      const stepVerifiedBlobs = isTreeBearing
        ? new Map<string, number>()
        : undefined;
      const verifiedInR2 = new Set<string>();
      const knownMissingR2 = new Set<string>();
      const r2Versions = new Map<string, string>();

      // Inline blobs are checked synchronously by primary key, whatever inlineBlobMaxBytes is now. R2 blobs that were
      // already hashed need only an R2.head() while the object version is unchanged; all others are read and hashed.
      if (stepVerifiedBlobs) {
        const r2HeadChecks: Array<readonly [string, VerifiedBlob]> = [];
        const r2MissChecks: string[] = [];

        for (const sha of candidateReferencedBlobs) {
          if (overlayBlobs.has(sha)) continue;
          const cached = this.verifiedBlobSizes.get(sha);
          const inlineLen = readInlineBlobLengthSync(this.sql, sha);
          if (inlineLen !== null) {
            if (cached?.size === inlineLen) {
              stepVerifiedBlobs.set(sha, inlineLen);
            } else {
              this.verifiedBlobSizes.delete(sha);
            }
          } else if (cached?.r2Version !== undefined) {
            r2HeadChecks.push([sha, cached]);
          } else {
            r2MissChecks.push(sha);
          }
        }

        await mapWithConcurrency(
          r2HeadChecks,
          CF_MAX_OUTGOING_CONNECTIONS,
          async ([sha, cached]) => {
            const head = await callR2("head", () =>
              this.env.BEDSTONE_BLOBS.head(formatR2BlobKey(targetBedstoneId, sha)),
            );
            if (
              head !== null &&
              head.size === cached.size &&
              head.version === cached.r2Version
            ) {
              stepVerifiedBlobs.set(sha, cached.size);
              r2Versions.set(sha, head.version);
              verifiedInR2.add(sha);
              return;
            }
            this.verifiedBlobSizes.delete(sha);
            if (head === null) {
              knownMissingR2.add(sha);
            } else {
              r2MissChecks.push(sha);
            }
          },
        );

        await mapWithConcurrency(
          r2MissChecks,
          CF_MAX_OUTGOING_CONNECTIONS,
          async (sha) => {
            const object = await readR2Object(
              this.env.BEDSTONE_BLOBS,
              formatR2BlobKey(targetBedstoneId, sha),
            );
            if (object === null) {
              knownMissingR2.add(sha);
              return;
            }
            if ((await sha256Hex(object.bytes, this.cryptoPort)) === sha) {
              stepVerifiedBlobs.set(sha, object.bytes.byteLength);
              r2Versions.set(sha, object.version);
              verifiedInR2.add(sha);
            }
          },
        );
      }
      const blobPort = createDoBlobStorePort({
        sql: this.sql,
        bucket: this.env.BEDSTONE_BLOBS,
        bedstoneId: targetBedstoneId,
        overlay: overlayBlobs,
        inlineBlobMaxBytes: limits.inlineBlobMaxBytes,
        knownMissingR2,
      });

      const verifyAgainstLog = async () => {
        const ctxRes = this.createSqlVerificationContextSync();
        if (!ctxRes.ok) return ctxRes;
        const context = ctxRes.value;
        const logRevision = this.readLogRevisionSync();
        const res = await verifyArtifactIncremental(
          {
            rawJson: canonicalJson,
            expectedDigest: artifactDigest,
            context,
            expectedBedstoneId: existingBedstoneId ?? targetBedstoneId,
            expectedPolicyRef: req.expectedPolicyRef,
          },
          {
            ports: {
              blobs: blobPort,
              clock,
              crypto: this.cryptoPort,
            },
            mode: liveClockEnabled ? "live" : "offline",
            verifyBlobs: true,
            enforceClockWindow: liveClockEnabled,
            requireActivePolicyHead,
            expectedOrigin: this.env.BEDSTONE_EXPECTED_ORIGIN,
            verifiedBlobs: stepVerifiedBlobs,
          },
        );
        return res.ok
          ? ok({
              ...res.value,
              logRevision,
              verifiedPolicyDigest: context?.activePolicyDigest,
            })
          : res;
      };
      const verifyRes = await verifyAgainstLog();
      if (!verifyRes.ok) {
        if (verifyRes.error.code === "DigestMismatch") {
          for (const sha of candidateReferencedBlobs) {
            this.verifiedBlobSizes.delete(sha);
          }
        }
        return verifyRes;
      }

      let {
        entry,
        bedstoneId: verifiedBedstoneId,
        artifactPolicy,
        artifactPolicyDigest,
        resultingTree,
        resultingTreeDigest,
        logRevision: verifiedLogRevision,
        verifiedPolicyDigest,
      } = verifyRes.value;
      trace.verifiedSigners = entry.verifiedSigners;
      trace.issuerId = entry.delegation?.issuerId;
      trace.policyDigest = artifactPolicyDigest;
      trace.treeDigest = resultingTreeDigest;

      const verifiedReferencedBlobs = collectArtifactTreeBlobHashes(artifact);
      if (resultingTree !== undefined) {
        for (const fileEntry of Object.values(resultingTree)) {
          verifiedReferencedBlobs.add(fileEntry.sha256);
        }
      }

      // Charge & enforce per-verified-signer and per-verified-issuer budgets ONLY after cryptographic verification!
      const verifiedNowMs = clock.now();
      for (const signerId of entry.verifiedSigners) {
        const signerRate = this.signerWriteWindow.check(
          signerId,
          verifiedNowMs,
          limits.rateWindowMs,
          1,
          limits.signerMaxWritesPerWindow,
        );
        if (!signerRate.allowed) {
          return err(
            rateLimitedError({
              scope: "signer",
              retryAfterMs: signerRate.retryAfterMs,
              capacityBand: bandState.band,
              limitCount: limits.signerMaxWritesPerWindow,
              message: `Signer "${signerId}" exceeded write rate limit (${limits.signerMaxWritesPerWindow} per ${limits.rateWindowMs}ms)`,
              nextAction: "Wait for retryAfterMs and retry with backoff",
            }),
          );
        }
      }
      if (entry.delegation !== undefined) {
        const issuerRate = this.issuerWriteWindow.check(
          entry.delegation.issuerId,
          verifiedNowMs,
          limits.rateWindowMs,
          1,
          limits.issuerMaxWritesPerWindow,
        );
        if (!issuerRate.allowed) {
          return err(
            rateLimitedError({
              scope: "issuer",
              retryAfterMs: issuerRate.retryAfterMs,
              capacityBand: bandState.band,
              limitCount: limits.issuerMaxWritesPerWindow,
              message: `Delegating issuer "${entry.delegation.issuerId}" exceeded write rate limit (${limits.issuerMaxWritesPerWindow} per ${limits.rateWindowMs}ms)`,
              nextAction:
                "Reduce delegate burst rate under this issuer and retry after retryAfterMs",
            }),
          );
        }
      }

      if (artifact.kind === "stage") {
        for (const signerId of entry.verifiedSigners) {
          const signerOpen = this.countOpenStagesForSignerSync(signerId);
          if (signerOpen >= limits.maxOpenStagesPerSigner) {
            return err(
              capacityExceededError({
                resource: "open_stages_signer",
                capacityBand: bandState.band,
                retryable: true,
                retryAfterMs: 5_000,
                limitCount: limits.maxOpenStagesPerSigner,
                currentCount: signerOpen,
                message: `Signer "${signerId}" has ${signerOpen} open stages, reaching host limit of ${limits.maxOpenStagesPerSigner}`,
                nextAction:
                  "Wait for existing stages to expire, be promoted, or be collected via POST /gc-stages",
              }),
            );
          }
        }
        if (entry.delegation !== undefined) {
          const issuerOpen = this.countOpenStagesForIssuerSync(
            entry.delegation.issuerId,
          );
          if (issuerOpen >= limits.maxOpenStagesPerIssuer) {
            return err(
              capacityExceededError({
                resource: "open_stages_issuer",
                capacityBand: bandState.band,
                retryable: true,
                retryAfterMs: 5_000,
                limitCount: limits.maxOpenStagesPerIssuer,
                currentCount: issuerOpen,
                message: `Delegating issuer "${entry.delegation.issuerId}" has ${issuerOpen} open stages across delegates, reaching host limit of ${limits.maxOpenStagesPerIssuer}`,
                nextAction:
                  "Promote or clean up open delegated stages under this issuer before submitting more",
              }),
            );
          }
        }
      }

      // L-4 & M-5: Persist > inlineBlobMaxBytes R2 blobs only AFTER cryptographic verification and quota pre-checks succeed
      // and only when referenced by the verified artifact's tree.
      const r2ToUpload: Array<readonly [string, Uint8Array]> = [];
      let r2BatchBytes = 0;
      for (const [sha, bytes] of r2BlobsToCommit.entries()) {
        if (verifiedReferencedBlobs.has(sha)) {
          r2ToUpload.push([sha, bytes]);
          r2BatchBytes += bytes.byteLength;
        }
      }
      if (r2BatchBytes > 0) {
        const r2Check = this.r2UploadBytesWindow.check(
          verifiedNowMs,
          limits.rateWindowMs,
          r2BatchBytes,
          limits.maxR2UploadBytesPerWindow,
        );
        if (!r2Check.allowed) {
          return err(
            capacityExceededError({
              resource: "r2_uploads",
              capacityBand: bandState.band,
              retryable: true,
              retryAfterMs: r2Check.retryAfterMs,
              limitBytes: limits.maxR2UploadBytesPerWindow,
              message: `Repository R2 upload byte budget (${limits.maxR2UploadBytesPerWindow} bytes per ${limits.rateWindowMs}ms) exceeded`,
              nextAction:
                `Wait for retryAfterMs and upload only changed >${limits.inlineBlobMaxBytes} byte blobs`,
            }),
          );
        }
      }
      if (r2ToUpload.length > 0) {
        this.r2UploadBytesWindow.record(
          verifiedNowMs,
          limits.rateWindowMs,
          r2BatchBytes,
        );
        try {
          this.ctx.storage.transactionSync(() => {
            for (const [sha, bytes] of r2ToUpload) {
              const upload = this.trackUploadSync(
                sha,
                "r2",
                bytes.byteLength,
                preNowMs,
              );
              if (upload.isNew) pendingUploads.set(sha, upload.uploadedAt);
            }
          });
        } catch (trackErr) {
          pendingUploads.clear();
          if (!isSqliteFullError(trackErr)) throw trackErr;
          return this.refuseSqliteFull(
            preNowMs,
            "SQLite storage is full (SQLITE_FULL); artifact refused before any blob was uploaded",
          );
        }
        await this.scheduleNextAlarmBestEffort(preNowMs);
        await mapWithConcurrency(
          r2ToUpload,
          CF_MAX_OUTGOING_CONNECTIONS,
          async ([sha, bytes]) => {
            const { version } = await putR2Blob(
              this.env.BEDSTONE_BLOBS,
              verifiedBedstoneId,
              sha,
              bytes,
            );
            r2Versions.set(sha, version);
            verifiedInR2.add(sha);
          },
        );
      }
      const isPermanentWrite = artifact.kind !== "stage";
      const cpSignerConfig = isPermanentWrite
        ? this.getCheckpointSignerConfig()
        : null;
      let importedCpPrivateKey: CryptoKey | null = null;

      type PreparedCheckpointCommit = {
        readonly expectedPrevVersion: number;
        readonly expectedPrevDigest: string | null;
        readonly expectedPrevRefsJcs: string;
        readonly expectedPrevPermCount: number;
        readonly nextVersion: number;
        readonly nextDigest: string;
        readonly nextJson: string;
      };

      const readCurrentRefsMapSync = (): Record<string, string> => {
        const refs: Record<string, string> = {};
        for (const r of this.sql
          .exec<{ ref: string; head_digest: string }>(
            "SELECT ref, head_digest FROM refs",
          )
          .toArray()) {
          Object.defineProperty(refs, r.ref, {
            value: r.head_digest,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        }
        return refs;
      };

      let txResult: Result<SubmitArtifactResponse, BedstoneHostError> | null = null;
      let protectedStagesChanged = false;

      for (
        let cpAttempt = 0;
        cpAttempt < MAX_CHECKPOINT_TX_ATTEMPTS;
        cpAttempt++
      ) {
        if (!isContainment) await this.awaitCommitPauses();
        const ingestNowMs = clock.now();
        let preparedCheckpoint: PreparedCheckpointCommit | null = null;

        // An approval can be withdrawn, or a head or policy can move, while this request waits on R2. A verdict that
        // depends on the rest of the log is therefore only committed against the exact log it was reached on.
        if (
          LOG_DEPENDENT_KINDS.has(artifact.kind) &&
          verifiedLogRevision !== this.readLogRevisionSync()
        ) {
          const reverified = await verifyAgainstLog();
          if (!reverified.ok) return reverified;
          ({
            entry,
            bedstoneId: verifiedBedstoneId,
            artifactPolicy,
            artifactPolicyDigest,
            resultingTree,
            resultingTreeDigest,
            logRevision: verifiedLogRevision,
            verifiedPolicyDigest,
          } = reverified.value);
        }
        if (isPermanentWrite && cpSignerConfig !== null) {
          let nextActivePolicy: Policy | undefined;
          let nextActivePolicyDigest: string | undefined;

          if (artifact.kind === "inception") {
            nextActivePolicy = artifact.policy;
            nextActivePolicyDigest = artifactDigest;
          } else if (
            artifact.kind === "policy" &&
            (artifact.ref === "main" || artifact.ref === "policy")
          ) {
            nextActivePolicy = artifact.policy;
            nextActivePolicyDigest = artifactDigest;
          } else {
            const psRow = this.sql
              .exec<{ active_policy_json: string; active_policy_digest: string }>(
                "SELECT active_policy_json, active_policy_digest FROM policy_state WHERE id = 1",
              )
              .toArray()[0];
            if (psRow) {
              try {
                nextActivePolicy = JSON.parse(psRow.active_policy_json) as Policy;
                nextActivePolicyDigest = psRow.active_policy_digest;
              } catch {
                nextActivePolicy = undefined;
              }
            }
          }

          const cpPolicy = nextActivePolicy?.checkpointPolicy;
          const cpPolicyK = cpPolicy?.k ?? 1;
          const cpSignerEntry =
            cpPolicy !== undefined &&
            cpPolicyK === 1 &&
            cpPolicy.signerIds.includes(cpSignerConfig.signerId) &&
            nextActivePolicy !== undefined &&
            Object.hasOwn(nextActivePolicy.signers, cpSignerConfig.signerId)
              ? nextActivePolicy.signers[cpSignerConfig.signerId]
              : undefined;

          const cpSignerActive =
            cpSignerEntry !== undefined &&
            cpSignerEntry.algorithm === "ed25519" &&
            cpSignerEntry.revoked !== true &&
            (cpSignerEntry.revokedAt === undefined ||
              ingestNowMs < cpSignerEntry.revokedAt) &&
            (cpSignerEntry.notBefore === undefined ||
              ingestNowMs >= cpSignerEntry.notBefore) &&
            (cpSignerEntry.notAfter === undefined ||
              ingestNowMs <= cpSignerEntry.notAfter);

          const prevMeta =
            artifact.kind === "inception"
              ? {
                  checkpointVersion: 0,
                  latestCheckpointDigest: null,
                  latestCheckpointJson: null,
                }
              : this.readCheckpointMetaSync();
          const canChainCheckpoint =
            prevMeta.latestCheckpointDigest !== null ||
            prevMeta.checkpointVersion === 0;

          if (
            cpSignerActive &&
            canChainCheckpoint &&
            nextActivePolicyDigest !== undefined
          ) {
            if (importedCpPrivateKey === null) {
              const keyRes = await this.resolveCheckpointCryptoKey(
                cpSignerConfig.privateKey,
              );
              if (!keyRes.ok) return keyRes;
              importedCpPrivateKey = keyRes.value;
            }
            const prevRefs =
              artifact.kind === "inception" ? {} : readCurrentRefsMapSync();
            const prevRefsJcsRes = canonicalizeJcs(prevRefs);
            if (!prevRefsJcsRes.ok) return prevRefsJcsRes;

            const nextRefs: Record<string, string> = { ...prevRefs };
            if (artifact.kind === "inception") {
              Object.defineProperty(nextRefs, "main", {
                value: artifactDigest,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            } else if (
              artifact.kind === "policy" ||
              artifact.kind === "commit" ||
              artifact.kind === "promote"
            ) {
              Object.defineProperty(nextRefs, artifact.ref, {
                value: artifactDigest,
                writable: true,
                enumerable: true,
                configurable: true,
              });
            }

            const prevPermEntries =
              artifact.kind === "inception"
                ? []
                : this.getPermanentNonBranchEntriesSync().slice();
            const nextPermEntries = PERMANENT_NON_BRANCH_KIND_SET.has(
              artifact.kind,
            )
              ? [...prevPermEntries, { kind: artifact.kind, digest: artifactDigest }]
              : prevPermEntries;
            const permRes = await computePermanentNonBranchDigest(
              nextPermEntries,
              this.cryptoPort,
            );
            if (!permRes.ok) return permRes;

            const nextVersion =
              prevMeta.latestCheckpointDigest === null
                ? 1
                : prevMeta.checkpointVersion + 1;
            const unsignedCp: CheckpointUnsigned = {
              format: FORMAT_VERSION,
              type: "checkpoint",
              bedstone_id: verifiedBedstoneId,
              checkpoint_version: nextVersion,
              ...(prevMeta.latestCheckpointDigest !== null
                ? { prev_checkpoint_digest: prevMeta.latestCheckpointDigest }
                : {}),
              signed_at: ingestNowMs,
              policy_ref: nextActivePolicyDigest,
              active_policy_digest: nextActivePolicyDigest,
              refs: nextRefs,
              permanent_non_branch_digest: permRes.value.digest,
              permanent_non_branch_count: permRes.value.count,
            };
            const signedCpRes = await signCheckpoint(
              unsignedCp,
              cpSignerConfig.signerId,
              importedCpPrivateKey,
              this.cryptoPort,
            );
            if (!signedCpRes.ok) return signedCpRes;
            const cpDigestRes = await computeCheckpointDigest(
              signedCpRes.value,
              this.cryptoPort,
            );
            if (!cpDigestRes.ok) return cpDigestRes;
            const cpJsonRes = canonicalizeJcs(signedCpRes.value);
            if (!cpJsonRes.ok) return cpJsonRes;

            preparedCheckpoint = {
              expectedPrevVersion: prevMeta.checkpointVersion,
              expectedPrevDigest: prevMeta.latestCheckpointDigest,
              expectedPrevRefsJcs: prevRefsJcsRes.value,
              expectedPrevPermCount: prevPermEntries.length,
              nextVersion,
              nextDigest: cpDigestRes.value,
              nextJson: cpJsonRes.value,
            };
          }
        }

        let txOutcome:
          | Result<SubmitArtifactResponse, BedstoneHostError>
          | "retry_checkpoint";
        try {
          txOutcome = this.ctx.storage.transactionSync(
            ():
              | Result<SubmitArtifactResponse, BedstoneHostError>
              | "retry_checkpoint" => {
          if (artifact.kind === "inception") {
            const cnt =
              this.sql
                .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts")
                .toArray()[0]?.cnt ?? 0;
            if (cnt > 0) {
              return err({
                code: "BindingMismatch",
                message:
                  "Cannot append an inception artifact to an already initialized repository",
                artifactDigest,
                field: "kind",
              });
            }
          } else {
            const repeatRes = this.findRepeatedArtifactSync(artifactDigest);
            if (!repeatRes.ok) return repeatRes;

            for (const parentDigest of artifact.parents) {
              const pRow = this.sql
                .exec<{ found: number }>(
                  "SELECT 1 AS found FROM artifacts WHERE digest = ? LIMIT 1",
                  parentDigest,
                )
                .toArray()[0];
              if (!pRow) {
                return err({
                  code: "BindingMismatch",
                  message: `Parent artifact "${parentDigest}" does not exist in repository`,
                  artifactDigest,
                  field: "parents",
                  actual: parentDigest,
                });
              }
            }

            if (
              requireActivePolicyHead &&
              (artifact.kind === "stage" ||
                artifact.kind === "ticket_delta" ||
                artifact.kind === "note" ||
                artifact.kind === "alert" ||
                artifact.kind === "approval")
            ) {
              const activePolicyRow = this.sql
                .exec<{ active_policy_digest: string }>(
                  "SELECT active_policy_digest FROM policy_state WHERE id = 1",
                )
                .toArray()[0];
              if (
                activePolicyRow &&
                activePolicyRow.active_policy_digest !== artifact.policy_ref
              ) {
                return err({
                  code: "BindingMismatch",
                  message: `Active policy head moved concurrently to "${activePolicyRow.active_policy_digest}", artifact policy_ref is "${artifact.policy_ref}"`,
                  artifactDigest,
                  field: "policy_ref",
                  expected: activePolicyRow.active_policy_digest,
                  actual: artifact.policy_ref,
                });
              }
            }

            if (
              artifact.kind === "policy" ||
              artifact.kind === "commit" ||
              artifact.kind === "promote"
            ) {
              const firstParent = artifact.parents[0]!;
              const livePolicyRow = this.sql
                .exec<{
                  active_policy_digest: string;
                }>(
                  "SELECT active_policy_digest FROM policy_state WHERE id = 1",
                )
                .toArray()[0];
              if (livePolicyRow) {
                if (artifact.kind === "policy") {
                  const parentPolicyRow = this.sql
                    .exec<{ policy_digest: string }>(
                      "SELECT policy_digest FROM artifact_policies WHERE artifact_digest = ? LIMIT 1",
                      firstParent,
                    )
                    .toArray()[0];
                  if (
                    livePolicyRow.active_policy_digest !== verifiedPolicyDigest ||
                    parentPolicyRow?.policy_digest !==
                      livePolicyRow.active_policy_digest
                  ) {
                    return err({
                      code: "HeadMismatch",
                      message: `Active policy lineage moved concurrently to "${livePolicyRow.active_policy_digest}", cannot advance policy from "${firstParent}"`,
                      artifactDigest,
                      ref: artifact.ref,
                      expectedHead: livePolicyRow.active_policy_digest,
                      actualParent: firstParent,
                    });
                  }
                } else if (
                  livePolicyRow.active_policy_digest !== artifactPolicyDigest
                ) {
                  return err({
                    code: "BindingMismatch",
                    message: `Active policy moved concurrently to "${livePolicyRow.active_policy_digest}" while verifying committed ref "${artifact.ref}" artifact`,
                    artifactDigest,
                    field: "policy_ref",
                    expected: livePolicyRow.active_policy_digest,
                    actual: artifactPolicyDigest,
                  });
                }
              }

              const headRow = this.sql
                .exec<{ head_digest: string }>(
                  "SELECT head_digest FROM refs WHERE ref = ?",
                  artifact.ref,
                )
                .toArray()[0];
              if (headRow && headRow.head_digest !== firstParent) {
                return err({
                  code: "HeadMismatch",
                  message: `Ref "${artifact.ref}" head moved concurrently to "${headRow.head_digest}", cannot advance from "${firstParent}"`,
                  artifactDigest,
                  ref: artifact.ref,
                  expectedHead: headRow.head_digest,
                  actualParent: firstParent,
                });
              }

              if (artifact.kind === "promote") {
                const stageRow = this.sql
                  .exec<{ status: string; base_commit: string }>(
                    "SELECT status, base_commit FROM stages WHERE digest = ?",
                    artifact.stage_digest,
                  )
                  .toArray()[0];
                if (!stageRow) {
                  return err({
                    code: "BindingMismatch",
                    message: `Stage "${artifact.stage_digest}" no longer exists`,
                    artifactDigest,
                    field: "stage_digest",
                    actual: artifact.stage_digest,
                  });
                }
                if (
                  artifact.parents.length === 1 &&
                  headRow &&
                  stageRow.base_commit !== headRow.head_digest
                ) {
                  return err({
                    code: "HeadMismatch",
                    message: `Stage base_commit "${stageRow.base_commit}" does not match current head "${headRow.head_digest}"`,
                    artifactDigest,
                    ref: artifact.ref,
                    expectedHead: headRow.head_digest,
                    actualParent: stageRow.base_commit,
                  });
                }
                if (
                  artifact.parents.length > 1 &&
                  !artifact.parents.includes(stageRow.base_commit)
                ) {
                  return err({
                    code: "HeadMismatch",
                    message: `Stage base_commit "${stageRow.base_commit}" does not match any merge promote parent`,
                    artifactDigest,
                    ref: artifact.ref,
                    expectedHead: headRow?.head_digest ?? firstParent,
                    actualParent: stageRow.base_commit,
                  });
                }
              }
            }
          }

          if (
            liveClockEnabled &&
            artifact.kind === "ticket_delta" &&
            artifact.prev_ticket_delta !== undefined
          ) {
            const ticketRow = this.sql
              .exec<{ deltas_json: string }>(
                "SELECT deltas_json FROM tickets WHERE ticket_id = ? LIMIT 1",
                artifact.ticket_id,
              )
              .toArray()[0];
            if (ticketRow) {
              try {
                const deltas = JSON.parse(ticketRow.deltas_json) as string[];
                const currentHead =
                  deltas.length > 0 ? deltas[deltas.length - 1] : undefined;
                if (
                  currentHead !== undefined &&
                  currentHead !== artifact.prev_ticket_delta
                ) {
                  return err({
                    code: "HeadMismatch",
                    message: `Ticket "${artifact.ticket_id}" head moved concurrently to "${currentHead}", cannot chain from "${artifact.prev_ticket_delta}"`,
                    artifactDigest,
                    expectedHead: currentHead,
                    actualParent: artifact.prev_ticket_delta,
                  });
                }
              } catch {
                // fall through
              }
            }
          }

          if (
            LOG_DEPENDENT_KINDS.has(artifact.kind) &&
            verifiedLogRevision !== this.readLogRevisionSync()
          ) {
            return "retry_checkpoint";
          }

          if (preparedCheckpoint !== null && artifact.kind !== "inception") {
            const liveMeta = this.readCheckpointMetaSync();
            const liveRefsJcs = canonicalizeJcs(readCurrentRefsMapSync());
            const livePermCount = this.getPermanentNonBranchEntriesSync().length;
            if (
              liveMeta.checkpointVersion !== preparedCheckpoint.expectedPrevVersion ||
              liveMeta.latestCheckpointDigest !== preparedCheckpoint.expectedPrevDigest ||
              !liveRefsJcs.ok ||
              liveRefsJcs.value !== preparedCheckpoint.expectedPrevRefsJcs ||
              livePermCount !== preparedCheckpoint.expectedPrevPermCount
            ) {
              return "retry_checkpoint";
            }
          }

          // M-5: Re-verify every referenced inline blob is present inside commit transaction
          // (tier-agnostic across inlineBlobMaxBytes changes: any blob not confirmed in R2 and not newly written inline must exist in inline_blobs).
          if (resultingTree !== undefined) {
            for (const [path, fileEntry] of Object.entries(resultingTree)) {
              if (
                !verifiedInR2.has(fileEntry.sha256) &&
                !inlineBlobsToCommit.has(fileEntry.sha256) &&
                !hasInlineBlobSync(this.sql, fileEntry.sha256)
              ) {
                return err({
                  code: "DigestMismatch",
                  message: `Missing inline blob for path "${path}" (expected sha256 ${fileEntry.sha256}) at commit time`,
                  expected: fileEntry.sha256,
                  target: `blob:${path}`,
                });
              }
            }
          }


          // Atomic budget recheck inside transactionSync so concurrent submissions can NEVER overspend quota
          const newInlineBlobBytes: number[] = [];
          for (const [sha, bytes] of inlineBlobsToCommit.entries()) {
            if (
              verifiedReferencedBlobs.has(sha) &&
              !hasInlineBlobSync(this.sql, sha)
            ) {
              newInlineBlobBytes.push(bytes.byteLength);
            }
          }
          const projectedSqliteDelta = projectArtifactGrowthBytes(
            manifestBytes,
            newInlineBlobBytes,
            artifact.kind === "stage" ? 0 : FTS_MAX_BODY_CHARS,
          );
          const liveDbSize = this.getDatabaseSizeBytesSync();
          const liveBandEval = computeCapacityBand(
            this.readPersistedCapacityBandSync(),
            liveDbSize,
            limits,
          );
          const liveActivePolicy =
            artifact.kind === "policy"
              ? this.readActivePolicyQuickSync()
              : undefined;
          const isLiveCritical =
            artifact.kind === "inception" ||
            isCriticalWrite(artifact, liveActivePolicy);

          if (liveBandEval.band === "constrained" && artifact.kind === "stage") {
            return err(
              capacityExceededError({
                resource: "storage",
                capacityBand: "constrained",
                retryable: true,
                retryAfterMs: 5_000,
                limitBytes: limits.operatingStorageBudgetBytes,
                message:
                  "Repository storage utilization is constrained; speculative stage submissions are temporarily paused",
                nextAction:
                  "Run POST /gc-stages and drain delivered outbox events, then retry",
              }),
            );
          }
          if (liveBandEval.band === "critical" && !isLiveCritical) {
            return err(
              capacityExceededError({
                resource: "storage",
                capacityBand: "critical",
                retryable: false,
                limitBytes: limits.operatingStorageBudgetBytes,
                message:
                  "Repository storage utilization is critical; discretionary writes are paused to preserve recovery reserve",
                nextAction:
                  "Run POST /gc-stages and POST /drain-outbox, or contact an operator to increase operatingStorageBudgetBytes",
              }),
            );
          }
          const allowedStorageCeiling = storageCeilingBytes(
            artifact,
            liveActivePolicy,
            limits,
          );
          if (
            artifact.kind !== "inception" &&
            liveDbSize + projectedSqliteDelta > allowedStorageCeiling
          ) {
            return err(
              capacityExceededError({
                resource: "storage",
                capacityBand: isLiveCritical ? "critical" : liveBandEval.band,
                retryable: !isLiveCritical,
                ...(!isLiveCritical ? { retryAfterMs: 5_000 } : {}),
                limitBytes: limits.operatingStorageBudgetBytes,
                message: isLiveCritical
                  ? `Critical write (${projectedSqliteDelta} projected bytes) exceeds remaining recovery reserve below operating budget (${limits.operatingStorageBudgetBytes} bytes)`
                  : `Projected write (${projectedSqliteDelta} bytes) would exhaust operating storage headroom before recovery reserve (${limits.operatingStorageBudgetBytes} bytes budget)`,
                nextAction:
                  "Run POST /gc-stages and POST /drain-outbox, or ask an operator to raise operatingStorageBudgetBytes",
              }),
            );
          }

          if (artifact.kind !== "inception" && !isLiveCritical) {
            const livePendingOutbox = this.getPendingOutboxCountSync();
            if (livePendingOutbox >= limits.maxPendingOutboxEvents) {
              return err(
                capacityExceededError({
                  resource: "outbox_pending",
                  capacityBand: liveBandEval.band,
                  retryable: true,
                  retryAfterMs: 5_000,
                  limitCount: limits.maxPendingOutboxEvents,
                  currentCount: livePendingOutbox,
                  message: `Pending outbox backlog (${livePendingOutbox}) reached host limit of ${limits.maxPendingOutboxEvents} undelivered events`,
                  nextAction:
                    "Drain pending outbox events via POST /drain-outbox before submitting additional writes",
                }),
              );
            }
          }

          for (const signerId of entry.verifiedSigners) {
            const txSignerRate = this.signerWriteWindow.check(
              signerId,
              ingestNowMs,
              limits.rateWindowMs,
              1,
              limits.signerMaxWritesPerWindow,
            );
            if (!txSignerRate.allowed) {
              return err(
                rateLimitedError({
                  scope: "signer",
                  retryAfterMs: txSignerRate.retryAfterMs,
                  capacityBand: liveBandEval.band,
                  limitCount: limits.signerMaxWritesPerWindow,
                  message: `Signer "${signerId}" exceeded write rate limit (${limits.signerMaxWritesPerWindow} per ${limits.rateWindowMs}ms)`,
                  nextAction: "Wait for retryAfterMs and retry with backoff",
                }),
              );
            }
          }
          if (entry.delegation !== undefined) {
            const txIssuerRate = this.issuerWriteWindow.check(
              entry.delegation.issuerId,
              ingestNowMs,
              limits.rateWindowMs,
              1,
              limits.issuerMaxWritesPerWindow,
            );
            if (!txIssuerRate.allowed) {
              return err(
                rateLimitedError({
                  scope: "issuer",
                  retryAfterMs: txIssuerRate.retryAfterMs,
                  capacityBand: liveBandEval.band,
                  limitCount: limits.issuerMaxWritesPerWindow,
                  message: `Delegating issuer "${entry.delegation.issuerId}" exceeded write rate limit (${limits.issuerMaxWritesPerWindow} per ${limits.rateWindowMs}ms)`,
                  nextAction:
                    "Reduce delegate burst rate under this issuer and retry after retryAfterMs",
                }),
              );
            }
          }

          if (artifact.kind === "stage") {
            const txOpenRepo = this.countOpenStagesRepoSync();
            if (txOpenRepo >= limits.maxOpenStagesPerRepo) {
              return err(
                capacityExceededError({
                  resource: "open_stages_repo",
                  capacityBand: liveBandEval.band,
                  retryable: true,
                  retryAfterMs: 5_000,
                  limitCount: limits.maxOpenStagesPerRepo,
                  currentCount: txOpenRepo,
                  message: `Repository has ${txOpenRepo} open stages, reaching host limit of ${limits.maxOpenStagesPerRepo}`,
                  nextAction:
                    "Promote, reject, or garbage-collect open stages via POST /gc-stages before staging new proposals",
                }),
              );
            }
            for (const signerId of entry.verifiedSigners) {
              const txSignerOpen = this.countOpenStagesForSignerSync(signerId);
              if (txSignerOpen >= limits.maxOpenStagesPerSigner) {
                return err(
                  capacityExceededError({
                    resource: "open_stages_signer",
                    capacityBand: liveBandEval.band,
                    retryable: true,
                    retryAfterMs: 5_000,
                    limitCount: limits.maxOpenStagesPerSigner,
                    currentCount: txSignerOpen,
                    message: `Signer "${signerId}" has ${txSignerOpen} open stages, reaching host limit of ${limits.maxOpenStagesPerSigner}`,
                    nextAction:
                      "Wait for existing stages to expire, be promoted, or be collected via POST /gc-stages",
                  }),
                );
              }
            }
            if (entry.delegation !== undefined) {
              const txIssuerOpen = this.countOpenStagesForIssuerSync(
                entry.delegation.issuerId,
              );
              if (txIssuerOpen >= limits.maxOpenStagesPerIssuer) {
                return err(
                  capacityExceededError({
                    resource: "open_stages_issuer",
                    capacityBand: liveBandEval.band,
                    retryable: true,
                    retryAfterMs: 5_000,
                    limitCount: limits.maxOpenStagesPerIssuer,
                    currentCount: txIssuerOpen,
                    message: `Delegating issuer "${entry.delegation.issuerId}" has ${txIssuerOpen} open stages across delegates, reaching host limit of ${limits.maxOpenStagesPerIssuer}`,
                    nextAction:
                      "Promote or clean up open delegated stages under this issuer before submitting more",
                  }),
                );
              }
            }
          }

          for (const [sha, bytes] of inlineBlobsToCommit.entries()) {
            if (!verifiedReferencedBlobs.has(sha)) continue;
            writeInlineBlobSync(this.sql, sha, bytes);
          }
          for (const sha of verifiedReferencedBlobs) {
            this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
          }

          this.sql.exec(
            "INSERT INTO artifacts (digest, kind, parent_digests, raw_json, created_at) VALUES (?, ?, ?, ?, ?)",
            artifactDigest,
            artifact.kind,
            JSON.stringify(artifact.kind === "inception" ? [] : artifact.parents),
            canonicalJson,
            ingestNowMs,
          );
          const seq =
            this.sql
              .exec<{ seq: number }>("SELECT last_insert_rowid() AS seq")
              .toArray()[0]?.seq ?? entry.seq;

          const committedEntry: VerifiedArtifactEntry = {
            ...entry,
            seq,
          };

          let treeUpdate:
            | {
                readonly prevTree: FileTree;
                readonly nextTree: FileTree;
                readonly treeDigest: string;
              }
            | undefined;
          let inceptionState: VerifiedRepoState | undefined;

          if (artifact.kind === "inception") {
            const initialTree = artifact.initial_tree ?? {};
            inceptionState = {
              bedstoneId: verifiedBedstoneId,
              rpId: artifact.rp_id,
              allowedOrigins: [...artifact.allowed_origins],
              inceptionDigest: artifactDigest,
              refs: { main: artifactDigest },
              trees: { main: initialTree },
              activePolicy: artifact.policy,
              activePolicyDigest: artifactDigest,
              policyByRef: { main: artifact.policy },
              policyDigestByRef: { main: artifactDigest },
              policyAtArtifact: { [artifactDigest]: artifact.policy },
              policyDigestAtArtifact: { [artifactDigest]: artifactDigest },
              stages: {},
              tickets: {},
              notes: [],
              alerts: {},
              approvals: [],
              artifacts: [committedEntry],
              artifactByDigest: { [artifactDigest]: committedEntry },
            };
          } else if (artifact.kind === "commit" || artifact.kind === "promote") {
            const prevTree = this.loadRefTreeSync(artifact.ref) ?? {};
            treeUpdate = {
              prevTree,
              nextTree: resultingTree ?? {},
              treeDigest: resultingTreeDigest ?? artifact.tree_digest,
            };
          } else if (artifact.kind === "policy") {
            const existingRef = this.sql
              .exec<{ ref: string }>(
                "SELECT ref FROM refs WHERE ref = ? LIMIT 1",
                artifact.ref,
              )
              .toArray()[0];
            if (!existingRef) {
              const ancestor = this.resolveAncestorTreeSync(artifact.parents[0]!);
              treeUpdate = {
                prevTree: {},
                nextTree: ancestor.tree,
                treeDigest: ancestor.treeDigest,
              };
            }
          }

          protectedStagesChanged = applyVerifiedArtifactSync(
            this.sql,
            {
              entry: committedEntry,
              bedstoneId: verifiedBedstoneId,
              artifactPolicy,
              artifactPolicyDigest,
              ingestedAt: ingestNowMs,
              ...(treeUpdate ? { treeUpdate } : {}),
              ...(inceptionState ? { inceptionState } : {}),
            },
            inlineBlobsToCommit,
          );

          if (artifact.kind !== "inception") {
            this.sql.exec(
              "UPDATE policy_state SET expected_artifact_count = expected_artifact_count + 1 WHERE id = 1",
            );
          }

          if (preparedCheckpoint !== null) {
            this.sql.exec(
              "UPDATE policy_state SET checkpoint_version = ?, latest_checkpoint_digest = ?, latest_checkpoint_json = ? WHERE id = 1",
              preparedCheckpoint.nextVersion,
              preparedCheckpoint.nextDigest,
              preparedCheckpoint.nextJson,
            );
          } else if (isPermanentWrite) {
            if (artifact.kind === "inception") {
              if (artifact.policy.checkpointPolicy !== undefined) {
                this.sql.exec(
                  "UPDATE policy_state SET checkpoint_version = 1, latest_checkpoint_json = NULL WHERE id = 1",
                );
              }
            } else {
              const liveMeta = this.readCheckpointMetaSync();
              let activeHasCheckpointPolicy = false;
              const psCpRow = this.sql
                .exec<{ active_policy_json: string }>(
                  "SELECT active_policy_json FROM policy_state WHERE id = 1",
                )
                .toArray()[0];
              if (psCpRow) {
                try {
                  const parsedActive = JSON.parse(psCpRow.active_policy_json) as Policy;
                  activeHasCheckpointPolicy = parsedActive.checkpointPolicy !== undefined;
                } catch {
                  // ignore
                }
              }
              if (
                liveMeta.latestCheckpointDigest !== null ||
                liveMeta.checkpointVersion > 0 ||
                activeHasCheckpointPolicy
              ) {
                this.sql.exec(
                  "UPDATE policy_state SET checkpoint_version = checkpoint_version + 1, latest_checkpoint_json = NULL WHERE id = 1",
                );
              }
            }
          }

          const eventDelegation =
            entry.delegation !== undefined
              ? {
                  issuerId: entry.delegation.issuerId,
                  delegateId: entry.delegation.delegateId,
                  certDigest: entry.delegation.certDigest,
                }
              : undefined;
          const event = buildClaimCheckEvent({
            bedstoneId: verifiedBedstoneId,
            seq,
            digest: artifactDigest,
            artifact,
            actorKeyId: entry.verifiedSigners[0]!,
            ...(eventDelegation !== undefined ? { delegation: eventDelegation } : {}),
          });
          this.sql.exec(
            "INSERT INTO event_outbox (bedstone_id, seq, digest, kind, ref, actor_key_id, delegation_json, summary, occurred_at, delivered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)",
            event.bedstoneId,
            event.seq,
            event.digest,
            event.kind,
            event.ref ?? null,
            event.actorKeyId,
            eventDelegation !== undefined ? JSON.stringify(eventDelegation) : null,
            event.summary,
            event.occurredAt,
          );

          return ok({
            seq,
            digest: artifactDigest,
            bedstoneId: verifiedBedstoneId,
            kind: artifact.kind,
            ...(event.ref !== undefined ? { ref: event.ref } : {}),
            verifiedSigners: entry.verifiedSigners,
            ...(entry.delegation !== undefined
              ? { delegation: entry.delegation }
              : {}),
            event,
          });
        });
        } catch (txErr) {
          this.permanentNonBranchCache = null;
          if (isSqliteFullError(txErr)) {
            return this.refuseSqliteFull(
              ingestNowMs,
              "SQLite storage is full (SQLITE_FULL); artifact write rolled back without advancing state or outbox",
            );
          }
          throw txErr;
        }

        if (txOutcome === "retry_checkpoint") {
          continue;
        }
        if (txOutcome.ok && PERMANENT_NON_BRANCH_KIND_SET.has(artifact.kind)) {
          this.rememberCommittedPermanentNonBranch({
            kind: artifact.kind,
            digest: artifactDigest,
          });
        }
        txResult = txOutcome;
        break;
      }

      if (txResult === null) {
        return err({
          code: "HeadMismatch",
          message: `Concurrent writes kept changing the log this artifact was verified against (${MAX_CHECKPOINT_TX_ATTEMPTS} attempts)`,
          artifactDigest,
        });
      }

      if (!txResult.ok) {
        return txResult;
      }

      // Atomically committed: record verified signer/issuer rate usage and update pending outbox count cache
      committed = true;
      const commitNowMs = clock.now();
      trace.nowMs = commitNowMs;
      if (this.pendingOutboxCountCache !== null) {
        this.pendingOutboxCountCache += 1;
      }
      for (const signerId of entry.verifiedSigners) {
        this.signerWriteWindow.record(
          signerId,
          commitNowMs,
          limits.rateWindowMs,
          1,
        );
      }
      if (entry.delegation !== undefined) {
        this.issuerWriteWindow.record(
          entry.delegation.issuerId,
          commitNowMs,
          limits.rateWindowMs,
          1,
        );
      }

      if (stepVerifiedBlobs && stepVerifiedBlobs.size > 0) {
        for (const [sha, size] of stepVerifiedBlobs) {
          this.rememberVerifiedBlobSize(sha, size, r2Versions.get(sha));
        }
      }

      let postBand = this.refreshCapacityBandSync(commitNowMs);
      if (postBand.band === "elevated") {
        await this.maybeRunElevatedBoundedCleanup(commitNowMs);
        postBand = this.refreshCapacityBandSync(commitNowMs);
      }

      if (
        artifact.kind === "stage" ||
        artifact.kind === "promote" ||
        protectedStagesChanged
      ) {
        await this.scheduleNextAlarmBestEffort(commitNowMs);
      }

      const capacityWarning = buildCapacityWarning(
        postBand.band,
        postBand.utilizationRatio,
        postBand.databaseSizeBytes,
        limits.operatingStorageBudgetBytes,
      );
      if (capacityWarning !== undefined) {
        return ok({
          ...txResult.value,
          capacityWarning,
        });
      }

      return txResult;
    } finally {
      endAdmission();
      ownedReservation?.release();
      releaseBlobPins();
      if (!committed && pendingUploads.size > 0) {
        await this.abandonPendingUploads(pendingUploads);
      }
    }
  }

  /** Stores a content-addressed blob: <= inlineBlobMaxBytes (default 256 KiB) inline in SQLite, larger in R2. */
  async putBlob(
    req: PutBlobRequest,
  ): Promise<Result<PutBlobResponse, BedstoneHostError>> {
    return this.putBlobInternal(req, undefined);
  }

  private async putBlobInternal(
    req: PutBlobRequest,
    externalReservation: InFlightReservation | undefined,
  ): Promise<Result<PutBlobResponse, BedstoneHostError>> {
    const nowMs = this.resolveNowMs(req.nowMs);
    const trace = {
      authPassed: externalReservation !== undefined,
      authFailedRecorded: false,
    };
    const result = await this.withTypedR2Errors(() =>
      this.executePutBlob(req, externalReservation, nowMs, trace),
    );
    if (result.ok) {
      await this.recordTelemetryBlobBytesAndNotify(nowMs, result.value.size);
      return result;
    }
    if (!trace.authFailedRecorded) {
      await this.recordTelemetryRefusalAndNotify(
        nowMs,
        classifyTelemetryRefusal(result.error),
        !trace.authPassed && this.isTokenRequired(),
      );
    }
    return result;
  }

  private async executePutBlob(
    req: PutBlobRequest,
    externalReservation: InFlightReservation | undefined,
    nowMs: number,
    trace: { authPassed: boolean; authFailedRecorded: boolean },
  ): Promise<Result<PutBlobResponse, BedstoneHostError>> {
    const limits = this.resolvedLimits;
    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    if (existingBedstoneId === null) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }
    const targetBedstoneId = existingBedstoneId;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: ["stage", "append", "promote"],
      meter: null,
      expectedBedstoneId: targetBedstoneId,
      telemetryNowMs: nowMs,
    });
    if (!authRes.ok) {
      trace.authFailedRecorded = true;
      return authRes;
    }
    trace.authPassed = true;

    const bytes =
      req.bytes instanceof Uint8Array ? req.bytes : new Uint8Array(req.bytes);
    const bandState = this.refreshCapacityBandSync(nowMs);

    if (bytes.byteLength > limits.maxBlobRequestBytes) {
      return err(
        payloadTooLargeError({
          resource: "blob_body",
          limitBytes: limits.maxBlobRequestBytes,
          actualBytes: bytes.byteLength,
          capacityBand: bandState.band,
          message: `Blob (${bytes.byteLength} bytes) exceeds maximum allowed size of ${limits.maxBlobRequestBytes} bytes`,
          nextAction:
            "Reduce blob size below limitBytes or split large content into smaller files",
        }),
      );
    }

    let ownedReservation: InFlightReservation | null = null;
    if (externalReservation === undefined) {
      const resAcquire = this.reservations.acquire(
        bytes.byteLength,
        limits,
        bandState.band,
      );
      if (!resAcquire.ok) return resAcquire;
      ownedReservation = resAcquire.value;
    } else {
      const operationRes = externalReservation.beginOperation(
        limits,
        bandState.band,
        false,
      );
      if (!operationRes.ok) return operationRes;
    }

    try {
      const chargeRes = this.chargeRepoWriteSync(
        nowMs,
        bytes.byteLength,
        bandState.band,
      );
      if (!chargeRes.ok) return chargeRes;
      // Constrained & critical bands refuse new standalone blob uploads
      if (bandState.band === "constrained" || bandState.band === "critical") {
        return err(
          capacityExceededError({
            resource: "storage",
            capacityBand: bandState.band,
            retryable: bandState.band === "constrained",
            ...(bandState.band === "constrained"
              ? { retryAfterMs: 5_000 }
              : {}),
            limitBytes: limits.operatingStorageBudgetBytes,
            message: `Repository storage utilization is ${bandState.band}; standalone blob uploads are paused`,
            nextAction:
              "Run POST /gc-stages and POST /drain-outbox to reclaim space before uploading new blobs",
          }),
        );
      }

      const actualSha = await sha256Hex(bytes, this.cryptoPort);
      if (
        req.expectedSha256 !== undefined &&
        req.expectedSha256 !== actualSha
      ) {
        return err({
          code: "DigestMismatch",
          message: "Blob SHA-256 does not match expected sha256",
          expected: req.expectedSha256,
          actual: actualSha,
          target: `blob:${req.expectedSha256}`,
        });
      }

      const releasePin = this.pinInFlightBlobs([actualSha]);
      const pendingUploads = new Map<string, number>();
      try {
        await this.awaitActiveR2Deletes([actualSha]);
        const storage = this.storesBlobInR2Sync(actualSha, bytes.byteLength)
          ? "r2"
          : "inline";

        // Budgets are checked and the upload recorded in one transaction, before any R2 write, so concurrent uploads
        // cannot overshoot a budget and a failed upload is still known to GC.
        let trackedRes: Result<void, BedstoneHostError>;
        try {
          trackedRes = this.ctx.storage.transactionSync(() => {
            const refusal = this.checkBlobUploadBudgetsSync(
              actualSha,
              storage,
              bytes.byteLength,
              nowMs,
            );
            if (!refusal.ok) return refusal;
            if (storage === "inline") {
              writeInlineBlobSync(this.sql, actualSha, bytes);
            }
            const upload = this.trackUploadSync(
              actualSha,
              storage,
              bytes.byteLength,
              nowMs,
            );
            if (storage === "r2" && upload.isNew) {
              pendingUploads.set(actualSha, upload.uploadedAt);
            }
            return ok(undefined);
          });
          if (trackedRes.ok && storage === "r2") {
            this.r2UploadBytesWindow.record(
              nowMs,
              limits.rateWindowMs,
              bytes.byteLength,
            );
          }
        } catch (txErr) {
          pendingUploads.clear();
          if (!isSqliteFullError(txErr)) throw txErr;
          return this.refuseSqliteFull(
            nowMs,
            "SQLite storage is full (SQLITE_FULL); blob upload rolled back cleanly",
          );
        }
        if (!trackedRes.ok) return trackedRes;
        await this.scheduleNextAlarmBestEffort(nowMs);

        let r2Object: { readonly r2Key: string; readonly version: string } | undefined;
        if (storage === "r2") {
          r2Object = await putR2Blob(
            this.env.BEDSTONE_BLOBS,
            targetBedstoneId,
            actualSha,
            bytes,
          );
          pendingUploads.clear();
        }
        this.rememberVerifiedBlobSize(
          actualSha,
          bytes.byteLength,
          r2Object?.version,
        );

        let postBand = this.refreshCapacityBandSync(nowMs);
        if (postBand.band === "elevated") {
          await this.maybeRunElevatedBoundedCleanup(nowMs);
          postBand = this.refreshCapacityBandSync(nowMs);
        }
        const capacityWarning = buildCapacityWarning(
          postBand.band,
          postBand.utilizationRatio,
          postBand.databaseSizeBytes,
          limits.operatingStorageBudgetBytes,
        );
        return ok({
          sha256: actualSha,
          size: bytes.byteLength,
          storage,
          ...(r2Object !== undefined ? { r2Key: r2Object.r2Key } : {}),
          ...(capacityWarning !== undefined ? { capacityWarning } : {}),
        });
      } finally {
        releasePin();
        if (pendingUploads.size > 0) {
          await this.abandonPendingUploads(pendingUploads);
        }
      }
    } finally {
      ownedReservation?.release();
    }
  }

  private checkBlobUploadBudgetsSync(
    sha256: string,
    storage: "inline" | "r2",
    size: number,
    nowMs: number,
  ): Result<void, BedstoneHostError> {
    const limits = this.resolvedLimits;
    const databaseSize = this.getDatabaseSizeBytesSync();
    const { band } = computeCapacityBand(
      this.readPersistedCapacityBandSync(),
      databaseSize,
      limits,
    );

    if (storage === "inline" && !hasInlineBlobSync(this.sql, sha256)) {
      const ceiling = Math.max(
        0,
        limits.operatingStorageBudgetBytes - limits.recoveryReserveBytes,
      );
      if (databaseSize + size + 256 > ceiling) {
        return err(
          capacityExceededError({
            resource: "storage",
            capacityBand: band,
            retryable: true,
            retryAfterMs: 5_000,
            limitBytes: limits.operatingStorageBudgetBytes,
            message: `Inline blob upload (${size} bytes) would exhaust operating storage headroom before recovery reserve`,
            nextAction:
              "Run POST /gc-stages and POST /drain-outbox or raise operatingStorageBudgetBytes",
          }),
        );
      }
    }

    if (storage === "r2") {
      const uploadCheck = this.r2UploadBytesWindow.check(
        nowMs,
        limits.rateWindowMs,
        size,
        limits.maxR2UploadBytesPerWindow,
      );
      if (!uploadCheck.allowed) {
        return err(
          capacityExceededError({
            resource: "r2_uploads",
            capacityBand: band,
            retryable: true,
            retryAfterMs: uploadCheck.retryAfterMs,
            limitBytes: limits.maxR2UploadBytesPerWindow,
            message: `Repository R2 upload byte budget (${limits.maxR2UploadBytesPerWindow} bytes per ${limits.rateWindowMs}ms) exceeded`,
            nextAction: "Wait for retryAfterMs and retry blob upload",
          }),
        );
      }
    }

    if (this.readUploadedAtSync(sha256) !== null) return ok(undefined);
    const inlineOrphanBytes = this.readOrphanSummarySync("inline").bytes;
    const orphanBytes = inlineOrphanBytes + this.readOrphanSummarySync("r2").bytes;
    const refuseOrphan = (
      resource: "inline_orphans" | "r2_orphans",
      limitBytes: number,
      currentBytes: number,
    ) =>
      err(
        capacityExceededError({
          resource,
          capacityBand: band,
          retryable: true,
          retryAfterMs: 5_000,
          limitBytes,
          message: `Unreferenced ${resource === "inline_orphans" ? "inline" : "R2"} orphan blob budget (${limitBytes} bytes) would be exceeded (current: ${currentBytes} bytes)`,
          nextAction:
            "Submit the artifact referencing already-uploaded blobs; unreferenced blobs are reclaimed automatically after their grace period",
        }),
      );
    if (
      storage === "inline" &&
      inlineOrphanBytes + size > limits.maxInlineOrphanBytes
    ) {
      return refuseOrphan(
        "inline_orphans",
        limits.maxInlineOrphanBytes,
        inlineOrphanBytes,
      );
    }
    if (orphanBytes + size > limits.maxR2OrphanBytes) {
      return refuseOrphan(
        storage === "inline" ? "inline_orphans" : "r2_orphans",
        limits.maxR2OrphanBytes,
        orphanBytes,
      );
    }
    return ok(undefined);
  }

  /** Reads a content-addressed blob from SQLite or R2, verifying SHA-256 on fetch. */
  async getBlob(
    req: GetBlobRequest,
  ): Promise<Result<GetBlobResponse | null, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const fetched = await this.withTypedR2Errors(() =>
      fetchVerifiedBlob({
        sql: this.sql,
        bucket: this.env.BEDSTONE_BLOBS,
        bedstoneId,
        sha256: req.sha256,
        crypto: this.cryptoPort,
      }),
    );
    if (!fetched.ok) {
      if (fetched.error.code === "DigestMismatch") {
        this.verifiedBlobSizes.delete(req.sha256);
      }
      return fetched;
    }
    if (fetched.value === null) {
      this.verifiedBlobSizes.delete(req.sha256);
      return ok(null);
    }

    return ok({
      sha256: req.sha256,
      size: fetched.value.bytes.byteLength,
      bytes: fetched.value.bytes,
      storage: fetched.value.storage,
    });
  }

  /**
   * Size of a blob held only in R2 that a current ref or a pending upload still references, else null.
   * Blobs outside those two indexed tables (stage-only, historical, or GC'd) never use the edge cache.
   */
  private readLiveR2BlobSizeSync(sha256: string): number | null {
    if (hasInlineBlobSync(this.sql, sha256)) return null;
    const row =
      this.sql
        .exec<{ size: number }>(
          "SELECT size FROM files WHERE sha256 = ? LIMIT 1",
          sha256,
        )
        .toArray()[0] ??
      this.sql
        .exec<{ size: number }>(
          "SELECT size FROM uploaded_blobs WHERE sha256 = ? AND storage = 'r2' LIMIT 1",
          sha256,
        )
        .toArray()[0];
    return row?.size ?? null;
  }

  /** Returns a compact ref/policy/entity-count summary without loading file trees. */
  async getRefs(
    req: ReadRequest = {},
  ): Promise<Result<RefsSummaryResponse, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (bedstoneId === null) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }

    return readRefsSummarySync(this.sql);
  }

  private async computeRefsEtag(summary: RefsSummaryResponse): Promise<string> {
    const hashPayload = {
      refs: summary.refs,
      artifactCount: summary.artifactCount,
      filesCountByRef: summary.filesCountByRef,
      openStagesCount: summary.openStagesCount,
      ticketsCount: summary.ticketsCount,
      notesCount: summary.notesCount,
      alertsCount: summary.alertsCount,
      approvalsCount: summary.approvalsCount,
    };
    const jcs = canonicalizeJcs(hashPayload);
    const refsHash = await sha256Hex(
      jcs.ok ? jcs.value : JSON.stringify(hashPayload),
      this.cryptoPort,
    );
    return `"${summary.activePolicyDigest}:${refsHash}"`;
  }

  /** Returns current derived repository projection state (optionally omitting heavy trees). */
  async getState(
    req?: GetStateRequest & { readonly includeTrees?: true },
  ): Promise<Result<RepoStateResponse, BedstoneError>>;
  async getState(
    req: GetStateRequest & { readonly includeTrees: false },
  ): Promise<Result<RepoStateWithoutTreesResponse, BedstoneError>>;
  async getState(
    req?: GetStateRequest,
  ): Promise<Result<RepoStateResponse | RepoStateWithoutTreesResponse, BedstoneError>>;
  async getState(
    req: GetStateRequest = {},
  ): Promise<Result<RepoStateResponse | RepoStateWithoutTreesResponse, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    return readRepoStateResponseSync(this.sql, {
      includeTrees: req.includeTrees !== false,
    });
  }

  /**
   * Lists sorted file entries on a ref filtered by optional normalized path prefix,
   * optionally batch-hydrating inline blobs (<= 64 KiB) directly from SQLite with cursor pagination.
   */
  async listFiles(
    req: ListFilesRequest = {},
  ): Promise<Result<ListFilesResponse | null, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (bedstoneId === null) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }

    const ref = req.ref ?? "main";
    if (!isValidRefName(ref)) {
      return err({
        code: "InvalidManifest",
        message: `Invalid ref name "${ref}"`,
        path: "ref",
      });
    }

    const prefixRes = validatePathPrefix(req.prefix ?? "");
    if (!prefixRes.ok) return prefixRes;
    const prefix = prefixRes.value;

    const cursor = req.cursor;
    if (cursor !== undefined && !isValidNormalizedPath(cursor)) {
      return err({
        code: "InvalidManifest",
        message: `Invalid cursor path "${cursor}"`,
        path: "cursor",
      });
    }

    const inline = req.inline === true;
    const maxLimit = inline ? LIST_FILES_MAX_INLINE_FILES : LIST_FILES_MAX_META_FILES;
    let limit: number = LIST_FILES_DEFAULT_LIMIT;
    if (req.limit !== undefined) {
      if (!Number.isSafeInteger(req.limit) || req.limit < 1) {
        return err({
          code: "InvalidManifest",
          message: "limit must be a positive safe integer",
          path: "limit",
        });
      }
      limit = Math.min(req.limit, maxLimit);
    } else {
      limit = Math.min(LIST_FILES_DEFAULT_LIMIT, maxLimit);
    }

    const refRow = this.sql
      .exec<{ ref: string }>("SELECT ref FROM refs WHERE ref = ? LIMIT 1", ref)
      .toArray()[0];
    if (!refRow) {
      return ok(null);
    }

    const clauses: string[] = ["f.ref = ?"];
    const params: unknown[] = [ref];
    if (prefix.length > 0) {
      clauses.push("f.path >= ?");
      params.push(prefix);
      const upper = computePrefixUpperBound(prefix);
      if (upper !== null) {
        clauses.push("f.path < ?");
        params.push(upper);
      }
    }
    if (cursor !== undefined) {
      clauses.push("f.path > ?");
      params.push(cursor);
    }
    params.push(limit + 1);

    if (!inline) {
      const rows = this.sql
        .exec<{ path: string; sha256: string; size: number; mode: string }>(
          `SELECT f.path, f.sha256, f.size, f.mode
           FROM files f
           WHERE ${clauses.join(" AND ")}
           ORDER BY f.path ASC
           LIMIT ?`,
          ...params,
        )
        .toArray();

      const hasMore = rows.length > limit;
      const pageRows = hasMore ? rows.slice(0, limit) : rows;
      const entries: ListedFileEntry[] = pageRows.map((r) => ({
        path: r.path,
        sha256: r.sha256,
        size: r.size,
        mode: r.mode,
      }));
      const nextCursor =
        hasMore && entries.length > 0 ? entries[entries.length - 1]!.path : null;

      return ok({
        bedstoneId,
        ref,
        prefix,
        entries,
        count: entries.length,
        inline: false,
        inlineBytes: 0,
        truncated: hasMore,
        nextCursor,
      });
    }

    const rows = this.sql
      .exec<{
        path: string;
        sha256: string;
        size: number;
        mode: string;
        has_inline: number;
      }>(
        `SELECT f.path, f.sha256, f.size, f.mode,
                CASE WHEN b.sha256 IS NOT NULL THEN 1 ELSE 0 END AS has_inline
         FROM files f
         LEFT JOIN inline_blobs b ON b.sha256 = f.sha256
         WHERE ${clauses.join(" AND ")}
         ORDER BY f.path ASC
         LIMIT ?`,
        ...params,
      )
      .toArray();

    let hasMore = rows.length > limit;
    const candidateRows = hasMore ? rows.slice(0, limit) : rows;

    const selectedRows: Array<{
      readonly path: string;
      readonly sha256: string;
      readonly size: number;
      readonly mode: string;
      readonly bytes: Uint8Array | null;
    }> = [];
    const inlineByteCache = new Map<string, Uint8Array>();
    let inlineBytes = 0;

    for (const row of candidateRows) {
      if (row.has_inline === 1) {
        if (
          selectedRows.length > 0 &&
          inlineBytes + row.size > LIST_FILES_MAX_INLINE_BYTES
        ) {
          hasMore = true;
          break;
        }
        let bytes = inlineByteCache.get(row.sha256);
        if (bytes === undefined) {
          const loaded = readInlineBlobSync(this.sql, row.sha256);
          if (loaded === null) {
            return err({
              code: "DigestMismatch",
              message: `Missing inline blob ${row.sha256} for file "${row.path}" on ref "${ref}"`,
              expected: row.sha256,
              target: `file:${ref}:${row.path}`,
            });
          }
          bytes = loaded;
          inlineByteCache.set(row.sha256, bytes);
        }
        if (bytes.byteLength !== row.size) {
          return err({
            code: "DigestMismatch",
            message: `Size mismatch for inline file "${row.path}": expected ${row.size}, got ${bytes.byteLength}`,
            expected: String(row.size),
            actual: String(bytes.byteLength),
            target: `file:${ref}:${row.path}`,
          });
        }
        inlineBytes += bytes.byteLength;
        selectedRows.push({
          path: row.path,
          sha256: row.sha256,
          size: row.size,
          mode: row.mode,
          bytes,
        });
      } else if (row.size <= MIN_INLINE_BLOB_MAX_BYTES) {
        return err({
          code: "DigestMismatch",
          message: `Missing inline blob ${row.sha256} for file "${row.path}" on ref "${ref}"`,
          expected: row.sha256,
          target: `file:${ref}:${row.path}`,
        });
      } else {
        selectedRows.push({
          path: row.path,
          sha256: row.sha256,
          size: row.size,
          mode: row.mode,
          bytes: null,
        });
      }
    }

    // Verify SHA-256 digests of all selected inline blobs in parallel (fail closed on tamper)
    const digestChecks = await Promise.all(
      selectedRows.map(async (item) => {
        if (item.bytes === null) return null;
        const actualSha = await sha256Hex(item.bytes, this.cryptoPort);
        if (actualSha !== item.sha256) {
          return {
            path: item.path,
            expected: item.sha256,
            actual: actualSha,
          };
        }
        return null;
      }),
    );
    for (const mismatch of digestChecks) {
      if (mismatch !== null) {
        this.verifiedBlobSizes.clear();
        return err({
          code: "DigestMismatch",
          message: `Inline SQLite blob digest mismatch for ${mismatch.expected}`,
          expected: mismatch.expected,
          actual: mismatch.actual,
          target: `inline_blob:${mismatch.expected}`,
        });
      }
    }

    const entries: ListedFileEntry[] = selectedRows.map((item) => {
      if (item.bytes === null) {
        return {
          path: item.path,
          sha256: item.sha256,
          size: item.size,
          mode: item.mode,
          storage: "r2",
          inline: false,
        };
      }
      const encoded = encodeInlineBlobContent(item.bytes);
      return {
        path: item.path,
        sha256: item.sha256,
        size: item.size,
        mode: item.mode,
        storage: "inline",
        inline: true,
        encoding: encoded.encoding,
        content: encoded.content,
      };
    });

    const nextCursor =
      hasMore && entries.length > 0 ? entries[entries.length - 1]!.path : null;

    return ok({
      bedstoneId,
      ref,
      prefix,
      entries,
      count: entries.length,
      inline: true,
      inlineBytes,
      truncated: hasMore,
      nextCursor,
    });
  }

  /**
   * Returns verified artifact log metadata directly from SQLite in reverse chronological order
   * (or oldest-first when reverse=true) without downloading blobs or full bundles.
   */
  async getHistory(
    req: GetHistoryRequest = {},
  ): Promise<Result<HistoryResponse, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (bedstoneId === null) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }

    if (req.ref !== undefined && !isValidRefName(req.ref)) {
      return err({
        code: "InvalidManifest",
        message: `Invalid ref name "${req.ref}"`,
        path: "ref",
      });
    }

    let kindFilter: Set<ArtifactKind> | null = null;
    if (req.kind !== undefined) {
      const kinds = Array.isArray(req.kind) ? req.kind : [req.kind];
      if (kinds.length > 0) {
        kindFilter = new Set<ArtifactKind>();
        for (const k of kinds) {
          if (typeof k !== "string" || !ARTIFACT_KIND_SET.has(k)) {
            return err({
              code: "InvalidManifest",
              message: `Unknown artifact kind "${String(k)}"`,
              path: "kind",
            });
          }
          kindFilter.add(k as ArtifactKind);
        }
      }
    }

    let limit = HISTORY_DEFAULT_LIMIT;
    if (req.limit !== undefined) {
      if (!Number.isSafeInteger(req.limit) || req.limit < 1) {
        return err({
          code: "InvalidManifest",
          message: "limit must be a positive safe integer",
          path: "limit",
        });
      }
      limit = Math.min(req.limit, HISTORY_MAX_LIMIT);
    }

    if (
      req.cursor !== undefined &&
      (!Number.isSafeInteger(req.cursor) || req.cursor < 1)
    ) {
      return err({
        code: "InvalidManifest",
        message: "cursor must be a positive safe integer seq",
        path: "cursor",
      });
    }

    const reverse = req.reverse === true;
    const totalArtifacts =
      this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts")
        .toArray()[0]?.cnt ?? 0;

    const toHistoryEntry = (row: {
      readonly seq: number;
      readonly digest: string;
      readonly raw_json: string;
    }): Result<HistoryEntry, BedstoneError> => {
      let artifact: SignedArtifact;
      try {
        artifact = JSON.parse(row.raw_json) as SignedArtifact;
      } catch {
        return err({
          code: "CorruptProjection",
          message: `Corrupted raw_json in artifact seq=${row.seq}`,
          field: "artifacts",
        });
      }
      const ref = extractArtifactRef(artifact);
      const message = extractArtifactMessage(artifact);
      const signers = Array.from(
        new Set(artifact.signatures.map((s) => s.signer_id)),
      );
      const delegation = this.readArtifactDelegationByDigestSync(row.digest);
      return ok({
        seq: row.seq,
        digest: row.digest,
        kind: artifact.kind,
        ...(ref !== undefined ? { ref } : {}),
        parents: artifact.kind === "inception" ? [] : [...artifact.parents],
        ...("policy_ref" in artifact && artifact.policy_ref !== undefined
          ? { policyRef: artifact.policy_ref }
          : {}),
        signedAt: artifact.signed_at,
        summary: buildArtifactSummary(artifact),
        ...(message !== undefined ? { message } : {}),
        signers,
        ...(delegation !== undefined ? { delegation } : {}),
        ...(artifact.kind === "stage"
          ? { stageId: artifact.stage_id, baseCommit: artifact.base_commit }
          : {}),
        ...(artifact.kind === "promote"
          ? { stageDigest: artifact.stage_digest }
          : {}),
        ...(artifact.kind === "ticket_delta"
          ? { ticketId: artifact.ticket_id }
          : {}),
      });
    };

    const orderDir = reverse ? "ASC" : "DESC";
    const entries: HistoryEntry[] = [];
    let hasMore = false;

    if (req.ref === undefined) {
      const clauses: string[] = [];
      const params: unknown[] = [];
      if (kindFilter !== null) {
        const placeholders = Array.from(kindFilter, () => "?").join(", ");
        clauses.push(`kind IN (${placeholders})`);
        params.push(...kindFilter);
      }
      if (req.cursor !== undefined) {
        clauses.push(reverse ? "seq > ?" : "seq < ?");
        params.push(req.cursor);
      }
      params.push(limit + 1);
      const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
      const rows = this.sql
        .exec<{ seq: number; digest: string; raw_json: string }>(
          `SELECT seq, digest, raw_json FROM artifacts ${whereSql} ORDER BY seq ${orderDir} LIMIT ?`,
          ...params,
        )
        .toArray();

      hasMore = rows.length > limit;
      const page = hasMore ? rows.slice(0, limit) : rows;
      for (const r of page) {
        const eRes = toHistoryEntry(r);
        if (!eRes.ok) return eRes;
        entries.push(eRes.value);
      }
    } else {
      // Compute ancestor set of refs[req.ref] without reading raw_json for skipped rows
      const refAncestors = new Set<string>();
      const refHead = this.sql
        .exec<{ head_digest: string }>(
          "SELECT head_digest FROM refs WHERE ref = ? LIMIT 1",
          req.ref,
        )
        .toArray()[0]?.head_digest;

      if (refHead) {
        const parentsByDigest = new Map<string, string[]>();
        for (const row of this.sql
          .exec<{ digest: string; parent_digests: string }>(
            "SELECT digest, parent_digests FROM artifacts",
          )
          .toArray()) {
          try {
            parentsByDigest.set(
              row.digest,
              JSON.parse(row.parent_digests) as string[],
            );
          } catch {
            parentsByDigest.set(row.digest, []);
          }
        }
        const stack = [refHead];
        while (stack.length > 0) {
          const cur = stack.pop()!;
          if (refAncestors.has(cur)) continue;
          refAncestors.add(cur);
          const parents = parentsByDigest.get(cur);
          if (parents) {
            for (const p of parents) {
              stack.push(p);
            }
          }
        }
      }

      const clauses: string[] = [];
      const params: unknown[] = [];
      if (kindFilter !== null) {
        const placeholders = Array.from(kindFilter, () => "?").join(", ");
        clauses.push(`kind IN (${placeholders})`);
        params.push(...kindFilter);
      }
      if (req.cursor !== undefined) {
        clauses.push(reverse ? "seq > ?" : "seq < ?");
        params.push(req.cursor);
      }
      const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
      const candidates = this.sql
        .exec<{ seq: number; digest: string; kind: string; raw_json: string }>(
          `SELECT seq, digest, kind, raw_json FROM artifacts ${whereSql} ORDER BY seq ${orderDir}`,
          ...params,
        )
        .toArray();

      for (const r of candidates) {
        const inAncestors = refAncestors.has(r.digest);
        if (!inAncestors && !r.raw_json.includes(req.ref)) {
          continue;
        }
        const eRes = toHistoryEntry(r);
        if (!eRes.ok) return eRes;
        if (inAncestors || eRes.value.ref === req.ref) {
          if (entries.length >= limit) {
            hasMore = true;
            break;
          }
          entries.push(eRes.value);
        }
      }
    }

    const nextCursor =
      hasMore && entries.length > 0 ? entries[entries.length - 1]!.seq : null;

    return ok({
      bedstoneId,
      totalArtifacts,
      count: entries.length,
      entries,
      nextCursor,
    });
  }

  private resolveTreeAtArtifactSync(
    digest: string,
  ): Result<{ readonly kind: "stage" | "artifact"; readonly tree: FileTree } | null, BedstoneError> {
    const stageRow = this.sql
      .exec<{ tree_json: string }>(
        "SELECT tree_json FROM stages WHERE digest = ? LIMIT 1",
        digest,
      )
      .toArray()[0];
    if (stageRow) {
      try {
        return ok({
          kind: "stage",
          tree: JSON.parse(stageRow.tree_json) as FileTree,
        });
      } catch {
        return err({
          code: "CorruptProjection",
          message: `Corrupt tree_json in stages for ${digest}`,
          field: "stages",
        });
      }
    }

    let cursor: string | undefined = digest;
    const visited = new Set<string>();
    let firstKind: "stage" | "artifact" | null = null;

    while (cursor && !visited.has(cursor)) {
      visited.add(cursor);
      const row = this.sql
        .exec<{ raw_json: string }>(
          "SELECT raw_json FROM artifacts WHERE digest = ? LIMIT 1",
          cursor,
        )
        .toArray()[0];
      if (!row) {
        return firstKind === null
          ? ok(null)
          : err({
              code: "CorruptProjection",
              message: `Missing ancestor artifact ${cursor} while resolving tree for ${digest}`,
              field: "artifacts",
            });
      }
      let art: SignedArtifact;
      try {
        art = JSON.parse(row.raw_json) as SignedArtifact;
      } catch {
        return err({
          code: "CorruptProjection",
          message: `Corrupted raw_json in artifact ${cursor}`,
          field: "artifacts",
        });
      }
      if (firstKind === null) {
        firstKind = art.kind === "stage" ? "stage" : "artifact";
      }
      if (art.kind === "inception") {
        return ok({ kind: firstKind, tree: art.initial_tree ?? {} });
      }
      if (art.kind === "commit" || art.kind === "stage") {
        return ok({ kind: firstKind, tree: art.tree });
      }
      if (art.kind === "promote") {
        if (art.tree !== undefined) {
          return ok({ kind: firstKind, tree: art.tree });
        }
        const promotedStage = this.sql
          .exec<{ tree_json: string }>(
            "SELECT tree_json FROM stages WHERE digest = ? LIMIT 1",
            art.stage_digest,
          )
          .toArray()[0];
        if (promotedStage) {
          try {
            return ok({
              kind: firstKind,
              tree: JSON.parse(promotedStage.tree_json) as FileTree,
            });
          } catch {
            return err({
              code: "CorruptProjection",
              message: `Corrupt tree_json in stages for ${art.stage_digest}`,
              field: "stages",
            });
          }
        }
        const stageArtRow = this.sql
          .exec<{ raw_json: string }>(
            "SELECT raw_json FROM artifacts WHERE digest = ? LIMIT 1",
            art.stage_digest,
          )
          .toArray()[0];
        if (stageArtRow) {
          const stArt = JSON.parse(stageArtRow.raw_json) as SignedArtifact;
          if (stArt.kind === "stage") {
            return ok({ kind: firstKind, tree: stArt.tree });
          }
        }
      }
      cursor = art.parents[0];
    }

    return ok(null);
  }

  private resolveDiffTargetSync(
    spec: string,
    paramName: "from" | "to",
  ):
    | {
        readonly ok: true;
        readonly info: DiffEndpointInfo;
        readonly tree: FileTree;
      }
    | {
        readonly ok: false;
        readonly error: BedstoneError;
        readonly notFound?: boolean;
      } {
    if (typeof spec !== "string" || spec.trim().length === 0) {
      return {
        ok: false,
        error: {
          code: "InvalidManifest",
          message: `Diff parameter "${paramName}" must be a non-empty ref name or artifact digest`,
          path: paramName,
        },
      };
    }

    // 1. Try ref name match
    const refRow = this.sql
      .exec<{ head_digest: string }>(
        "SELECT head_digest FROM refs WHERE ref = ? LIMIT 1",
        spec,
      )
      .toArray()[0];
    if (refRow) {
      const tree = this.loadRefTreeSync(spec) ?? {};
      return {
        ok: true,
        info: { label: spec, kind: "ref", digest: refRow.head_digest },
        tree,
      };
    }

    // 2. Try exact 64-hex artifact / stage digest
    if (isValidSha256Hex(spec)) {
      const resolved = this.resolveTreeAtArtifactSync(spec);
      if (!resolved.ok) return { ok: false, error: resolved.error };
      if (resolved.value !== null) {
        return {
          ok: true,
          info: { label: spec, kind: resolved.value.kind, digest: spec },
          tree: resolved.value.tree,
        };
      }
    }

    // 3. Try unambiguous 6..63-hex digest prefix
    if (HEX_PREFIX_RE.test(spec)) {
      const upper = computePrefixUpperBound(spec);
      const matches = upper
        ? this.sql
            .exec<{ digest: string }>(
              "SELECT digest FROM artifacts WHERE digest >= ? AND digest < ? LIMIT 2",
              spec,
              upper,
            )
            .toArray()
        : this.sql
            .exec<{ digest: string }>(
              "SELECT digest FROM artifacts WHERE digest >= ? LIMIT 2",
              spec,
            )
            .toArray();
      if (matches.length > 1) {
        return {
          ok: false,
          error: {
            code: "InvalidManifest",
            message: `Ambiguous digest prefix "${spec}" for "${paramName}"`,
            path: paramName,
          },
        };
      }
      if (matches.length === 1) {
        const fullDigest = matches[0]!.digest;
        const resolved = this.resolveTreeAtArtifactSync(fullDigest);
        if (!resolved.ok) return { ok: false, error: resolved.error };
        if (resolved.value !== null) {
          return {
            ok: true,
            info: {
              label: fullDigest,
              kind: resolved.value.kind,
              digest: fullDigest,
            },
            tree: resolved.value.tree,
          };
        }
      }
    }

    return {
      ok: false,
      notFound: true,
      error: {
        code: "InvalidManifest",
        message: `Diff target "${spec}" not found (not a known ref, committed artifact digest, or stage digest)`,
        path: paramName,
      },
    };
  }

  private async diffInternal(
    req: DiffRequest,
  ): Promise<
    | { readonly ok: true; readonly value: DiffResponse }
    | { readonly ok: false; readonly error: BedstoneHostError; readonly notFound?: boolean }
  > {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (bedstoneId === null) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }

    const fromRes = this.resolveDiffTargetSync(req.from, "from");
    if (!fromRes.ok) return fromRes;

    const toRes = this.resolveDiffTargetSync(req.to, "to");
    if (!toRes.ok) return toRes;

    return ok({
      bedstoneId,
      from: fromRes.info,
      to: toRes.info,
      diff: diffTrees(fromRes.tree, toRes.tree),
    });
  }

  /** Computes server-side diffTrees(from, to) across ref names, committed artifact digests, and stage digests. */
  async diff(req: DiffRequest): Promise<Result<DiffResponse, BedstoneHostError>> {
    const res = await this.diffInternal(req);
    if (!res.ok) return err(res.error);
    return ok(res.value);
  }

  /** Returns a file entry (and optional digest-verified bytes) for a path on a ref. */
  async getFile(
    req: GetFileRequest,
  ): Promise<Result<GetFileResponse | null, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const ref = req.ref ?? "main";
    const row = this.sql
      .exec<{ sha256: string; size: number; mode: string }>(
        "SELECT sha256, size, mode FROM files WHERE ref = ? AND path = ?",
        ref,
        req.path,
      )
      .toArray()[0];
    if (!row) {
      return ok(null);
    }

    if (req.includeContent === false) {
      return ok({
        ref,
        path: req.path,
        entry: { sha256: row.sha256, size: row.size, mode: row.mode },
      });
    }

    const blobRes = await this.withTypedR2Errors(() =>
      fetchVerifiedBlob({
        sql: this.sql,
        bucket: this.env.BEDSTONE_BLOBS,
        bedstoneId,
        sha256: row.sha256,
        crypto: this.cryptoPort,
      }),
    );
    if (!blobRes.ok) {
      if (blobRes.error.code === "DigestMismatch") {
        this.verifiedBlobSizes.delete(row.sha256);
      }
      return blobRes;
    }
    if (blobRes.value === null) {
      this.verifiedBlobSizes.delete(row.sha256);
      return err({
        code: "DigestMismatch",
        message: `Missing blob ${row.sha256} for file "${req.path}" on ref "${ref}"`,
        expected: row.sha256,
        target: `file:${ref}:${req.path}`,
      });
    }
    if (blobRes.value.bytes.byteLength !== row.size) {
      this.verifiedBlobSizes.delete(row.sha256);
      return err({
        code: "DigestMismatch",
        message: `Size mismatch for file "${req.path}": expected ${row.size}, got ${blobRes.value.bytes.byteLength}`,
        expected: String(row.size),
        actual: String(blobRes.value.bytes.byteLength),
        target: `file:${ref}:${req.path}`,
      });
    }

    return ok({
      ref,
      path: req.path,
      entry: { sha256: row.sha256, size: row.size, mode: row.mode },
      storage: blobRes.value.storage,
      bytes: blobRes.value.bytes,
    });
  }

  /** Executes a full-text FTS5 query across indexed files, tickets, notes, alerts, and stages. */
  async search(
    req: SearchRequest,
  ): Promise<Result<SearchResponse, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    return querySearchFtsSync(this.sql, req);
  }

  /**
   * Verifies the entire repository asynchronously from `artifacts` + blobs via @bedstone/core,
   * detects divergence in derived tables + `search_fts`, and atomically drops + rebuilds
   * all derived tables inside a single `ctx.storage.transactionSync(...)`.
   * Fails closed on any corruption in `artifacts` or blobs.
   */
  /**
   * Evaluates scoped approval gate readiness for a stage against the active governing policy.
   */
  async getStageGates(
    req: GetStageGatesRequest,
  ): Promise<Result<StageGateEvaluation, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (!bedstoneId) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }

    const rawDigest = req.stageDigest.trim();
    let resolvedStageDigest = rawDigest;
    if (!isValidSha256Hex(rawDigest)) {
      if (HEX_PREFIX_RE.test(rawDigest)) {
        const upperBound = computePrefixUpperBound(rawDigest);
        const matches = upperBound
          ? this.sql
              .exec<{ digest: string }>(
                "SELECT digest FROM stages WHERE digest >= ? AND digest < ? LIMIT 2",
                rawDigest,
                upperBound,
              )
              .toArray()
          : this.sql
              .exec<{ digest: string }>(
                "SELECT digest FROM stages WHERE digest >= ? LIMIT 2",
                rawDigest,
              )
              .toArray();
        if (matches.length === 1) {
          resolvedStageDigest = matches[0]!.digest;
        } else if (matches.length > 1) {
          return err({
            code: "InvalidManifest",
            message: `Ambiguous stage digest prefix "${rawDigest}"`,
            path: "stageDigest",
          });
        } else {
          return err({
            code: "BindingMismatch",
            message: `Stage "${rawDigest}" does not exist in repository`,
            field: "stage_digest",
            actual: rawDigest,
          });
        }
      } else {
        return err({
          code: "InvalidManifest",
          message: `Invalid stage digest "${rawDigest}"`,
          path: "stageDigest",
        });
      }
    }

    const sqlCtxRes = this.createSqlVerificationContextSync();
    if (!sqlCtxRes.ok) return sqlCtxRes;
    if (!sqlCtxRes.value) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }

    const nowMs = this.resolveNowMs(req.nowMs);
    return evaluateStageGatesWithContext(
      sqlCtxRes.value,
      resolvedStageDigest,
      req.ref,
      nowMs,
    );
  }

  async verifyAndRebuild(
    req: AdminRequest = {},
  ): Promise<Result<VerifyAndRebuildResult, BedstoneHostError>> {
    const initialBedstoneId = this.getInitializedBedstoneIdSync() ?? undefined;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      meter: "control",
      expectedBedstoneId: initialBedstoneId,
    });
    if (!authRes.ok) return authRes;

    const slotRes = this.acquireHeavySlot(this.rebuildReservations);
    if (!slotRes.ok) return slotRes;
    let resumeCommits = () => {};
    const pauseCommits = () => {
      const pause = new Promise<void>((resolve) => {
        resumeCommits = resolve;
      });
      this.commitPauses.add(pause);
      void pause.then(() => this.commitPauses.delete(pause));
    };
    try {
      return await this.withTypedR2Errors(() =>
        this.executeVerifyAndRebuild(req, initialBedstoneId, pauseCommits),
      );
    } finally {
      resumeCommits();
      slotRes.value.release();
    }
  }

  private isLogUnchangedSync(rows: readonly StoredArtifactRow[]): boolean {
    const currentLog = this.sql
      .exec<{ seq: number; digest: string }>(
        "SELECT seq, digest FROM artifacts ORDER BY seq ASC",
      )
      .toArray();
    return (
      currentLog.length === rows.length &&
      currentLog.every(
        (r, idx) => r.seq === rows[idx]!.seq && r.digest === rows[idx]!.digest,
      )
    );
  }

  private async executeVerifyAndRebuild(
    req: AdminRequest,
    initialBedstoneId: string | undefined,
    pauseCommits: () => void,
  ): Promise<Result<VerifyAndRebuildResult, BedstoneHostError>> {
    this.permanentNonBranchCache = null;

    for (let attempt = 0; attempt < MAX_REBUILD_ATTEMPTS; attempt++) {
      if (attempt === REBUILD_ATTEMPTS_BEFORE_PAUSE) pauseCommits();
      const rows = this.readAllArtifactRowsSync();
      if (rows.length === 0) {
        return err({
          code: "InvalidManifest",
          message: "Repository has not been initialized with an inception artifact",
        });
      }

      const expectedCountRow = this.sql
        .exec<{ expected_artifact_count: number }>(
          "SELECT expected_artifact_count FROM policy_state WHERE id = 1",
        )
        .toArray()[0];
      if (
        expectedCountRow !== undefined &&
        rows.length < expectedCountRow.expected_artifact_count
      ) {
        return err({
          code: "CorruptProjection",
          message: `Authoritative artifact log has ${rows.length} row(s), fewer than expected_artifact_count ${expectedCountRow.expected_artifact_count}; unauthorized artifact row deletion detected`,
          field: "artifacts",
        });
      }

      const expectedBedstoneId = formatBedstoneId(rows[0]!.digest);
      if (initialBedstoneId === undefined) {
        const reAuth = await this.authorize({
          token: req.token,
          requiredScope: "promote",
          meter: null,
          expectedBedstoneId,
        });
        if (!reAuth.ok) return reAuth;
      }

      const snapshotBlobs = new Set<string>();
      for (const row of rows) {
        const parsed = parseStrictCanonicalJson(row.raw_json);
        const valid = parsed.ok ? validateSignedArtifact(parsed.value) : parsed;
        if (valid.ok) {
          for (const sha of collectArtifactTreeBlobHashes(valid.value)) {
            snapshotBlobs.add(sha);
          }
        }
        if (!parsed.ok) {
          return err({
            code: "DigestMismatch",
            message: `Corrupted authoritative raw_json at seq=${row.seq}: ${parsed.error.message}`,
            expected: row.digest,
            target: `artifacts:${row.seq}:raw_json`,
          });
        }
      }

      const blobPort = createDoBlobStorePort({
        sql: this.sql,
        bucket: this.env.BEDSTONE_BLOBS,
        bedstoneId: expectedBedstoneId,
        inlineBlobMaxBytes: this.resolvedLimits.inlineBlobMaxBytes,
      });
      const verifiedBlobs = new Map<string, number>();

      // GC may collect a stage from this snapshot while its blobs are being read, so hold them until that is done.
      const releasePins = this.pinInFlightBlobs(snapshotBlobs);
      let verifiedRes: Awaited<ReturnType<typeof verifyRepository>>;
      try {
        await this.awaitActiveR2Deletes(snapshotBlobs);
        verifiedRes = await verifyRepository(
          {
            expectedBedstoneId,
            artifacts: rows.map((r) => ({
              rawJson: r.raw_json,
              expectedDigest: r.digest,
            })),
          },
          {
            ports: {
              blobs: blobPort,
              crypto: this.cryptoPort,
            },
            mode: "offline",
            verifyBlobs: true,
            verifiedBlobs,
          },
        );
      } finally {
        releasePins();
      }
      if (!verifiedRes.ok) {
        if (!this.isLogUnchangedSync(rows)) continue;
        this.verifiedBlobSizes.clear();
        return verifiedRes;
      }
      const verifiedState = verifiedRes.value;
      const existingCpMeta = this.readCheckpointMetaSync();
      let checkpointDivergent = false;
      let rebuiltCheckpointMeta: PreservedCheckpointState = existingCpMeta;
      if (existingCpMeta.latestCheckpointJson !== null) {
        const cpCheck = await verifyCheckpoint(
          {
            state: verifiedState,
            checkpoint: undefined,
            rawJson: existingCpMeta.latestCheckpointJson,
          },
          {
            mode: "offline",
            ports: { crypto: this.cryptoPort },
          },
        );
        if (
          !cpCheck.ok ||
          (existingCpMeta.latestCheckpointDigest !== null &&
            cpCheck.value.checkpointDigest !== existingCpMeta.latestCheckpointDigest) ||
          cpCheck.value.checkpoint.checkpoint_version !== existingCpMeta.checkpointVersion
        ) {
          checkpointDivergent = true;
          rebuiltCheckpointMeta = {
            checkpointVersion: existingCpMeta.checkpointVersion,
            latestCheckpointDigest: existingCpMeta.latestCheckpointDigest,
            latestCheckpointJson: null,
          };
        }
      }

      const emptyOverlay = new Map<string, Uint8Array>();
      const stageIngestedAt = new Map<string, number>();
      for (const r of rows) {
        if (r.kind === "stage") {
          stageIngestedAt.set(r.digest, r.created_at);
        }
      }

      const txOutcome = this.ctx.storage.transactionSync(() => {
        if (!this.isLogUnchangedSync(rows)) {
          return { status: "stale" as const };
        }
        const liveExpectedRow = this.sql
          .exec<{ expected_artifact_count: number }>(
            "SELECT expected_artifact_count FROM policy_state WHERE id = 1",
          )
          .toArray()[0];
        if (
          liveExpectedRow !== undefined &&
          rows.length < liveExpectedRow.expected_artifact_count
        ) {
          return {
            status: "corrupt" as const,
            error: {
              code: "CorruptProjection" as const,
              message: `Authoritative artifact log has ${rows.length} row(s), fewer than expected_artifact_count ${liveExpectedRow.expected_artifact_count}; unauthorized artifact row deletion detected`,
              field: "artifacts",
            },
          };
        }
        const divergent = [
          ...detectProjectionDivergenceSync(
            this.sql,
            verifiedState,
            emptyOverlay,
            stageIngestedAt,
          ),
          ...(checkpointDivergent ? ["checkpoint"] : []),
        ];
        rebuildDerivedProjectionsSync(
          this.sql,
          verifiedState,
          emptyOverlay,
          stageIngestedAt,
          rebuiltCheckpointMeta,
        );
        return { status: "ok" as const, divergentFields: divergent };
      });

      if (txOutcome.status === "corrupt") {
        return err(txOutcome.error);
      }

      if (txOutcome.status === "ok") {
        if (txOutcome.divergentFields.length > 0) {
          try {
            await this.scheduleNextStageAlarm(req.nowMs);
          } catch {
            // Best-effort alarm resync after rebuild
          }
        }
        return ok({
          bedstoneId: verifiedState.bedstoneId,
          artifactCount: verifiedState.artifacts.length,
          divergenceDetected: txOutcome.divergentFields.length > 0,
          divergentFields: txOutcome.divergentFields,
          rebuilt: true,
          state: verifiedState,
        });
      }
    }

    return err({
      code: "HeadMismatch",
      message: `Authoritative artifact log changed concurrently during verifyAndRebuild after ${MAX_REBUILD_ATTEMPTS} attempts`,
    });
  }

  /**
   * Alarm-driven and explicitly callable GC for expired, rejected, or superseded stages,
   * unreferenced staged/orphan blobs (both inline SQLite and R2), and expired delivered outbox rows.
   * SQLITE_FULL-safe: always frees heavy stage/artifact/blob/FTS rows BEFORE inserting compact replay
   * tombstones inside the same atomic transaction, with pure-delete + reverse-topological micro-batch fallback.
   */
  async gcStages(
    req: GcStagesRequest = {},
  ): Promise<Result<GcStagesResult, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      meter: "control",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (
      req.nowMs !== undefined &&
      (!Number.isSafeInteger(req.nowMs) || req.nowMs < 0)
    ) {
      return err({
        code: "InvalidManifest",
        message: "gcStages nowMs must be a non-negative safe integer",
        path: "nowMs",
      });
    }
    if (
      req.orphanBlobGraceMs !== undefined &&
      (!Number.isSafeInteger(req.orphanBlobGraceMs) || req.orphanBlobGraceMs < 0)
    ) {
      return err({
        code: "InvalidManifest",
        message: "gcStages orphanBlobGraceMs must be a non-negative safe integer",
        path: "orphanBlobGraceMs",
      });
    }
    if (
      req.maxStages !== undefined &&
      (!Number.isSafeInteger(req.maxStages) || req.maxStages < 1)
    ) {
      return err({
        code: "InvalidManifest",
        message: "gcStages maxStages must be a positive safe integer",
        path: "maxStages",
      });
    }
    if (
      req.pruneDeliveredOutboxLimit !== undefined &&
      (!Number.isSafeInteger(req.pruneDeliveredOutboxLimit) ||
        req.pruneDeliveredOutboxLimit < 0)
    ) {
      return err({
        code: "InvalidManifest",
        message:
          "gcStages pruneDeliveredOutboxLimit must be a non-negative safe integer",
        path: "pruneDeliveredOutboxLimit",
      });
    }

    return this.gcStagesInternal(
      this.resolveNowMs(req.nowMs),
      req.orphanBlobGraceMs ?? DEFAULT_ORPHAN_BLOB_GRACE_MS,
      {
        ...(req.maxStages !== undefined ? { maxStages: req.maxStages } : {}),
        ...(req.pruneDeliveredOutboxLimit !== undefined
          ? { pruneDeliveredOutboxLimit: req.pruneDeliveredOutboxLimit }
          : {}),
      },
    );
  }

  override async alarm(): Promise<void> {
    try {
      await this.gcStagesInternal(this.clockPort.now());
    } catch (error) {
      // GC has already armed the next attempt; throwing would only add the runtime's own short retries on top.
      console.error("Scheduled gcStages failed", error);
    }
  }

  /** Runs one GC pass and always leaves an alarm behind for whatever is still waiting to be collected. */
  private async gcStagesInternal(
    nowMs: number,
    orphanBlobGraceMs = DEFAULT_ORPHAN_BLOB_GRACE_MS,
    options?: {
      readonly maxStages?: number;
      readonly pruneDeliveredOutboxLimit?: number;
    },
  ): Promise<Result<GcStagesResult, BedstoneHostError>> {
    await Promise.all(this.pendingAdmissions);
    await this.awaitCommitPauses();
    let collected = false;
    try {
      const result = await this.collectGarbage(nowMs, orphanBlobGraceMs, options);
      collected = result.ok;
      return result.ok
        ? ok({
            ...result.value,
            nextAlarmAt: await this.scheduleNextAlarmBestEffort(nowMs),
          })
        : result;
    } finally {
      if (!collected) {
        await this.scheduleNextAlarmBestEffort(nowMs, BLOCKED_GC_RETRY_DELAY_MS);
      }
    }
  }

  private async collectGarbage(
    nowMs: number,
    orphanBlobGraceMs: number,
    options:
      | {
          readonly maxStages?: number;
          readonly pruneDeliveredOutboxLimit?: number;
        }
      | undefined,
  ): Promise<Result<Omit<GcStagesResult, "nextAlarmAt">, BedstoneHostError>> {
    const limits = this.resolvedLimits;
    const deliveredCutoff = nowMs - limits.deliveredOutboxRetentionMs;
    const defaultOutboxPruneLimit = options?.pruneDeliveredOutboxLimit ?? 1_000;

    interface PlannedStageDeletion {
      readonly digest: string;
      readonly seq: number;
      readonly targetRef: string | null;
      readonly reason: string;
      readonly protectedRefs: readonly string[];
    }
    type ExpiredUploadedBlobRow = {
      readonly sha256: string;
      readonly storage: string;
      readonly size: number;
      readonly uploaded_at: number;
    };

    // Read-only planning pass: identifies eligible unprotected stages (reverse-topological seq DESC)
    // plus expired orphan blobs and prunable delivered outbox rows.
    const bedstoneId = this.getInitializedBedstoneIdSync();
    if (!bedstoneId) {
      try {
        this.ctx.storage.transactionSync(() =>
          pruneExpiredTelemetrySync(this.sql, nowMs, limits),
        );
      } catch {
        // best-effort telemetry pruning
      }
      return ok({
        deletedStages: [],
        deletedInlineBlobs: [],
        deletedR2Blobs: [],
        prunedDeliveredOutboxCount: 0,
      });
    }

    const stageRows = this.sql
      .exec<{
        digest: string;
        tree_json: string;
        created_at: number;
        ingested_at: number;
        ttl_ms: number | null;
        expires_at: number | null;
        target_ref: string | null;
        status: string;
        author_ids_json: string;
      }>(
        "SELECT digest, tree_json, created_at, COALESCE(ingested_at, created_at) AS ingested_at, ttl_ms, expires_at, target_ref, status, author_ids_json FROM stages",
      )
      .toArray();

    const sqlCtxRes = this.createSqlVerificationContextSync();
    const sqlCtx = sqlCtxRes.ok ? sqlCtxRes.value : null;
    const activePolicy = sqlCtx?.activePolicy;

    const targetsWithRejections = new Set(
      this.sql
        .exec<{ target_digest: string }>(
          "SELECT DISTINCT target_digest FROM approvals WHERE decision = 'rejected'",
        )
        .toArray()
        .map((r) => r.target_digest),
    );

    const eligibleStageDigests = new Set<string>();
    const stageGcReason = new Map<string, string>();
    const stageTargetRefByDigest = new Map<string, string | null>();

    // A stage without a TTL never expires, so nobody else could free the quota its revoked author still holds.
    const isAuthoredByRevokedSigners = (s: {
      readonly digest: string;
      readonly author_ids_json: string;
    }): boolean => {
      if (!activePolicy) return false;
      const issuerId = this.readArtifactDelegationByDigestSync(s.digest)?.issuerId;
      let authorIds: string[];
      try {
        authorIds =
          issuerId !== undefined
            ? [issuerId]
            : (JSON.parse(s.author_ids_json) as string[]);
      } catch {
        return false;
      }
      return (
        authorIds.length > 0 &&
        authorIds.every(
          (id) =>
            !Object.hasOwn(activePolicy.signers, id) ||
            isSignerRevokedAt(activePolicy.signers[id]!, nowMs),
        )
      );
    };

    for (const s of stageRows) {
      stageTargetRefByDigest.set(s.digest, s.target_ref);
      if (s.status === "promoted") continue;
      const isSuperseded = s.status === "superseded";
      const effectiveExpiresAt =
        s.expires_at ??
        computeStageExpiresAt(s.created_at, s.ingested_at, s.ttl_ms);
      const isExpired =
        s.status === "open" &&
        effectiveExpiresAt !== null &&
        effectiveExpiresAt <= nowMs;
      const isAuthorRevoked =
        s.status === "open" &&
        effectiveExpiresAt === null &&
        isAuthoredByRevokedSigners(s);
      let isRejected = false;
      if (
        s.status === "open" &&
        !isExpired &&
        !isAuthorRevoked &&
        sqlCtx &&
        targetsWithRejections.has(s.digest)
      ) {
        const evalRes = evaluateStageGatesWithContext(
          sqlCtx,
          s.digest,
          s.target_ref ?? "main",
          nowMs,
        );
        isRejected = evalRes.ok && evalRes.value.rejected;
      }
      if (isSuperseded || isExpired || isAuthorRevoked || isRejected) {
        eligibleStageDigests.add(s.digest);
        stageGcReason.set(
          s.digest,
          isSuperseded
            ? "superseded"
            : isExpired
              ? "expired"
              : isAuthorRevoked
                ? "author_revoked"
                : "rejected",
        );
      }
    }

    const expiredUploadedBlobs = this.sql
      .exec<ExpiredUploadedBlobRow>(
        "SELECT sha256, storage, size, uploaded_at FROM uploaded_blobs WHERE uploaded_at + ? <= ?",
        orphanBlobGraceMs,
        nowMs,
      )
      .toArray();

    const hasPrunableDeliveredOutbox =
      defaultOutboxPruneLimit > 0 &&
      deliveredCutoff >= 0 &&
      this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM event_outbox WHERE delivered_at IS NOT NULL AND delivered_at <= ? LIMIT 1",
          deliveredCutoff,
        )
        .toArray().length > 0;

    let plannedStages: PlannedStageDeletion[] = [];
    const parsedArtifactsByDigest = new Map<string, SignedArtifact>();
    const seqByDigest = new Map<string, number>();

    if (eligibleStageDigests.size > 0 || expiredUploadedBlobs.length > 0) {
      const allArtifacts = this.readAllArtifactRowsSync();
      const protectedDigests = new Set<string>();
      const protectionQueue: string[] = [];

      const markProtected = (digest: string) => {
        if (!protectedDigests.has(digest)) {
          protectedDigests.add(digest);
          protectionQueue.push(digest);
        }
      };

      for (const row of allArtifacts) {
        const parsed = JSON.parse(row.raw_json) as SignedArtifact;
        parsedArtifactsByDigest.set(row.digest, parsed);
        seqByDigest.set(row.digest, row.seq);
        if (eligibleStageDigests.has(row.digest)) continue;
        for (const refDigest of computeStageProtectedRefs(parsed)) {
          markProtected(refDigest);
        }
      }

      // H-1: Fixed-point closure so any eligible stage that survives protects its own parents/base_commit.
      while (protectionQueue.length > 0) {
        const d = protectionQueue.pop()!;
        const art = parsedArtifactsByDigest.get(d);
        if (!art) continue;
        for (const refDigest of computeStageProtectedRefs(art)) {
          markProtected(refDigest);
        }
      }

      for (const d of eligibleStageDigests) {
        if (!protectedDigests.has(d)) {
          const art = parsedArtifactsByDigest.get(d);
          plannedStages.push({
            digest: d,
            seq: seqByDigest.get(d) ?? 0,
            targetRef: stageTargetRefByDigest.get(d) ?? null,
            reason: stageGcReason.get(d) ?? "gc",
            protectedRefs: art ? Array.from(computeStageProtectedRefs(art)) : [],
          });
        }
      }

      // Sort in reverse topological order (children have strictly higher seq than parents)
      // so bounded maxStages slicing and SQLITE_FULL micro-batches NEVER leave a dangling parent!
      plannedStages.sort((a, b) => b.seq - a.seq);
      if (
        options?.maxStages !== undefined &&
        plannedStages.length > options.maxStages
      ) {
        plannedStages = plannedStages.slice(0, options.maxStages);
      }
    }

    const executeAtomicGcBatchSync = (
      batchStages: readonly PlannedStageDeletion[],
      orphansToProcess: readonly ExpiredUploadedBlobRow[],
      outboxPruneLimit: number,
    ): {
      readonly deletedStages: string[];
      readonly deletedInlineBlobs: string[];
      readonly r2CandidateBlobs: string[];
      readonly prunedDeliveredOutboxCount: number;
    } => {
      return this.ctx.storage.transactionSync(() => {
        // Phase 1A: Pure DELETE of expired DELIVERED outbox rows FIRST (never touches pending/undelivered retries!)
        let prunedDeliveredOutboxCount = 0;
        if (outboxPruneLimit > 0 && deliveredCutoff >= 0) {
          const prunableIds = this.sql
            .exec<{ id: number }>(
              "SELECT id FROM event_outbox WHERE delivered_at IS NOT NULL AND delivered_at <= ? ORDER BY delivered_at ASC, id ASC LIMIT ?",
              deliveredCutoff,
              outboxPruneLimit,
            )
            .toArray();
          for (const row of prunableIds) {
            this.sql.exec("DELETE FROM event_outbox WHERE id = ?", row.id);
            prunedDeliveredOutboxCount++;
          }
        }

        const batchSet = new Set(batchStages.map((s) => s.digest));
        const deletedInlineBlobs: string[] = [];
        const r2CandidateBlobs: string[] = [];
        const reclaimable: Array<
          readonly [sha: string, storage: "inline" | "r2", size: number]
        > = [];

        if (batchStages.length > 0 || orphansToProcess.length > 0) {
          const stillReferencedBlobs = new Set<string>();
          const candidateBlobs = new Map<string, number>();

          for (const [digest, art] of parsedArtifactsByDigest.entries()) {
            if (batchSet.has(digest)) {
              if (art.kind === "stage") {
                for (const entry of Object.values(art.tree)) {
                  candidateBlobs.set(entry.sha256, entry.size);
                }
              }
            } else {
              for (const sha of collectArtifactTreeBlobHashes(art)) {
                stillReferencedBlobs.add(sha);
              }
            }
          }

          for (const f of this.sql
            .exec<{ sha256: string }>("SELECT DISTINCT sha256 FROM files")
            .toArray()) {
            stillReferencedBlobs.add(f.sha256);
          }

          for (const ub of orphansToProcess) {
            if (stillReferencedBlobs.has(ub.sha256)) {
              this.sql.exec(
                "DELETE FROM uploaded_blobs WHERE sha256 = ?",
                ub.sha256,
              );
            } else {
              candidateBlobs.set(ub.sha256, ub.size);
            }
          }

          // Phase 1B: Delete unreferenced inline_blobs & uploaded_blobs BEFORE inserting tombstones
          for (const [sha, size] of candidateBlobs.entries()) {
            if (stillReferencedBlobs.has(sha)) continue;
            const uploadedAt = this.readUploadedAtSync(sha);
            if (uploadedAt !== null && uploadedAt + orphanBlobGraceMs > nowMs) {
              continue;
            }
            const isInline = hasInlineBlobSync(this.sql, sha);
            if (isInline && (this.inFlightBlobs.get(sha) ?? 0) > 0) {
              reclaimable.push([sha, "inline", size]);
              continue;
            }
            if (isInline) {
              this.sql.exec("DELETE FROM inline_blobs WHERE sha256 = ?", sha);
              deletedInlineBlobs.push(sha);
              // Blobs this small are never in R2; larger ones may have a copy from under a lower inlineBlobMaxBytes.
              if (size <= MIN_INLINE_BLOB_MAX_BYTES) {
                this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
                continue;
              }
            }
            reclaimable.push([sha, "r2", size]);
            r2CandidateBlobs.push(sha);
          }
        }
        // Phase 1C: Delete heavy stage, artifact, and normalized projection rows FIRST so pages
        // are freed on the SQLite freelist before FTS5 segment updates and compact tombstone inserts.
        for (const st of batchStages) {
          this.sql.exec("DELETE FROM stages WHERE digest = ?", st.digest);
          this.sql.exec("DELETE FROM artifacts WHERE digest = ?", st.digest);
          this.sql.exec(
            "DELETE FROM artifact_policies WHERE artifact_digest = ?",
            st.digest,
          );
          this.sql.exec(
            "DELETE FROM artifact_delegations WHERE artifact_digest = ?",
            st.digest,
          );
        }
        for (const st of batchStages) {
          deleteFtsRowSync(this.sql, "stage", st.targetRef ?? "", st.digest);
          for (const parentDigest of st.protectedRefs) {
            if (!batchSet.has(parentDigest)) {
              this.sql.exec(
                "UPDATE stages SET protected_count = MAX(0, protected_count - 1) WHERE digest = ?",
                parentDigest,
              );
            }
          }
        }

        if (batchStages.length > 0) {
          this.sql.exec(
            "UPDATE policy_state SET expected_artifact_count = MAX(0, expected_artifact_count - ?) WHERE id = 1",
            batchStages.length,
          );
        }

        // Phase 2: Insert compact replay tombstones LAST (inside the SAME atomic transaction,
        // after heavy pages have been freed so SQLite can reuse freed B-tree pages under SQLITE_FULL!)
        for (const st of batchStages) {
          this.sql.exec(
            "INSERT OR REPLACE INTO gc_stage_tombstones (digest, deleted_at, reason) VALUES (?, ?, ?)",
            st.digest,
            nowMs,
            st.reason,
          );
        }

        // Every blob that outlives its last reference is recorded in the same transaction that removed the reference,
        // so a pin, an R2 failure, or an eviction can delay its deletion but never lose track of it.
        for (const [sha, storage, size] of reclaimable) {
          this.markReclaimableSync(sha, storage, size);
        }
        return {
          deletedStages: batchStages.map((s) => s.digest),
          deletedInlineBlobs,
          r2CandidateBlobs,
          prunedDeliveredOutboxCount,
        };
      });
    };

    const deletedStages: string[] = [];
    const deletedInlineBlobs: string[] = [];
    const r2CandidateSet = new Set<string>();
    let prunedDeliveredOutboxCount = 0;

    if (
      plannedStages.length > 0 ||
      expiredUploadedBlobs.length > 0 ||
      hasPrunableDeliveredOutbox
    ) {
      try {
        const res = executeAtomicGcBatchSync(
          plannedStages,
          expiredUploadedBlobs,
          defaultOutboxPruneLimit,
        );
        deletedStages.push(...res.deletedStages);
        deletedInlineBlobs.push(...res.deletedInlineBlobs);
        for (const sha of res.r2CandidateBlobs) r2CandidateSet.add(sha);
        prunedDeliveredOutboxCount += res.prunedDeliveredOutboxCount;
        for (const d of res.deletedStages) parsedArtifactsByDigest.delete(d);
      } catch (gcErr) {
        if (!isSqliteFullError(gcErr)) {
          throw gcErr;
        }
        // Full-batch transaction rolled back atomically by SQLite (zero partial state, zero missing tombstones).
        // Recovery Pass A: pure-DELETE transaction (ZERO inserts) to free expired telemetry, delivered outbox & orphan inline blobs.
        try {
          this.ctx.storage.transactionSync(() =>
            pruneExpiredTelemetrySync(this.sql, nowMs, limits),
          );
        } catch {
          // ignore
        }
        try {
          const pureDeleteRes = executeAtomicGcBatchSync(
            [],
            expiredUploadedBlobs,
            defaultOutboxPruneLimit,
          );
          deletedInlineBlobs.push(...pureDeleteRes.deletedInlineBlobs);
          for (const sha of pureDeleteRes.r2CandidateBlobs) {
            r2CandidateSet.add(sha);
          }
          prunedDeliveredOutboxCount += pureDeleteRes.prunedDeliveredOutboxCount;
        } catch (pureErr) {
          if (!isSqliteFullError(pureErr)) throw pureErr;
        }

        // Recovery Pass B: reverse-topological micro-batch fallback (halving down to 1 stage per atomic tx)
        let cursor = 0;
        let chunkSize = Math.max(1, Math.floor(plannedStages.length / 2));
        let sqliteFullBlocked = false;
        while (cursor < plannedStages.length) {
          const chunk = plannedStages.slice(cursor, cursor + chunkSize);
          try {
            const chunkRes = executeAtomicGcBatchSync(chunk, [], 0);
            deletedStages.push(...chunkRes.deletedStages);
            deletedInlineBlobs.push(...chunkRes.deletedInlineBlobs);
            for (const sha of chunkRes.r2CandidateBlobs) r2CandidateSet.add(sha);
            for (const d of chunkRes.deletedStages) {
              parsedArtifactsByDigest.delete(d);
            }
            cursor += chunk.length;
          } catch (chunkErr) {
            if (!isSqliteFullError(chunkErr)) throw chunkErr;
            if (chunkSize > 1) {
              chunkSize = Math.max(1, Math.floor(chunkSize / 2));
              continue;
            }
            sqliteFullBlocked = true;
            break;
          }
        }

        if (
          sqliteFullBlocked &&
          deletedStages.length === 0 &&
          deletedInlineBlobs.length === 0 &&
          prunedDeliveredOutboxCount === 0 &&
          r2CandidateSet.size === 0
        ) {
          this.persistCapacityBandSync("critical", nowMs);
          return err(
            capacityExceededError({
              resource: "storage",
              capacityBand: "critical",
              retryable: false,
              limitBytes: limits.operatingStorageBudgetBytes,
              message:
                "SQLite storage is full (SQLITE_FULL); stage cleanup rolled back cleanly without losing replay protection",
              nextAction:
                "Drain pending outbox events, prune delivered outbox rows, or contact an operator to expand storage capacity",
            }),
          );
        }
      }
    }

    for (const sha of deletedInlineBlobs) {
      this.verifiedBlobSizes.delete(sha);
    }

    const r2CandidateBlobs = Array.from(r2CandidateSet);
    const deletedR2Blobs: string[] = [];
    await mapWithConcurrency(
      r2CandidateBlobs,
      CF_MAX_OUTGOING_CONNECTIONS,
      async (sha) => {
        if (!this.isReclaimableSync(sha)) return;
        const r2Key = formatR2BlobKey(bedstoneId, sha);
        try {
          const head = await callR2("head", () =>
            this.env.BEDSTONE_BLOBS.head(r2Key),
          );
          if (!this.isReclaimableSync(sha)) return;
          if (head !== null) {
            const deletion = callR2("delete", () =>
              this.env.BEDSTONE_BLOBS.delete(r2Key),
            );
            this.activeR2DeletePromises.set(sha, deletion);
            try {
              await deletion;
            } finally {
              if (this.activeR2DeletePromises.get(sha) === deletion) {
                this.activeR2DeletePromises.delete(sha);
              }
            }
            deletedR2Blobs.push(sha);
          }
        } catch (error) {
          // The blob is still recorded as reclaimable, so the next pass retries it.
          if (error instanceof R2UnavailableError) return;
          throw error;
        }
        this.verifiedBlobSizes.delete(sha);
        this.sql.exec(
          "DELETE FROM uploaded_blobs WHERE sha256 = ? AND uploaded_at = 0",
          sha,
        );
      },
    );
    try {
      this.ctx.storage.transactionSync(() =>
        pruneExpiredTelemetrySync(this.sql, nowMs, limits),
      );
    } catch {
      // best-effort bounded telemetry pruning
    }

    try {
      this.refreshCapacityBandSync(nowMs);
    } catch {
      // ignore persistence errors under SQLITE_FULL
    }

    return ok({
      deletedStages,
      deletedInlineBlobs,
      deletedR2Blobs,
      prunedDeliveredOutboxCount,
    });
  }

  /** False once a blob is in use, referenced, or uploaded again since GC marked it. */
  private isReclaimableSync(sha256: string): boolean {
    return (
      (this.inFlightBlobs.get(sha256) ?? 0) === 0 &&
      this.readUploadedAtSync(sha256) === 0 &&
      !this.isBlobReferencedSync(sha256)
    );
  }

  /** Reads a bounded, cursor-paginated page of undelivered Claim-Check events from `event_outbox`. */
  async getPendingOutboxPage(
    req: GetPendingOutboxRequest = {},
  ): Promise<Result<PendingOutboxPage, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (
      req.cursor !== undefined &&
      (!Number.isSafeInteger(req.cursor) || req.cursor < 0)
    ) {
      return err({
        code: "InvalidManifest",
        message: "Outbox cursor must be a non-negative integer",
        path: "cursor",
      });
    }
    const rawLimit =
      req.limit !== undefined && Number.isFinite(req.limit)
        ? Math.trunc(req.limit)
        : DEFAULT_PENDING_OUTBOX_LIMIT;
    const limit = Math.min(Math.max(rawLimit, 1), MAX_PENDING_OUTBOX_LIMIT);
    const cursor = req.cursor ?? 0;

    const rows = this.sql
      .exec<OutboxRow>(
        "SELECT id, bedstone_id, seq, digest, kind, ref, actor_key_id, delegation_json, summary, occurred_at, delivered_at, attempts, last_error, dead_lettered_at FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL AND id > ? ORDER BY id ASC LIMIT ?",
        cursor,
        limit + 1,
      )
      .toArray();
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const nextCursor = hasMore ? pageRows[pageRows.length - 1]!.id : null;
    return ok({
      events: pageRows.map(outboxRowToClaimCheck),
      nextCursor,
      limit,
    });
  }

  /** Reads bounded undelivered Claim-Check events from `event_outbox`. */
  async getPendingOutbox(
    req: GetPendingOutboxRequest = {},
  ): Promise<Result<readonly ClaimCheckEvent[], BedstoneHostError>> {
    const pageRes = await this.getPendingOutboxPage(req);
    if (!pageRes.ok) return pageRes;
    return ok(pageRes.value.events);
  }

  /** Drains undelivered Claim-Check events via Queue binding or pluggable host callback. */
  async drainOutbox(
    req: DrainOutboxRequest = {},
  ): Promise<Result<DrainOutboxResult, BedstoneHostError>> {
    const emitter: BedstoneOutboxEmitter | null =
      this.customOutboxEmitter ??
      (this.env.BEDSTONE_EVENTS
        ? createQueueOutboxEmitter(this.env.BEDSTONE_EVENTS)
        : null);
    return this.drainOutboxWithEmitter(emitter, req);
  }

  /** Drains undelivered Claim-Check events using an explicit host callback emitter. */
  async drainOutboxWithEmitter(
    emitter: BedstoneOutboxEmitter | null,
    req: DrainOutboxRequest = {},
  ): Promise<Result<DrainOutboxResult, BedstoneHostError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      meter: "control",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (emitter === null && req.acknowledgeWithoutSink !== true && req.deadLetters !== "discard") {
      return err({
        code: "InvalidManifest",
        message:
          "No outbox emitter configured (bind BEDSTONE_EVENTS, register a custom outbox emitter, or pass acknowledgeWithoutSink: true)",
        path: "outbox",
      });
    }

    if (
      req.maxAttempts !== undefined &&
      (!Number.isSafeInteger(req.maxAttempts) || req.maxAttempts < 1)
    ) {
      return err({
        code: "InvalidManifest",
        message: "maxAttempts must be a positive safe integer",
        path: "maxAttempts",
      });
    }
    const maxAttempts = req.maxAttempts ?? DEFAULT_OUTBOX_MAX_ATTEMPTS;

    const limit = Math.min(Math.max(Math.trunc(req.limit ?? 100), 1), 1000);
    const deadLetters = this.settleDeadLettersSync(req.deadLetters, limit);
    const canSettle = emitter !== null || req.acknowledgeWithoutSink === true;
    const rows = this.sql
      .exec<OutboxRow>(
        "SELECT id, bedstone_id, seq, digest, kind, ref, actor_key_id, delegation_json, summary, occurred_at, delivered_at, attempts, last_error, dead_lettered_at FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL ORDER BY id ASC LIMIT ?",
        limit,
      )
      .toArray();

    const deliveredEvents: ClaimCheckEvent[] = [];
    let failedCount = 0;
    let deadLetteredCount = 0;
    const deliveredAt = this.resolveNowMs(req.nowMs);

    for (const row of canSettle ? rows : []) {
      const event = outboxRowToClaimCheck(row);
      if (emitter !== null) {
        try {
          await emitter.emit(event);
        } catch (emitError) {
          const nextAttempts = (row.attempts ?? 0) + 1;
          const errorMessage = (
            emitError instanceof Error ? emitError.message : String(emitError)
          ).slice(0, 1024);
          if (nextAttempts >= maxAttempts) {
            this.sql.exec(
              "UPDATE event_outbox SET attempts = ?, last_error = ?, dead_lettered_at = ? WHERE id = ? AND delivered_at IS NULL",
              nextAttempts,
              errorMessage,
              deliveredAt,
              row.id,
            );
            deadLetteredCount++;
          } else {
            this.sql.exec(
              "UPDATE event_outbox SET attempts = ?, last_error = ? WHERE id = ? AND delivered_at IS NULL",
              nextAttempts,
              errorMessage,
              row.id,
            );
          }
          failedCount++;
          continue;
        }
      }
      this.sql.exec(
        "UPDATE event_outbox SET delivered_at = ?, attempts = attempts + 1, last_error = NULL WHERE id = ? AND delivered_at IS NULL",
        deliveredAt,
        row.id,
      );
      deliveredEvents.push(event);
    }

    const remainingCount =
      this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL",
        )
        .toArray()[0]?.cnt ?? 0;
    this.pendingOutboxCountCache = remainingCount;

    return ok({
      deliveredCount: deliveredEvents.length,
      failedCount,
      deadLetteredCount,
      ...deadLetters,
      remainingCount,
      events: deliveredEvents,
    });
  }

  /** Gives events that ran out of delivery attempts a fresh start, or deletes them, oldest first. */
  private settleDeadLettersSync(
    action: DrainOutboxRequest["deadLetters"],
    limit: number,
  ): { readonly redrivenCount?: number; readonly discardedCount?: number } {
    if (action === undefined) return {};
    const selected = `id IN (
      SELECT id FROM event_outbox WHERE dead_lettered_at IS NOT NULL AND delivered_at IS NULL ORDER BY id ASC LIMIT ?
    ) RETURNING id`;
    if (action === "discard") {
      const deleted = this.sql.exec(`DELETE FROM event_outbox WHERE ${selected}`, limit).toArray();
      return { discardedCount: deleted.length };
    }
    const redriven = this.sql
      .exec(
        `UPDATE event_outbox SET dead_lettered_at = NULL, attempts = 0 WHERE ${selected}`,
        limit,
      )
      .toArray();
    return { redrivenCount: redriven.length };
  }

  /** Returns the latest host-signed checkpoint for this repository, if one has been emitted. */
  async getCheckpoint(
    req: ReadRequest = {},
  ): Promise<Result<GetCheckpointResponse, BedstoneHostError>> {
    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      // It has its own 404 for a repository without an inception.
      allowUninitialized: true,
      expectedBedstoneId: existingBedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (!existingBedstoneId) {
      return err({
        code: "BindingMismatch",
        message: "No checkpoint exists for an uninitialized repository",
        field: "checkpoint",
      });
    }

    const meta = this.readCheckpointMetaSync();
    if (meta.latestCheckpointJson === null || meta.latestCheckpointDigest === null) {
      return err({
        code: "BindingMismatch",
        message: "No signed checkpoint is currently available for this repository",
        field: "checkpoint",
      });
    }

    const parsedRes = parseStrictCanonicalJson(meta.latestCheckpointJson);
    if (!parsedRes.ok) {
      return err({
        code: "CorruptProjection",
        message: "Stored latest_checkpoint_json is corrupted; run verifyAndRebuild()",
        field: "checkpoint",
      });
    }
    const valRes = validateSignedCheckpoint(parsedRes.value, "$");
    if (!valRes.ok) {
      return err({
        code: "CorruptProjection",
        message: "Stored latest_checkpoint_json failed schema validation; run verifyAndRebuild()",
        field: "checkpoint",
      });
    }

    return ok({
      bedstoneId: existingBedstoneId,
      digest: meta.latestCheckpointDigest,
      checkpoint: valRes.value,
    });
  }

  private prepareBundleExportSync(): Result<
    {
      readonly bedstoneId: string;
      readonly artifacts: readonly SignedArtifact[];
      readonly referencedBlobHashes: ReadonlySet<string>;
      readonly checkpoint?: SignedCheckpoint;
      readonly checkpointDigest?: string;
    },
    BedstoneError
  > {
    const rows = this.readAllArtifactRowsSync();
    if (rows.length === 0) {
      return err({
        code: "InvalidManifest",
        message: "Cannot export bundle from an uninitialized repository",
      });
    }
    const bedstoneId = formatBedstoneId(rows[0]!.digest);
    const artifacts: SignedArtifact[] = [];
    const referencedBlobHashes = new Set<string>();

    for (const row of rows) {
      const parsedRes = parseStrictCanonicalJson(row.raw_json);
      if (!parsedRes.ok) {
        return err({
          code: "DigestMismatch",
          message: `Corrupted raw_json in artifact seq=${row.seq}`,
          expected: row.digest,
          target: `artifacts:${row.seq}`,
        });
      }
      const valRes = validateSignedArtifact(parsedRes.value);
      if (!valRes.ok) return valRes;
      artifacts.push(valRes.value);
      for (const sha of collectArtifactTreeBlobHashes(valRes.value)) {
        referencedBlobHashes.add(sha);
      }
    }

    let checkpoint: SignedCheckpoint | undefined;
    let checkpointDigest: string | undefined;
    const cpMeta = this.readCheckpointMetaSync();
    if (
      cpMeta.latestCheckpointJson !== null &&
      cpMeta.latestCheckpointDigest !== null
    ) {
      const cpParsed = parseStrictCanonicalJson(cpMeta.latestCheckpointJson);
      if (!cpParsed.ok) {
        return err({
          code: "CorruptProjection",
          message: "Corrupted latest_checkpoint_json during bundle export",
          field: "checkpoint",
        });
      }
      const cpVal = validateSignedCheckpoint(cpParsed.value, "$");
      if (!cpVal.ok) return cpVal;
      checkpoint = cpVal.value;
      checkpointDigest = cpMeta.latestCheckpointDigest;
    }

    return ok({
      bedstoneId,
      artifacts,
      referencedBlobHashes,
      ...(checkpoint !== undefined ? { checkpoint, checkpointDigest } : {}),
    });
  }

  private createStrictStreamingBlobPort(
    bedstoneId: string,
    missingTracker: { sha: string | null },
  ): BlobStorePort {
    const basePort = createDoBlobStorePort({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bedstoneId,
      inlineBlobMaxBytes: this.resolvedLimits.inlineBlobMaxBytes,
    });
    return {
      async get(sha256: string): Promise<Uint8Array | null> {
        const bytes = await basePort.get(sha256);
        if (bytes === null) {
          missingTracker.sha = sha256;
        }
        return bytes;
      },
      put: basePort.put,
      has: basePort.has,
    };
  }

  /** Exports a deterministic NDJSON bundle via @bedstone/core containing all artifacts and verified blobs. */
  async exportBundle(
    req: ReadRequest = {},
  ): Promise<Result<ExportBundleResponse, BedstoneHostError>> {
    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: existingBedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const slotRes = this.acquireHeavySlot(this.bundleReservations);
    if (!slotRes.ok) return slotRes;
    try {
      return await this.withTypedR2Errors(() => this.executeExportBundle());
    } finally {
      slotRes.value.release();
    }
  }

  private async executeExportBundle(): Promise<
    Result<ExportBundleResponse, BedstoneHostError>
  > {
    const prepRes = this.prepareBundleExportSync();
    if (!prepRes.ok) return prepRes;
    const {
      bedstoneId,
      artifacts,
      referencedBlobHashes,
      checkpoint,
      checkpointDigest,
    } = prepRes.value;

    const releasePins = this.pinInFlightBlobs(referencedBlobHashes);
    try {
      await this.awaitActiveR2Deletes(referencedBlobHashes);
      const missing = { sha: null as string | null };
      const blobPort = this.createStrictStreamingBlobPort(bedstoneId, missing);
      const chunks: string[] = [];
      for await (const chunk of encodeBundleStream({
        artifacts,
        blobs: blobPort,
        ...(checkpoint !== undefined ? { checkpoint } : {}),
        crypto: this.cryptoPort,
      })) {
        if (!chunk.ok) return chunk;
        if (missing.sha !== null) {
          return err({
            code: "DigestMismatch",
            message: `Missing referenced blob ${missing.sha} during bundle export`,
            expected: missing.sha,
            target: `blob:${missing.sha}`,
          });
        }
        chunks.push(chunk.value);
      }
      if (missing.sha !== null) {
        return err({
          code: "DigestMismatch",
          message: `Missing referenced blob ${missing.sha} during bundle export`,
          expected: missing.sha,
          target: `blob:${missing.sha}`,
        });
      }
      const ndjson = chunks.join("");
      const bundleSha = await sha256Hex(ndjson, this.cryptoPort);
      return ok({
        bedstoneId,
        ndjson,
        artifactCount: artifacts.length,
        blobCount: referencedBlobHashes.size,
        sha256: bundleSha,
        ...(checkpoint !== undefined && checkpointDigest !== undefined
          ? {
              checkpointDigest,
              checkpointVersion: checkpoint.checkpoint_version,
            }
          : {}),
      });
    } finally {
      releasePins();
    }
  }

  /**
   * Streams GET /bundle via encodeBundleStream -> ReadableStream to avoid double-buffering
   * giant NDJSON bundles in Workers isolate RAM while failing closed and emitting x-bedstone-bundle-sha256.
   */
  private async handleGetBundleHttp(
    request: Request,
    token?: string,
  ): Promise<Response> {
    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: existingBedstoneId ?? undefined,
    });
    if (!authRes.ok) return resultToHttpResponse(authRes);

    const prepRes = this.prepareBundleExportSync();
    if (!prepRes.ok) return resultToHttpResponse(prepRes);
    const { bedstoneId, artifacts, referencedBlobHashes, checkpoint } =
      prepRes.value;

    const DigestStreamCtor = (
      crypto as unknown as {
        DigestStream?: new (algorithm: string) => WritableStream<Uint8Array> & {
          readonly digest: Promise<ArrayBuffer>;
        };
      }
    ).DigestStream;

    if (typeof DigestStreamCtor !== "function") {
      const res = await this.exportBundle({ token });
      if (!res.ok) return resultToHttpResponse(res);
      const etag = `"${res.value.sha256}"`;
      if (ifNoneMatchMatches(request, etag)) {
        return new Response(null, {
          status: 304,
          headers: {
            etag,
            "cache-control": "no-cache",
            "x-bedstone-id": res.value.bedstoneId,
            "x-bedstone-bundle-sha256": res.value.sha256,
          },
        });
      }
      return new Response(res.value.ndjson, {
        status: 200,
        headers: {
          "content-type": "application/x-ndjson; charset=utf-8",
          etag,
          "cache-control": "no-cache",
          "x-bedstone-id": res.value.bedstoneId,
          "x-bedstone-bundle-sha256": res.value.sha256,
        },
      });
    }

    const slotRes = this.acquireHeavySlot(this.bundleReservations);
    if (!slotRes.ok) return resultToHttpResponse(slotRes);
    const releaseBlobPins = this.pinInFlightBlobs(referencedBlobHashes);
    const releasePins = () => {
      releaseBlobPins();
      slotRes.value.release();
    };
    let pinsTransferred = false;
    try {
      await this.awaitActiveR2Deletes(referencedBlobHashes);
      const encoder = new TextEncoder();

      // Pass 1: O(1)-RAM streaming integrity & SHA-256 computation via DigestStream
      // so missing/tampered blobs fail closed with HTTP 422 before sending HTTP 200.
      const digestStream = new DigestStreamCtor("SHA-256");
      const writer = digestStream.getWriter();
      const missingPass1 = { sha: null as string | null };
      const portPass1 = this.createStrictStreamingBlobPort(bedstoneId, missingPass1);
      for await (const chunk of encodeBundleStream({
        artifacts,
        blobs: portPass1,
        ...(checkpoint !== undefined ? { checkpoint } : {}),
        crypto: this.cryptoPort,
      })) {
        if (!chunk.ok) {
          await writer.abort().catch(() => {});
          return resultToHttpResponse(chunk);
        }
        if (missingPass1.sha !== null) {
          await writer.abort().catch(() => {});
          return resultToHttpResponse(
            err({
              code: "DigestMismatch",
              message: `Missing referenced blob ${missingPass1.sha} during bundle export`,
              expected: missingPass1.sha,
              target: `blob:${missingPass1.sha}`,
            }),
          );
        }
        await writer.write(encoder.encode(chunk.value));
      }
      if (missingPass1.sha !== null) {
        await writer.abort().catch(() => {});
        return resultToHttpResponse(
          err({
            code: "DigestMismatch",
            message: `Missing referenced blob ${missingPass1.sha} during bundle export`,
            expected: missingPass1.sha,
            target: `blob:${missingPass1.sha}`,
          }),
        );
      }
      await writer.close();
      const bundleSha = bytesToHex(new Uint8Array(await digestStream.digest));
      const etag = `"${bundleSha}"`;

      if (ifNoneMatchMatches(request, etag)) {
        return new Response(null, {
          status: 304,
          headers: {
            etag,
            "cache-control": "no-cache",
            "x-bedstone-id": bedstoneId,
            "x-bedstone-bundle-sha256": bundleSha,
          },
        });
      }

      // Pass 2: lazy ReadableStream directly from encodeBundleStream (zero full-bundle buffering).
      const missingPass2 = { sha: null as string | null };
      const portPass2 = this.createStrictStreamingBlobPort(bedstoneId, missingPass2);
      const gen = encodeBundleStream({
        artifacts,
        blobs: portPass2,
        ...(checkpoint !== undefined ? { checkpoint } : {}),
        crypto: this.cryptoPort,
      });
      let released = false;
      let stallTimer: ReturnType<typeof setTimeout> | undefined;
      const releaseOnce = () => {
        clearTimeout(stallTimer ?? null);
        if (!released) {
          released = true;
          releasePins();
        }
      };
      // An abandoned download must not hold its export slot and keep GC away from its blobs for good.
      const dropIfReaderStalls = (
        controller: ReadableStreamDefaultController<Uint8Array>,
      ) => {
        clearTimeout(stallTimer ?? null);
        stallTimer = setTimeout(() => {
          releaseOnce();
          controller.error(new Error("Bundle reader stopped reading"));
          void gen.return(undefined);
        }, BUNDLE_READER_STALL_MS);
      };

      const body = new ReadableStream<Uint8Array>({
        start(controller) {
          dropIfReaderStalls(controller);
        },
        async pull(controller) {
          clearTimeout(stallTimer ?? null);
          try {
            const next = await gen.next();
            if (released) return;
            if (missingPass2.sha !== null) {
              releaseOnce();
              controller.error(
                new Error(
                  `Missing referenced blob ${missingPass2.sha} during bundle export`,
                ),
              );
              return;
            }
            if (next.done) {
              releaseOnce();
              controller.close();
              return;
            }
            if (!next.value.ok) {
              releaseOnce();
              controller.error(new Error(next.value.error.message));
              return;
            }
            controller.enqueue(encoder.encode(next.value.value));
            dropIfReaderStalls(controller);
          } catch (e) {
            releaseOnce();
            controller.error(e);
          }
        },
        async cancel() {
          releaseOnce();
          await gen.return(undefined);
        },
      });
      pinsTransferred = true;
      return new Response(body, {
        status: 200,
        headers: {
          "content-type": "application/x-ndjson; charset=utf-8",
          etag,
          "cache-control": "no-cache",
          "x-bedstone-id": bedstoneId,
          "x-bedstone-bundle-sha256": bundleSha,
        },
      });
    } finally {
      if (!pinsTransferred) {
        releasePins();
      }
    }
  }

  /** Refuses a request before its handler runs, recording the refusal as host telemetry. */
  private async refuseIngress(
    error: BedstoneHostError,
    preAuth: boolean,
  ): Promise<Response> {
    await this.recordTelemetryRefusalAndNotify(
      this.clockPort.now(),
      classifyTelemetryRefusal(error),
      preAuth,
    );
    return resultToHttpResponse(err(error));
  }

  private async handleArtifactPostHttp(
    request: Request,
    token: string | undefined,
    route: "/inception" | "/artifacts",
  ): Promise<Response> {
    const limits = this.resolvedLimits;
    const band = this.readPersistedCapacityBandSync();
    const declared = checkDeclaredBodySize(
      request,
      limits.maxJsonRequestBytes,
      "json_body",
      band,
    );
    if (!declared.ok) return this.refuseIngress(declared.error, true);

    const earlyAuth = await this.authorize({
      token,
      requiredScope:
        route === "/inception" ? "promote" : ["stage", "append", "promote"],
      meter: null,
      allowUninitialized: true,
      expectedBedstoneId:
        route === "/inception"
          ? undefined
          : this.getInitializedBedstoneIdSync() ?? undefined,
    });
    if (!earlyAuth.ok) {
      await discardBody(request, limits.maxJsonRequestBytes, limits);
      return resultToHttpResponse(earlyAuth);
    }

    const bodyRes = await this.bodyIntake.read(
      request,
      limits.maxJsonRequestBytes,
      "json_body",
      limits,
      band,
    );
    if (!bodyRes.ok) return this.refuseIngress(bodyRes.error, false);
    const { bytes, reservation } = bodyRes.value;
    try {
      const rawBody: unknown = JSON.parse(new TextDecoder().decode(bytes));
      if (!isPlainJsonObject(rawBody)) {
        return await this.refuseIngress(
          {
            code: "InvalidManifest",
            message: "Request body must be a JSON object",
          },
          false,
        );
      }
      const blobs = decodeBase64UrlBlobMap(
        rawBody["blobs"],
        limits.maxJsonRequestBytes,
        limits.maxBlobMapEntries,
        band,
      );
      if (!blobs.ok) return await this.refuseIngress(blobs.error, false);
      // Never trust client-supplied enforceClockWindow, requireActivePolicyHead, or expectedPolicyRef on public HTTP ingress.
      return resultToHttpResponse(
        await this.submitArtifactInternal(
          {
            artifact:
              route === "/inception"
                ? rawBody["artifact"]
                : rawBody["artifact"] ?? rawBody["manifest"],
            rawJson:
              typeof rawBody["rawJson"] === "string"
                ? rawBody["rawJson"]
                : undefined,
            blobs: blobs.value,
            enforceClockWindow: true,
            requireActivePolicyHead: true,
            token,
          },
          reservation,
        ),
        201,
      );
    } finally {
      reservation.release();
    }
  }

  private async handleBlobPutHttp(
    request: Request,
    token: string | undefined,
    searchParams: URLSearchParams,
  ): Promise<Response> {
    const limits = this.resolvedLimits;
    const band = this.readPersistedCapacityBandSync();
    const declared = checkDeclaredBodySize(
      request,
      limits.maxBlobRequestBytes,
      "blob_body",
      band,
    );
    if (!declared.ok) return this.refuseIngress(declared.error, true);

    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    if (existingBedstoneId === null) {
      await discardBody(request, limits.maxBlobRequestBytes, limits);
      return resultToHttpResponse(
        err({
          code: "InvalidManifest",
          message:
            "Repository has not been initialized with an inception artifact",
        }),
      );
    }
    const earlyAuth = await this.authorize({
      token,
      requiredScope: ["stage", "append", "promote"],
      meter: null,
      expectedBedstoneId: existingBedstoneId,
    });
    if (!earlyAuth.ok) {
      await discardBody(request, limits.maxBlobRequestBytes, limits);
      return resultToHttpResponse(earlyAuth);
    }

    const bodyRes = await this.bodyIntake.read(
      request,
      limits.maxBlobRequestBytes,
      "blob_body",
      limits,
      band,
    );
    if (!bodyRes.ok) return this.refuseIngress(bodyRes.error, false);
    const { bytes, reservation } = bodyRes.value;
    try {
      return resultToHttpResponse(
        await this.putBlobInternal(
          {
            bytes,
            expectedSha256: searchParams.get("sha256") ?? undefined,
            bedstoneId: searchParams.get("bedstoneId") ?? undefined,
            token,
          },
          reservation,
        ),
        201,
      );
    } finally {
      reservation.release();
    }
  }

  /** HTTP fetch handler inside the Durable Object for RESTful Worker routing. */
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const token = extractBearerToken(request) ?? undefined;
    const method = request.method.toUpperCase();
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    if (decodePathname(pathname) === null) {
      return resultToHttpResponse(err(invalidPathEncodingError()));
    }

    try {
      const edgeLookup = request.headers.get(EDGE_BLOB_LOOKUP_HEADER) === "1";

      if (method === "GET" && (pathname === "/resources" || pathname === "/health")) {
        return resultToHttpResponse(await this.getResourceStatus({ token }));
      }

      if (method === "GET" && pathname === "/telemetry/proposal-activity") {
        const windowSecondsRes = parseStrictPosIntParam(
          url.searchParams.get("windowSeconds"),
          "windowSeconds",
        );
        if (!windowSecondsRes.ok) return resultToHttpResponse(windowSecondsRes);
        const sinceMsRes = parseStrictNonNegIntParam(
          url.searchParams.get("sinceMs"),
          "sinceMs",
        );
        if (!sinceMsRes.ok) return resultToHttpResponse(sinceMsRes);
        const limitRes = parseStrictPosIntParam(
          url.searchParams.get("limit"),
          "limit",
        );
        if (!limitRes.ok) return resultToHttpResponse(limitRes);
        return resultToHttpResponse(
          await this.getProposalActivity({
            ...(windowSecondsRes.value !== undefined
              ? { windowSeconds: windowSecondsRes.value }
              : {}),
            ...(sinceMsRes.value !== undefined
              ? { sinceMs: sinceMsRes.value }
              : {}),
            ...(limitRes.value !== undefined ? { limit: limitRes.value } : {}),
            token,
          }),
        );
      }

      if (method === "DELETE" && pathname === "/telemetry/proposal-activity") {
        return resultToHttpResponse(await this.purgeTelemetry({ token }));
      }

      if (
        method === "POST" &&
        (pathname === "/inception" || pathname === "/artifacts")
      ) {
        return await this.handleArtifactPostHttp(request, token, pathname);
      }

      if (method === "PUT" && pathname === "/blobs") {
        return await this.handleBlobPutHttp(request, token, url.searchParams);
      }
      if (method === "GET" && pathname.startsWith("/blobs/")) {
        const sha256 = decodeURIComponent(pathname.slice("/blobs/".length));
        const cacheControl = "private, max-age=31536000, immutable";
        if (edgeLookup) {
          const bedstoneId = this.getInitializedBedstoneIdSync();
          const authRes = await this.authorize({
            token,
            requiredScope: "read",
            meter: "read",
            expectedBedstoneId: bedstoneId ?? undefined,
          });
          if (!authRes.ok) return resultToHttpResponse(authRes);
          const size = this.readLiveR2BlobSizeSync(sha256);
          if (bedstoneId !== null && size !== null) {
            const etag = `"${sha256}"`;
            const headers = {
              etag,
              "cache-control": cacheControl,
              "x-bedstone-sha256": sha256,
              "x-bedstone-storage": "r2",
            };
            if (ifNoneMatchMatches(request, etag)) {
              return new Response(null, { status: 304, headers });
            }
            return new Response(null, {
              status: 200,
              headers: {
                ...headers,
                "content-type": "application/octet-stream",
                [EDGE_BLOB_BEDSTONE_ID_HEADER]: bedstoneId,
                [EDGE_BLOB_SIZE_HEADER]: String(size),
              },
            });
          }
        }
        const res = await this.getBlob({ sha256, token });
        if (!res.ok) return resultToHttpResponse(res);
        if (res.value === null) {
          return jsonResponse(
            { ok: false, error: { code: "InvalidManifest", message: "Blob not found" } },
            404,
          );
        }
        const etag = `"${res.value.sha256}"`;
        if (ifNoneMatchMatches(request, etag)) {
          return new Response(null, {
            status: 304,
            headers: {
              etag,
              "cache-control": cacheControl,
              "x-bedstone-sha256": res.value.sha256,
              "x-bedstone-storage": res.value.storage,
            },
          });
        }
        return new Response(res.value.bytes, {
          status: 200,
          headers: {
            "content-type": "application/octet-stream",
            etag,
            "cache-control": cacheControl,
            "x-bedstone-sha256": res.value.sha256,
            "x-bedstone-storage": res.value.storage,
          },
        });
      }

      if (method === "GET" && pathname === "/refs") {
        const res = await this.getRefs({ token });
        if (!res.ok) return resultToHttpResponse(res);
        const etag = await this.computeRefsEtag(res.value);
        if (ifNoneMatchMatches(request, etag)) {
          return new Response(null, {
            status: 304,
            headers: {
              etag,
              "cache-control": "no-cache",
            },
          });
        }
        return jsonResponse(res, 200, {
          etag,
          "cache-control": "no-cache",
        });
      }

      if (method === "GET" && pathname === "/state") {
        const includeTreesRes = parseStrictBoolParam(
          url.searchParams.get("includeTrees"),
          "includeTrees",
          true,
        );
        if (!includeTreesRes.ok) return resultToHttpResponse(includeTreesRes);
        return resultToHttpResponse(
          await this.getState({ token, includeTrees: includeTreesRes.value }),
        );
      }

      if (method === "GET" && pathname === "/files") {
        const ref = url.searchParams.get("ref") ?? "main";
        const prefix = url.searchParams.get("prefix") ?? undefined;
        const inlineRes = parseStrictBoolParam(
          url.searchParams.get("inline"),
          "inline",
          false,
        );
        if (!inlineRes.ok) return resultToHttpResponse(inlineRes);
        const limitRes = parseStrictPosIntParam(
          url.searchParams.get("limit"),
          "limit",
        );
        if (!limitRes.ok) return resultToHttpResponse(limitRes);
        const cursor = url.searchParams.get("cursor") ?? undefined;
        const res = await this.listFiles({
          ref,
          ...(prefix !== undefined ? { prefix } : {}),
          inline: inlineRes.value,
          ...(limitRes.value !== undefined ? { limit: limitRes.value } : {}),
          ...(cursor !== undefined ? { cursor } : {}),
          token,
        });
        if (!res.ok) return resultToHttpResponse(res);
        if (res.value === null) {
          return jsonResponse(
            { ok: false, error: { code: "InvalidManifest", message: `Ref "${ref}" not found` } },
            404,
          );
        }
        return jsonResponse(res, 200);
      }

      if (method === "GET" && pathname.startsWith("/files/")) {
        const filePath = decodeURIComponent(pathname.slice("/files/".length));
        const ref = url.searchParams.get("ref") ?? "main";
        const includeContent = url.searchParams.get("meta") !== "true";

        // Fast-path conditional revalidation before pulling inline/R2 blob bytes
        if (
          request.headers.get("if-none-match") !== null ||
          (edgeLookup && includeContent)
        ) {
          const metaRes = await this.getFile({
            ref,
            path: filePath,
            includeContent: false,
            token,
          });
          if (!metaRes.ok) return resultToHttpResponse(metaRes);
          if (metaRes.value === null) {
            return jsonResponse(
              { ok: false, error: { code: "InvalidManifest", message: "File not found" } },
              404,
            );
          }
          const etag = `"${metaRes.value.entry.sha256}"`;
          if (ifNoneMatchMatches(request, etag)) {
            return new Response(null, {
              status: 304,
              headers: {
                etag,
                "cache-control": "no-cache",
                "x-bedstone-sha256": metaRes.value.entry.sha256,
                "x-bedstone-mode": metaRes.value.entry.mode,
              },
            });
          }
          if (!includeContent) {
            return jsonResponse(metaRes, 200, {
              etag,
              "cache-control": "no-cache",
            });
          }
          const { sha256, size, mode } = metaRes.value.entry;
          const bedstoneId = this.getInitializedBedstoneIdSync();
          if (
            edgeLookup &&
            bedstoneId !== null &&
            !hasInlineBlobSync(this.sql, sha256)
          ) {
            return new Response(null, {
              status: 200,
              headers: {
                "content-type": "application/octet-stream",
                etag,
                "cache-control": "no-cache",
                "x-bedstone-sha256": sha256,
                "x-bedstone-mode": mode,
                "x-bedstone-storage": "r2",
                [EDGE_BLOB_BEDSTONE_ID_HEADER]: bedstoneId,
                [EDGE_BLOB_SIZE_HEADER]: String(size),
              },
            });
          }
        }

        const res = await this.getFile({
          ref,
          path: filePath,
          includeContent,
          token,
        });
        if (!res.ok) return resultToHttpResponse(res);
        if (res.value === null) {
          return jsonResponse(
            { ok: false, error: { code: "InvalidManifest", message: "File not found" } },
            404,
          );
        }
        const etag = `"${res.value.entry.sha256}"`;
        if (includeContent && res.value.bytes) {
          return new Response(res.value.bytes, {
            status: 200,
            headers: {
              "content-type": "application/octet-stream",
              etag,
              "cache-control": "no-cache",
              "x-bedstone-sha256": res.value.entry.sha256,
              "x-bedstone-mode": res.value.entry.mode,
              ...(res.value.storage
                ? { "x-bedstone-storage": res.value.storage }
                : {}),
            },
          });
        }
        return jsonResponse(res, 200, {
          etag,
          "cache-control": "no-cache",
        });
      }

      if (method === "GET" && pathname === "/history") {
        const refParam = url.searchParams.get("ref") ?? undefined;
        const kindParams = url.searchParams.getAll("kind");
        const kinds: string[] = [];
        for (const kp of kindParams) {
          for (const part of kp.split(",")) {
            const trimmed = part.trim();
            if (trimmed.length > 0) kinds.push(trimmed);
          }
        }
        const limitRes = parseStrictPosIntParam(
          url.searchParams.get("limit"),
          "limit",
        );
        if (!limitRes.ok) return resultToHttpResponse(limitRes);
        const cursorRes = parseStrictPosIntParam(
          url.searchParams.get("cursor"),
          "cursor",
        );
        if (!cursorRes.ok) return resultToHttpResponse(cursorRes);
        const reverseRes = parseStrictBoolParam(
          url.searchParams.get("reverse"),
          "reverse",
          false,
        );
        if (!reverseRes.ok) return resultToHttpResponse(reverseRes);

        return resultToHttpResponse(
          await this.getHistory({
            ...(refParam !== undefined ? { ref: refParam } : {}),
            ...(kinds.length > 0 ? { kind: kinds as ArtifactKind[] } : {}),
            ...(limitRes.value !== undefined ? { limit: limitRes.value } : {}),
            ...(cursorRes.value !== undefined ? { cursor: cursorRes.value } : {}),
            reverse: reverseRes.value,
            token,
          }),
        );
      }

      if (method === "GET" && pathname === "/diff") {
        const fromParam = url.searchParams.get("from");
        const toParam = url.searchParams.get("to");
        if (fromParam === null || fromParam.trim().length === 0) {
          return resultToHttpResponse(
            err({
              code: "InvalidManifest",
              message: 'Missing required query parameter "from"',
              path: "from",
            }),
          );
        }
        if (toParam === null || toParam.trim().length === 0) {
          return resultToHttpResponse(
            err({
              code: "InvalidManifest",
              message: 'Missing required query parameter "to"',
              path: "to",
            }),
          );
        }
        const diffRes = await this.diffInternal({
          from: fromParam,
          to: toParam,
          token,
        });
        if (!diffRes.ok) {
          return jsonResponse(
            { ok: false, error: diffRes.error },
            diffRes.notFound ? 404 : bedstoneErrorToHttpStatus(diffRes.error),
          );
        }
        return jsonResponse({ ok: true, value: diffRes.value }, 200);
      }

      if (method === "GET" && pathname === "/search") {
        const q = url.searchParams.get("q") ?? "";
        if (q.length > MAX_SEARCH_QUERY_CHARS) {
          return resultToHttpResponse(
            err({
              code: "InvalidManifest",
              message: `Search query exceeds maximum length of ${MAX_SEARCH_QUERY_CHARS} characters`,
              path: "query",
            }),
          );
        }
        const kindParam = url.searchParams.get("kind") as SearchEntityKind | null;
        const refParam = url.searchParams.get("ref") ?? undefined;
        const limitParam = url.searchParams.get("limit");
        const limit =
          limitParam !== null ? Number.parseInt(limitParam, 10) : undefined;
        return resultToHttpResponse(
          await this.search({
            query: q,
            ...(kindParam ? { kind: kindParam } : {}),
            ...(refParam ? { ref: refParam } : {}),
            ...(limit !== undefined && Number.isFinite(limit) ? { limit } : {}),
            token,
          }),
        );
      }

      if (method === "POST" && pathname === "/verify-and-rebuild") {
        return resultToHttpResponse(await this.verifyAndRebuild({ token }));
      }

      if (method === "POST" && pathname === "/gc-stages") {
        // Never accept caller-supplied ?nowMs= on public HTTP /gc-stages; always use the DO clock.
        return resultToHttpResponse(
          await this.gcStages({
            token,
          }),
        );
      }

      if (method === "POST" && pathname === "/drain-outbox") {
        const limitParam = url.searchParams.get("limit");
        const limit =
          limitParam !== null ? Number.parseInt(limitParam, 10) : undefined;
        const deadLetters = url.searchParams.get("deadLetters");
        if (deadLetters !== null && deadLetters !== "retry" && deadLetters !== "discard") {
          return resultToHttpResponse(
            err({
              code: "InvalidManifest",
              message: 'deadLetters must be "retry" or "discard"',
              path: "deadLetters",
            }),
          );
        }
        return resultToHttpResponse(
          await this.drainOutbox({
            ...(deadLetters !== null ? { deadLetters } : {}),
            ...(limit !== undefined && Number.isFinite(limit) ? { limit } : {}),
            token,
          }),
        );
      }

      if (method === "GET" && pathname === "/outbox") {
        const limitParam = url.searchParams.get("limit");
        let limit: number | undefined;
        if (limitParam !== null) {
          if (!/^-?\d+$/.test(limitParam)) {
            return resultToHttpResponse(
              err({
                code: "InvalidManifest",
                message: "Outbox limit must be an integer",
                path: "limit",
              }),
            );
          }
          limit = Number.parseInt(limitParam, 10);
        }
        const cursorParam = url.searchParams.get("cursor");
        let cursor: number | undefined;
        if (cursorParam !== null) {
          if (!/^\d+$/.test(cursorParam)) {
            return resultToHttpResponse(
              err({
                code: "InvalidManifest",
                message: "Outbox cursor must be a non-negative integer",
                path: "cursor",
              }),
            );
          }
          cursor = Number.parseInt(cursorParam, 10);
        }
        const pageRes = await this.getPendingOutboxPage({
          ...(limit !== undefined ? { limit } : {}),
          ...(cursor !== undefined ? { cursor } : {}),
          token,
        });
        if (!pageRes.ok) {
          return resultToHttpResponse(pageRes);
        }
        return jsonResponse(
          {
            ok: true,
            value: pageRes.value.events,
            nextCursor: pageRes.value.nextCursor,
            limit: pageRes.value.limit,
          },
          200,
          pageRes.value.nextCursor !== null
            ? { "x-bedstone-next-cursor": String(pageRes.value.nextCursor) }
            : undefined,
        );
      }

      const stageGatesMatch = /^\/stages\/([^/]+)\/gates$/.exec(pathname);
      if (method === "GET" && stageGatesMatch) {
        let rawDigest: string;
        try {
          rawDigest = decodeURIComponent(stageGatesMatch[1]!);
        } catch {
          return resultToHttpResponse(
            err({
              code: "InvalidManifest",
              message: "Invalid percent-encoding in stage digest",
              path: "stageDigest",
            }),
          );
        }
        const refParam = url.searchParams.get("ref") ?? undefined;
        const res = await this.getStageGates({
          stageDigest: rawDigest,
          ...(refParam !== undefined ? { ref: refParam } : {}),
          token,
        });
        if (!res.ok) {
          const isNotFound =
            res.error.code === "BindingMismatch" &&
            res.error.field === "stage_digest";
          return jsonResponse(
            res,
            isNotFound ? 404 : bedstoneErrorToHttpStatus(res.error),
          );
        }
        return jsonResponse(res, 200);
      }

      if (method === "GET" && pathname === "/checkpoint") {
        const res = await this.getCheckpoint({ token });
        if (!res.ok) {
          const isNotFound =
            res.error.code === "BindingMismatch" &&
            res.error.field === "checkpoint";
          return jsonResponse(
            res,
            isNotFound ? 404 : bedstoneErrorToHttpStatus(res.error),
          );
        }
        const etag = `"${res.value.digest}"`;
        if (ifNoneMatchMatches(request, etag)) {
          return new Response(null, {
            status: 304,
            headers: {
              etag,
              "cache-control": "no-cache",
            },
          });
        }
        return jsonResponse(res, 200, {
          etag,
          "cache-control": "no-cache",
        });
      }

      if (method === "GET" && pathname === "/bundle") {
        const res = await this.withTypedR2Errors(async () =>
          ok(await this.handleGetBundleHttp(request, token)),
        );
        return res.ok ? res.value : resultToHttpResponse(res);
      }

      return jsonResponse(
        {
          ok: false,
          error: {
            code: "InvalidManifest",
            message: `Unknown route ${method} ${pathname}`,
          },
        },
        404,
      );
    } catch (e) {
      if (e instanceof SyntaxError) {
        if (
          method === "POST" &&
          (pathname === "/artifacts" || pathname === "/inception")
        ) {
          await this.recordTelemetryRefusalAndNotify(
            this.clockPort.now(),
            "ProtocolRejected",
            false,
          );
        }
        return jsonResponse(
          {
            ok: false,
            error: {
              code: "InvalidManifest",
              message: "Invalid JSON request payload",
            },
          },
          400,
        );
      }
      return jsonResponse(
        {
          ok: false,
          error: {
            code: "CorruptProjection",
            message: "Internal server error",
          },
        },
        500,
      );
    }
  }
}
