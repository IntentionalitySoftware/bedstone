import { DurableObject } from "cloudflare:workers";
import {
  ARTIFACT_KINDS,
  base64UrlToBytes,
  bytesToHex,
  canonicalizeJcs,
  canonicalPublicKeyFingerprint,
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
  getApplicableApprovalGates,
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
  createDoBlobStorePort,
  fetchVerifiedBlob,
  formatR2BlobKey,
  hasInlineBlobSync,
  storeBlob,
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
  applyVerifiedArtifactSync,
  detectProjectionDivergenceSync,
  querySearchFtsSync,
  readRefsSummarySync,
  readRepoStateResponseSync,
  rebuildDerivedProjectionsSync,
  type PreservedCheckpointState,
} from "./projection-sql.js";
import { initializeSchema, sqlBlobToUint8Array } from "./schema.js";
import {
  extractBearerToken,
  requiredScopeForArtifactKind,
  verifyCapabilityToken,
} from "./tokens.js";
import {
  bedstoneErrorToHttpStatus,
  DEFAULT_ORPHAN_BLOB_GRACE_MS,
  DEFAULT_OUTBOX_MAX_ATTEMPTS,
  INLINE_BLOB_MAX_BYTES,
  LIST_FILES_DEFAULT_LIMIT,
  LIST_FILES_MAX_INLINE_BYTES,
  LIST_FILES_MAX_INLINE_FILES,
  LIST_FILES_MAX_META_FILES,
  MAX_BLOB_MAP_ENTRIES,
  MAX_BLOB_REQUEST_BYTES,
  MAX_JSON_REQUEST_BYTES,
  MAX_SEARCH_QUERY_CHARS,
  type AdminRequest,
  type BedstoneEnv,
  type BedstoneOutboxEmitter,
  type CapabilityScope,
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
  DEFAULT_PENDING_OUTBOX_LIMIT,
  MAX_PENDING_OUTBOX_LIMIT,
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
  result: Result<T, BedstoneError>,
  okStatus = 200,
): Response {
  if (!result.ok) {
    return jsonResponse(result, bedstoneErrorToHttpStatus(result.error));
  }
  return jsonResponse(result, okStatus);
}

const MAX_REBUILD_ATTEMPTS = 4;
const MAX_CHECKPOINT_TX_ATTEMPTS = 4;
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
): Promise<Result<CryptoKey, BedstoneError>> {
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

function payloadTooLargeResponse(maxBytes: number): Response {
  return jsonResponse(
    {
      ok: false,
      error: {
        code: "InvalidManifest",
        message: `Request body exceeds maximum allowed size of ${maxBytes} bytes`,
      },
    },
    413,
  );
}

function checkContentLengthHeader(
  request: Request,
  maxBytes: number,
): Response | null {
  const raw = request.headers.get("content-length");
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (Number.isFinite(parsed) && parsed > maxBytes) {
    return payloadTooLargeResponse(maxBytes);
  }
  return null;
}

async function drainAndDiscardBody(
  request: Request,
  maxDiscardBytes: number,
): Promise<void> {
  if (request.body === null || request.bodyUsed) return;
  const reader = request.body.getReader();
  let discarded = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        discarded += value.byteLength;
        if (discarded > maxDiscardBytes) {
          await reader.cancel().catch(() => {});
          break;
        }
      }
    }
  } catch {
    // ignore stream errors while discarding unread body
  } finally {
    reader.releaseLock();
  }
}

async function readRequestBodyBounded(
  request: Request,
  maxBytes: number,
): Promise<Result<Uint8Array, Response>> {
  const headerErr = checkContentLengthHeader(request, maxBytes);
  if (headerErr !== null) return err(headerErr);

  if (request.body === null) {
    return ok(new Uint8Array(0));
  }
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          return err(payloadTooLargeResponse(maxBytes));
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  if (chunks.length === 0) {
    return ok(new Uint8Array(0));
  }
  if (chunks.length === 1) {
    return ok(chunks[0]!);
  }
  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return ok(combined);
}

function decodeBase64UrlBlobMap(
  raw: unknown,
  maxTotalBytes = MAX_JSON_REQUEST_BYTES,
): Result<Record<string, Uint8Array> | undefined, BedstoneError> {
  if (raw === undefined) return ok(undefined);
  if (!isPlainJsonObject(raw)) {
    return err({
      code: "InvalidManifest",
      message: "blobs must be a plain object mapping sha256 digests to base64url strings",
      path: "blobs",
    });
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_BLOB_MAP_ENTRIES) {
    return err({
      code: "InvalidManifest",
      message: `blobs map exceeds maximum of ${MAX_BLOB_MAP_ENTRIES} entries`,
      path: "blobs",
    });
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
      return err({
        code: "InvalidManifest",
        message: `Decoded blobs payload exceeds maximum allowed size of ${maxTotalBytes} bytes`,
        path: "blobs",
      });
    }
    const normalized = b64u.replace(/-/g, "+").replace(/_/g, "/");
    const pad =
      normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
    try {
      const bin = atob(normalized + pad);
      totalDecodedBytes += bin.length;
      if (totalDecodedBytes > maxTotalBytes) {
        return err({
          code: "InvalidManifest",
          message: `Decoded blobs payload exceeds maximum allowed size of ${maxTotalBytes} bytes`,
          path: "blobs",
        });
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
 * - R2 > 64 KiB blob spillover with SHA-256 verification on read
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
  private readonly inFlightBlobs = new Map<string, number>();
  private readonly activeR2DeletePromises = new Map<string, Promise<void>>();
  private activeGcCount = 0;
  private readonly gcProtectedBlobs = new Set<string>();
  private readonly verifiedBlobSizes = new Map<string, number>();
  private static readonly MAX_VERIFIED_BLOB_CACHE = 100_000;

  constructor(ctx: DurableObjectState, env: BedstoneEnv) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    initializeSchema(this.sql);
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

  private readPermanentNonBranchEntriesSync(): Array<{
    readonly kind: ArtifactKind;
    readonly digest: string;
  }> {
    return this.sql
      .exec<{ kind: string; digest: string }>(
        "SELECT kind, digest FROM artifacts WHERE kind IN ('ticket_delta', 'note', 'alert', 'approval') ORDER BY seq ASC",
      )
      .toArray()
      .map((r) => ({ kind: r.kind as ArtifactKind, digest: r.digest }));
  }

  private resolveNowMs(overrideNowMs?: number): number {
    return overrideNowMs ?? this.clockPort.now();
  }

  private getTokenVerifierConfig(): CapabilityTokenVerifierConfig | null {
    if (this.customTokenVerifierConfig) {
      return this.customTokenVerifierConfig;
    }
    const hmacSecret = this.env.BEDSTONE_TOKEN_HMAC_SECRET;
    const ed25519PublicKey = this.env.BEDSTONE_TOKEN_ED25519_PUBLIC_KEY;
    if (hmacSecret || ed25519PublicKey) {
      return {
        ...(hmacSecret ? { hmacSecret } : {}),
        ...(ed25519PublicKey ? { ed25519PublicKey } : {}),
      };
    }
    return null;
  }

  private isTokenRequired(): boolean {
    if (this.env.BEDSTONE_REQUIRE_TOKENS === "false") {
      return false;
    }
    if (this.env.BEDSTONE_REQUIRE_TOKENS === "true") {
      return true;
    }
    return this.getTokenVerifierConfig() !== null;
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
  }): Promise<Result<void, BedstoneError>> {
    const required = this.isTokenRequired();
    if (!required && params.token === undefined) {
      return ok(undefined);
    }
    if (!params.token) {
      return err({
        code: "InsufficientRole",
        message: "Missing scoped capability token",
      });
    }
    const config = this.getTokenVerifierConfig();
    if (!config) {
      return err({
        code: "BindingMismatch",
        message: "Capability token verification keys are not configured",
        field: "capability_token",
      });
    }
    // Always enforce capability token expiry against the DO's own clock, never caller-supplied nowMs.
    const res = await verifyCapabilityToken(params.token, config, {
      expectedBedstoneId: params.expectedBedstoneId,
      requiredScope: params.requiredScope,
      nowMs: this.clockPort.now(),
    });
    if (!res.ok) return res;
    return ok(undefined);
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

  private computeProtectedStageDigestsSync(): Set<string> {
    const protectedDigests = new Set<string>();
    const rows = this.sql
      .exec<{ kind: string; parent_digests: string; raw_json: string }>(
        "SELECT kind, parent_digests, raw_json FROM artifacts",
      )
      .toArray();
    for (const row of rows) {
      if (row.kind !== "inception") {
        const parents = JSON.parse(row.parent_digests) as string[];
        for (const p of parents) {
          protectedDigests.add(p);
        }
      }
      if (row.kind === "promote") {
        const parsed = JSON.parse(row.raw_json) as SignedArtifact;
        if (parsed.kind === "promote") {
          protectedDigests.add(parsed.stage_digest);
        }
      }
    }
    return protectedDigests;
  }

  private async scheduleNextStageAlarm(nowMs?: number): Promise<number | null> {
    const openStages = this.sql
      .exec<{ digest: string; expiry: number }>(
        "SELECT digest, (MIN(created_at, COALESCE(ingested_at, created_at)) + ttl_ms) AS expiry FROM stages WHERE status = 'open' AND ttl_ms IS NOT NULL",
      )
      .toArray();
    if (openStages.length === 0) {
      await this.ctx.storage.deleteAlarm();
      return null;
    }

    const protectedDigests = this.computeProtectedStageDigestsSync();
    let nextExpiry: number | null = null;
    for (const stage of openStages) {
      if (protectedDigests.has(stage.digest)) {
        continue;
      }
      if (nextExpiry === null || stage.expiry < nextExpiry) {
        nextExpiry = stage.expiry;
      }
    }

    if (nextExpiry !== null) {
      const effectiveNow = Math.max(
        nowMs ?? this.clockPort.now(),
        this.clockPort.now(),
      );
      const rawScheduledAt =
        nextExpiry <= effectiveNow
          ? Math.max(nextExpiry, effectiveNow + 1000)
          : nextExpiry;
      const scheduledAt = Math.min(rawScheduledAt, MAX_SAFE_ALARM_MS);
      await this.ctx.storage.setAlarm(scheduledAt);
      return scheduledAt;
    }

    await this.ctx.storage.deleteAlarm();
    return null;
  }

  /** Initializes a repository with its root `inception` artifact. */
  async inception(
    req: InceptionRequest,
  ): Promise<Result<SubmitArtifactResponse, BedstoneError>> {
    return this.submitArtifact({
      artifact: req.artifact,
      rawJson: req.rawJson,
      blobs: req.blobs,
      token: req.token,
      nowMs: req.nowMs,
    });
  }

  /**
   * Submits and verifies any of the 9 Bedstone artifact kinds.
   * Performs ALL async work (capability token verify, R2 spillover writes, SHA-256 checks,
   * and WebCrypto V0-V6 verification via @bedstone/core) BEFORE opening `ctx.storage.transactionSync`.
   */
  async submitArtifact(
    req: SubmitArtifactRequest,
  ): Promise<Result<SubmitArtifactResponse, BedstoneError>> {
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

    const digestRes = await digestManifest(
      artifact as unknown as Record<string, unknown>,
      this.cryptoPort,
    );
    if (!digestRes.ok) return digestRes;
    const artifactDigest = digestRes.value;

    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const targetBedstoneId =
      artifact.kind === "inception"
        ? formatBedstoneId(artifactDigest)
        : existingBedstoneId ?? artifact.bedstone_id;

    const pinnedBlobHashes = collectArtifactTreeBlobHashes(artifact);
    if (artifact.kind === "promote" && artifact.tree === undefined) {
      const stageTreeRow = this.sql
        .exec<{ tree_json: string }>(
          "SELECT tree_json FROM stages WHERE digest = ? LIMIT 1",
          artifact.stage_digest,
        )
        .toArray()[0];
      if (stageTreeRow) {
        try {
          const stageTree = JSON.parse(stageTreeRow.tree_json) as FileTree;
          for (const entry of Object.values(stageTree)) {
            pinnedBlobHashes.add(entry.sha256);
          }
        } catch {
          // ignore malformed stage projection; verifier will validate
        }
      }
    }
    const releaseBlobPins = this.pinInFlightBlobs(pinnedBlobHashes);

    try {
      const authRes = await this.authorize({
        token: req.token,
        requiredScope: requiredScopeForArtifactKind(artifact.kind),
        expectedBedstoneId: targetBedstoneId,
      });
      if (!authRes.ok) return authRes;

      await this.awaitActiveR2Deletes(pinnedBlobHashes);

      const preTombstone = this.sql
        .exec<{ digest: string }>(
          "SELECT digest FROM gc_stage_tombstones WHERE digest = ? LIMIT 1",
          artifactDigest,
        )
        .toArray()[0];
      if (preTombstone) {
        return err({
          code: "BindingMismatch",
          message: `Stage "${artifactDigest}" was previously garbage-collected and cannot be re-submitted`,
          artifactDigest,
          field: "digest",
        });
      }

      const sqlCtxRes = this.createSqlVerificationContextSync();
      if (!sqlCtxRes.ok) return sqlCtxRes;
      const sqlCtx = sqlCtxRes.value;

      const candidateReferencedBlobs = collectArtifactTreeBlobHashes(artifact);
      if (
        artifact.kind === "promote" &&
        artifact.tree === undefined &&
        sqlCtx !== null
      ) {
        const st = sqlCtx.getStage(artifact.stage_digest);
        if (st) {
          for (const fileEntry of Object.values(st.tree)) {
            candidateReferencedBlobs.add(fileEntry.sha256);
          }
        }
      }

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
          if (bytes.byteLength <= INLINE_BLOB_MAX_BYTES) {
            inlineBlobsToCommit.set(actualSha, bytes);
          } else {
            r2BlobsToCommit.set(actualSha, bytes);
          }
        }
      }

      const blobPort = createDoBlobStorePort({
        sql: this.sql,
        bucket: this.env.BEDSTONE_BLOBS,
        bedstoneId: targetBedstoneId,
        overlay: overlayBlobs,
      });

      const clock =
        req.nowMs !== undefined
          ? createFixedClock(req.nowMs)
          : this.clockPort;

      const isTreeBearing =
        artifact.kind === "inception" ||
        artifact.kind === "commit" ||
        artifact.kind === "stage" ||
        artifact.kind === "promote";
      const stepVerifiedBlobs = isTreeBearing
        ? new Map<string, number>(this.verifiedBlobSizes)
        : undefined;
      const priorVerifiedCount = this.verifiedBlobSizes.size;

      // L-3: Validate existence of any cached blobs referenced by this artifact before skipping reads.
      if (stepVerifiedBlobs && stepVerifiedBlobs.size > 0) {
        const referencedForCheck = collectArtifactTreeBlobHashes(artifact);
        if (
          artifact.kind === "promote" &&
          artifact.tree === undefined &&
          sqlCtx !== null
        ) {
          const st = sqlCtx.getStage(artifact.stage_digest);
          if (st) {
            for (const entry of Object.values(st.tree)) {
              referencedForCheck.add(entry.sha256);
            }
          }
        }
        for (const sha of referencedForCheck) {
          if (overlayBlobs.has(sha)) continue;
          const cachedSize = stepVerifiedBlobs.get(sha);
          if (cachedSize === undefined) continue;
          if (cachedSize > INLINE_BLOB_MAX_BYTES) {
            const head = await this.env.BEDSTONE_BLOBS.head(
              formatR2BlobKey(targetBedstoneId, sha),
            );
            if (head === null || head.size !== cachedSize) {
              this.verifiedBlobSizes.delete(sha);
              stepVerifiedBlobs.delete(sha);
            }
          } else if (!hasInlineBlobSync(this.sql, sha)) {
            this.verifiedBlobSizes.delete(sha);
            stepVerifiedBlobs.delete(sha);
          }
        }
      }

      const liveClockEnabled = req.enforceClockWindow !== false;
      const requireActivePolicyHead = req.requireActivePolicyHead ?? true;
      const verifyRes = await verifyArtifactIncremental(
        {
          rawJson: canonicalJson,
          expectedDigest: artifactDigest,
          context: sqlCtx,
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
      if (!verifyRes.ok) {
        if (verifyRes.error.code === "DigestMismatch") {
          this.verifiedBlobSizes.clear();
        }
        return verifyRes;
      }

      const {
        entry,
        bedstoneId: verifiedBedstoneId,
        artifactPolicy,
        artifactPolicyDigest,
        resultingTree,
        resultingTreeDigest,
      } = verifyRes.value;

      const verifiedReferencedBlobs = collectArtifactTreeBlobHashes(artifact);
      if (resultingTree !== undefined) {
        for (const fileEntry of Object.values(resultingTree)) {
          verifiedReferencedBlobs.add(fileEntry.sha256);
        }
      }

      // L-4 & M-5: Persist >64 KiB R2 blobs only AFTER cryptographic verification succeeds
      // and only when referenced by the verified artifact's tree.
      for (const [sha, bytes] of r2BlobsToCommit.entries()) {
        if (!verifiedReferencedBlobs.has(sha)) continue;
        const putRes = await storeBlob({
          sql: this.sql,
          bucket: this.env.BEDSTONE_BLOBS,
          bytes,
          bedstoneId: verifiedBedstoneId,
          expectedSha256: sha,
          precomputedSha256: sha,
          crypto: this.cryptoPort,
          deferInlineWrite: true,
        });
        if (!putRes.ok) return putRes;
      }

      const isPermanentWrite = artifact.kind !== "stage";
      const cpSignerConfig = isPermanentWrite
        ? this.getCheckpointSignerConfig()
        : null;
      let importedCpPrivateKey: CryptoKey | null = null;
      if (cpSignerConfig !== null) {
        const keyRes = await importCheckpointEd25519PrivateKey(
          cpSignerConfig.privateKey,
        );
        if (!keyRes.ok) return keyRes;
        importedCpPrivateKey = keyRes.value;
      }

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

      let txResult: Result<SubmitArtifactResponse, BedstoneError> | null = null;

      for (
        let cpAttempt = 0;
        cpAttempt < MAX_CHECKPOINT_TX_ATTEMPTS;
        cpAttempt++
      ) {
        const ingestNowMs = clock.now();
        let preparedCheckpoint: PreparedCheckpointCommit | null = null;

        if (isPermanentWrite && cpSignerConfig !== null && importedCpPrivateKey !== null) {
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
                : this.readPermanentNonBranchEntriesSync();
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

        const txOutcome = this.ctx.storage.transactionSync(
          (): Result<SubmitArtifactResponse, BedstoneError> | "retry_checkpoint" => {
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
            const dup = this.sql
              .exec<{ found: number }>(
                "SELECT 1 AS found FROM artifacts WHERE digest = ? LIMIT 1",
                artifactDigest,
              )
              .toArray()[0];
            if (dup) {
              return err({
                code: "BindingMismatch",
                message: `Artifact "${artifactDigest}" already exists in repository`,
                artifactDigest,
                field: "digest",
              });
            }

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
                    livePolicyRow.active_policy_digest !==
                      sqlCtx?.activePolicyDigest ||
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

          if (preparedCheckpoint !== null && artifact.kind !== "inception") {
            const liveMeta = this.readCheckpointMetaSync();
            const liveRefsJcs = canonicalizeJcs(readCurrentRefsMapSync());
            const livePermCount = this.readPermanentNonBranchEntriesSync().length;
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

          // M-5: Re-verify every referenced inline blob (<= 64 KiB) is present inside commit transaction.
          if (resultingTree !== undefined) {
            for (const [path, fileEntry] of Object.entries(resultingTree)) {
              if (
                fileEntry.size <= INLINE_BLOB_MAX_BYTES &&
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

          for (const [sha, bytes] of inlineBlobsToCommit.entries()) {
            if (!verifiedReferencedBlobs.has(sha)) continue;
            writeInlineBlobSync(this.sql, sha, bytes);
          }
          for (const sha of verifiedReferencedBlobs) {
            this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
          }

          const txTombstone = this.sql
            .exec<{ digest: string }>(
              "SELECT digest FROM gc_stage_tombstones WHERE digest = ? LIMIT 1",
              artifactDigest,
            )
            .toArray()[0];
          if (txTombstone) {
            return err({
              code: "BindingMismatch",
              message: `Stage "${artifactDigest}" was previously garbage-collected and cannot be re-submitted`,
              artifactDigest,
              field: "digest",
            });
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

          applyVerifiedArtifactSync(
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
            overlayBlobs,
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

        if (txOutcome === "retry_checkpoint") {
          continue;
        }
        txResult = txOutcome;
        break;
      }

      if (txResult === null) {
        return err({
          code: "HeadMismatch",
          message: `Concurrent permanent writes prevented checkpoint commit after ${MAX_CHECKPOINT_TX_ATTEMPTS} attempts`,
          artifactDigest,
        });
      }

      if (!txResult.ok) {
        return txResult;
      }

      if (stepVerifiedBlobs && stepVerifiedBlobs.size > priorVerifiedCount) {
        if (stepVerifiedBlobs.size > BedstoneDO.MAX_VERIFIED_BLOB_CACHE) {
          this.verifiedBlobSizes.clear();
        }
        for (const [sha, size] of stepVerifiedBlobs) {
          this.verifiedBlobSizes.set(sha, size);
        }
      }

      if (artifact.kind === "stage" && artifact.ttl_ms !== undefined) {
        try {
          await this.scheduleNextStageAlarm(clock.now());
        } catch {
          // Post-commit alarm scheduling error must never fail an already-committed artifact
        }
      }

      return txResult;
    } finally {
      releaseBlobPins();
    }
  }

  /** Stores a content-addressed blob: <= 64 KiB inline in SQLite, > 64 KiB in R2. */
  async putBlob(
    req: PutBlobRequest,
  ): Promise<Result<PutBlobResponse, BedstoneError>> {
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
      expectedBedstoneId: targetBedstoneId,
    });
    if (!authRes.ok) return authRes;

    const bytes =
      req.bytes instanceof Uint8Array ? req.bytes : new Uint8Array(req.bytes);
    if (bytes.byteLength > MAX_BLOB_REQUEST_BYTES) {
      return err({
        code: "InvalidManifest",
        message: `Blob exceeds maximum allowed size of ${MAX_BLOB_REQUEST_BYTES} bytes`,
        path: "bytes",
      });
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
    if (this.activeGcCount > 0) {
      this.gcProtectedBlobs.add(actualSha);
    }
    try {
      await this.awaitActiveR2Deletes([actualSha]);
      const stored = await storeBlob({
        sql: this.sql,
        bucket: this.env.BEDSTONE_BLOBS,
        bytes,
        bedstoneId: targetBedstoneId,
        expectedSha256: actualSha,
        precomputedSha256: actualSha,
        crypto: this.cryptoPort,
      });
      if (stored.ok) {
        const uploadedAt = this.resolveNowMs(req.nowMs);
        this.sql.exec(
          `INSERT INTO uploaded_blobs (sha256, storage, size, uploaded_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(sha256) DO UPDATE SET
             storage = excluded.storage,
             size = excluded.size,
             uploaded_at = excluded.uploaded_at`,
          actualSha,
          stored.value.storage,
          stored.value.size,
          uploadedAt,
        );
      }
      return stored;
    } finally {
      releasePin();
    }
  }

  /** Reads a content-addressed blob from SQLite or R2, verifying SHA-256 on fetch. */
  async getBlob(
    req: GetBlobRequest,
  ): Promise<Result<GetBlobResponse | null, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const fetched = await fetchVerifiedBlob({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bedstoneId,
      sha256: req.sha256,
      crypto: this.cryptoPort,
    });
    if (!fetched.ok) {
      this.verifiedBlobSizes.clear();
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

  /** Returns a compact ref/policy/entity-count summary without loading file trees. */
  async getRefs(
    req: ReadRequest = {},
  ): Promise<Result<RefsSummaryResponse, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
  ): Promise<Result<RepoStateResponse | RepoStateWithoutTreesResponse, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
  ): Promise<Result<ListFilesResponse | null, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
        inline_bytes: ArrayBuffer | null;
      }>(
        `SELECT f.path, f.sha256, f.size, f.mode,
                CASE WHEN f.size <= ${INLINE_BLOB_MAX_BYTES} THEN b.bytes ELSE NULL END AS inline_bytes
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
    let inlineBytes = 0;

    for (const row of candidateRows) {
      if (row.size <= INLINE_BLOB_MAX_BYTES) {
        if (
          selectedRows.length > 0 &&
          inlineBytes + row.size > LIST_FILES_MAX_INLINE_BYTES
        ) {
          hasMore = true;
          break;
        }
        if (row.inline_bytes === null) {
          return err({
            code: "DigestMismatch",
            message: `Missing inline blob ${row.sha256} for file "${row.path}" on ref "${ref}"`,
            expected: row.sha256,
            target: `file:${ref}:${row.path}`,
          });
        }
        const bytes = sqlBlobToUint8Array(row.inline_bytes);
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
  ): Promise<Result<HistoryResponse, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
    | { readonly ok: false; readonly error: BedstoneError; readonly notFound?: boolean }
  > {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
  async diff(req: DiffRequest): Promise<Result<DiffResponse, BedstoneError>> {
    const res = await this.diffInternal(req);
    if (!res.ok) return err(res.error);
    return ok(res.value);
  }

  /** Returns a file entry (and optional digest-verified bytes) for a path on a ref. */
  async getFile(
    req: GetFileRequest,
  ): Promise<Result<GetFileResponse | null, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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

    const blobRes = await fetchVerifiedBlob({
      sql: this.sql,
      bucket: this.env.BEDSTONE_BLOBS,
      bedstoneId,
      sha256: row.sha256,
      crypto: this.cryptoPort,
    });
    if (!blobRes.ok) {
      this.verifiedBlobSizes.clear();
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
  ): Promise<Result<SearchResponse, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
  ): Promise<Result<StageGateEvaluation, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
  ): Promise<Result<VerifyAndRebuildResult, BedstoneError>> {
    const initialBedstoneId = this.getInitializedBedstoneIdSync() ?? undefined;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      expectedBedstoneId: initialBedstoneId,
    });
    if (!authRes.ok) return authRes;

    for (let attempt = 0; attempt < MAX_REBUILD_ATTEMPTS; attempt++) {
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
          expectedBedstoneId,
        });
        if (!reAuth.ok) return reAuth;
      }

      for (const row of rows) {
        const parsed = parseStrictCanonicalJson(row.raw_json);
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
      });
      const verifiedBlobs = new Map<string, number>();

      const verifiedRes = await verifyRepository(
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
      if (!verifiedRes.ok) {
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
        const currentLog = this.sql
          .exec<{ seq: number; digest: string }>(
            "SELECT seq, digest FROM artifacts ORDER BY seq ASC",
          )
          .toArray();
        const logUnchanged =
          currentLog.length === rows.length &&
          currentLog.every(
            (r, idx) =>
              r.seq === rows[idx]!.seq && r.digest === rows[idx]!.digest,
          );
        if (!logUnchanged) {
          return { status: "stale" as const };
        }
        const liveExpectedRow = this.sql
          .exec<{ expected_artifact_count: number }>(
            "SELECT expected_artifact_count FROM policy_state WHERE id = 1",
          )
          .toArray()[0];
        if (
          liveExpectedRow !== undefined &&
          currentLog.length < liveExpectedRow.expected_artifact_count
        ) {
          return {
            status: "corrupt" as const,
            error: {
              code: "CorruptProjection" as const,
              message: `Authoritative artifact log has ${currentLog.length} row(s), fewer than expected_artifact_count ${liveExpectedRow.expected_artifact_count}; unauthorized artifact row deletion detected`,
              field: "artifacts",
            },
          };
        }
        const divergent = [
          ...detectProjectionDivergenceSync(
            this.sql,
            verifiedState,
            emptyOverlay,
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
   * Alarm-driven and explicitly callable GC for expired, rejected, or superseded stages
   * and their unreferenced staged blobs (both inline SQLite and R2).
   */
  async gcStages(
    req: GcStagesRequest = {},
  ): Promise<Result<GcStagesResult, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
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

    return this.gcStagesInternal(
      this.resolveNowMs(req.nowMs),
      req.orphanBlobGraceMs ?? DEFAULT_ORPHAN_BLOB_GRACE_MS,
    );
  }

  override async alarm(): Promise<void> {
    await this.gcStagesInternal(this.clockPort.now(), DEFAULT_ORPHAN_BLOB_GRACE_MS);
  }

  private async gcStagesInternal(
    nowMs: number,
    orphanBlobGraceMs = DEFAULT_ORPHAN_BLOB_GRACE_MS,
  ): Promise<Result<GcStagesResult, BedstoneError>> {
    const plan = this.ctx.storage.transactionSync(() => {
      const bedstoneId = this.getInitializedBedstoneIdSync();
      if (!bedstoneId) {
        return {
          bedstoneId: null as string | null,
          deletedStages: [] as string[],
          deletedInlineBlobs: [] as string[],
          r2CandidateBlobs: [] as string[],
        };
      }

      const stageRows = this.sql
        .exec<{
          digest: string;
          tree_json: string;
          created_at: number;
          ingested_at: number;
          ttl_ms: number | null;
          target_ref: string | null;
          status: string;
          author_ids_json: string;
        }>(
          "SELECT digest, tree_json, created_at, COALESCE(ingested_at, created_at) AS ingested_at, ttl_ms, target_ref, status, author_ids_json FROM stages",
        )
        .toArray();

      const sqlCtxRes = this.createSqlVerificationContextSync();
      const sqlCtx = sqlCtxRes.ok ? sqlCtxRes.value : null;
      const activePolicy = sqlCtx?.activePolicy;

      const eligibleStageDigests = new Set<string>();
      const stageGcReason = new Map<string, string>();

      const isUngatedStageRejected = (s: {
        readonly digest: string;
        readonly author_ids_json: string;
      }): boolean => {
        if (!activePolicy || !sqlCtx) return false;
        const promoRoles = activePolicy.promotionQuorum.roles ?? ["promoter"];
        const approvalKindRoles = activePolicy.kindRoles?.approval ?? ["approver", "promoter"];
        const distinctFromAuthor = activePolicy.promotionQuorum.distinctFromAuthor === true;

        const excludedIds = new Set<string>();
        const excludedFps = new Set<string>();
        if (distinctFromAuthor) {
          try {
            const authors = JSON.parse(s.author_ids_json) as string[];
            for (const aid of authors) excludedIds.add(aid);
          } catch {
            // ignore
          }
          const stageProj = sqlCtx.getStage(s.digest);
          if (stageProj?.delegation !== undefined) {
            excludedIds.add(stageProj.delegation.delegateId);
            excludedIds.add(stageProj.delegation.issuerId);
          }
          for (const aid of excludedIds) {
            if (Object.hasOwn(activePolicy.signers, aid)) {
              const as = activePolicy.signers[aid]!;
              const fp = canonicalPublicKeyFingerprint(as.algorithm, as.public_key);
              if (fp.ok) excludedFps.add(fp.value);
            }
          }
        }

        const rows = this.sql
          .exec<{
            digest: string;
            policy_ref: string;
            decision: string;
            scope: string | null;
            approver_ids_json: string;
            seq: number;
          }>(
            "SELECT ap.digest, ap.policy_ref, ap.decision, ap.scope, ap.approver_ids_json, a.seq FROM approvals ap JOIN artifacts a ON a.digest = ap.digest WHERE ap.target_digest = ? ORDER BY a.seq ASC",
            s.digest,
          )
          .toArray();

        const latestByFp = new Map<string, { readonly decision: string; readonly seq: number }>();
        for (const row of rows) {
          // Only unscoped decisions apply to ungated promotionQuorum
          if (row.scope !== null) continue;
          let signers: string[];
          try {
            signers = JSON.parse(row.approver_ids_json) as string[];
          } catch {
            continue;
          }
          const appPolicy = sqlCtx.getPolicyAtArtifact(row.policy_ref);
          for (const signerId of signers) {
            if (!Object.hasOwn(activePolicy.signers, signerId)) continue;
            const signer = activePolicy.signers[signerId]!;
            if (signer.revoked === true) continue;
            if (signer.revokedAt !== undefined && nowMs >= signer.revokedAt) continue;
            if (signer.notBefore !== undefined && nowMs < signer.notBefore) continue;
            if (signer.notAfter !== undefined && nowMs > signer.notAfter) continue;
            if (!signer.roles.some((r) => promoRoles.includes(r))) continue;
            if (!signer.roles.some((r) => approvalKindRoles.includes(r))) continue;
            const fpRes = canonicalPublicKeyFingerprint(signer.algorithm, signer.public_key);
            if (!fpRes.ok) continue;
            const keyFp = fpRes.value;
            if (appPolicy && Object.hasOwn(appPolicy.signers, signerId)) {
              const appSigner = appPolicy.signers[signerId]!;
              const appFp = canonicalPublicKeyFingerprint(appSigner.algorithm, appSigner.public_key);
              if (!appFp.ok || appFp.value !== keyFp) continue;
            }
            if (distinctFromAuthor && (excludedIds.has(signerId) || excludedFps.has(keyFp))) {
              continue;
            }
            const prev = latestByFp.get(keyFp);
            if (!prev || row.seq > prev.seq) {
              latestByFp.set(keyFp, { decision: row.decision, seq: row.seq });
            }
          }
        }

        let approvedCount = 0;
        let rejectedCount = 0;
        for (const dec of latestByFp.values()) {
          if (dec.decision === "approved") approvedCount++;
          else if (dec.decision === "rejected") rejectedCount++;
        }
        return rejectedCount > 0 && approvedCount < activePolicy.promotionQuorum.k;
      };

      for (const s of stageRows) {
        if (s.status === "promoted") continue;
        const isSuperseded = s.status === "superseded";
        const isExpired =
          s.status === "open" &&
          s.ttl_ms !== null &&
          Math.min(s.created_at, s.ingested_at) + s.ttl_ms <= nowMs;
        let isRejected = false;
        if (s.status === "open" && !isSuperseded && !isExpired && activePolicy && sqlCtx) {
          const targetRef = s.target_ref ?? "main";
          const applicableGates = getApplicableApprovalGates(targetRef, activePolicy);
          if (applicableGates.length > 0) {
            const evalRes = evaluateStageGatesWithContext(sqlCtx, s.digest, targetRef, nowMs);
            if (
              evalRes.ok &&
              evalRes.value.ready === false &&
              evalRes.value.gates.some((g) => !g.satisfied && g.rejectedBy.length > 0)
            ) {
              isRejected = true;
            }
          } else {
            isRejected = isUngatedStageRejected(s);
          }
        }
        if (isSuperseded || isExpired || isRejected) {
          eligibleStageDigests.add(s.digest);
          stageGcReason.set(
            s.digest,
            isSuperseded ? "superseded" : isExpired ? "expired" : "rejected",
          );
        }
      }

      const expiredUploadedBlobs = this.sql
        .exec<{ sha256: string; storage: string; size: number; uploaded_at: number }>(
          "SELECT sha256, storage, size, uploaded_at FROM uploaded_blobs WHERE uploaded_at + ? <= ?",
          orphanBlobGraceMs,
          nowMs,
        )
        .toArray();

      if (eligibleStageDigests.size === 0 && expiredUploadedBlobs.length === 0) {
        return {
          bedstoneId,
          deletedStages: [] as string[],
          deletedInlineBlobs: [] as string[],
          r2CandidateBlobs: [] as string[],
        };
      }

      const allArtifacts = this.readAllArtifactRowsSync();
      const protectedDigests = new Set<string>();
      const parsedArtifactsByDigest = new Map<string, SignedArtifact>();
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
        if (eligibleStageDigests.has(row.digest)) continue;
        if (parsed.kind !== "inception") {
          for (const p of parsed.parents) {
            markProtected(p);
          }
        }
        if (parsed.kind === "stage") {
          markProtected(parsed.base_commit);
        }
        if (parsed.kind === "promote") {
          markProtected(parsed.stage_digest);
        }
      }

      // H-1: Fixed-point closure so any eligible stage that survives protects its own parents/base_commit.
      while (protectionQueue.length > 0) {
        const d = protectionQueue.pop()!;
        const art = parsedArtifactsByDigest.get(d);
        if (!art) continue;
        if (art.kind !== "inception") {
          for (const p of art.parents) {
            markProtected(p);
          }
        }
        if (art.kind === "stage") {
          markProtected(art.base_commit);
        }
        if (art.kind === "promote") {
          markProtected(art.stage_digest);
        }
      }

      const deletedStages: string[] = [];
      for (const d of eligibleStageDigests) {
        if (!protectedDigests.has(d)) {
          deletedStages.push(d);
        }
      }

      if (deletedStages.length === 0 && expiredUploadedBlobs.length === 0) {
        return {
          bedstoneId,
          deletedStages: [] as string[],
          deletedInlineBlobs: [] as string[],
          r2CandidateBlobs: [] as string[],
        };
      }

      const deletedSet = new Set(deletedStages);
      const stillReferencedBlobs = new Set<string>();
      const candidateBlobs = new Map<string, number>();

      for (const [digest, art] of parsedArtifactsByDigest.entries()) {
        if (deletedSet.has(digest)) {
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

      // Include expired standalone PUT /blobs uploads that remain unreferenced past the grace period.
      for (const ub of expiredUploadedBlobs) {
        if (stillReferencedBlobs.has(ub.sha256)) {
          this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", ub.sha256);
        } else {
          candidateBlobs.set(ub.sha256, ub.size);
        }
      }

      const deletedInlineBlobs: string[] = [];
      const r2CandidateBlobs: string[] = [];

      for (const [sha, size] of candidateBlobs.entries()) {
        if (stillReferencedBlobs.has(sha)) continue;
        if (hasInlineBlobSync(this.sql, sha)) {
          if (
            (this.inFlightBlobs.get(sha) ?? 0) > 0 ||
            this.gcProtectedBlobs.has(sha)
          ) {
            continue;
          }
          this.sql.exec("DELETE FROM inline_blobs WHERE sha256 = ?", sha);
          this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
          deletedInlineBlobs.push(sha);
        } else if (size > INLINE_BLOB_MAX_BYTES) {
          r2CandidateBlobs.push(sha);
        } else {
          r2CandidateBlobs.push(sha);
        }
      }

      for (const digest of deletedStages) {
        this.sql.exec(
          "INSERT OR REPLACE INTO gc_stage_tombstones (digest, deleted_at, reason) VALUES (?, ?, ?)",
          digest,
          nowMs,
          stageGcReason.get(digest) ?? "gc",
        );
        this.sql.exec("DELETE FROM stages WHERE digest = ?", digest);
        this.sql.exec("DELETE FROM artifacts WHERE digest = ?", digest);
        this.sql.exec(
          "DELETE FROM artifact_policies WHERE artifact_digest = ?",
          digest,
        );
        this.sql.exec(
          "DELETE FROM artifact_delegations WHERE artifact_digest = ?",
          digest,
        );
        this.sql.exec(
          "DELETE FROM search_fts WHERE entity_kind = 'stage' AND entity_id = ?",
          digest,
        );
      }

      if (deletedStages.length > 0) {
        this.sql.exec(
          "UPDATE policy_state SET expected_artifact_count = MAX(0, expected_artifact_count - ?) WHERE id = 1",
          deletedStages.length,
        );
      }

      return {
        bedstoneId,
        deletedStages,
        deletedInlineBlobs,
        r2CandidateBlobs,
      };
    });

    for (const sha of plan.deletedInlineBlobs) {
      this.verifiedBlobSizes.delete(sha);
    }

    const deletedR2Blobs: string[] = [];
    if (plan.bedstoneId && plan.r2CandidateBlobs.length > 0) {
      this.activeGcCount++;
      try {
        const isStillUnreferenced = (sha: string): boolean => {
          if (
            (this.inFlightBlobs.get(sha) ?? 0) > 0 ||
            this.gcProtectedBlobs.has(sha)
          ) {
            return false;
          }
          return this.ctx.storage.transactionSync(
            () => !this.isBlobReferencedSync(sha),
          );
        };

        for (const sha of plan.r2CandidateBlobs) {
          if (!isStillUnreferenced(sha)) {
            continue;
          }
          const r2Key = formatR2BlobKey(plan.bedstoneId, sha);
          const head = await this.env.BEDSTONE_BLOBS.head(r2Key);
          if (head === null) {
            this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
            continue;
          }
          if (!isStillUnreferenced(sha)) {
            continue;
          }
          const deletePromise = this.env.BEDSTONE_BLOBS.delete(r2Key);
          this.activeR2DeletePromises.set(sha, deletePromise);
          try {
            await deletePromise;
            this.verifiedBlobSizes.delete(sha);
            this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
            deletedR2Blobs.push(sha);
          } finally {
            if (this.activeR2DeletePromises.get(sha) === deletePromise) {
              this.activeR2DeletePromises.delete(sha);
            }
          }
        }
      } finally {
        this.activeGcCount--;
        if (this.activeGcCount === 0) {
          this.gcProtectedBlobs.clear();
        }
      }
    }

    let nextAlarmAt: number | null = null;
    try {
      nextAlarmAt = await this.scheduleNextStageAlarm(nowMs);
    } catch {
      nextAlarmAt = null;
    }

    return ok({
      deletedStages: plan.deletedStages,
      deletedInlineBlobs: plan.deletedInlineBlobs,
      deletedR2Blobs,
      nextAlarmAt,
    });
  }

  /** Reads a bounded, cursor-paginated page of undelivered Claim-Check events from `event_outbox`. */
  async getPendingOutboxPage(
    req: GetPendingOutboxRequest = {},
  ): Promise<Result<PendingOutboxPage, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
  ): Promise<Result<readonly ClaimCheckEvent[], BedstoneError>> {
    const pageRes = await this.getPendingOutboxPage(req);
    if (!pageRes.ok) return pageRes;
    return ok(pageRes.value.events);
  }

  /** Drains undelivered Claim-Check events via Queue binding or pluggable host callback. */
  async drainOutbox(
    req: DrainOutboxRequest = {},
  ): Promise<Result<DrainOutboxResult, BedstoneError>> {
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
  ): Promise<Result<DrainOutboxResult, BedstoneError>> {
    const bedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    if (emitter === null && req.acknowledgeWithoutSink !== true) {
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

    for (const row of rows) {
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

    return ok({
      deliveredCount: deliveredEvents.length,
      failedCount,
      deadLetteredCount,
      remainingCount,
      events: deliveredEvents,
    });
  }

  /** Returns the latest host-signed checkpoint for this repository, if one has been emitted. */
  async getCheckpoint(
    req: ReadRequest = {},
  ): Promise<Result<GetCheckpointResponse, BedstoneError>> {
    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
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
  ): Promise<Result<ExportBundleResponse, BedstoneError>> {
    const existingBedstoneId = this.getInitializedBedstoneIdSync();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      expectedBedstoneId: existingBedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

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

    const releasePins = this.pinInFlightBlobs(referencedBlobHashes);
    if (this.activeGcCount > 0) {
      for (const sha of referencedBlobHashes) {
        this.gcProtectedBlobs.add(sha);
      }
    }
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
      const releaseOnce = () => {
        if (!released) {
          released = true;
          releasePins();
        }
      };

      const body = new ReadableStream<Uint8Array>({
        async pull(controller) {
          try {
            const next = await gen.next();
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

  /** HTTP fetch handler inside the Durable Object for RESTful Worker routing. */
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const token = extractBearerToken(request) ?? undefined;
    const method = request.method.toUpperCase();
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    try {
      if (method === "POST" && pathname === "/inception") {
        const oversize = checkContentLengthHeader(request, MAX_JSON_REQUEST_BYTES);
        if (oversize !== null) return oversize;
        const earlyAuth = await this.authorize({
          token,
          requiredScope: "promote",
        });
        if (!earlyAuth.ok) {
          await drainAndDiscardBody(request, MAX_JSON_REQUEST_BYTES);
          return resultToHttpResponse(earlyAuth);
        }
        const bodyRes = await readRequestBodyBounded(
          request,
          MAX_JSON_REQUEST_BYTES,
        );
        if (!bodyRes.ok) return bodyRes.error;
        const rawBody: unknown = JSON.parse(
          new TextDecoder().decode(bodyRes.value),
        );
        if (!isPlainJsonObject(rawBody)) {
          return resultToHttpResponse(
            err({
              code: "InvalidManifest",
              message: "Request body must be a JSON object",
            }),
          );
        }
        const blobs = decodeBase64UrlBlobMap(
          rawBody["blobs"],
          MAX_JSON_REQUEST_BYTES,
        );
        if (!blobs.ok) return resultToHttpResponse(blobs);
        return resultToHttpResponse(
          await this.inception({
            artifact: rawBody["artifact"],
            rawJson:
              typeof rawBody["rawJson"] === "string"
                ? rawBody["rawJson"]
                : undefined,
            blobs: blobs.value,
            token,
          }),
          201,
        );
      }

      if (method === "POST" && pathname === "/artifacts") {
        const oversize = checkContentLengthHeader(request, MAX_JSON_REQUEST_BYTES);
        if (oversize !== null) return oversize;
        const existingBedstoneId = this.getInitializedBedstoneIdSync();
        const earlyAuth = await this.authorize({
          token,
          requiredScope: ["stage", "append", "promote"],
          expectedBedstoneId: existingBedstoneId ?? undefined,
        });
        if (!earlyAuth.ok) {
          await drainAndDiscardBody(request, MAX_JSON_REQUEST_BYTES);
          return resultToHttpResponse(earlyAuth);
        }
        const bodyRes = await readRequestBodyBounded(
          request,
          MAX_JSON_REQUEST_BYTES,
        );
        if (!bodyRes.ok) return bodyRes.error;
        const rawBody: unknown = JSON.parse(
          new TextDecoder().decode(bodyRes.value),
        );
        if (!isPlainJsonObject(rawBody)) {
          return resultToHttpResponse(
            err({
              code: "InvalidManifest",
              message: "Request body must be a JSON object",
            }),
          );
        }
        const blobs = decodeBase64UrlBlobMap(
          rawBody["blobs"],
          MAX_JSON_REQUEST_BYTES,
        );
        if (!blobs.ok) return resultToHttpResponse(blobs);
        // Never trust client-supplied enforceClockWindow, requireActivePolicyHead, or expectedPolicyRef on public HTTP ingress.
        return resultToHttpResponse(
          await this.submitArtifact({
            artifact: rawBody["artifact"] ?? rawBody["manifest"],
            rawJson:
              typeof rawBody["rawJson"] === "string"
                ? rawBody["rawJson"]
                : undefined,
            blobs: blobs.value,
            enforceClockWindow: true,
            requireActivePolicyHead: true,
            token,
          }),
          201,
        );
      }

      if (method === "PUT" && pathname === "/blobs") {
        const oversize = checkContentLengthHeader(request, MAX_BLOB_REQUEST_BYTES);
        if (oversize !== null) return oversize;
        const existingBedstoneId = this.getInitializedBedstoneIdSync();
        if (existingBedstoneId === null) {
          await drainAndDiscardBody(request, MAX_BLOB_REQUEST_BYTES);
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
          expectedBedstoneId: existingBedstoneId,
        });
        if (!earlyAuth.ok) {
          await drainAndDiscardBody(request, MAX_BLOB_REQUEST_BYTES);
          return resultToHttpResponse(earlyAuth);
        }
        const bodyRes = await readRequestBodyBounded(
          request,
          MAX_BLOB_REQUEST_BYTES,
        );
        if (!bodyRes.ok) return bodyRes.error;
        const expectedSha256 = url.searchParams.get("sha256") ?? undefined;
        const bedstoneId = url.searchParams.get("bedstoneId") ?? undefined;
        return resultToHttpResponse(
          await this.putBlob({
            bytes: bodyRes.value,
            expectedSha256,
            bedstoneId,
            token,
          }),
          201,
        );
      }

      if (method === "GET" && pathname.startsWith("/blobs/")) {
        const sha256 = decodeURIComponent(pathname.slice("/blobs/".length));
        const res = await this.getBlob({ sha256, token });
        if (!res.ok) return resultToHttpResponse(res);
        if (res.value === null) {
          return jsonResponse(
            { ok: false, error: { code: "InvalidManifest", message: "Blob not found" } },
            404,
          );
        }
        const etag = `"${res.value.sha256}"`;
        const cacheControl = "public, max-age=31536000, immutable";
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
        if (request.headers.get("if-none-match") !== null) {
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
        return resultToHttpResponse(
          await this.drainOutbox({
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
        return this.handleGetBundleHttp(request, token);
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
