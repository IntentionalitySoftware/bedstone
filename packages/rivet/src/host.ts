import { createHash } from "node:crypto";
import {
  ARTIFACT_KINDS,
  canonicalizeJcs,
  computeCheckpointDigest,
  computePermanentNonBranchDigest,
  createSystemClock,
  createWebCryptoPort,
  diffTrees,
  digestManifest,
  encodeBundleStream,
  err,
  evaluateStageGatesWithContext,
  explainArtifact,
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
  type ExplainResult,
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
import type { BedstoneBlobStore } from "./blob-store.js";
import {
  BlobStoreUnavailableError,
  createRepositoryBlobPort,
  ExternalBlobs,
  fetchVerifiedBlob,
  hasInlineBlob,
  mapWithConcurrency,
  readInlineBlob,
  readInlineBlobLength,
  writeInlineBlob,
} from "./blobs.js";
import {
  buildArtifactSummary,
  buildClaimCheckEvent,
  buildRealtimeEvent,
  extractArtifactRef,
  outboxRowToClaimCheck,
  type BedstoneRealtimeEvent,
  type OutboxRow,
} from "./events.js";
import { importCheckpointEd25519PrivateKey } from "./checkpoint-key.js";
import {
  decodeBase64UrlBlobMap,
  ifNoneMatchMatches,
  isPlainJsonObject,
  jsonResponse,
  parseStrictBoolParam,
  parseStrictNonNegIntParam,
  parseStrictPosIntParam,
  resultToHttpResponse,
} from "./http.js";
import {
  checkDeclaredBodySize,
  decodePathname,
  discardBody,
  invalidPathEncodingError,
  RequestBodyIntake,
} from "./ingress.js";
import {
  computePrefixUpperBound,
  isValidNormalizedPath,
  isValidRefName,
  validatePathPrefix,
} from "./paths.js";
import {
  applyVerifiedArtifact,
  deleteFtsRow,
  detectProjectionDivergence,
  FTS_MAX_BODY_CHARS,
  querySearchFts,
  readRefsSummary,
  readRepoStateResponse,
  rebuildDerivedProjections,
  type PreservedCheckpointState,
} from "./projection-sql.js";
import {
  BoundedKeyedSlidingWindow,
  buildCapacityWarning,
  capacityExceededError,
  MAX_PARALLEL_BLOB_IO,
  checkArtifactPayloadBounds,
  computeCapacityBand,
  InFlightReservationManager,
  isCriticalWrite,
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
  type InFlightReservation,
  type ResolvedBedstoneResourceLimits,
  type ResourceStatusResponse,
} from "./resources.js";
import { computeStageExpiresAt, computeStageProtectedRefs } from "./schema.js";
import { DatabaseBusyError, type BedstoneDatabase } from "./sql.js";
import {
  classifyTelemetryRefusal,
  computeTelemetryWindowBounds,
  pruneExpiredTelemetry,
  purgeTelemetry,
  readProposalActivity,
  recordTelemetryBlobBytes,
  recordTelemetryNonStageExactRetry,
  recordTelemetryRefusal,
  recordTelemetryStageEvent,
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
  extractBearerToken,
  fingerprintCapabilityToken,
  requiredScopeForArtifactKind,
  verifyCapabilityToken,
} from "./tokens.js";
import {
  bedstoneErrorToHttpStatus,
  CAPABILITY_SCOPES,
  DEFAULT_ORPHAN_BLOB_GRACE_MS,
  DEFAULT_OUTBOX_MAX_ATTEMPTS,
  DEFAULT_PENDING_OUTBOX_LIMIT,
  LIST_FILES_DEFAULT_LIMIT,
  LIST_FILES_MAX_INLINE_BYTES,
  LIST_FILES_MAX_INLINE_FILES,
  LIST_FILES_MAX_META_FILES,
  MAX_PENDING_OUTBOX_LIMIT,
  MAX_SEARCH_QUERY_CHARS,
  type AdminRequest,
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
  type ExplainArtifactRequest,
  type GetStagesRequest,
  type GetStateRequest,
  type GetTreeRequest,
  type HistoryEntry,
  type HistoryResponse,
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
  type StagesResponse,
  type StageSummary,
  type SubmitArtifactRequest,
  type SubmitArtifactResponse,
  type TreeResponse,
  type VerifyAndRebuildResult,
} from "./types.js";
import { VerificationSnapshot } from "./verification-snapshot.js";

const MAX_SAFE_ALARM_MS = Date.UTC(2180, 0, 1);
const HEX_PREFIX_RE = /^[0-9a-f]{6,63}$/;
const ARTIFACT_KIND_SET = new Set<string>(ARTIFACT_KINDS);
const STAGE_STATUSES: ReadonlySet<string> = new Set<StageProjection["status"]>([
  "open",
  "promoted",
  "superseded",
]);
const HISTORY_DEFAULT_LIMIT = 50;
const HISTORY_MAX_LIMIT = 500;
const MAX_REBUILD_ATTEMPTS = 5;
/** Kinds whose validity can change when another artifact is committed; the rest depend only on facts the commit rechecks. */
const LOG_DEPENDENT_KINDS: ReadonlySet<ArtifactKind> = new Set<ArtifactKind>([
  "policy",
  "commit",
  "promote",
  "approval",
]);
/** Failed passes after which a rebuild makes ordinary commits wait, so that steady writes cannot keep it from finishing. */
const REBUILD_ATTEMPTS_BEFORE_PAUSE = 2;
/** Reads that found the log changing underneath them this many times take a transaction instead. */
const MAX_OPTIMISTIC_READS = 3;
/** Telemetry events that may wait for one write; beyond this their window is reported as partial. */
const MAX_BUFFERED_TELEMETRY_EVENTS = 1_024;
const MAX_BUFFERED_REFUSAL_COUNTS = 64;
/** How long refusals that no other telemetry write picks up may stay in memory only. */
const REFUSAL_FLUSH_DELAY_MS = 5_000;
/** How long the actor is kept awake for one `telemetryThreshold` callback. */
const TELEMETRY_HOOK_TIMEOUT_MS = 10_000;
/** How soon GC retries blobs that were pinned or that the blob store failed to delete. */
const ORPHAN_RETRY_DELAY_MS = 30_000;
/** How soon GC retries after a pass that failed as a whole, such as on a full database. */
const BLOCKED_GC_RETRY_DELAY_MS = 60_000;
/** Largest stage batch GC tries once the database is full. */
const GC_RECOVERY_BATCH_SIZE = 64;
/** Bundles up to this length are sent from the hashing pass instead of being encoded twice. */
const MAX_BUFFERED_BUNDLE_CHARS = 8 * 1024 * 1024;
/** How long a GET /bundle response may go unread before it is dropped. */
const BUNDLE_READER_STALL_MS = 60_000;
const PERMANENT_NON_BRANCH_KIND_SET = new Set<string>(PERMANENT_NON_BRANCH_KINDS);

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

interface GcOptions {
  readonly maxStages?: number;
  readonly pruneDeliveredOutboxLimit?: number;
}

interface GcPass {
  readonly maxStages: number;
  readonly collectOrphans: boolean;
  readonly outboxLimit: number;
}

interface TelemetryEvent {
  readonly nowMs: number;
  readonly record: (
    capacityBand: CapacityBand,
  ) => Promise<{ readonly windowStartMs: number; readonly skippedUnderCritical: boolean }>;
}

interface RefusalCount {
  nowMs: number;
  readonly category: TelemetryRefusalCategory;
  readonly preAuth: boolean;
  count: number;
}

interface CollectableStage {
  readonly targetRef: string | null;
  readonly reason: string;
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

interface RepositoryLog {
  readonly bedstoneId: string;
  readonly rows: readonly StoredArtifactRow[];
  readonly artifacts: readonly SignedArtifact[];
  readonly blobHashes: ReadonlySet<string>;
  readonly checkpoint: PreservedCheckpointState;
}

/** A blob whose bytes this host has hashed. `version` pins the exact external object; without it the blob is read again. */
interface VerifiedBlob {
  readonly size: number;
  readonly version: string | undefined;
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

/** The one wake-up a repository schedules for its next cleanup. Never used inside a transaction: it has its own SQL. */
export interface AlarmPort {
  get(): Promise<number | null>;
  set(atMs: number): Promise<void>;
  clear(): Promise<void>;
}

export interface BedstoneHostOptions {
  /** Overrides for the default resource limits. An unknown key or a wrong type throws `ResourceLimitsConfigError`. */
  readonly resourceLimits?: BedstoneResourceLimits;
  /** Keys that capability tokens are checked against. Setting this makes a token mandatory on every request. */
  readonly tokenVerifier?: CapabilityTokenVerifierConfig;
  /** `true` refuses requests without a token even with no `tokenVerifier`; `false` allows them even with one. */
  readonly requireTokens?: boolean;
  /** Signs a checkpoint with every permanent write, when the active policy names this signer. */
  readonly checkpointSigner?: CheckpointSignerConfig;
  /** Where blobs over `inlineBlobMaxBytes` go. Without one, every blob stays in the actor's SQLite database. */
  readonly blobStore?: BedstoneBlobStore;
  /** The WebAuthn origin to require, when it is narrower than the repository's allowed origins. */
  readonly expectedOrigin?: string;
  /**
   * `true` refuses capability tokens without a `repoKey`, so a token for one repository can never be used to create
   * another one under a different actor key. Recommended when several tenants share a deployment (default: `false`).
   */
  readonly requireRepoKeyBinding?: boolean;
  /** Receives outbox events during `POST /drain-outbox`. */
  readonly outboxEmitter?: BedstoneOutboxEmitter;
  /**
   * Whether every commit also queues an outbox event. Defaults to `"enabled"` with an `outboxEmitter` and to
   * `"disabled"` without one, because an undrained outbox stops ordinary writes at `maxPendingOutboxEvents`.
   */
  readonly outbox?: "enabled" | "disabled";
  /** Called at most once per telemetry window for each threshold that is crossed. */
  readonly telemetryThreshold?: TelemetryThresholdHook;
  /** How long an uploaded blob may stay unreferenced before cleanup deletes it (default: 1 hour). */
  readonly orphanBlobGraceMs?: number;
  readonly clock?: ClockPort;
}

export interface BedstoneHostPorts {
  readonly database: BedstoneDatabase;
  readonly alarm: AlarmPort;
  /** Unique per actor; separates repositories that share one blob store. */
  readonly blobNamespace: string;
  /** What a capability token's `repoKey` must equal here. */
  readonly repoKey: string;
  /** Keeps the actor running until work that no request waits for has settled. */
  readonly runInBackground?: (work: Promise<void>) => void;
  /** Called after an artifact is durably committed. Must not throw. */
  readonly onCommitted?: (event: BedstoneRealtimeEvent) => void;
}

/**
 * One Bedstone repository on one actor's SQLite database.
 *
 * SQL is asynchronous here, so other requests run at every `await`. Whatever has to hold together (check then write,
 * plan then delete, one consistent read) happens inside a single database transaction, and blob store calls never do.
 */
export class BedstoneRepositoryHost {
  private readonly sql: BedstoneDatabase;
  private readonly external: ExternalBlobs;
  private readonly cryptoPort = createWebCryptoPort();
  private readonly clock: ClockPort;
  private cachedCheckpointKeyMaterial: string | null = null;
  private cachedCheckpointCryptoKey: CryptoKey | null = null;
  private readonly inFlightBlobs = new Map<string, number>();
  /** External blobs GC is deciding on or deleting. Writers pin a blob first and then wait for its entry to clear. */
  private readonly activeDeletes = new Map<string, Promise<void>>();

  /** Submissions whose signatures are still being checked; GC lets them take their blob pins before it plans. */
  private readonly pendingAdmissions = new Set<Promise<void>>();
  private readonly verifiedBlobSizes = new Map<string, VerifiedBlob>();
  private static readonly MAX_VERIFIED_BLOB_CACHE = 100_000;
  /** Committed permanent non-branch rows in seq order, up to `permanentThroughSeq`. Only touched inside transactions. */
  private permanentEntries: PermanentNonBranchEntry[] = [];
  private permanentThroughSeq = 0;
  private static readonly MAX_PERMANENT_NON_BRANCH_CACHE = 100_000;
  private readonly resolvedLimits: ResolvedBedstoneResourceLimits;
  private cachedCapacityBand: CapacityBand | null = null;
  private elevatedCleanupRunning = false;
  private readonly reservations = new InFlightReservationManager();
  private readonly bodyIntake = new RequestBodyIntake(this.reservations);
  private readonly bundleReservations = new InFlightReservationManager();
  private readonly explainReservations = new InFlightReservationManager();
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
  private readonly externalUploadBytesWindow = new SlidingWindowCounter();
  private readonly signerWriteWindow = new BoundedKeyedSlidingWindow();
  private readonly issuerWriteWindow = new BoundedKeyedSlidingWindow();
  private readonly telemetryThresholds = new TelemetryThresholdTracker();
  private readonly telemetryOverflowWindows = new Set<number>();
  private readonly telemetryEvents: TelemetryEvent[] = [];
  /** Refusals not yet in the database. They are only counted here, so refusing a request costs no transaction. */
  private readonly refusalCounts = new Map<string, RefusalCount>();
  private telemetryFlush: Promise<void> | null = null;
  private refusalFlushTimer: NodeJS.Timeout | undefined;
  private thresholdCheck: Promise<void> | null = null;
  private thresholdCheckNeeded = false;
  private cachedBedstoneId: string | null = null;

  private alarmQueue: Promise<unknown> = Promise.resolve();

  private constructor(
    private readonly options: BedstoneHostOptions,
    private readonly ports: BedstoneHostPorts,
  ) {
    this.sql = ports.database;
    this.external = new ExternalBlobs(options.blobStore ?? null, ports.blobNamespace);
    this.clock = options.clock ?? createSystemClock();
    this.resolvedLimits = resolveResourceLimits(options.resourceLimits);
  }

  static async open(
    options: BedstoneHostOptions,
    ports: BedstoneHostPorts,
  ): Promise<BedstoneRepositoryHost> {
    const host = new BedstoneRepositoryHost(options, ports);
    await host.refreshCapacityBand(host.clock.now());
    return host;
  }

  /** One consistent view of the database across several statements, for work that must also exclude writers. */
  private readTransaction<T>(run: () => Promise<T>): Promise<T> {
    return this.sql.transaction("bedstone.read", run);
  }

  /**
   * One consistent view of the log and everything derived from it, without a transaction: the read is repeated when an
   * artifact was committed or collected meanwhile. Many readers therefore never fill the queue that writers wait in.
   */
  private async readConsistently<T>(run: (logRevision: string) => Promise<T>): Promise<T> {
    for (let attempt = 0; attempt < MAX_OPTIMISTIC_READS; attempt++) {
      const before = await this.readLogRevision();
      const value = await run(before);
      if ((await this.readLogRevision()) === before) return value;
    }
    return this.readTransaction(async () => run(await this.readLogRevision()));
  }

  private async readPersistedCapacityBand(): Promise<CapacityBand> {
    if (this.cachedCapacityBand !== null) {
      return this.cachedCapacityBand;
    }
    try {
      const row = (await this.sql
        .exec<{ capacity_band: string }>(
          "SELECT capacity_band FROM host_resource_state WHERE id = 1",
        ))[0];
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

  private async persistCapacityBand(band: CapacityBand, nowMs: number): Promise<void> {
    this.cachedCapacityBand = band;
    try {
      await this.sql.exec(
        "INSERT OR REPLACE INTO host_resource_state (id, capacity_band, updated_at) VALUES (1, ?, ?)",
        band,
        nowMs,
      );
    } catch {
      // Never crash admission, reads, or GC if SQLite is full
    }
  }

  private async refreshCapacityBand(nowMs: number): Promise<{
    readonly band: CapacityBand;
    readonly databaseSizeBytes: number;
    readonly utilizationRatio: number;
  }> {
    const prevBand = await this.readPersistedCapacityBand();
    const databaseSizeBytes = await this.sql.sizeBytes();
    const evaluated = computeCapacityBand(
      prevBand,
      databaseSizeBytes,
      this.resolvedLimits,
    );
    if (evaluated.band !== prevBand) {
      await this.persistCapacityBand(evaluated.band, nowMs);
    } else {
      this.cachedCapacityBand = evaluated.band;
    }
    return {
      band: evaluated.band,
      databaseSizeBytes,
      utilizationRatio: evaluated.utilizationRatio,
    };
  }

  private async getPendingOutboxCount(): Promise<number> {
    return (
      (await this.sql.exec<{ cnt: number }>(
        "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL",
      ))[0]?.cnt ?? 0
    );
  }

  private async countOpenStagesRepo(): Promise<number> {
    return (
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM stages WHERE status = 'open'",
        ))[0]?.cnt ?? 0
    );
  }

  private async countOpenStagesForSigner(signerId: string): Promise<number> {
    let count =
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM stages WHERE status = 'open' AND primary_signer_id = ?",
          signerId,
        ))[0]?.cnt ?? 0;
    const multiRows = await this.sql
      .exec<{ primary_signer_id: string | null; author_ids_json: string }>(
        "SELECT primary_signer_id, author_ids_json FROM stages WHERE status = 'open' AND multi_signer = 1",
      );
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

  private async countOpenStagesForIssuer(issuerId: string): Promise<number> {
    return (
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM stages WHERE status = 'open' AND issuer_id = ?",
          issuerId,
        ))[0]?.cnt ?? 0
    );
  }

  private async readOrphanSummary(storage: "inline" | "external"): Promise<{
    readonly count: number;
    readonly bytes: number;
  }> {
    const row = (await this.sql
      .exec<{ cnt: number; bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(size), 0) AS bytes FROM uploaded_blobs WHERE storage = ?",
        storage,
      ))[0];
    return {
      count: row?.cnt ?? 0,
      bytes: row?.bytes ?? 0,
    };
  }

  private async readUploadedAt(sha256: string): Promise<number | null> {
    return (
      (await this.sql
        .exec<{ uploaded_at: number }>(
          "SELECT uploaded_at FROM uploaded_blobs WHERE sha256 = ? LIMIT 1",
          sha256,
        ))[0]?.uploaded_at ?? null
    );
  }

  /**
   * Records an upload in `uploaded_blobs` before its bytes are stored. That table is the only list of stored blobs no
   * artifact references yet, so a row must exist for as long as such a blob does. Every upload gets a new timestamp,
   * which is how a later step can tell whether the row is still the one it wrote.
   */
  private async trackUpload(
    sha256: string,
    storage: "inline" | "external",
    size: number,
    nowMs: number,
  ): Promise<{ readonly isNew: boolean; readonly uploadedAt: number }> {
    const previous = await this.readUploadedAt(sha256);
    const uploadedAt = Math.max(1, nowMs, (previous ?? 0) + 1);
    await this.sql.exec(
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
  private async markReclaimable(
    sha256: string,
    storage: "inline" | "external",
    size: number,
  ): Promise<void> {
    await this.sql.exec(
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
        await this.sql.exec(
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
   * Whether a blob belongs in the external store. A blob that already has a tier stays there when inlineBlobMaxBytes changes; a second
   * copy in the other tier would change what full-text search indexes and outlive the first copy's cleanup.
   */
  private async storesBlobExternally(sha256: string, size: number): Promise<boolean> {
    if (!this.external.enabled) return false;
    if (await hasInlineBlob(this.sql, sha256)) return false;
    if (size > this.resolvedLimits.inlineBlobMaxBytes) return true;
    if (size <= MIN_INLINE_BLOB_MAX_BYTES) return false;
    return (
      (await this.sql
        .exec<{ found: number }>(
          `SELECT 1 AS found FROM files WHERE sha256 = ?
           UNION ALL
           SELECT 1 AS found FROM uploaded_blobs WHERE sha256 = ? AND storage = 'external'
           LIMIT 1`,
          sha256,
          sha256,
        )).length > 0
    );
  }

  /** Changes whenever an artifact is committed or garbage-collected. */
  private async readLogRevision(): Promise<string> {
    const row = (await this.sql
      .exec<{ seq: number | null; cnt: number | null }>(
        "SELECT (SELECT MAX(seq) FROM artifacts) AS seq, (SELECT expected_artifact_count FROM policy_state WHERE id = 1) AS cnt",
      ))[0];
    return `${row?.seq ?? 0}:${row?.cnt ?? 0}`;
  }

  private get outboxEnabled(): boolean {
    return (
      (this.options.outbox ??
        (this.options.outboxEmitter !== undefined ? "enabled" : "disabled")) === "enabled"
    );
  }

  /** Refuses an artifact that is already in the log, or that was collected from it and may not return. */
  private async findRepeatedArtifact(
    artifactDigest: string,
  ): Promise<Result<void, BedstoneError>> {
    const row = (await this.sql.exec<{ committed: number; collected: number }>(
      `SELECT EXISTS(SELECT 1 FROM artifacts WHERE digest = ?) AS committed,
              EXISTS(SELECT 1 FROM gc_stage_tombstones WHERE digest = ?) AS collected`,
      artifactDigest,
      artifactDigest,
    ))[0];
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
  private chargeRepoWrite(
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
  private async acquireHeavySlot(
    manager: InFlightReservationManager,
  ): Promise<Result<InFlightReservation, BedstoneHostError>> {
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
      await this.readPersistedCapacityBand(),
    );
  }

  private async refuseSqliteFull(
    nowMs: number,
    message: string,
  ): Promise<Result<never, BedstoneHostError>> {
    await this.persistCapacityBand("critical", nowMs);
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

  /** Reports a blob store failure or a full transaction queue as a retryable refusal instead of an exception. */
  private async withTypedHostErrors<T>(
    run: () => Promise<Result<T, BedstoneHostError>>,
  ): Promise<Result<T, BedstoneHostError>> {
    try {
      return await run();
    } catch (error) {
      if (error instanceof DatabaseBusyError) {
        return err(
          capacityExceededError({
            resource: "database_busy",
            capacityBand: await this.readPersistedCapacityBand(),
            retryable: true,
            retryAfterMs: 1_000,
            message: error.message,
            nextAction: "Retry the same request with backoff",
            httpStatus: 503,
          }),
        );
      }
      if (!(error instanceof BlobStoreUnavailableError)) throw error;
      return err(
        capacityExceededError({
          resource: "blob_store_unavailable",
          capacityBand: await this.readPersistedCapacityBand(),
          retryable: true,
          retryAfterMs: 1_000,
          message: `Blob storage is temporarily unavailable (${error.message})`,
          nextAction: "Retry the same request with backoff",
          httpStatus: 503,
        }),
      );
    }
  }

  private async readActivePolicyQuick(): Promise<Policy | undefined> {
    try {
      const row = (await this.sql
        .exec<{ active_policy_json: string }>(
          "SELECT active_policy_json FROM policy_state WHERE id = 1",
        ))[0];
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
      (await this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM stages WHERE status = 'superseded' OR (status = 'open' AND protected_count = 0 AND expires_at IS NOT NULL AND expires_at <= ?) LIMIT 1",
          nowMs,
        )).length > 0;

    const hasRejectedApproval =
      !hasExpiredOrSupersededStage &&
      (await this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM approvals WHERE decision = 'rejected' LIMIT 1",
        )).length > 0;

    const hasPrunableOutbox =
      deliveredCutoff >= 0 &&
      (await this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM event_outbox WHERE delivered_at IS NOT NULL AND delivered_at <= ? LIMIT 1",
          deliveredCutoff,
        )).length > 0;

    const hasExpiredOrphan =
      (await this.sql
        .exec<{ found: number }>(
          "SELECT 1 AS found FROM uploaded_blobs WHERE uploaded_at <= ? LIMIT 1",
          nowMs - this.orphanBlobGraceMs,
        )).length > 0;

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
      await this.gcStagesInternal({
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
   * Returns live host storage, capacity band, outbox, tombstone, and orphan blob diagnostics.
   * Strictly host-operational: never included in exported bundles, checkpoints, or portable `explain`.
   */
  async getResourceStatus(
    req: ReadRequest = {},
  ): Promise<Result<ResourceStatusResponse, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: ["read", "telemetry"],
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const nowMs = this.clock.now();
    const bandState = await this.refreshCapacityBand(nowMs);
    const limits = this.resolvedLimits;

    const openStagesCount = await this.countOpenStagesRepo();
    const totalStagesCount =
      (await this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM stages"))[0]?.cnt ?? 0;
    const artifactCount =
      (await this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts"))[0]?.cnt ?? 0;
    const pendingOutboxCount = await this.getPendingOutboxCount();
    const deliveredOutboxCount =
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NOT NULL",
        ))[0]?.cnt ?? 0;
    const deadLetteredOutboxCount =
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE dead_lettered_at IS NOT NULL AND delivered_at IS NULL",
        ))[0]?.cnt ?? 0;
    const tombstoneCount =
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM gc_stage_tombstones",
        ))[0]?.cnt ?? 0;
    const inlineRow = (await this.sql
      .exec<{ cnt: number; bytes: number }>(
        "SELECT COUNT(*) AS cnt, COALESCE(SUM(LENGTH(bytes)), 0) AS bytes FROM inline_blobs",
      ))[0];
    const orphanBlobCount =
      (await this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM uploaded_blobs"))[0]?.cnt ?? 0;
    const externalOrphans = await this.readOrphanSummary("external");
    const nextAlarmAt = await this.ports.alarm.get();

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
      externalOrphanCount: externalOrphans.count,
      externalOrphanBytes: externalOrphans.bytes,
      inFlightOperations: this.reservations.inFlightOperations,
      inFlightBytes: this.reservations.inFlightBytes,
      nextAlarmAt,
    });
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

  private async readLiveTelemetryStorageSnapshot(nowMs: number): Promise<{
    readonly bedstoneId: string | null;
    readonly capacityBand: CapacityBand;
    readonly outboxPending: number;
    readonly outboxDelivered: number;
    readonly tombstoneCount: number;
  }> {
    const bedstoneId = await this.getInitializedBedstoneId();
    const bandState = await this.refreshCapacityBand(nowMs);
    const outboxPending = await this.getPendingOutboxCount();
    const outboxDelivered =
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM event_outbox WHERE delivered_at IS NOT NULL",
        ))[0]?.cnt ?? 0;
    const tombstoneCount =
      (await this.sql
        .exec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM gc_stage_tombstones",
        ))[0]?.cnt ?? 0;
    return {
      bedstoneId,
      capacityBand: bandState.band,
      outboxPending,
      outboxDelivered,
      tombstoneCount,
    };
  }

  /**
   * Checks the operator's thresholds without anyone waiting for it: a slow or broken callback must not hold a request,
   * its operation slot, or the next check.
   */
  private notifyTelemetryThresholds(): void {
    const hook = this.options.telemetryThreshold;
    if (hook === undefined) return;
    this.thresholdCheckNeeded = true;
    if (this.thresholdCheck !== null) return;
    this.thresholdCheck = this.checkTelemetryThresholds(hook).finally(() => {
      this.thresholdCheck = null;
    });
    this.ports.runInBackground?.(this.thresholdCheck);
  }

  private async checkTelemetryThresholds(hook: TelemetryThresholdHook): Promise<void> {
    while (this.thresholdCheckNeeded) {
      this.thresholdCheckNeeded = false;
      const nowMs = this.clock.now();
      let activity: ProposalActivityResponse;
      try {
        activity = await readProposalActivity(this.sql, {
          ...(await this.readLiveTelemetryStorageSnapshot(nowMs)),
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
      if (trigger === null) continue;
      const calling = this.callTelemetryHook(hook, {
        trigger,
        windowStartMs: activity.windowStartMs,
        windowEndMs: activity.windowEndMs,
        activity,
        triggeredAt: Math.trunc(nowMs),
      });
      this.ports.runInBackground?.(calling);
    }
  }

  private async callTelemetryHook(
    hook: TelemetryThresholdHook,
    notification: TelemetryThresholdNotification,
  ): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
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

  /** Counts one refused request in memory. The count reaches the database with the next telemetry write. */
  private countRefusal(
    nowMs: number,
    category: TelemetryRefusalCategory,
    preAuth: boolean,
  ): void {
    const { windowStartMs } = computeTelemetryWindowBounds(
      nowMs,
      this.resolvedLimits.telemetryWindowSeconds,
    );
    const key = `${windowStartMs}:${category}:${preAuth}`;
    const counted = this.refusalCounts.get(key);
    if (counted !== undefined) {
      counted.count++;
    } else if (this.refusalCounts.size < MAX_BUFFERED_REFUSAL_COUNTS) {
      this.refusalCounts.set(key, { nowMs, category, preAuth, count: 1 });
    } else {
      this.markTelemetryOverflowWindow(windowStartMs);
    }
    if (this.refusalFlushTimer === undefined) {
      this.refusalFlushTimer = setTimeout(() => {
        this.refusalFlushTimer = undefined;
        void this.flushTelemetry();
      }, REFUSAL_FLUSH_DELAY_MS);
      this.refusalFlushTimer.unref();
    }
  }

  /** Requests refused before authorization never wait for a write, and never cause one of their own. */
  private async recordRefusal(
    nowMs: number,
    category: TelemetryRefusalCategory,
    preAuth: boolean,
  ): Promise<void> {
    this.countRefusal(nowMs, category, preAuth);
    if (!preAuth) await this.flushTelemetry();
  }

  /** Resolves once the event is in the database, or was given up on and its window marked as partial. */
  private async recordTelemetry(
    nowMs: number,
    record: TelemetryEvent["record"],
  ): Promise<void> {
    if (this.telemetryEvents.length >= MAX_BUFFERED_TELEMETRY_EVENTS) {
      this.markTelemetryLost([{ nowMs }]);
      return;
    }
    this.telemetryEvents.push({ nowMs, record });
    await this.flushTelemetry();
  }

  private recordStageTelemetry(params: {
    readonly nowMs: number;
    readonly verifiedSigners: readonly string[];
    readonly issuerId?: string;
    readonly bytesIngested: number;
    readonly outcome: "admitted" | "exact_retry" | "refused";
    readonly refusalCategory?: TelemetryRefusalCategory;
    readonly group?: TelemetryProposalGroupIdentity;
  }): Promise<void> {
    return this.recordTelemetry(params.nowMs, (capacityBand) =>
      recordTelemetryStageEvent(this.sql, {
        ...params,
        limits: this.resolvedLimits,
        capacityBand,
      }),
    );
  }

  private markTelemetryLost(events: Iterable<{ readonly nowMs: number }>): void {
    for (const { nowMs } of events) {
      this.markTelemetryOverflowWindow(
        computeTelemetryWindowBounds(nowMs, this.resolvedLimits.telemetryWindowSeconds)
          .windowStartMs,
      );
    }
  }

  /**
   * Writes everything recorded so far in one transaction. Callers share the flush that is still waiting to start, so
   * telemetry never takes more than one place in the transaction queue.
   */
  async flushTelemetry(): Promise<void> {
    if (this.telemetryFlush === null) {
      if (this.telemetryEvents.length === 0 && this.refusalCounts.size === 0) return;
      this.telemetryFlush = this.writeBufferedTelemetry();
    }
    await this.telemetryFlush;
  }

  private async writeBufferedTelemetry(): Promise<void> {
    let taken: { readonly events: TelemetryEvent[]; readonly refusals: RefusalCount[] } | null = null;
    // From here on new events belong to the next flush.
    const take = () => {
      this.telemetryFlush = null;
      taken = {
        events: this.telemetryEvents.splice(0),
        refusals: Array.from(this.refusalCounts.values()),
      };
      this.refusalCounts.clear();
      return taken;
    };
    const capacityBand = await this.readPersistedCapacityBand();
    try {
      const skippedWindows = await this.sql.transaction("bedstone.telemetry", async () => {
        const { events, refusals } = take();
        const skipped: number[] = [];
        const write = async (record: TelemetryEvent["record"]) => {
          const res = await record(capacityBand);
          if (res.skippedUnderCritical) skipped.push(res.windowStartMs);
        };
        for (const { record } of events) await write(record);
        for (const refusal of refusals) {
          await write(() =>
            recordTelemetryRefusal(this.sql, {
              ...refusal,
              limits: this.resolvedLimits,
              capacityBand,
            }),
          );
        }
        return skipped;
      });
      for (const windowStartMs of skippedWindows) {
        this.markTelemetryOverflowWindow(windowStartMs);
      }
    } catch {
      const { events, refusals } = taken ?? take();
      this.markTelemetryLost([...events, ...refusals]);
    }
    this.notifyTelemetryThresholds();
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
      existingRawJson = (await this.sql
        .exec<{ raw_json: string }>(
          "SELECT raw_json FROM artifacts WHERE digest = ? LIMIT 1",
          artifactDigest,
        ))[0]?.raw_json;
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
        const stRow = (await this.sql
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
          ))[0];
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
      await this.recordStageTelemetry({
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
    await this.recordTelemetry(nowMs, (capacityBand) =>
      recordTelemetryNonStageExactRetry(this.sql, {
        nowMs,
        limits: this.resolvedLimits,
        capacityBand,
        bytesIngested: ingressBytes,
      }),
    );
    return true;
  }

  /**
   * Returns bounded observer telemetry (`proposal_activity`).
   * Separately authorized under the `telemetry` capability scope; strictly outside signed history, bundles, checkpoints, and explain.
   */
  async getProposalActivity(
    req: GetProposalActivityRequest = {},
  ): Promise<Result<ProposalActivityResponse, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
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

    await this.flushTelemetry();
    const nowMs = this.clock.now();
    const snapshot = await this.readLiveTelemetryStorageSnapshot(nowMs);
    return ok(
      await readProposalActivity(this.sql, {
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
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "telemetry",
      meter: "control",
      expectedBedstoneId: bedstoneId ?? undefined,
      recordTelemetryOnFailure: false,
    });
    if (!authRes.ok) return authRes;

    await this.flushTelemetry();
    const nowMs = this.clock.now();
    return this.withTypedHostErrors(async () => {
      const purged = await this.sql.transaction("bedstone.telemetry_purge", () =>
        purgeTelemetry(this.sql, nowMs),
      );
      this.telemetryThresholds.clear();
      this.telemetryOverflowWindows.clear();
      return ok(purged);
    });
  }

  private rememberVerifiedBlobSize(
    sha256: string,
    size: number,
    version: string | undefined,
  ): void {
    if (
      !this.verifiedBlobSizes.has(sha256) &&
      this.verifiedBlobSizes.size >= BedstoneRepositoryHost.MAX_VERIFIED_BLOB_CACHE
    ) {
      const oldestKey = this.verifiedBlobSizes.keys().next().value;
      if (oldestKey !== undefined) {
        this.verifiedBlobSizes.delete(oldestKey);
      }
    }
    this.verifiedBlobSizes.set(sha256, { size, version });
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

  private async readCheckpointMeta(): Promise<PreservedCheckpointState> {
    const row = (await this.sql
      .exec<{
        checkpoint_version: number;
        latest_checkpoint_digest: string | null;
        latest_checkpoint_json: string | null;
      }>(
        "SELECT checkpoint_version, latest_checkpoint_digest, latest_checkpoint_json FROM policy_state WHERE id = 1",
      ))[0];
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
   * Committed permanent non-branch entries in seq order. Call only inside a transaction, before its own insert. Later
   * calls read just the rows added since; seq values are never reused and these rows are never deleted.
   */
  private async readPermanentNonBranchEntries(): Promise<PermanentNonBranchEntry[]> {
    if (this.permanentEntries.length > BedstoneRepositoryHost.MAX_PERMANENT_NON_BRANCH_CACHE) {
      this.resetPermanentEntries();
    }
    const rows = await this.sql.exec<{ seq: number; kind: string; digest: string }>(
      "SELECT seq, kind, digest FROM artifacts WHERE seq > ? AND kind IN ('ticket_delta', 'note', 'alert', 'approval') ORDER BY seq ASC",
      this.permanentThroughSeq,
    );
    for (const row of rows) {
      this.permanentEntries.push({ kind: row.kind as ArtifactKind, digest: row.digest });
      this.permanentThroughSeq = row.seq;
    }
    return this.permanentEntries.slice();
  }

  private resetPermanentEntries(): void {
    this.permanentEntries = [];
    this.permanentThroughSeq = 0;
  }

  private isTokenRequired(): boolean {
    return this.options.requireTokens ?? this.options.tokenVerifier !== undefined;
  }

  private async getInitializedBedstoneId(): Promise<string | null> {
    if (this.cachedBedstoneId !== null) return this.cachedBedstoneId;
    const first = (await this.sql
      .exec<{ digest: string }>(
        "SELECT digest FROM artifacts ORDER BY seq ASC LIMIT 1",
      ))[0];
    // An inception is never deleted, so once there is one the answer stays the same.
    if (first !== undefined) this.cachedBedstoneId = formatBedstoneId(first.digest);
    return this.cachedBedstoneId;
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
    const refuse = (error: BedstoneError): Result<never, BedstoneHostError> => {
      if (params.recordTelemetryOnFailure !== false) {
        this.countRefusal(params.telemetryNowMs ?? this.clock.now(), "AuthFailed", true);
      }
      return err(error);
    };
    const required = this.isTokenRequired();
    if (!required && params.token === undefined) {
      return this.chargeRequest(params.meter, null, undefined);
    }
    if (!params.token) {
      return refuse({
        code: "InsufficientRole",
        message: "Missing scoped capability token",
      });
    }
    const config = this.options.tokenVerifier;
    if (config === undefined) {
      return refuse({
        code: "BindingMismatch",
        message: "Capability token verification keys are not configured",
        field: "capability_token",
      });
    }
    // Always enforce capability token expiry against the host's own clock.
    const res = await verifyCapabilityToken(params.token, config, {
      expectedBedstoneId: params.expectedBedstoneId,
      expectedRepoKey: this.ports.repoKey,
      requireRepoKey: this.options.requireRepoKeyBinding === true,
      requiredScope: params.requiredScope,
      nowMs: this.clock.now(),
    });
    if (!res.ok) return refuse(res.error);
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

  /** Whether this token, or its absence, allows reading the repository. */
  async canRead(token: string | undefined): Promise<boolean> {
    const authRes = await this.authorize({
      token,
      requiredScope: "read",
      expectedBedstoneId: (await this.getInitializedBedstoneId()) ?? undefined,
      meter: "read",
    });
    return authRes.ok;
  }

  /** Whether a client may hold a connection open. Any valid token for this repository will do, whatever its scope. */
  async canConnect(
    token: string | undefined,
    options: { readonly recordRefusal: boolean } = { recordRefusal: true },
  ): Promise<boolean> {
    const authRes = await this.authorize({
      token,
      requiredScope: CAPABILITY_SCOPES,
      expectedBedstoneId: (await this.getInitializedBedstoneId()) ?? undefined,
      meter: null,
      allowUninitialized: true,
      recordTelemetryOnFailure: options.recordRefusal,
    });
    return authRes.ok;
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
    const nowMs = this.clock.now();
    const shared = meter === "read" && (payload === null || payload.scopes.includes("read"));
    const check = shared
      ? this.repoReadWindow.check(nowMs, rateWindowMs, 1, limit)
      : this.controlWindow.reserve(await this.tokenKey(token), nowMs, rateWindowMs, 1, limit);
    if (!check.allowed) {
      return err(
        rateLimitedError({
          scope: "repository",
          retryAfterMs: check.retryAfterMs,
          capacityBand: await this.readPersistedCapacityBand(),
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

  /** Call after pinning `shas` and never inside a transaction: GC needs the database to finish a delete. */
  private async awaitActiveDeletes(shas: Iterable<string>): Promise<void> {
    for (const sha of shas) {
      await this.activeDeletes.get(sha);
    }
  }

  private async isBlobReferenced(sha: string): Promise<boolean> {
    const fileRow = (await this.sql
      .exec<{ found: number }>(
        "SELECT 1 AS found FROM files WHERE sha256 = ? LIMIT 1",
        sha,
      ))[0];
    if (fileRow) return true;

    const stageRows = await this.sql
      .exec<{ tree_json: string }>("SELECT tree_json FROM stages");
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

    const artifactRows = await this.sql
      .exec<{ raw_json: string }>("SELECT raw_json FROM artifacts");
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

  private async readAllArtifactRows(): Promise<StoredArtifactRow[]> {
    return await this.sql
      .exec<{
        seq: number;
        digest: string;
        kind: string;
        parent_digests: string;
        raw_json: string;
        created_at: number;
      }>(
        "SELECT seq, digest, kind, parent_digests, raw_json, created_at FROM artifacts ORDER BY seq ASC",
      );
  }

  private async loadRefTree(ref: string): Promise<FileTree | undefined> {
    const refRow = (await this.sql
      .exec<{ ref: string }>("SELECT ref FROM refs WHERE ref = ? LIMIT 1", ref))[0];
    if (!refRow) return undefined;
    const tree: Record<string, FileEntry> = {};
    for (const row of await this.sql
      .exec<{ path: string; sha256: string; size: number; mode: string }>(
        "SELECT path, sha256, size, mode FROM files WHERE ref = ?",
        ref,
      )) {
      Object.defineProperty(tree, row.path, {
        value: { sha256: row.sha256, size: row.size, mode: row.mode },
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    return tree;
  }

  private async readArtifactDelegationByDigest(
    digest: string,
  ): Promise<VerifiedDelegationAttribution | undefined> {
    const row = (await this.sql
      .exec<{
        issuer_id: string;
        delegate_id: string;
        cert_digest: string;
        claims_json: string | null;
      }>(
        "SELECT issuer_id, delegate_id, cert_digest, claims_json FROM artifact_delegations WHERE artifact_digest = ? LIMIT 1",
        digest,
      ))[0];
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

  private async readArtifactEntryByDigest(
    digest: string,
  ): Promise<VerifiedArtifactEntry | undefined> {
    const row = (await this.sql
      .exec<{ seq: number; digest: string; raw_json: string }>(
        "SELECT seq, digest, raw_json FROM artifacts WHERE digest = ? LIMIT 1",
        digest,
      ))[0];
    if (!row) return undefined;
    const parsedRes = parseStrictCanonicalJson(row.raw_json);
    if (!parsedRes.ok) return undefined;
    const valRes = validateSignedArtifact(parsedRes.value);
    if (!valRes.ok) return undefined;
    const verifiedSigners = Array.from(
      new Set(valRes.value.signatures.map((s) => s.signer_id)),
    );
    const delegation = await this.readArtifactDelegationByDigest(row.digest);
    return {
      seq: row.seq,
      digest: row.digest,
      artifact: valRes.value,
      verifiedSigners,
      ...(delegation !== undefined ? { delegation } : {}),
    };
  }

  private async readStageProjectionByDigest(
    digest: string,
  ): Promise<StageProjection | undefined> {
    const s = (await this.sql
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
      }>("SELECT * FROM stages WHERE digest = ? LIMIT 1", digest))[0];
    if (!s) return undefined;
    const delegation = await this.readArtifactDelegationByDigest(s.digest);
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

  private async resolveAncestorTree(startDigest: string): Promise<{
    readonly tree: FileTree;
    readonly treeDigest: string;
  }> {
    let cursor: string | undefined = startDigest;
    const visited = new Set<string>();
    while (cursor !== undefined && !visited.has(cursor)) {
      visited.add(cursor);
      const entry = await this.readArtifactEntryByDigest(cursor);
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
        const st = await this.readStageProjectionByDigest(art.stage_digest);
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

  /** Returns null when the repository has no inception yet. */
  private async openVerificationSnapshot(): Promise<Result<
    VerificationSnapshot | null,
    BedstoneError
  >> {
    const ps = (await this.sql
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
      ))[0];

    if (!ps) {
      if ((await this.getInitializedBedstoneId()) === null) return ok(null);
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

    const firstRow = async <T>(query: string, binding: string): Promise<T | undefined> =>
      (await this.sql.exec<T>(query, binding))[0];
    const parseOrUndefined = <T>(json: string | undefined): T | undefined => {
      if (json === undefined) return undefined;
      try {
        return JSON.parse(json) as T;
      } catch {
        return undefined;
      }
    };

    return ok(
      new VerificationSnapshot(
        {
          bedstoneId: ps.bedstone_id,
          rpId: ps.rp_id,
          allowedOrigins,
          activePolicy,
          activePolicyDigest: ps.active_policy_digest,
          inceptionDigest: ps.inception_digest,
        },
        {
          artifact: (digest) => this.readArtifactEntryByDigest(digest),
          stage: (digest) => this.readStageProjectionByDigest(digest),
          refTree: (ref) => this.loadRefTree(ref),
          refHead: async (ref) =>
            (await firstRow<{ head_digest: string }>(
              "SELECT head_digest FROM refs WHERE ref = ? LIMIT 1",
              ref,
            ))?.head_digest,
          policyDigestAt: async (digest) =>
            (await firstRow<{ policy_digest: string }>(
              "SELECT policy_digest FROM artifact_policies WHERE artifact_digest = ? LIMIT 1",
              digest,
            ))?.policy_digest,
          policy: async (policyDigest) =>
            parseOrUndefined<Policy>(
              (await firstRow<{ policy_json: string }>(
                "SELECT policy_json FROM policies WHERE digest = ? LIMIT 1",
                policyDigest,
              ))?.policy_json,
            ),
          approvalDigestsFor: async (targetDigest) =>
            (await this.sql.exec<{ digest: string }>(
              "SELECT ap.digest FROM approvals ap JOIN artifacts a ON a.digest = ap.digest WHERE ap.target_digest = ? ORDER BY a.seq ASC",
              targetDigest,
            )).map((row) => row.digest),
          ticketHead: async (ticketId) =>
            parseOrUndefined<string[]>(
              (await firstRow<{ deltas_json: string }>(
                "SELECT deltas_json FROM tickets WHERE ticket_id = ? LIMIT 1",
                ticketId,
              ))?.deltas_json,
            )?.at(-1),
        },
      ),
    );
  }

  /**
   * O(1) indexed alarm scheduling for the next stage expiry (parent-protected open stages excluded) or the next
   * unreferenced blob that GC may delete. `overdueDelayMs` is how soon to run again for stages already past expiry.
   */
  private async scheduleNextStageAlarm(overdueDelayMs: number): Promise<number | null> {
    const nextExpiry =
      (await this.sql
        .exec<{ next_expiry: number | null }>(
          "SELECT MIN(expires_at) AS next_expiry FROM stages WHERE status = 'open' AND protected_count = 0 AND expires_at IS NOT NULL",
        ))[0]?.next_expiry ?? null;
    const orphans = (await this.sql
      .exec<{ reclaimable: number; oldest: number | null }>(
        "SELECT EXISTS(SELECT 1 FROM uploaded_blobs WHERE uploaded_at = 0) AS reclaimable, (SELECT MIN(uploaded_at) FROM uploaded_blobs WHERE uploaded_at > 0) AS oldest",
      ))[0];

    const effectiveNow = this.clock.now();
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
      consider(orphans.oldest + this.orphanBlobGraceMs, overdueDelayMs);
    }

    if (next === Infinity) {
      await this.ports.alarm.clear();
      return null;
    }
    const scheduledAt = Math.min(next, MAX_SAFE_ALARM_MS);
    const current = await this.ports.alarm.get();
    // Steady traffic must not keep pushing overdue work into the future.
    if (
      current !== null &&
      (current === scheduledAt ||
        (overdue && current > effectiveNow && current < scheduledAt))
    ) {
      return current;
    }
    await this.ports.alarm.set(scheduledAt);
    return scheduledAt;
  }

  /** Alarm trouble must never fail or undo the write that needed the alarm; the next write or GC arms it again. */
  private async scheduleNextAlarmBestEffort(
    overdueDelayMs = 1_000,
  ): Promise<number | null> {
    const scheduled = this.alarmQueue.then(async () => {
      try {
        return await this.scheduleNextStageAlarm(overdueDelayMs);
      } catch {
        return null;
      }
    });
    this.alarmQueue = scheduled;
    return scheduled;
  }

  private get orphanBlobGraceMs(): number {
    return this.options.orphanBlobGraceMs ?? DEFAULT_ORPHAN_BLOB_GRACE_MS;
  }

  /**
   * Signs the checkpoint that `artifact` will commit with, or returns null when none applies. Runs inside the commit
   * transaction, before its first write, so the refs and digests it covers cannot change underneath it.
   */
  private async prepareCheckpoint(
    artifact: SignedArtifact,
    artifactDigest: string,
    bedstoneId: string,
    nowMs: number,
  ): Promise<
    Result<
      { readonly version: number; readonly digest: string; readonly json: string } | null,
      BedstoneHostError
    >
  > {
    const signer = this.options.checkpointSigner;
    if (signer === undefined) return ok(null);

    let policy: Policy | undefined;
    let policyDigest: string | undefined;
    if (
      artifact.kind === "inception" ||
      (artifact.kind === "policy" &&
        (artifact.ref === "main" || artifact.ref === "policy"))
    ) {
      policy = artifact.policy;
      policyDigest = artifactDigest;
    } else {
      policy = await this.readActivePolicyQuick();
      policyDigest = (await this.sql.exec<{ digest: string }>(
        "SELECT active_policy_digest AS digest FROM policy_state WHERE id = 1",
      ))[0]?.digest;
    }
    const checkpointPolicy = policy?.checkpointPolicy;
    if (
      policy === undefined ||
      policyDigest === undefined ||
      checkpointPolicy === undefined ||
      (checkpointPolicy.k ?? 1) !== 1 ||
      !checkpointPolicy.signerIds.includes(signer.signerId) ||
      !Object.hasOwn(policy.signers, signer.signerId)
    ) {
      return ok(null);
    }
    const entry = policy.signers[signer.signerId]!;
    const signerActive =
      entry.algorithm === "ed25519" &&
      entry.revoked !== true &&
      (entry.revokedAt === undefined || nowMs < entry.revokedAt) &&
      (entry.notBefore === undefined || nowMs >= entry.notBefore) &&
      (entry.notAfter === undefined || nowMs <= entry.notAfter);
    const previous = await this.readCheckpointMeta();
    const canChain =
      previous.latestCheckpointDigest !== null || previous.checkpointVersion === 0;
    if (!signerActive || !canChain) return ok(null);

    const keyRes = await this.resolveCheckpointCryptoKey(signer.privateKey);
    if (!keyRes.ok) return keyRes;

    const heads = new Map<string, string>();
    for (const row of await this.sql.exec<{ ref: string; head_digest: string }>(
      "SELECT ref, head_digest FROM refs",
    )) {
      heads.set(row.ref, row.head_digest);
    }
    if (artifact.kind === "inception") {
      heads.set("main", artifactDigest);
    } else if (
      artifact.kind === "policy" ||
      artifact.kind === "commit" ||
      artifact.kind === "promote"
    ) {
      heads.set(artifact.ref, artifactDigest);
    }

    const permanentEntries = await this.readPermanentNonBranchEntries();
    if (PERMANENT_NON_BRANCH_KIND_SET.has(artifact.kind)) {
      permanentEntries.push({ kind: artifact.kind, digest: artifactDigest });
    }
    const permanentRes = await computePermanentNonBranchDigest(
      permanentEntries,
      this.cryptoPort,
    );
    if (!permanentRes.ok) return permanentRes;

    const version =
      previous.latestCheckpointDigest === null ? 1 : previous.checkpointVersion + 1;
    const unsigned: CheckpointUnsigned = {
      format: FORMAT_VERSION,
      type: "checkpoint",
      bedstone_id: bedstoneId,
      checkpoint_version: version,
      ...(previous.latestCheckpointDigest !== null
        ? { prev_checkpoint_digest: previous.latestCheckpointDigest }
        : {}),
      signed_at: nowMs,
      policy_ref: policyDigest,
      active_policy_digest: policyDigest,
      refs: Object.fromEntries(heads),
      permanent_non_branch_digest: permanentRes.value.digest,
      permanent_non_branch_count: permanentRes.value.count,
    };
    const signedRes = await signCheckpoint(
      unsigned,
      signer.signerId,
      keyRes.value,
      this.cryptoPort,
    );
    if (!signedRes.ok) return signedRes;
    const digestRes = await computeCheckpointDigest(signedRes.value, this.cryptoPort);
    if (!digestRes.ok) return digestRes;
    const jsonRes = canonicalizeJcs(signedRes.value);
    if (!jsonRes.ok) return jsonRes;
    return ok({ version, digest: digestRes.value, json: jsonRes.value });
  }

  /**
   * Verifies and commits one artifact of any kind. Signatures and signer authorization are checked before anything
   * touches the blob store or describes repository state; the commit itself is one transaction.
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
      nowMs: this.clock.now(),
    };

    let result = await this.withTypedHostErrors(() =>
      this.executeSubmitArtifact(req, externalReservation, trace),
    );
    if (!result.ok && !trace.callerCanRead) result = err(withholdRoles(result.error));

    if (result.ok) {
      if (
        trace.artifact?.kind === "stage" &&
        trace.verifiedSigners !== undefined &&
        trace.policyDigest !== undefined
      ) {
        await this.recordStageTelemetry({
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
      await this.recordStageTelemetry({
        nowMs: trace.nowMs,
        verifiedSigners: trace.verifiedSigners,
        ...(trace.issuerId !== undefined ? { issuerId: trace.issuerId } : {}),
        bytesIngested: 0,
        outcome: "refused",
        refusalCategory: category,
      });
    } else {
      const preAuth = !trace.authPassed && this.isTokenRequired();
      await this.recordRefusal(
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
    const currentBandHint = await this.readPersistedCapacityBand();

    // The HTTP route has already done this. The exact scope is checked below, once the artifact's kind is known.
    if (externalReservation === undefined) {
      const earlyAuth = await this.authorize({
        token: req.token,
        requiredScope: ["stage", "append", "promote"],
        meter: null,
        allowUninitialized: true,
        expectedBedstoneId: (await this.getInitializedBedstoneId()) ?? undefined,
        telemetryNowMs: preNowMs,
      });
      if (!earlyAuth.ok) {
        trace.authFailedRecorded = true;
        return earlyAuth;
      }
    }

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

      const existingBedstoneId = await this.getInitializedBedstoneId();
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

      const bandState = await this.refreshCapacityBand(preNowMs);
      const ingressBytes = manifestBytes + reqBlobsTotalBytes;
      const { clock } = this;

      const snapshotRes = await this.openVerificationSnapshot();
      if (!snapshotRes.ok) return snapshotRes;
      const snapshot = snapshotRes.value;
      if (artifact.kind === "inception" && snapshot !== null) {
        return err({
          code: "BindingMismatch",
          message:
            "Cannot append an inception artifact to an already initialized repository",
          artifactDigest,
          field: "kind",
        });
      }

      // Until the signatures verify, a submission may only spend its own token's allowance: no pins, no blob
      // store, no shared window, and no error that describes repository state to a token without read access.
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
      const checkAdmission = (context: ArtifactVerificationContext | null) =>
        verifyArtifactAdmission({
          artifact,
          artifactDigest,
          context,
          requireActivePolicyHead: true,
          clockNowMs: clock.now(),
          expectedOrigin: this.options.expectedOrigin,
          callerCanRead,
          crypto: this.cryptoPort,
        });
      const admissionRes =
        snapshot === null ? await checkAdmission(null) : await snapshot.run(checkAdmission);
      if (!admissionRes.ok) return admissionRes;
      this.unprovenWriteWindow.refund(unprovenKey, 1);

      // Anyone who has seen an artifact can send it again, so a repeat must not spend what new writes share.
      const repeatRes = await this.findRepeatedArtifact(artifactDigest);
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
        const stage = await snapshot?.getStage(artifact.stage_digest);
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

      // Key containment is never refused by windows that other writers can fill, and never waits behind their commits.
      const isContainment = isContainmentPolicyChange(artifact, snapshot?.identity.activePolicy);
      if (!isContainment) {
        const chargeRes = this.chargeRepoWrite(
          preNowMs,
          ingressBytes,
          bandState.band,
        );
        if (!chargeRes.ok) return chargeRes;
      }
      // Pre-crypto storage band & outbox backpressure admission checks
      const activePolicyForAdmission =
        artifact.kind === "policy"
          ? await this.readActivePolicyQuick()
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
      if (this.outboxEnabled && artifact.kind !== "inception" && !isCriticalAdmission) {
        const pendingOutbox = await this.getPendingOutboxCount();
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
        const openRepoStages = await this.countOpenStagesRepo();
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

      await this.awaitActiveDeletes(candidateReferencedBlobs);
      const isTreeBearing =
        artifact.kind === "inception" ||
        artifact.kind === "commit" ||
        artifact.kind === "stage" ||
        artifact.kind === "promote";
      const stepVerifiedBlobs = isTreeBearing
        ? new Map<string, number>()
        : undefined;
      const overlayBlobs = new Map<string, Uint8Array>();
      const inlineBlobsToCommit = new Map<string, Uint8Array>();
      const externalBlobsToCommit = new Map<string, Uint8Array>();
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
          stepVerifiedBlobs?.set(actualSha, bytes.byteLength);
          if (await this.storesBlobExternally(actualSha, bytes.byteLength)) {
            externalBlobsToCommit.set(actualSha, bytes);
          } else {
            inlineBlobsToCommit.set(actualSha, bytes);
          }
        }
      }
      const verifiedExternally = new Set<string>();
      const knownMissingExternal = new Set<string>();
      const externalVersions = new Map<string, string>();

      // Inline blobs are checked by primary key, whatever inlineBlobMaxBytes is now. External blobs that were already
      // hashed need only a head() while the object version is unchanged; all others are read and hashed.
      if (stepVerifiedBlobs) {
        const externalHeadChecks: Array<readonly [string, VerifiedBlob]> = [];
        const externalReadChecks: string[] = [];

        for (const sha of candidateReferencedBlobs) {
          if (overlayBlobs.has(sha)) continue;
          const cached = this.verifiedBlobSizes.get(sha);
          const inlineLen = await readInlineBlobLength(this.sql, sha);
          if (inlineLen !== null) {
            if (cached?.size === inlineLen) {
              stepVerifiedBlobs.set(sha, inlineLen);
            } else {
              this.verifiedBlobSizes.delete(sha);
            }
          } else if (cached?.version !== undefined) {
            externalHeadChecks.push([sha, cached]);
          } else {
            externalReadChecks.push(sha);
          }
        }

        await mapWithConcurrency(
          externalHeadChecks,
          MAX_PARALLEL_BLOB_IO,
          async ([sha, cached]) => {
            const head = await this.external.head(targetBedstoneId, sha);
            if (
              head !== null &&
              cached.version !== undefined &&
              head.size === cached.size &&
              head.version === cached.version
            ) {
              stepVerifiedBlobs.set(sha, cached.size);
              externalVersions.set(sha, cached.version);
              verifiedExternally.add(sha);
              return;
            }
            this.verifiedBlobSizes.delete(sha);
            if (head === null) {
              knownMissingExternal.add(sha);
            } else {
              externalReadChecks.push(sha);
            }
          },
        );

        await mapWithConcurrency(
          externalReadChecks,
          MAX_PARALLEL_BLOB_IO,
          async (sha) => {
            const object = await this.external.read(targetBedstoneId, sha);
            if (object === null) {
              knownMissingExternal.add(sha);
              return;
            }
            if ((await sha256Hex(object.bytes, this.cryptoPort)) === sha) {
              stepVerifiedBlobs.set(sha, object.bytes.byteLength);
              if (object.version !== undefined) externalVersions.set(sha, object.version);
              verifiedExternally.add(sha);
            }
          },
        );
      }
      const blobPort = createRepositoryBlobPort({
        sql: this.sql,
        external: this.external,
        bedstoneId: targetBedstoneId,
        overlay: overlayBlobs,
        knownMissingExternal,
      });

      // The revision is read together with the policy state, so rows loaded later that belong to a newer log are caught
      // when the commit compares revisions.
      const verifyAgainstLog = async () => {
        const opened = await this.readConsistently(async (logRevision) => ({
          snapshotRes: await this.openVerificationSnapshot(),
          logRevision,
        }));
        if (!opened.snapshotRes.ok) return opened.snapshotRes;
        const current = opened.snapshotRes.value;
        const verify = (context: ArtifactVerificationContext | null) =>
          verifyArtifactIncremental(
            {
              rawJson: canonicalJson,
              expectedDigest: artifactDigest,
              context,
              expectedBedstoneId: existingBedstoneId ?? targetBedstoneId,
            },
            {
              ports: {
                blobs: blobPort,
                clock,
                crypto: this.cryptoPort,
              },
              mode: "live",
              verifyBlobs: true,
              enforceClockWindow: true,
              requireActivePolicyHead: true,
              expectedOrigin: this.options.expectedOrigin,
              verifiedBlobs: stepVerifiedBlobs,
            },
          );
        await current?.preload(artifact);
        const res = current === null ? await verify(null) : await current.run(verify);
        return res.ok
          ? ok({
              ...res.value,
              logRevision: opened.logRevision,
              verifiedPolicyDigest: current?.identity.activePolicyDigest,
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
          const signerOpen = await this.countOpenStagesForSigner(signerId);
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
          const issuerOpen = await this.countOpenStagesForIssuer(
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

      // L-4 & M-5: Persist > inlineBlobMaxBytes external blobs only AFTER cryptographic verification and quota pre-checks succeed
      // and only when referenced by the verified artifact's tree.
      const externalToUpload: Array<readonly [string, Uint8Array]> = [];
      let externalBatchBytes = 0;
      for (const [sha, bytes] of externalBlobsToCommit.entries()) {
        if (verifiedReferencedBlobs.has(sha)) {
          externalToUpload.push([sha, bytes]);
          externalBatchBytes += bytes.byteLength;
        }
      }
      if (externalBatchBytes > 0) {
        const externalCheck = this.externalUploadBytesWindow.check(
          verifiedNowMs,
          limits.rateWindowMs,
          externalBatchBytes,
          limits.maxExternalUploadBytesPerWindow,
        );
        if (!externalCheck.allowed) {
          return err(
            capacityExceededError({
              resource: "external_uploads",
              capacityBand: bandState.band,
              retryable: true,
              retryAfterMs: externalCheck.retryAfterMs,
              limitBytes: limits.maxExternalUploadBytesPerWindow,
              message: `Repository external blob upload byte budget (${limits.maxExternalUploadBytesPerWindow} bytes per ${limits.rateWindowMs}ms) exceeded`,
              nextAction:
                `Wait for retryAfterMs and upload only changed >${limits.inlineBlobMaxBytes} byte blobs`,
            }),
          );
        }
      }
      if (externalToUpload.length > 0) {
        this.externalUploadBytesWindow.record(
          verifiedNowMs,
          limits.rateWindowMs,
          externalBatchBytes,
        );
        try {
          await this.sql.transaction("bedstone.track_uploads", async () => {
            for (const [sha, bytes] of externalToUpload) {
              const upload = await this.trackUpload(
                sha,
                "external",
                bytes.byteLength,
                preNowMs,
              );
              if (upload.isNew) pendingUploads.set(sha, upload.uploadedAt);
            }
          });
        } catch (trackErr) {
          pendingUploads.clear();
          if (!isSqliteFullError(trackErr)) throw trackErr;
          return await this.refuseSqliteFull(
            preNowMs,
            "SQLite storage is full (SQLITE_FULL); artifact refused before any blob was uploaded",
          );
        }
        await this.scheduleNextAlarmBestEffort();
        await mapWithConcurrency(
          externalToUpload,
          MAX_PARALLEL_BLOB_IO,
          async ([sha, bytes]) => {
            const { version } = await this.external.put(verifiedBedstoneId, sha, bytes);
            if (version !== undefined) externalVersions.set(sha, version);
            verifiedExternally.add(sha);
          },
        );
      }
      const isPermanentWrite = artifact.kind !== "stage";
      let ingestNowMs = clock.now();
      let protectedStagesChanged = false;
      let committedCheckpointVersion: number | null = null;
      let txResult: Result<SubmitArtifactResponse, BedstoneHostError>;
      if (!isContainment) await this.awaitCommitPauses();
      try {
        txResult = await this.sql.transaction(
          "bedstone.commit",
          async (): Promise<Result<SubmitArtifactResponse, BedstoneHostError>> => {
          ingestNowMs = clock.now();
          // An approval can be withdrawn, or a head or policy can move, while this request waits on the blob store. No
          // other write can run now, so a verdict that depends on the rest of the log is reached again right here.
          if (
            LOG_DEPENDENT_KINDS.has(artifact.kind) &&
            verifiedLogRevision !== (await this.readLogRevision())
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

          if (artifact.kind === "inception") {
            const cnt =
              (await this.sql
                .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts"))[0]?.cnt ?? 0;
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
            const repeatRes = await this.findRepeatedArtifact(artifactDigest);
            if (!repeatRes.ok) return repeatRes;

            for (const parentDigest of artifact.parents) {
              const pRow = (await this.sql
                .exec<{ found: number }>(
                  "SELECT 1 AS found FROM artifacts WHERE digest = ? LIMIT 1",
                  parentDigest,
                ))[0];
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
              artifact.kind === "stage" ||
              artifact.kind === "ticket_delta" ||
              artifact.kind === "note" ||
              artifact.kind === "alert" ||
              artifact.kind === "approval"
            ) {
              const activePolicyRow = (await this.sql
                .exec<{ active_policy_digest: string }>(
                  "SELECT active_policy_digest FROM policy_state WHERE id = 1",
                ))[0];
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
              const livePolicyRow = (await this.sql
                .exec<{
                  active_policy_digest: string;
                }>(
                  "SELECT active_policy_digest FROM policy_state WHERE id = 1",
                ))[0];
              if (livePolicyRow) {
                if (artifact.kind === "policy") {
                  const parentPolicyRow = (await this.sql
                    .exec<{ policy_digest: string }>(
                      "SELECT policy_digest FROM artifact_policies WHERE artifact_digest = ? LIMIT 1",
                      firstParent,
                    ))[0];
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

              const headRow = (await this.sql
                .exec<{ head_digest: string }>(
                  "SELECT head_digest FROM refs WHERE ref = ?",
                  artifact.ref,
                ))[0];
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
                const stageRow = (await this.sql
                  .exec<{ status: string; base_commit: string }>(
                    "SELECT status, base_commit FROM stages WHERE digest = ?",
                    artifact.stage_digest,
                  ))[0];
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
            artifact.kind === "ticket_delta" &&
            artifact.prev_ticket_delta !== undefined
          ) {
            const ticketRow = (await this.sql
              .exec<{ deltas_json: string }>(
                "SELECT deltas_json FROM tickets WHERE ticket_id = ? LIMIT 1",
                artifact.ticket_id,
              ))[0];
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

          const checkpointRes = isPermanentWrite
            ? await this.prepareCheckpoint(
                artifact,
                artifactDigest,
                verifiedBedstoneId,
                ingestNowMs,
              )
            : ok(null);
          if (!checkpointRes.ok) return checkpointRes;
          const preparedCheckpoint = checkpointRes.value;

          // M-5: Re-verify every referenced inline blob is present inside commit transaction
          // (tier-agnostic across inlineBlobMaxBytes changes: any blob not confirmed externally and not newly written inline must exist in inline_blobs).
          if (resultingTree !== undefined) {
            for (const [path, fileEntry] of Object.entries(resultingTree)) {
              if (
                !verifiedExternally.has(fileEntry.sha256) &&
                !inlineBlobsToCommit.has(fileEntry.sha256) &&
                !(await hasInlineBlob(this.sql, fileEntry.sha256))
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

          // Atomic budget recheck inside transaction so concurrent submissions can NEVER overspend quota
          const newInlineBlobBytes: number[] = [];
          for (const [sha, bytes] of inlineBlobsToCommit.entries()) {
            if (
              verifiedReferencedBlobs.has(sha) &&
              !(await hasInlineBlob(this.sql, sha))
            ) {
              newInlineBlobBytes.push(bytes.byteLength);
            }
          }
          const projectedSqliteDelta = projectArtifactGrowthBytes(
            manifestBytes,
            newInlineBlobBytes,
            artifact.kind === "stage" ? 0 : FTS_MAX_BODY_CHARS,
          );
          const liveDbSize = await this.sql.sizeBytes();
          const liveBandEval = computeCapacityBand(
            await this.readPersistedCapacityBand(),
            liveDbSize,
            limits,
          );
          const liveActivePolicy =
            artifact.kind === "policy"
              ? await this.readActivePolicyQuick()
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

          if (this.outboxEnabled && artifact.kind !== "inception" && !isLiveCritical) {
            const livePendingOutbox = await this.getPendingOutboxCount();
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
            const txOpenRepo = await this.countOpenStagesRepo();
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
              const txSignerOpen = await this.countOpenStagesForSigner(signerId);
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
              const txIssuerOpen = await this.countOpenStagesForIssuer(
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
            await writeInlineBlob(this.sql, sha, bytes);
          }
          for (const sha of verifiedReferencedBlobs) {
            await this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
          }

          await this.sql.exec(
            "INSERT INTO artifacts (digest, kind, parent_digests, raw_json, created_at) VALUES (?, ?, ?, ?, ?)",
            artifactDigest,
            artifact.kind,
            JSON.stringify(artifact.kind === "inception" ? [] : artifact.parents),
            canonicalJson,
            ingestNowMs,
          );
          const seq =
            (await this.sql
              .exec<{ seq: number }>("SELECT last_insert_rowid() AS seq"))[0]?.seq ?? entry.seq;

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
            const prevTree = (await this.loadRefTree(artifact.ref)) ?? {};
            treeUpdate = {
              prevTree,
              nextTree: resultingTree ?? {},
              treeDigest: resultingTreeDigest ?? artifact.tree_digest,
            };
          } else if (artifact.kind === "policy") {
            const existingRef = (await this.sql
              .exec<{ ref: string }>(
                "SELECT ref FROM refs WHERE ref = ? LIMIT 1",
                artifact.ref,
              ))[0];
            if (!existingRef) {
              const ancestor = await this.resolveAncestorTree(artifact.parents[0]!);
              treeUpdate = {
                prevTree: {},
                nextTree: ancestor.tree,
                treeDigest: ancestor.treeDigest,
              };
            }
          }

          protectedStagesChanged = (await applyVerifiedArtifact(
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
          ));

          if (artifact.kind !== "inception") {
            await this.sql.exec(
              "UPDATE policy_state SET expected_artifact_count = expected_artifact_count + 1 WHERE id = 1",
            );
          }

          if (preparedCheckpoint !== null) {
            await this.sql.exec(
              "UPDATE policy_state SET checkpoint_version = ?, latest_checkpoint_digest = ?, latest_checkpoint_json = ? WHERE id = 1",
              preparedCheckpoint.version,
              preparedCheckpoint.digest,
              preparedCheckpoint.json,
            );
            committedCheckpointVersion = preparedCheckpoint.version;
          } else if (isPermanentWrite) {
            if (artifact.kind === "inception") {
              if (artifact.policy.checkpointPolicy !== undefined) {
                await this.sql.exec(
                  "UPDATE policy_state SET checkpoint_version = 1, latest_checkpoint_json = NULL WHERE id = 1",
                );
              }
            } else {
              const liveMeta = await this.readCheckpointMeta();
              let activeHasCheckpointPolicy = false;
              const psCpRow = (await this.sql
                .exec<{ active_policy_json: string }>(
                  "SELECT active_policy_json FROM policy_state WHERE id = 1",
                ))[0];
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
                await this.sql.exec(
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
          if (this.outboxEnabled) {
            await this.sql.exec(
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
          }

          // Charged before the lock is released, so the next writer already sees this one.
          for (const signerId of entry.verifiedSigners) {
            this.signerWriteWindow.record(signerId, ingestNowMs, limits.rateWindowMs, 1);
          }
          if (entry.delegation !== undefined) {
            this.issuerWriteWindow.record(
              entry.delegation.issuerId,
              ingestNowMs,
              limits.rateWindowMs,
              1,
            );
          }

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
          },
          isContainment ? "priority" : "ordinary",
        );
      } catch (txErr) {
        if (!isSqliteFullError(txErr)) throw txErr;
        return await this.refuseSqliteFull(
          ingestNowMs,
          "SQLite storage is full (SQLITE_FULL); artifact write rolled back without advancing state or outbox",
        );
      }
      if (!txResult.ok) return txResult;

      committed = true;
      const commitNowMs = clock.now();
      trace.nowMs = commitNowMs;
      this.ports.onCommitted?.(
        buildRealtimeEvent(artifact, artifactDigest, committedCheckpointVersion),
      );

      if (stepVerifiedBlobs && stepVerifiedBlobs.size > 0) {
        for (const [sha, size] of stepVerifiedBlobs) {
          this.rememberVerifiedBlobSize(sha, size, externalVersions.get(sha));
        }
      }

      let postBand = await this.refreshCapacityBand(commitNowMs);
      if (postBand.band === "elevated") {
        await this.maybeRunElevatedBoundedCleanup(commitNowMs);
        postBand = (await this.refreshCapacityBand(commitNowMs));
      }

      if (
        artifact.kind === "stage" ||
        artifact.kind === "promote" ||
        protectedStagesChanged
      ) {
        await this.scheduleNextAlarmBestEffort();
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

  /** Stores a content-addressed blob: <= inlineBlobMaxBytes (default 256 KiB) inline in SQLite, larger ones in the external store. */
  async putBlob(
    req: PutBlobRequest,
  ): Promise<Result<PutBlobResponse, BedstoneHostError>> {
    return this.putBlobInternal(req, undefined);
  }

  private async putBlobInternal(
    req: PutBlobRequest,
    externalReservation: InFlightReservation | undefined,
  ): Promise<Result<PutBlobResponse, BedstoneHostError>> {
    const nowMs = this.clock.now();
    const trace = {
      authPassed: externalReservation !== undefined,
      authFailedRecorded: false,
    };
    const result = await this.withTypedHostErrors(() =>
      this.executePutBlob(req, externalReservation, nowMs, trace),
    );
    if (result.ok) {
      const bytes = result.value.size;
      await this.recordTelemetry(nowMs, (capacityBand) =>
        recordTelemetryBlobBytes(this.sql, {
          nowMs,
          limits: this.resolvedLimits,
          capacityBand,
          bytes,
        }),
      );
      return result;
    }
    if (!trace.authFailedRecorded) {
      await this.recordRefusal(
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
    const existingBedstoneId = await this.getInitializedBedstoneId();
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
    const bandState = await this.refreshCapacityBand(nowMs);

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
      const chargeRes = this.chargeRepoWrite(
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
        await this.awaitActiveDeletes([actualSha]);
        const storage = await this.storesBlobExternally(actualSha, bytes.byteLength)
          ? "external"
          : "inline";

        // Budgets are checked and the upload recorded in one transaction, before any external write, so concurrent uploads
        // cannot overshoot a budget and a failed upload is still known to GC.
        let trackedRes: Result<void, BedstoneHostError>;
        try {
          trackedRes = await this.sql.transaction("bedstone.put_blob", async () => {
            const refusal = await this.checkBlobUploadBudgets(
              actualSha,
              storage,
              bytes.byteLength,
              nowMs,
            );
            if (!refusal.ok) return refusal;
            if (storage === "inline") {
              await writeInlineBlob(this.sql, actualSha, bytes);
            }
            const upload = await this.trackUpload(
              actualSha,
              storage,
              bytes.byteLength,
              nowMs,
            );
            if (storage === "external") {
              if (upload.isNew) pendingUploads.set(actualSha, upload.uploadedAt);
              this.externalUploadBytesWindow.record(
                nowMs,
                limits.rateWindowMs,
                bytes.byteLength,
              );
            }
            return ok(undefined);
          });
        } catch (txErr) {
          pendingUploads.clear();
          if (!isSqliteFullError(txErr)) throw txErr;
          return await this.refuseSqliteFull(
            nowMs,
            "SQLite storage is full (SQLITE_FULL); blob upload rolled back cleanly",
          );
        }
        if (!trackedRes.ok) return trackedRes;
        await this.scheduleNextAlarmBestEffort();

        let externalBlob: Awaited<ReturnType<ExternalBlobs["put"]>> | undefined;
        if (storage === "external") {
          externalBlob = await this.external.put(targetBedstoneId, actualSha, bytes);
          pendingUploads.clear();
        }
        this.rememberVerifiedBlobSize(
          actualSha,
          bytes.byteLength,
          externalBlob?.version,
        );

        let postBand = await this.refreshCapacityBand(nowMs);
        if (postBand.band === "elevated") {
          await this.maybeRunElevatedBoundedCleanup(nowMs);
          postBand = (await this.refreshCapacityBand(nowMs));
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
          ...(externalBlob !== undefined ? { blobKey: externalBlob.blobKey } : {}),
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

  private async checkBlobUploadBudgets(
    sha256: string,
    storage: "inline" | "external",
    size: number,
    nowMs: number,
  ): Promise<Result<void, BedstoneHostError>> {
    const limits = this.resolvedLimits;
    const databaseSize = await this.sql.sizeBytes();
    const { band } = computeCapacityBand(
      await this.readPersistedCapacityBand(),
      databaseSize,
      limits,
    );

    if (storage === "inline" && !await hasInlineBlob(this.sql, sha256)) {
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

    if (storage === "external") {
      const uploadCheck = this.externalUploadBytesWindow.check(
        nowMs,
        limits.rateWindowMs,
        size,
        limits.maxExternalUploadBytesPerWindow,
      );
      if (!uploadCheck.allowed) {
        return err(
          capacityExceededError({
            resource: "external_uploads",
            capacityBand: band,
            retryable: true,
            retryAfterMs: uploadCheck.retryAfterMs,
            limitBytes: limits.maxExternalUploadBytesPerWindow,
            message: `Repository external blob upload byte budget (${limits.maxExternalUploadBytesPerWindow} bytes per ${limits.rateWindowMs}ms) exceeded`,
            nextAction: "Wait for retryAfterMs and retry blob upload",
          }),
        );
      }
    }

    if ((await this.readUploadedAt(sha256)) !== null) return ok(undefined);
    const inlineOrphanBytes = (await this.readOrphanSummary("inline")).bytes;
    const orphanBytes = inlineOrphanBytes + (await this.readOrphanSummary("external")).bytes;
    const refuseOrphan = (
      resource: "inline_orphans" | "external_orphans",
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
          message: `Unreferenced ${resource === "inline_orphans" ? "inline" : "external"} orphan blob budget (${limitBytes} bytes) would be exceeded (current: ${currentBytes} bytes)`,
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
    if (orphanBytes + size > limits.maxOrphanBytes) {
      return refuseOrphan(
        storage === "inline" ? "inline_orphans" : "external_orphans",
        limits.maxOrphanBytes,
        orphanBytes,
      );
    }
    return ok(undefined);
  }

  /** Reads a content-addressed blob from SQLite or the external store, verifying SHA-256 on fetch. */
  async getBlob(
    req: GetBlobRequest,
  ): Promise<Result<GetBlobResponse | null, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const fetched = await this.withTypedHostErrors(() =>
      fetchVerifiedBlob({
        sql: this.sql,
        external: this.external,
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

  /** Returns a compact ref/policy/entity-count summary without loading file trees. */
  async getRefs(
    req: ReadRequest = {},
  ): Promise<Result<RefsSummaryResponse, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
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

    return this.withTypedHostErrors(() =>
      this.readConsistently(() => readRefsSummary(this.sql)),
    );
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
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    return this.withTypedHostErrors(() =>
      this.readConsistently(() =>
        readRepoStateResponse(this.sql, {
          includeTrees: req.includeTrees !== false,
        }),
      ),
    );
  }

  /**
   * Lists sorted file entries on a ref filtered by optional normalized path prefix,
   * optionally batch-hydrating inline blobs (<= 64 KiB) directly from SQLite with cursor pagination.
   */
  async listFiles(
    req: ListFilesRequest = {},
  ): Promise<Result<ListFilesResponse | null, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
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

    return this.withTypedHostErrors(() =>
      this.readConsistently(() => this.readFileList(req, bedstoneId)),
    );
  }

  private async readFileList(
    req: ListFilesRequest,
    bedstoneId: string,
  ): Promise<Result<ListFilesResponse | null, BedstoneHostError>> {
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

    const refRow = (await this.sql
      .exec<{ ref: string }>("SELECT ref FROM refs WHERE ref = ? LIMIT 1", ref))[0];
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
      const rows = await this.sql
        .exec<{ path: string; sha256: string; size: number; mode: string }>(
          `SELECT f.path, f.sha256, f.size, f.mode
           FROM files f
           WHERE ${clauses.join(" AND ")}
           ORDER BY f.path ASC
           LIMIT ?`,
          ...params,
        );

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

    const rows = await this.sql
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
      );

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
          const loaded = await readInlineBlob(this.sql, row.sha256);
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
          storage: "external",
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
    const bedstoneId = await this.getInitializedBedstoneId();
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

    return this.withTypedHostErrors(() =>
      this.readConsistently(() => this.readHistory(req, bedstoneId)),
    );
  }

  private async readHistory(
    req: GetHistoryRequest,
    bedstoneId: string,
  ): Promise<Result<HistoryResponse, BedstoneHostError>> {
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
      (await this.sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM artifacts"))[0]?.cnt ?? 0;

    const toHistoryEntry = async (row: {
      readonly seq: number;
      readonly digest: string;
      readonly raw_json: string;
    }): Promise<Result<HistoryEntry, BedstoneError>> => {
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
      const delegation = await this.readArtifactDelegationByDigest(row.digest);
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
      const rows = await this.sql
        .exec<{ seq: number; digest: string; raw_json: string }>(
          `SELECT seq, digest, raw_json FROM artifacts ${whereSql} ORDER BY seq ${orderDir} LIMIT ?`,
          ...params,
        );

      hasMore = rows.length > limit;
      const page = hasMore ? rows.slice(0, limit) : rows;
      for (const r of page) {
        const eRes = await toHistoryEntry(r);
        if (!eRes.ok) return eRes;
        entries.push(eRes.value);
      }
    } else {
      // Compute ancestor set of refs[req.ref] without reading raw_json for skipped rows
      const refAncestors = new Set<string>();
      const refHead = (await this.sql
        .exec<{ head_digest: string }>(
          "SELECT head_digest FROM refs WHERE ref = ? LIMIT 1",
          req.ref,
        ))[0]?.head_digest;

      if (refHead) {
        const parentsByDigest = new Map<string, string[]>();
        for (const row of await this.sql
          .exec<{ digest: string; parent_digests: string }>(
            "SELECT digest, parent_digests FROM artifacts",
          )) {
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
      const candidates = await this.sql
        .exec<{ seq: number; digest: string; kind: string; raw_json: string }>(
          `SELECT seq, digest, kind, raw_json FROM artifacts ${whereSql} ORDER BY seq ${orderDir}`,
          ...params,
        );

      for (const r of candidates) {
        const inAncestors = refAncestors.has(r.digest);
        if (!inAncestors && !r.raw_json.includes(req.ref)) {
          continue;
        }
        const eRes = await toHistoryEntry(r);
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

  private async resolveTreeAtArtifact(
    digest: string,
  ): Promise<Result<{ readonly kind: "stage" | "artifact"; readonly tree: FileTree } | null, BedstoneError>> {
    const stageRow = (await this.sql
      .exec<{ tree_json: string }>(
        "SELECT tree_json FROM stages WHERE digest = ? LIMIT 1",
        digest,
      ))[0];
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
      const row = (await this.sql
        .exec<{ raw_json: string }>(
          "SELECT raw_json FROM artifacts WHERE digest = ? LIMIT 1",
          cursor,
        ))[0];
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
        const promotedStage = (await this.sql
          .exec<{ tree_json: string }>(
            "SELECT tree_json FROM stages WHERE digest = ? LIMIT 1",
            art.stage_digest,
          ))[0];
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
        const stageArtRow = (await this.sql
          .exec<{ raw_json: string }>(
            "SELECT raw_json FROM artifacts WHERE digest = ? LIMIT 1",
            art.stage_digest,
          ))[0];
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

  private async resolveDiffTarget(
    spec: string,
    paramName: "from" | "to",
  ):
    Promise<| {
        readonly ok: true;
        readonly info: DiffEndpointInfo;
        readonly tree: FileTree;
      }
    | {
        readonly ok: false;
        readonly error: BedstoneError;
        readonly notFound?: boolean;
      }> {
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
    const refRow = (await this.sql
      .exec<{ head_digest: string }>(
        "SELECT head_digest FROM refs WHERE ref = ? LIMIT 1",
        spec,
      ))[0];
    if (refRow) {
      const tree = (await this.loadRefTree(spec)) ?? {};
      return {
        ok: true,
        info: { label: spec, kind: "ref", digest: refRow.head_digest },
        tree,
      };
    }

    // 2. Try exact 64-hex artifact / stage digest
    if (isValidSha256Hex(spec)) {
      const resolved = await this.resolveTreeAtArtifact(spec);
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
        ? await this.sql
            .exec<{ digest: string }>(
              "SELECT digest FROM artifacts WHERE digest >= ? AND digest < ? LIMIT 2",
              spec,
              upper,
            )
        : await this.sql
            .exec<{ digest: string }>(
              "SELECT digest FROM artifacts WHERE digest >= ? LIMIT 2",
              spec,
            );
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
        const resolved = await this.resolveTreeAtArtifact(fullDigest);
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
    const bedstoneId = await this.getInitializedBedstoneId();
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

    const resolved = await this.withTypedHostErrors(() =>
      this.readConsistently(async () =>
        ok([
          await this.resolveDiffTarget(req.from, "from"),
          await this.resolveDiffTarget(req.to, "to"),
        ] as const),
      ),
    );
    if (!resolved.ok) return resolved;
    const [fromRes, toRes] = resolved.value;
    if (!fromRes.ok) return fromRes;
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
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const ref = req.ref ?? "main";
    const row = (await this.sql
      .exec<{ sha256: string; size: number; mode: string }>(
        "SELECT sha256, size, mode FROM files WHERE ref = ? AND path = ?",
        ref,
        req.path,
      ))[0];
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

    const blobRes = await this.withTypedHostErrors(() =>
      fetchVerifiedBlob({
        sql: this.sql,
        external: this.external,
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
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    return await querySearchFts(this.sql, req);
  }

  /** Returns the full file tree at a ref's head, or null when the ref does not exist. */
  async getTree(
    req: GetTreeRequest = {},
  ): Promise<Result<TreeResponse | null, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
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
    return this.withTypedHostErrors(() =>
      this.readConsistently(async () => {
        const row = (await this.sql.exec<{ head_digest: string; tree_digest: string }>(
          "SELECT head_digest, tree_digest FROM refs WHERE ref = ? LIMIT 1",
          ref,
        ))[0];
        if (row === undefined) return ok(null);
        return ok({
          bedstoneId,
          ref,
          headDigest: row.head_digest,
          treeDigest: row.tree_digest,
          tree: (await this.loadRefTree(ref)) ?? {},
        });
      }),
    );
  }

  /** Lists stages newest first, without their trees. */
  async getStages(
    req: GetStagesRequest = {},
  ): Promise<Result<StagesResponse, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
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
    const invalid = (path: string, message: string) =>
      err({ code: "InvalidManifest", message, path } as const);
    if (req.status !== undefined && !STAGE_STATUSES.has(req.status)) {
      return invalid("status", 'status must be "open", "promoted", or "superseded"');
    }
    if (req.ref !== undefined && !isValidRefName(req.ref)) {
      return invalid("ref", `Invalid ref name "${req.ref}"`);
    }
    for (const name of ["limit", "cursor"] as const) {
      const value = req[name];
      if (value !== undefined && (!Number.isSafeInteger(value) || value < 1)) {
        return invalid(name, `${name} must be a positive safe integer`);
      }
    }
    const limit = Math.min(req.limit ?? HISTORY_DEFAULT_LIMIT, HISTORY_MAX_LIMIT);

    const clauses = ["a.seq < ?"];
    const params: unknown[] = [req.cursor ?? Number.MAX_SAFE_INTEGER];
    if (req.status !== undefined) {
      clauses.push("s.status = ?");
      params.push(req.status);
    }
    if (req.ref !== undefined) {
      clauses.push("s.target_ref = ?");
      params.push(req.ref);
    }
    return this.withTypedHostErrors(() =>
      this.readConsistently(async () => {
        const rows = await this.sql.exec<{
          seq: number;
          digest: string;
          stage_id: string;
          base_commit: string;
          policy_ref: string;
          tree_digest: string;
          summary: string;
          author_ids_json: string;
          created_at: number;
          ttl_ms: number | null;
          target_ref: string | null;
          status: StageSummary["status"];
          promoted_by_digest: string | null;
        }>(
          `SELECT a.seq, s.digest, s.stage_id, s.base_commit, s.policy_ref, s.tree_digest, s.summary,
                  s.author_ids_json, s.created_at, s.ttl_ms, s.target_ref, s.status, s.promoted_by_digest
           FROM stages s JOIN artifacts a ON a.digest = s.digest
           WHERE ${clauses.join(" AND ")}
           ORDER BY a.seq DESC LIMIT ?`,
          ...params,
          limit + 1,
        );
        const stages: StageSummary[] = [];
        for (const row of rows.slice(0, limit)) {
          const delegation = await this.readArtifactDelegationByDigest(row.digest);
          stages.push({
            seq: row.seq,
            digest: row.digest,
            stageId: row.stage_id,
            status: row.status,
            ...(row.target_ref !== null ? { targetRef: row.target_ref } : {}),
            baseCommit: row.base_commit,
            policyRef: row.policy_ref,
            treeDigest: row.tree_digest,
            summary: row.summary,
            authorIds: JSON.parse(row.author_ids_json) as string[],
            signedAt: row.created_at,
            ...(row.ttl_ms !== null
              ? { ttlMs: row.ttl_ms, expiresAt: row.created_at + row.ttl_ms }
              : {}),
            ...(row.promoted_by_digest !== null
              ? { promotedByDigest: row.promoted_by_digest }
              : {}),
            ...(delegation !== undefined ? { delegation } : {}),
          });
        }
        return ok({
          bedstoneId,
          stages,
          count: stages.length,
          nextCursor: rows.length > limit ? stages.at(-1)!.seq : null,
        });
      }),
    );
  }

  /** Explains one artifact with @bedstone/core, after verifying the whole repository it belongs to. */
  async explainArtifact(
    req: ExplainArtifactRequest,
  ): Promise<Result<ExplainResult, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const slotRes = await this.acquireHeavySlot(this.explainReservations);
    if (!slotRes.ok) return slotRes;
    try {
      return await this.withTypedHostErrors(async () => {
        const loaded = await this.loadPinnedLog();
        if (!loaded.ok) return loaded;
        const { log, releasePins } = loaded.value;
        try {
          const verified = await this.verifyLog(log);
          if (!verified.ok) return verified;
          const { state, blobPort } = verified.value;
          const { latestCheckpointJson } = log.checkpoint;
          const checkpointRes =
            latestCheckpointJson === null
              ? null
              : await verifyCheckpoint(
                  { state, checkpoint: undefined, rawJson: latestCheckpointJson },
                  { mode: "offline", ports: { crypto: this.cryptoPort } },
                );
          if (checkpointRes !== null && !checkpointRes.ok) return checkpointRes;
          return await explainArtifact({
            state,
            subject: req.subject,
            asOfMs: req.asOfMs ?? this.clock.now(),
            source: "remote",
            blobs: blobPort,
            ...(req.metadataOnly !== undefined ? { metadataOnly: req.metadataOnly } : {}),
            ...(checkpointRes !== null
              ? {
                  checkpoint: "verified" as const,
                  checkpointDigest: checkpointRes.value.checkpointDigest,
                  checkpointVersion: checkpointRes.value.checkpoint.checkpoint_version,
                }
              : {}),
            freshness: "unpinned",
            crypto: this.cryptoPort,
          });
        } finally {
          releasePins();
        }
      });
    } finally {
      slotRes.value.release();
    }
  }

  /**
   * Reads the artifact log and its checkpoint in one transaction and pins every blob the log references before that
   * transaction ends, so GC cannot collect one while the caller is still reading.
   */
  private async loadPinnedLog(): Promise<
    Result<{ readonly log: RepositoryLog; readonly releasePins: () => void }, BedstoneError>
  > {
    const loaded = await this.readTransaction(async () => {
      const rows = await this.readAllArtifactRows();
      if (rows.length === 0) {
        return err({
          code: "InvalidManifest",
          message: "Repository has not been initialized with an inception artifact",
        } as const);
      }
      const artifacts: SignedArtifact[] = [];
      const blobHashes = new Set<string>();
      for (const row of rows) {
        const parsed = parseStrictCanonicalJson(row.raw_json);
        const valid = parsed.ok ? validateSignedArtifact(parsed.value) : parsed;
        if (!valid.ok) {
          return err({
            code: "DigestMismatch",
            message: `Corrupted authoritative raw_json at seq=${row.seq}: ${valid.error.message}`,
            expected: row.digest,
            target: `artifacts:${row.seq}:raw_json`,
          } as const);
        }
        artifacts.push(valid.value);
        for (const sha of collectArtifactTreeBlobHashes(valid.value)) blobHashes.add(sha);
      }
      const checkpoint = await this.readCheckpointMeta();
      return ok({
        log: {
          bedstoneId: formatBedstoneId(rows[0]!.digest),
          rows,
          artifacts,
          blobHashes,
          checkpoint,
        },
        releasePins: this.pinInFlightBlobs(blobHashes),
      });
    });
    if (loaded.ok) await this.awaitActiveDeletes(loaded.value.log.blobHashes);
    return loaded;
  }

  private async verifyLog(log: RepositoryLog): Promise<
    Result<{ readonly state: VerifiedRepoState; readonly blobPort: BlobStorePort }, BedstoneError>
  > {
    const blobPort = createRepositoryBlobPort({
      sql: this.sql,
      external: this.external,
      bedstoneId: log.bedstoneId,
    });
    const verified = await verifyRepository(
      {
        expectedBedstoneId: log.bedstoneId,
        artifacts: log.rows.map((row) => ({
          rawJson: row.raw_json,
          expectedDigest: row.digest,
        })),
      },
      {
        ports: { blobs: blobPort, crypto: this.cryptoPort },
        mode: "offline",
        verifyBlobs: true,
        verifiedBlobs: new Map<string, number>(),
      },
    );
    return verified.ok ? ok({ state: verified.value, blobPort }) : verified;
  }

  /**
   * Evaluates scoped approval gate readiness for a stage against the active governing policy.
   */
  async getStageGates(
    req: GetStageGatesRequest,
  ): Promise<Result<StageGateEvaluation, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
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

    return this.withTypedHostErrors(() =>
      this.readConsistently(() => this.evaluateStageGates(req)),
    );
  }

  private async evaluateStageGates(
    req: GetStageGatesRequest,
  ): Promise<Result<StageGateEvaluation, BedstoneHostError>> {
    const rawDigest = req.stageDigest.trim();
    let resolvedStageDigest = rawDigest;
    if (!isValidSha256Hex(rawDigest)) {
      if (HEX_PREFIX_RE.test(rawDigest)) {
        const upperBound = computePrefixUpperBound(rawDigest);
        const matches = upperBound
          ? await this.sql
              .exec<{ digest: string }>(
                "SELECT digest FROM stages WHERE digest >= ? AND digest < ? LIMIT 2",
                rawDigest,
                upperBound,
              )
          : await this.sql
              .exec<{ digest: string }>(
                "SELECT digest FROM stages WHERE digest >= ? LIMIT 2",
                rawDigest,
              );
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

    const snapshotRes = await this.openVerificationSnapshot();
    if (!snapshotRes.ok) return snapshotRes;
    if (!snapshotRes.value) {
      return err({
        code: "InvalidManifest",
        message: "Repository has not been initialized with an inception artifact",
      });
    }
    const nowMs = this.clock.now();
    return snapshotRes.value.run((context) =>
      evaluateStageGatesWithContext(context, resolvedStageDigest, req.ref, nowMs),
    );
  }

  /**
   * Verifies the whole repository from its artifact log and blobs, then drops and rebuilds every derived table in one
   * transaction, reporting which had drifted. Corruption in the log or a blob is an error and changes nothing.
   */
  async verifyAndRebuild(
    req: AdminRequest = {},
  ): Promise<Result<VerifyAndRebuildResult, BedstoneHostError>> {
    const initialBedstoneId = (await this.getInitializedBedstoneId()) ?? undefined;

    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      meter: "control",
      expectedBedstoneId: initialBedstoneId,
    });
    if (!authRes.ok) return authRes;

    const slotRes = await this.acquireHeavySlot(this.rebuildReservations);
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
      return await this.withTypedHostErrors(() =>
        this.executeVerifyAndRebuild(req, initialBedstoneId, pauseCommits),
      );
    } finally {
      resumeCommits();
      slotRes.value.release();
    }
  }

  private async isLogUnchanged(rows: readonly StoredArtifactRow[]): Promise<boolean> {
    const currentLog = await this.sql
      .exec<{ seq: number; digest: string }>(
        "SELECT seq, digest FROM artifacts ORDER BY seq ASC",
      );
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
    for (let attempt = 0; attempt < MAX_REBUILD_ATTEMPTS; attempt++) {
      if (attempt === REBUILD_ATTEMPTS_BEFORE_PAUSE) pauseCommits();
      const loaded = await this.loadPinnedLog();
      if (!loaded.ok) return loaded;
      const { log, releasePins } = loaded.value;
      const { rows } = log;
      let verifiedRes: Awaited<ReturnType<BedstoneRepositoryHost["verifyLog"]>>;
      try {
        if (initialBedstoneId === undefined) {
          const reAuth = await this.authorize({
            token: req.token,
            requiredScope: "promote",
            meter: null,
            expectedBedstoneId: log.bedstoneId,
          });
          if (!reAuth.ok) return reAuth;
        }
        verifiedRes = await this.verifyLog(log);
      } finally {
        releasePins();
      }
      if (!verifiedRes.ok) {
        if (!(await this.isLogUnchanged(rows))) continue;
        this.verifiedBlobSizes.clear();
        return verifiedRes;
      }
      const verifiedState = verifiedRes.value.state;
      const existingCpMeta = log.checkpoint;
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

      const txOutcome = await this.sql.transaction("bedstone.rebuild", async () => {
        const liveCheckpoint = await this.readCheckpointMeta();
        if (
          !(await this.isLogUnchanged(rows)) ||
          liveCheckpoint.latestCheckpointDigest !== existingCpMeta.latestCheckpointDigest ||
          liveCheckpoint.checkpointVersion !== existingCpMeta.checkpointVersion
        ) {
          return { status: "stale" as const };
        }
        this.resetPermanentEntries();
        const liveExpectedRow = (await this.sql
          .exec<{ expected_artifact_count: number }>(
            "SELECT expected_artifact_count FROM policy_state WHERE id = 1",
          ))[0];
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
          ...await detectProjectionDivergence(
            this.sql,
            verifiedState,
            emptyOverlay,
            stageIngestedAt,
          ),
          ...(checkpointDivergent ? ["checkpoint"] : []),
        ];
        await rebuildDerivedProjections(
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
        if (txOutcome.divergentFields.length > 0) await this.scheduleNextAlarmBestEffort();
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
   * Collects expired, rejected, or superseded stages, blobs nothing references any more, and old delivered outbox rows.
   * Every collected stage leaves a tombstone, so it can never be submitted again.
   */
  async gcStages(
    req: GcStagesRequest = {},
  ): Promise<Result<GcStagesResult, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      meter: "control",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;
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
    return this.withTypedHostErrors(() =>
      this.gcStagesInternal(
        req.maxStages !== undefined ? { maxStages: req.maxStages } : {},
      ),
    );
  }

  /** Runs the cleanup that `AlarmPort` scheduled. */
  async onAlarm(): Promise<void> {
    try {
      await this.gcStagesInternal({});
    } catch (error) {
      // GC has already armed the next attempt.
      console.error("Scheduled Bedstone cleanup failed", error);
    }
  }

  /** Arms the wake-up again after the actor starts, in case the last instance stopped before it could. */
  async resumeAlarm(): Promise<void> {
    await this.scheduleNextAlarmBestEffort();
  }

  /** Runs one GC pass and always leaves an alarm behind for whatever is still waiting to be collected. */
  private async gcStagesInternal(
    options: GcOptions,
  ): Promise<Result<GcStagesResult, BedstoneHostError>> {
    await Promise.all(this.pendingAdmissions);
    let collected = false;
    try {
      const result = await this.collectGarbage(this.clock.now(), options);
      collected = result.ok;
      return result.ok
        ? ok({
            ...result.value,
            nextAlarmAt: await this.scheduleNextAlarmBestEffort(),
          })
        : result;
    } finally {
      if (!collected) {
        await this.scheduleNextAlarmBestEffort(BLOCKED_GC_RETRY_DELAY_MS);
      }
    }
  }

  private async pruneTelemetryBestEffort(nowMs: number): Promise<void> {
    try {
      await this.sql.transaction("bedstone.telemetry_prune", () =>
        pruneExpiredTelemetry(this.sql, nowMs, this.resolvedLimits),
      );
    } catch {
      // Telemetry is host-local; losing one pruning pass changes nothing else.
    }
  }

  private async collectGarbage(
    nowMs: number,
    options: GcOptions,
  ): Promise<Result<Omit<GcStagesResult, "nextAlarmAt">, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
    const deletedStages: string[] = [];
    const deletedInlineBlobs: string[] = [];
    const externalCandidates = new Set<string>();
    let prunedDeliveredOutboxCount = 0;

    if (bedstoneId !== null) {
      const runPass = async (pass: GcPass): Promise<number> => {
        await this.awaitCommitPauses();
        const res = await this.sql.transaction("bedstone.gc", () =>
          this.collectBatch(nowMs, pass),
        );
        deletedStages.push(...res.deletedStages);
        deletedInlineBlobs.push(...res.deletedInlineBlobs);
        for (const sha of res.externalCandidates) externalCandidates.add(sha);
        prunedDeliveredOutboxCount += res.prunedDeliveredOutboxCount;
        return res.deletedStages.length;
      };
      const maxStages = options.maxStages ?? Number.MAX_SAFE_INTEGER;
      const outboxLimit = options.pruneDeliveredOutboxLimit ?? 1_000;
      try {
        await runPass({ maxStages, collectOrphans: true, outboxLimit });
      } catch (fullBatchError) {
        if (!isSqliteFullError(fullBatchError)) throw fullBatchError;
        // The batch rolled back whole. First delete what needs no insert, then retry stages in ever smaller batches.
        await this.pruneTelemetryBestEffort(nowMs);
        try {
          await runPass({ maxStages: 0, collectOrphans: true, outboxLimit });
        } catch (error) {
          if (!isSqliteFullError(error)) throw error;
        }
        let remaining = maxStages;
        let batch = Math.min(remaining, GC_RECOVERY_BATCH_SIZE);
        while (remaining > 0 && batch > 0) {
          try {
            const deleted = await runPass({
              maxStages: Math.min(batch, remaining),
              collectOrphans: false,
              outboxLimit: 0,
            });
            if (deleted === 0) break;
            remaining -= deleted;
          } catch (error) {
            if (!isSqliteFullError(error)) throw error;
            batch = Math.floor(batch / 2);
          }
        }
        if (
          batch === 0 &&
          deletedStages.length === 0 &&
          deletedInlineBlobs.length === 0 &&
          prunedDeliveredOutboxCount === 0 &&
          externalCandidates.size === 0
        ) {
          return this.refuseSqliteFull(
            nowMs,
            "SQLite storage is full (SQLITE_FULL); stage cleanup rolled back cleanly without losing replay protection",
          );
        }
      }
    }

    for (const sha of deletedInlineBlobs) this.verifiedBlobSizes.delete(sha);
    const deletedExternalBlobs: string[] = [];
    if (bedstoneId !== null) {
      await mapWithConcurrency(
        Array.from(externalCandidates),
        MAX_PARALLEL_BLOB_IO,
        async (sha) => {
          if (await this.deleteExternalBlob(bedstoneId, sha)) deletedExternalBlobs.push(sha);
        },
      );
    }
    await this.pruneTelemetryBestEffort(nowMs);
    await this.refreshCapacityBand(nowMs);
    return ok({
      deletedStages,
      deletedInlineBlobs,
      deletedExternalBlobs,
      prunedDeliveredOutboxCount,
    });
  }

  /**
   * Deletes one external blob if it is still unused. The entry in `activeDeletes` is taken in the same step as the pin
   * check, and a writer that pins later waits for the entry to clear.
   */
  private async deleteExternalBlob(bedstoneId: string, sha256: string): Promise<boolean> {
    if (this.inFlightBlobs.has(sha256) || this.activeDeletes.has(sha256)) return false;
    let finish!: () => void;
    this.activeDeletes.set(sha256, new Promise<void>((resolve) => { finish = resolve; }));
    try {
      const unused = await this.readTransaction(async () =>
        (await this.readUploadedAt(sha256)) === 0 && !(await this.isBlobReferenced(sha256)),
      );
      if (!unused) return false;
      const existed = (await this.external.head(bedstoneId, sha256)) !== null;
      // A writer may have pinned the blob since the check above. It waits for this entry to clear and then expects the
      // blob to be there, so nothing may run between this check and the delete.
      if (this.inFlightBlobs.has(sha256)) return false;
      if (existed) await this.external.delete(bedstoneId, sha256);
      this.verifiedBlobSizes.delete(sha256);
      await this.sql.exec(
        "DELETE FROM uploaded_blobs WHERE sha256 = ? AND uploaded_at = 0",
        sha256,
      );
      return existed;
    } catch (error) {
      // The blob is still recorded as reclaimable, so the next pass retries it.
      if (error instanceof BlobStoreUnavailableError) return false;
      throw error;
    } finally {
      this.activeDeletes.delete(sha256);
      finish();
    }
  }

  /** Plans and deletes in one transaction, so nothing can start referencing what the plan found unused. */
  private async collectBatch(nowMs: number, pass: GcPass): Promise<{
    readonly deletedStages: string[];
    readonly deletedInlineBlobs: string[];
    readonly externalCandidates: string[];
    readonly prunedDeliveredOutboxCount: number;
  }> {
    // Deletes come first and inserts last, so a full database can reuse the pages this transaction frees.
    const prunedDeliveredOutboxCount = await this.pruneDeliveredOutbox(nowMs, pass.outboxLimit);

    const eligible =
      pass.maxStages > 0
        ? await this.findCollectableStages(nowMs)
        : new Map<string, CollectableStage>();
    const orphans = pass.collectOrphans
      ? await this.sql.exec<{ sha256: string; size: number }>(
          "SELECT sha256, size FROM uploaded_blobs WHERE uploaded_at + ? <= ?",
          this.orphanBlobGraceMs,
          nowMs,
        )
      : [];
    const deletedInlineBlobs: string[] = [];
    const externalCandidates: string[] = [];
    if (eligible.size === 0 && orphans.length === 0) {
      return {
        deletedStages: [],
        deletedInlineBlobs,
        externalCandidates,
        prunedDeliveredOutboxCount,
      };
    }

    const artifacts = new Map<string, { readonly seq: number; readonly artifact: SignedArtifact }>();
    for (const row of await this.readAllArtifactRows()) {
      artifacts.set(row.digest, {
        seq: row.seq,
        artifact: JSON.parse(row.raw_json) as SignedArtifact,
      });
    }
    // A stage that stays protects its own parents, so protection spreads until nothing new is reached.
    const protectedDigests = new Set<string>();
    const queue = Array.from(artifacts.keys()).filter((digest) => !eligible.has(digest));
    while (queue.length > 0) {
      const found = artifacts.get(queue.pop()!);
      if (found === undefined) continue;
      for (const digest of computeStageProtectedRefs(found.artifact)) {
        if (protectedDigests.has(digest)) continue;
        protectedDigests.add(digest);
        queue.push(digest);
      }
    }
    // Children have a higher seq than their parents, so a bounded batch never leaves a child without its parent.
    const batch = Array.from(eligible, ([digest, stage]) => ({ digest, ...stage }))
      .filter(({ digest }) => !protectedDigests.has(digest))
      .sort((a, b) => artifacts.get(b.digest)!.seq - artifacts.get(a.digest)!.seq)
      .slice(0, pass.maxStages);
    const batchDigests = new Set(batch.map(({ digest }) => digest));

    const referenced = new Set<string>();
    const candidates = new Map(orphans.map(({ sha256, size }) => [sha256, size]));
    for (const [digest, { artifact }] of artifacts) {
      if (!batchDigests.has(digest)) {
        for (const sha of collectArtifactTreeBlobHashes(artifact)) referenced.add(sha);
      } else if (artifact.kind === "stage") {
        for (const entry of Object.values(artifact.tree)) candidates.set(entry.sha256, entry.size);
      }
    }
    for (const row of await this.sql.exec<{ sha256: string }>("SELECT DISTINCT sha256 FROM files")) {
      referenced.add(row.sha256);
    }

    const reclaimable: Array<readonly [string, "inline" | "external", number]> = [];
    for (const [sha, size] of candidates) {
      if (referenced.has(sha)) {
        await this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
        continue;
      }
      const uploadedAt = await this.readUploadedAt(sha);
      if (uploadedAt !== null && uploadedAt + this.orphanBlobGraceMs > nowMs) continue;
      if (await hasInlineBlob(this.sql, sha)) {
        if (this.inFlightBlobs.has(sha)) {
          reclaimable.push([sha, "inline", size]);
          continue;
        }
        await this.sql.exec("DELETE FROM inline_blobs WHERE sha256 = ?", sha);
        deletedInlineBlobs.push(sha);
        // A blob over the smallest threshold may also have an external copy from under an earlier configuration.
        if (size <= MIN_INLINE_BLOB_MAX_BYTES) {
          await this.sql.exec("DELETE FROM uploaded_blobs WHERE sha256 = ?", sha);
          continue;
        }
      }
      reclaimable.push([sha, "external", size]);
      externalCandidates.push(sha);
    }

    for (const { digest, targetRef } of batch) {
      await this.sql.exec("DELETE FROM stages WHERE digest = ?", digest);
      await this.sql.exec("DELETE FROM artifacts WHERE digest = ?", digest);
      await this.sql.exec("DELETE FROM artifact_policies WHERE artifact_digest = ?", digest);
      await this.sql.exec("DELETE FROM artifact_delegations WHERE artifact_digest = ?", digest);
      await deleteFtsRow(this.sql, "stage", targetRef ?? "", digest);
    }
    for (const { digest } of batch) {
      for (const parent of computeStageProtectedRefs(artifacts.get(digest)!.artifact)) {
        if (batchDigests.has(parent)) continue;
        await this.sql.exec(
          "UPDATE stages SET protected_count = MAX(0, protected_count - 1) WHERE digest = ?",
          parent,
        );
      }
    }
    if (batch.length > 0) {
      await this.sql.exec(
        "UPDATE policy_state SET expected_artifact_count = MAX(0, expected_artifact_count - ?) WHERE id = 1",
        batch.length,
      );
    }
    for (const { digest, reason } of batch) {
      await this.sql.exec(
        "INSERT OR REPLACE INTO gc_stage_tombstones (digest, deleted_at, reason) VALUES (?, ?, ?)",
        digest,
        nowMs,
        reason,
      );
    }
    // Recorded in the transaction that removed the last reference, so a pin, a store outage, or a restart can delay a
    // blob's deletion but never lose track of it.
    for (const [sha, storage, size] of reclaimable) {
      await this.markReclaimable(sha, storage, size);
    }
    return {
      deletedStages: batch.map(({ digest }) => digest),
      deletedInlineBlobs,
      externalCandidates,
      prunedDeliveredOutboxCount,
    };
  }

  /** Deletes old delivered rows. Undelivered and dead-lettered rows are never touched. */
  private async pruneDeliveredOutbox(nowMs: number, limit: number): Promise<number> {
    const cutoff = nowMs - this.resolvedLimits.deliveredOutboxRetentionMs;
    if (limit <= 0 || cutoff < 0) return 0;
    const deleted = await this.sql.exec(
      `DELETE FROM event_outbox WHERE id IN (
         SELECT id FROM event_outbox WHERE delivered_at IS NOT NULL AND delivered_at <= ?
         ORDER BY delivered_at ASC, id ASC LIMIT ?
       ) RETURNING id`,
      cutoff,
      limit,
    );
    return deleted.length;
  }

  /** Stages that no longer need to exist, before considering what still refers to them. */
  private async findCollectableStages(nowMs: number): Promise<Map<string, CollectableStage>> {
    const collectable = new Map<string, CollectableStage>();
    const stages = await this.sql.exec<{
      digest: string;
      created_at: number;
      ingested_at: number;
      ttl_ms: number | null;
      expires_at: number | null;
      target_ref: string | null;
      status: string;
      author_ids_json: string;
      has_rejection: number;
    }>(
      `SELECT digest, created_at, COALESCE(ingested_at, created_at) AS ingested_at, ttl_ms, expires_at, target_ref,
              status, author_ids_json,
              EXISTS(SELECT 1 FROM approvals ap WHERE ap.target_digest = stages.digest AND ap.decision = 'rejected') AS has_rejection
       FROM stages WHERE status != 'promoted'`,
    );
    if (stages.length === 0) return collectable;
    const snapshotRes = await this.openVerificationSnapshot();
    const snapshot = snapshotRes.ok ? snapshotRes.value : null;
    const activePolicy = snapshot?.identity.activePolicy;

    // A stage without a TTL never expires, so nobody else could free the quota its revoked author still holds.
    const isAuthoredByRevokedSigners = async (stage: {
      readonly digest: string;
      readonly author_ids_json: string;
    }): Promise<boolean> => {
      if (activePolicy === undefined) return false;
      const issuerId = (await this.readArtifactDelegationByDigest(stage.digest))?.issuerId;
      const authorIds =
        issuerId !== undefined
          ? [issuerId]
          : (JSON.parse(stage.author_ids_json) as string[]);
      return (
        authorIds.length > 0 &&
        authorIds.every(
          (id) =>
            !Object.hasOwn(activePolicy.signers, id) ||
            isSignerRevokedAt(activePolicy.signers[id]!, nowMs),
        )
      );
    };

    for (const stage of stages) {
      let reason: string | null = null;
      const expiresAt =
        stage.expires_at ??
        computeStageExpiresAt(stage.created_at, stage.ingested_at, stage.ttl_ms);
      if (stage.status === "superseded") {
        reason = "superseded";
      } else if (expiresAt !== null && expiresAt <= nowMs) {
        reason = "expired";
      } else if (expiresAt === null && (await isAuthoredByRevokedSigners(stage))) {
        reason = "author_revoked";
      } else if (stage.has_rejection === 1 && snapshot !== null) {
        const gates = await snapshot.run((context) =>
          evaluateStageGatesWithContext(
            context,
            stage.digest,
            stage.target_ref ?? "main",
            nowMs,
          ),
        );
        if (gates.ok && gates.value.rejected) reason = "rejected";
      }
      if (reason !== null) {
        collectable.set(stage.digest, { targetRef: stage.target_ref, reason });
      }
    }
    return collectable;
  }

  /** Reads a bounded, cursor-paginated page of undelivered Claim-Check events from `event_outbox`. */
  async getPendingOutboxPage(
    req: GetPendingOutboxRequest = {},
  ): Promise<Result<PendingOutboxPage, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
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

    const rows = await this.sql
      .exec<OutboxRow>(
        "SELECT id, bedstone_id, seq, digest, kind, ref, actor_key_id, delegation_json, summary, occurred_at, delivered_at, attempts, last_error, dead_lettered_at FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL AND id > ? ORDER BY id ASC LIMIT ?",
        cursor,
        limit + 1,
      );
    const hasMore = rows.length > limit;
    const pageRows = hasMore ? rows.slice(0, limit) : rows;
    const nextCursor = hasMore ? pageRows[pageRows.length - 1]!.id : null;
    return ok({
      events: pageRows.map(outboxRowToClaimCheck),
      nextCursor,
      limit,
    });
  }

  /** Delivers pending outbox events to the configured emitter, in order, at least once each. */
  async drainOutbox(
    req: DrainOutboxRequest = {},
  ): Promise<Result<DrainOutboxResult, BedstoneHostError>> {
    const bedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token: req.token,
      requiredScope: "promote",
      meter: "control",
      expectedBedstoneId: bedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;

    const emitter = this.options.outboxEmitter;
    if (emitter === undefined && req.acknowledgeWithoutSink !== true && req.deadLetters !== "discard") {
      return err({
        code: "InvalidManifest",
        message:
          "No outboxEmitter is configured for this actor (configure one, or pass acknowledgeWithoutSink: true to clear events without delivering them)",
        path: "outbox",
      });
    }
    const limit = Math.min(Math.max(Math.trunc(req.limit ?? 100), 1), 1000);
    const deadLetters = await this.settleDeadLetters(req.deadLetters, limit);
    const rows = await this.sql
      .exec<OutboxRow>(
        "SELECT id, bedstone_id, seq, digest, kind, ref, actor_key_id, delegation_json, summary, occurred_at, delivered_at, attempts, last_error, dead_lettered_at FROM event_outbox WHERE delivered_at IS NULL AND dead_lettered_at IS NULL ORDER BY id ASC LIMIT ?",
        limit,
      );

    const deliveredEvents: ClaimCheckEvent[] = [];
    let failedCount = 0;
    let deadLetteredCount = 0;
    const canSettle = emitter !== undefined || req.acknowledgeWithoutSink === true;
    const deliveredAt = this.clock.now();

    for (const row of canSettle ? rows : []) {
      const event = outboxRowToClaimCheck(row);
      try {
        await emitter?.emit(event);
      } catch (emitError) {
        const nextAttempts = (row.attempts ?? 0) + 1;
        const errorMessage = (
          emitError instanceof Error ? emitError.message : String(emitError)
        ).slice(0, 1024);
        if (nextAttempts >= DEFAULT_OUTBOX_MAX_ATTEMPTS) {
          await this.sql.exec(
            "UPDATE event_outbox SET attempts = ?, last_error = ?, dead_lettered_at = ? WHERE id = ? AND delivered_at IS NULL",
            nextAttempts,
            errorMessage,
            deliveredAt,
            row.id,
          );
          deadLetteredCount++;
        } else {
          await this.sql.exec(
            "UPDATE event_outbox SET attempts = ?, last_error = ? WHERE id = ? AND delivered_at IS NULL",
            nextAttempts,
            errorMessage,
            row.id,
          );
        }
        failedCount++;
        continue;
      }
      await this.sql.exec(
        "UPDATE event_outbox SET delivered_at = ?, attempts = attempts + 1, last_error = NULL WHERE id = ? AND delivered_at IS NULL",
        deliveredAt,
        row.id,
      );
      deliveredEvents.push(event);
    }

    const remainingCount = await this.getPendingOutboxCount();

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
  private async settleDeadLetters(
    action: DrainOutboxRequest["deadLetters"],
    limit: number,
  ): Promise<{ readonly redrivenCount?: number; readonly discardedCount?: number }> {
    if (action === undefined) return {};
    const selected = `id IN (
      SELECT id FROM event_outbox WHERE dead_lettered_at IS NOT NULL AND delivered_at IS NULL ORDER BY id ASC LIMIT ?
    ) RETURNING id`;
    if (action === "discard") {
      const deleted = await this.sql.exec(`DELETE FROM event_outbox WHERE ${selected}`, limit);
      return { discardedCount: deleted.length };
    }
    const redriven = await this.sql.exec(
      `UPDATE event_outbox SET dead_lettered_at = NULL, attempts = 0 WHERE ${selected}`,
      limit,
    );
    return { redrivenCount: redriven.length };
  }

  /** Returns the latest host-signed checkpoint for this repository, if one has been emitted. */
  async getCheckpoint(
    req: ReadRequest = {},
  ): Promise<Result<GetCheckpointResponse, BedstoneHostError>> {
    const existingBedstoneId = await this.getInitializedBedstoneId();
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

    const meta = await this.readCheckpointMeta();
    const checkpointRes = this.parseStoredCheckpoint(meta);
    if (!checkpointRes.ok) return checkpointRes;
    if (checkpointRes.value === undefined) {
      return err({
        code: "BindingMismatch",
        message: "No signed checkpoint is currently available for this repository",
        field: "checkpoint",
      });
    }
    return ok({
      bedstoneId: existingBedstoneId,
      digest: meta.latestCheckpointDigest!,
      checkpoint: checkpointRes.value,
    });
  }

  /** Encodes a pinned log as a deterministic bundle. Yields an error, and stops, at the first missing or altered blob. */
  private async *encodeBundle(
    log: RepositoryLog,
    checkpoint: SignedCheckpoint | undefined,
  ): AsyncGenerator<Result<string, BedstoneError>, void, undefined> {
    const source = createRepositoryBlobPort({
      sql: this.sql,
      external: this.external,
      bedstoneId: log.bedstoneId,
    });
    let missing: string | null = null;
    const blobs: BlobStorePort = {
      ...source,
      get: async (sha256) => {
        const bytes = await source.get(sha256);
        if (bytes === null) missing ??= sha256;
        return bytes;
      },
    };
    const missingError = (sha256: string) =>
      err({
        code: "DigestMismatch",
        message: `Missing referenced blob ${sha256} during bundle export`,
        expected: sha256,
        target: `blob:${sha256}`,
      } as const);
    for await (const chunk of encodeBundleStream({
      artifacts: log.artifacts,
      blobs,
      ...(checkpoint !== undefined ? { checkpoint } : {}),
      crypto: this.cryptoPort,
    })) {
      if (missing !== null) {
        yield missingError(missing);
        return;
      }
      yield chunk;
      if (!chunk.ok) return;
    }
    if (missing !== null) yield missingError(missing);
  }

  private parseStoredCheckpoint(
    meta: PreservedCheckpointState,
  ): Result<SignedCheckpoint | undefined, BedstoneError> {
    if (meta.latestCheckpointJson === null || meta.latestCheckpointDigest === null) {
      return ok(undefined);
    }
    const parsed = parseStrictCanonicalJson(meta.latestCheckpointJson);
    const valid = parsed.ok ? validateSignedCheckpoint(parsed.value, "$") : parsed;
    if (valid.ok) return valid;
    return err({
      code: "CorruptProjection",
      message: "Stored latest_checkpoint_json is corrupted; run verifyAndRebuild()",
      field: "checkpoint",
    });
  }

  /** Authorizes, loads, and hashes a bundle. The caller must call `release` once it is done reading. */
  private async openBundle(token: string | undefined): Promise<
    Result<
      {
        readonly log: RepositoryLog;
        readonly checkpoint: SignedCheckpoint | undefined;
        readonly sha256: string;
        readonly chunks: readonly string[] | null;
        readonly release: () => void;
      },
      BedstoneHostError
    >
  > {
    const existingBedstoneId = await this.getInitializedBedstoneId();
    const authRes = await this.authorize({
      token,
      requiredScope: "read",
      meter: "read",
      expectedBedstoneId: existingBedstoneId ?? undefined,
    });
    if (!authRes.ok) return authRes;
    const slotRes = await this.acquireHeavySlot(this.bundleReservations);
    if (!slotRes.ok) return slotRes;
    let release = () => slotRes.value.release();
    let handedOver = false;
    try {
      return await this.withTypedHostErrors(async () => {
        const loaded = await this.loadPinnedLog();
        if (!loaded.ok) return loaded;
        const { log, releasePins } = loaded.value;
        release = () => {
          releasePins();
          slotRes.value.release();
        };
        const checkpointRes = this.parseStoredCheckpoint(log.checkpoint);
        if (!checkpointRes.ok) return checkpointRes;
        const checkpoint = checkpointRes.value;

        // Hashing the whole bundle first means a missing or altered blob is refused before any of it is sent. Small
        // bundles are kept from this pass; large ones are encoded again while streaming, to bound memory.
        const hash = createHash("sha256");
        let chunks: string[] | null = [];
        let keptChars = 0;
        for await (const chunk of this.encodeBundle(log, checkpoint)) {
          if (!chunk.ok) return chunk;
          hash.update(chunk.value, "utf8");
          keptChars += chunk.value.length;
          if (keptChars > MAX_BUFFERED_BUNDLE_CHARS) chunks = null;
          chunks?.push(chunk.value);
        }
        handedOver = true;
        return ok({ log, checkpoint, sha256: hash.digest("hex"), chunks, release });
      });
    } finally {
      if (!handedOver) release();
    }
  }

  /** Exports a deterministic NDJSON bundle that @bedstone/core verifies offline. */
  async exportBundle(
    req: ReadRequest = {},
  ): Promise<Result<ExportBundleResponse, BedstoneHostError>> {
    const opened = await this.openBundle(req.token);
    if (!opened.ok) return opened;
    const { log, checkpoint, sha256, release } = opened.value;
    try {
      return await this.withTypedHostErrors(async () => {
        let chunks = opened.value.chunks;
        if (chunks === null) {
          const encoded: string[] = [];
          for await (const chunk of this.encodeBundle(log, checkpoint)) {
            if (!chunk.ok) return chunk;
            encoded.push(chunk.value);
          }
          chunks = encoded;
        }
        return ok({
          bedstoneId: log.bedstoneId,
          ndjson: chunks.join(""),
          artifactCount: log.artifacts.length,
          blobCount: log.blobHashes.size,
          sha256,
          ...(checkpoint !== undefined
            ? {
                checkpointDigest: log.checkpoint.latestCheckpointDigest!,
                checkpointVersion: checkpoint.checkpoint_version,
              }
            : {}),
        });
      });
    } finally {
      release();
    }
  }

  private async handleGetBundleHttp(
    request: Request,
    token: string | undefined,
  ): Promise<Response> {
    const opened = await this.openBundle(token);
    if (!opened.ok) return resultToHttpResponse(opened);
    const { log, checkpoint, sha256, chunks, release } = opened.value;
    const etag = `"${sha256}"`;
    const headers = {
      etag,
      "cache-control": "no-cache",
      "x-bedstone-id": log.bedstoneId,
      "x-bedstone-bundle-sha256": sha256,
    };
    const okHeaders = {
      ...headers,
      "content-type": "application/x-ndjson; charset=utf-8",
    };
    if (ifNoneMatchMatches(request, etag)) {
      release();
      return new Response(null, { status: 304, headers });
    }
    if (chunks !== null) {
      release();
      return new Response(chunks.join(""), { status: 200, headers: okHeaders });
    }

    const encoder = new TextEncoder();
    const source = this.encodeBundle(log, checkpoint);
    let stallTimer: NodeJS.Timeout | undefined;
    let released = false;
    const finish = () => {
      clearTimeout(stallTimer);
      if (released) return;
      released = true;
      release();
    };
    // An abandoned download must not hold its export slot and keep GC away from its blobs for good.
    const dropIfReaderStalls = (controller: ReadableStreamDefaultController<Uint8Array>) => {
      clearTimeout(stallTimer);
      stallTimer = setTimeout(() => {
        finish();
        controller.error(new Error("Bundle reader stopped reading"));
        void source.return();
      }, BUNDLE_READER_STALL_MS);
    };
    const body = new ReadableStream<Uint8Array>({
      start: dropIfReaderStalls,
      async pull(controller) {
        clearTimeout(stallTimer);
        try {
          const next = await source.next();
          if (released) return;
          if (next.done === true) {
            finish();
            controller.close();
            return;
          }
          if (!next.value.ok) throw new Error(next.value.error.message);
          controller.enqueue(encoder.encode(next.value.value));
          dropIfReaderStalls(controller);
        } catch (error) {
          finish();
          controller.error(error);
        }
      },
      async cancel() {
        finish();
        await source.return();
      },
    });
    return new Response(body, { status: 200, headers: okHeaders });
  }

  /** Refuses a request before its handler runs, recording the refusal as host telemetry. */
  private async refuseIngress(
    error: BedstoneHostError,
    preAuth: boolean,
  ): Promise<Response> {
    await this.recordRefusal(
      this.clock.now(),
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
    const band = await this.readPersistedCapacityBand();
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
          : (await this.getInitializedBedstoneId()) ?? undefined,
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
    const band = await this.readPersistedCapacityBand();
    const declared = checkDeclaredBodySize(
      request,
      limits.maxBlobRequestBytes,
      "blob_body",
      band,
    );
    if (!declared.ok) return this.refuseIngress(declared.error, true);

    const existingBedstoneId = await this.getInitializedBedstoneId();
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

  /** Serves the Bedstone HTTP API. */
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const token = extractBearerToken(request) ?? undefined;
    const method = request.method.toUpperCase();
    const pathname = url.pathname.replace(/\/+$/, "") || "/";

    if (decodePathname(pathname) === null) {
      return resultToHttpResponse(err(invalidPathEncodingError()));
    }

    try {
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
        return new Response(new Uint8Array(res.value.bytes), {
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

      if (method === "GET" && pathname === "/tree") {
        const ref = url.searchParams.get("ref") ?? "main";
        const res = await this.getTree({ ref, token });
        if (!res.ok) return resultToHttpResponse(res);
        if (res.value === null) {
          return jsonResponse(
            { ok: false, error: { code: "InvalidManifest", message: `Ref "${ref}" not found` } },
            404,
          );
        }
        // The head is part of the tag because a policy change moves it without changing the tree.
        const headers = {
          etag: `"${res.value.headDigest}:${res.value.treeDigest}"`,
          "cache-control": "no-cache",
        };
        return ifNoneMatchMatches(request, headers.etag)
          ? new Response(null, { status: 304, headers })
          : jsonResponse(res, 200, headers);
      }

      if (method === "GET" && pathname === "/stages") {
        const limitRes = parseStrictPosIntParam(url.searchParams.get("limit"), "limit");
        if (!limitRes.ok) return resultToHttpResponse(limitRes);
        const cursorRes = parseStrictPosIntParam(url.searchParams.get("cursor"), "cursor");
        if (!cursorRes.ok) return resultToHttpResponse(cursorRes);
        const status = url.searchParams.get("status");
        const ref = url.searchParams.get("ref");
        return resultToHttpResponse(
          await this.getStages({
            ...(status !== null ? { status: status as StageSummary["status"] } : {}),
            ...(ref !== null ? { ref } : {}),
            ...(limitRes.value !== undefined ? { limit: limitRes.value } : {}),
            ...(cursorRes.value !== undefined ? { cursor: cursorRes.value } : {}),
            token,
          }),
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

        // Revalidate before loading the blob's bytes.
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
          return new Response(new Uint8Array(res.value.bytes), {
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
        return resultToHttpResponse(await this.gcStages({ token }));
      }

      if (method === "POST" && pathname === "/drain-outbox") {
        const limitParam = url.searchParams.get("limit");
        const limit =
          limitParam !== null ? Number.parseInt(limitParam, 10) : undefined;
        const acknowledgeRes = parseStrictBoolParam(
          url.searchParams.get("acknowledgeWithoutSink"),
          "acknowledgeWithoutSink",
          false,
        );
        if (!acknowledgeRes.ok) return resultToHttpResponse(acknowledgeRes);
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
            acknowledgeWithoutSink: acknowledgeRes.value,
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
        return await this.handleGetBundleHttp(request, token);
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
          await this.recordRefusal(
            this.clock.now(),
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
      console.error("Bedstone request failed", e);
      return jsonResponse(
        {
          ok: false,
          error: { code: "InternalError", message: "Internal server error" },
        },
        500,
      );
    }
  }
}
