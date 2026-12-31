import {
  err,
  ok,
  type BedstoneError,
  type FileTree,
  type Policy,
  type Result,
  type SignedArtifact,
} from "@bedstone/core";
import { isContainmentPolicyChange } from "./admission.js";

/**
 * Cloudflare Durable Object & Worker platform ceilings (checked December 30, 2026).
 * Decimal units (MB = 1_000_000 B, GB = 1_000_000_000 B) are explicitly distinguished
 * from binary units (KiB = 1_024 B, MiB = 1_048_576 B).
 */

/** Cloudflare Workers Paid plan DO SQLite storage ceiling: 10 GB (decimal). */
export const CF_DO_SQLITE_PAID_MAX_BYTES = 10_000_000_000 as const;
/** Cloudflare Workers Free plan DO SQLite storage ceiling: 1 GB (decimal). */
export const CF_DO_SQLITE_FREE_MAX_BYTES = 1_000_000_000 as const;
/** Cloudflare DO SQLite maximum string, blob, or row size: 8 MB (decimal). */
export const CF_DO_SQLITE_MAX_ROW_BYTES = 8_000_000 as const;
/** Cloudflare Workers isolate memory limit shared across concurrent work: 128 MiB (binary). */
export const CF_ISOLATE_MEMORY_BYTES = 128 * 1024 * 1024;
/** Cloudflare Durable Object default CPU limit per request: 30 seconds. */
export const CF_DO_DEFAULT_CPU_MS = 30_000 as const;
/** Cloudflare Workers/DO simultaneous outgoing connections per request. */
export const CF_MAX_OUTGOING_CONNECTIONS = 6 as const;

/** Default operating SQLite storage budget below the 10 GB (decimal) Paid ceiling: 8 GB (decimal). */
export const DEFAULT_OPERATING_STORAGE_BUDGET_BYTES = 8_000_000_000 as const;
/** Preset operating SQLite storage budget below the 1 GB (decimal) Free ceiling: 800 MB (decimal). */
export const FREE_TIER_OPERATING_STORAGE_BUDGET_BYTES = 800_000_000 as const;
/** Default explicit reserve held inside the operating budget for critical completion, revocation, and GC: 64 MiB (binary). */
export const DEFAULT_RECOVERY_RESERVE_BYTES = 64 * 1024 * 1024;

/** Default inline blob threshold stored in DO SQLite: 256 KiB (binary = 262_144 B); larger blobs spill to R2. */
export const DEFAULT_INLINE_BLOB_MAX_BYTES = 262_144 as const;
/** Minimum allowed inline blob threshold: 4 KiB (binary = 4_096 B). */
export const MIN_INLINE_BLOB_MAX_BYTES = 4_096 as const;
/** Maximum allowed inline blob threshold: 1 MiB (binary = 1_048_576 B), well below SQLite's 8 MB row limit and 4 MiB projection cap. */
export const MAX_INLINE_BLOB_MAX_BYTES = 1_048_576 as const;

/** Default maximum projected SQLite row size: 4 MiB (binary = 4_194_304 B), leaving > 3.8 MB margin below the 8 MB (decimal) ceiling. */
export const DEFAULT_MAX_SQLITE_ROW_BYTES = 4 * 1024 * 1024;
/** Default maximum canonical JCS manifest size: 4 MiB (binary). */
export const DEFAULT_MAX_MANIFEST_BYTES = 4 * 1024 * 1024;
/** Default maximum files in a single artifact tree (accommodates 2,773-file XL fixtures with headroom). */
export const DEFAULT_MAX_TREE_FILES = 10_000 as const;
/** Default maximum cumulative UTF-8 path + entry metadata bytes per artifact tree: 2 MiB (binary). */
export const DEFAULT_MAX_PATH_METADATA_BYTES = 2 * 1024 * 1024;

/** Default maximum concurrent in-flight mutating/heavy operations in a single DO isolate. */
export const DEFAULT_MAX_CONCURRENT_OPERATIONS = 32 as const;
/** Default maximum in-flight buffered/reserved bytes across concurrent operations: 48 MiB (< 40% of 128 MiB isolate ceiling). */
export const DEFAULT_MAX_IN_FLIGHT_BYTES = 48 * 1024 * 1024;

/** Default sliding-window duration for request/write/byte rate limits: 60 seconds. */
export const DEFAULT_RATE_WINDOW_MS = 60_000 as const;
export const DEFAULT_REPO_MAX_REQUESTS_PER_WINDOW = 20_000 as const;
export const DEFAULT_REPO_MAX_WRITES_PER_WINDOW = 10_000 as const;
/** Default repository ingress byte budget per window: 256 MiB (binary). */
export const DEFAULT_REPO_MAX_INGRESS_BYTES_PER_WINDOW = 256 * 1024 * 1024;
export const DEFAULT_SIGNER_MAX_WRITES_PER_WINDOW = 5_000 as const;
export const DEFAULT_ISSUER_MAX_WRITES_PER_WINDOW = 5_000 as const;

export const DEFAULT_MAX_OPEN_STAGES_PER_REPO = 1_000 as const;
export const DEFAULT_MAX_OPEN_STAGES_PER_SIGNER = 500 as const;
export const DEFAULT_MAX_OPEN_STAGES_PER_ISSUER = 500 as const;

/** Default R2 upload byte budget per sliding window: 256 MiB (binary). */
export const DEFAULT_MAX_R2_UPLOAD_BYTES_PER_WINDOW = 256 * 1024 * 1024;
/** Default tracked unreferenced orphan byte budget across both tiers: 512 MiB (binary). */
export const DEFAULT_MAX_R2_ORPHAN_BYTES = 512 * 1024 * 1024;
/** Default ceiling for unreferenced inline blobs held in SQLite: 64 MiB (binary), or 10% of smaller operating budgets. */
export const DEFAULT_MAX_INLINE_ORPHAN_BYTES = 64 * 1024 * 1024;

/** Default longest pause between two chunks of a request body before the DO drops it: 10 seconds. */
export const DEFAULT_BODY_IDLE_TIMEOUT_MS = 10_000 as const;
/** Default longest total time a request body may take to arrive: 2 minutes. */
export const DEFAULT_BODY_READ_TIMEOUT_MS = 120_000 as const;
/** Operation slots above `maxConcurrentOperations` that only policy submissions may use. */
export const PRIORITY_OPERATION_SLOTS = 4 as const;
/** Bytes above `maxInFlightBytes` that only policy submissions and small request bodies may use: 1 MiB (binary). */
export const PRIORITY_IN_FLIGHT_BYTES = 2 * 1024 * 1024;

/** Default retention for delivered outbox rows before bounded cleanup prunes them: 7 days. */
export const DEFAULT_DELIVERED_OUTBOX_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
/** Default maximum pending (undelivered, non-dead-lettered) outbox rows before backpressuring discretionary writes. */
export const DEFAULT_MAX_PENDING_OUTBOX_EVENTS = 50_000 as const;

/** Default bounded batch sizes for background cleanup triggered in the elevated storage band. */
export const DEFAULT_BACKGROUND_CLEANUP_BATCH_SIZE = 16 as const;
export const DEFAULT_BACKGROUND_CLEANUP_OUTBOX_BATCH_SIZE = 100 as const;

/** Default fixed time-bucket duration for bounded observer telemetry: 900 seconds (15 minutes). */
export const DEFAULT_TELEMETRY_WINDOW_SECONDS = 900 as const;
/** Default maximum retained telemetry windows before oldest windows expire: 96 (24 hours at 15-minute buckets). */
export const DEFAULT_MAX_TELEMETRY_WINDOWS = 96 as const;
/** Default maximum distinct verified signers tracked per telemetry window before setting partial=true. */
export const DEFAULT_MAX_TELEMETRY_SIGNERS_PER_WINDOW = 256 as const;
/** Default maximum distinct verified delegating issuers tracked per telemetry window before setting partial=true. */
export const DEFAULT_MAX_TELEMETRY_ISSUERS_PER_WINDOW = 128 as const;
/** Default maximum distinct proposal groups tracked per telemetry window before setting partial=true. */
export const DEFAULT_MAX_TELEMETRY_PROPOSAL_GROUPS_PER_WINDOW = 64 as const;

export const DEFAULT_ELEVATED_ENTER_RATIO = 0.7 as const;
export const DEFAULT_ELEVATED_EXIT_RATIO = 0.65 as const;
export const DEFAULT_CONSTRAINED_ENTER_RATIO = 0.85 as const;
export const DEFAULT_CONSTRAINED_EXIT_RATIO = 0.8 as const;
export const DEFAULT_CRITICAL_ENTER_RATIO = 0.95 as const;
export const DEFAULT_CRITICAL_EXIT_RATIO = 0.9 as const;

export const HOST_CAPACITY_ERROR_CODES = [
  "RateLimited",
  "CapacityExceeded",
  "PayloadTooLarge",
] as const;

export type HostCapacityErrorCode = (typeof HOST_CAPACITY_ERROR_CODES)[number];

export const CAPACITY_BANDS = [
  "normal",
  "elevated",
  "constrained",
  "critical",
] as const;

export type CapacityBand = (typeof CAPACITY_BANDS)[number];

export interface RateLimitedError {
  readonly code: "RateLimited";
  readonly message: string;
  readonly retryable: true;
  readonly retryAfterMs: number;
  readonly scope: "worker" | "repository" | "signer" | "issuer" | "concurrency";
  readonly capacityBand?: CapacityBand;
  readonly limitCount?: number;
  readonly limitBytes?: number;
  readonly nextAction: string;
}

export interface CapacityExceededError {
  readonly code: "CapacityExceeded";
  readonly message: string;
  readonly retryable: boolean;
  readonly retryAfterMs?: number;
  readonly limitBytes?: number;
  readonly limitCount?: number;
  readonly currentCount?: number;
  readonly capacityBand: CapacityBand;
  readonly resource:
    | "storage"
    | "in_flight_bytes"
    | "request_body"
    | "r2_unavailable"
    | "inline_orphans"
    | "open_stages_repo"
    | "open_stages_signer"
    | "open_stages_issuer"
    | "r2_uploads"
    | "r2_orphans"
    | "outbox_pending";
  readonly nextAction: string;
  /** Optional explicit HTTP status override (defaults to 507 Insufficient Storage). */
  readonly httpStatus?: 408 | 429 | 503 | 507;
}

export interface PayloadTooLargeError {
  readonly code: "PayloadTooLarge";
  readonly message: string;
  readonly retryable: false;
  readonly limitBytes: number;
  readonly actualBytes?: number;
  readonly limitCount?: number;
  readonly resource:
    | "json_body"
    | "blob_body"
    | "sqlite_row"
    | "manifest_bytes"
    | "tree_files"
    | "path_metadata_bytes"
    | "blob_map_entries";
  readonly capacityBand?: CapacityBand;
  readonly nextAction: string;
}

export type HostCapacityError =
  | RateLimitedError
  | CapacityExceededError
  | PayloadTooLargeError;

export type BedstoneHostError = BedstoneError | HostCapacityError;

export function isHostCapacityError(
  error: BedstoneHostError,
): error is HostCapacityError {
  return (
    error.code === "RateLimited" ||
    error.code === "CapacityExceeded" ||
    error.code === "PayloadTooLarge"
  );
}

/** Cloudflare Workers Rate Limit binding interface (optional on Worker Env). */
export interface BedstoneRateLimitOutcome {
  readonly success: boolean;
}

export interface BedstoneRateLimitBinding {
  limit(options: { readonly key: string }): Promise<BedstoneRateLimitOutcome>;
}

export interface StorageBandThresholds {
  readonly elevatedEnter?: number;
  readonly elevatedExit?: number;
  readonly constrainedEnter?: number;
  readonly constrainedExit?: number;
  readonly criticalEnter?: number;
  readonly criticalExit?: number;
}

export interface ResolvedStorageBandThresholds {
  readonly elevatedEnter: number;
  readonly elevatedExit: number;
  readonly constrainedEnter: number;
  readonly constrainedExit: number;
  readonly criticalEnter: number;
  readonly criticalExit: number;
}

/**
 * Configurable host resource budgets for `@bedstone/cloudflare`.
 * Strictly host-side: changing any value here MUST NEVER change signed history,
 * offline bundle verification, checkpoints, or portable `explain`.
 */
export interface BedstoneResourceLimits {
  /** Max HTTP/RPC JSON request payload bytes (default: 16 MiB). */
  readonly maxJsonRequestBytes?: number;
  /** Max HTTP/RPC raw blob upload bytes (default: 32 MiB). */
  readonly maxBlobRequestBytes?: number;
  /** Max entries in a JSON blobs map (default: 4,096). */
  readonly maxBlobMapEntries?: number;
  /** Max blob byte size stored inline in DO SQLite before spilling to R2 (default: 256 KiB, clamped to 4 KiB–1 MiB). */
  readonly inlineBlobMaxBytes?: number;
  /** Max projected SQLite row bytes, safely below SQLite's 8 MB (decimal) ceiling (default: 4 MiB). */
  readonly maxSqliteRowBytes?: number;
  /** Max canonical JCS manifest UTF-8 bytes (default: 4 MiB). */
  readonly maxManifestBytes?: number;
  /** Max files allowed in a single artifact tree (default: 10,000). */
  readonly maxTreeFiles?: number;
  /** Max cumulative path + entry metadata bytes per artifact tree (default: 2 MiB). */
  readonly maxPathMetadataBytes?: number;

  /** Max concurrent in-flight mutating/heavy operations per DO instance (default: 32). */
  readonly maxConcurrentOperations?: number;
  /** Max concurrent in-flight reserved bytes per DO instance (default: 48 MiB). */
  readonly maxInFlightBytes?: number;
  /** Max pause between two request body chunks in ms before the body is dropped with 408 (default: 10,000 ms). */
  readonly bodyIdleTimeoutMs?: number;
  /** Max total time in ms for a request body to arrive before it is dropped with 408 (default: 120,000 ms). */
  readonly bodyReadTimeoutMs?: number;

  /** Sliding-window duration in ms (default: 60,000 ms). */
  readonly rateWindowMs?: number;
  /** Max authenticated reads, and separately max authenticated write requests, per repository per window (default: 20,000 each). */
  readonly repoMaxRequestsPerWindow?: number;
  /** Max write requests (artifacts + blob uploads) per repository per window (default: 10,000). */
  readonly repoMaxWritesPerWindow?: number;
  /** Max write ingress bytes per repository per window (default: 256 MiB). */
  readonly repoMaxIngressBytesPerWindow?: number;
  /** Max verified writes per verified signer per window (default: 5,000). */
  readonly signerMaxWritesPerWindow?: number;
  /** Max verified delegated writes per verified delegating issuer per window (default: 5,000). */
  readonly issuerMaxWritesPerWindow?: number;

  /** Max total open stages per repository (default: 1,000). */
  readonly maxOpenStagesPerRepo?: number;
  /** Max open stages per verified signer (default: 500). */
  readonly maxOpenStagesPerSigner?: number;
  /** Max open stages per verified delegating issuer (default: 500). */
  readonly maxOpenStagesPerIssuer?: number;

  /** Max R2 upload bytes per window (default: 256 MiB). */
  readonly maxR2UploadBytesPerWindow?: number;
  /** Max unreferenced orphan blob bytes tracked in uploaded_blobs, both tiers together (default: 512 MiB). */
  readonly maxR2OrphanBytes?: number;
  /** Max unreferenced orphan blob bytes stored inline in SQLite (default: 64 MiB, or 10% of smaller operating budgets). */
  readonly maxInlineOrphanBytes?: number;

  /** Operating SQLite storage budget below provider ceiling (default: 8 GB decimal for 10 GB Paid). */
  readonly operatingStorageBudgetBytes?: number;
  /** Explicit reserve carved inside operatingStorageBudgetBytes for critical completion/revocation & cleanup (default: 64 MiB or 5% of small budgets). */
  readonly recoveryReserveBytes?: number;
  /** Hysteresis band thresholds (defaults: 70%/65%, 85%/80%, 95%/90%). */
  readonly bandThresholds?: StorageBandThresholds;

  /** Retention window for delivered outbox rows before bounded cleanup prunes them (default: 7 days). */
  readonly deliveredOutboxRetentionMs?: number;
  /** Max pending (undelivered, non-dead-lettered) outbox rows before backpressuring discretionary writes (default: 50,000). */
  readonly maxPendingOutboxEvents?: number;

  /** Max eligible stages cleaned per bounded background cleanup pass in elevated band (default: 16). */
  readonly backgroundCleanupBatchSize?: number;
  /** Max expired delivered outbox rows pruned per bounded background cleanup pass (default: 100). */
  readonly backgroundCleanupOutboxBatchSize?: number;

  /** Fixed bucket duration in seconds for bounded observer telemetry (default: 900 = 15 min). */
  readonly telemetryWindowSeconds?: number;
  /** Max retained telemetry time-bucket windows before oldest expire (default: 96 = 24h at 15m). */
  readonly maxTelemetryWindows?: number;
  /** Max distinct verified signers tracked per telemetry window before setting partial=true (default: 256). */
  readonly maxTelemetrySignersPerWindow?: number;
  /** Max distinct verified delegating issuers tracked per telemetry window before setting partial=true (default: 128). */
  readonly maxTelemetryIssuersPerWindow?: number;
  /** Max distinct proposal groups tracked per telemetry window before setting partial=true (default: 64). */
  readonly maxTelemetryProposalGroupsPerWindow?: number;
}

export interface ResolvedBedstoneResourceLimits {
  readonly maxJsonRequestBytes: number;
  readonly maxBlobRequestBytes: number;
  readonly maxBlobMapEntries: number;
  readonly inlineBlobMaxBytes: number;
  readonly maxSqliteRowBytes: number;
  readonly maxManifestBytes: number;
  readonly maxTreeFiles: number;
  readonly maxPathMetadataBytes: number;
  readonly maxConcurrentOperations: number;
  readonly maxInFlightBytes: number;
  readonly bodyIdleTimeoutMs: number;
  readonly bodyReadTimeoutMs: number;
  readonly rateWindowMs: number;
  readonly repoMaxRequestsPerWindow: number;
  readonly repoMaxWritesPerWindow: number;
  readonly repoMaxIngressBytesPerWindow: number;
  readonly signerMaxWritesPerWindow: number;
  readonly issuerMaxWritesPerWindow: number;
  readonly maxOpenStagesPerRepo: number;
  readonly maxOpenStagesPerSigner: number;
  readonly maxOpenStagesPerIssuer: number;
  readonly maxR2UploadBytesPerWindow: number;
  readonly maxR2OrphanBytes: number;
  readonly maxInlineOrphanBytes: number;
  readonly operatingStorageBudgetBytes: number;
  readonly recoveryReserveBytes: number;
  readonly bandThresholds: ResolvedStorageBandThresholds;
  readonly deliveredOutboxRetentionMs: number;
  readonly maxPendingOutboxEvents: number;
  readonly backgroundCleanupBatchSize: number;
  readonly backgroundCleanupOutboxBatchSize: number;
  readonly telemetryWindowSeconds: number;
  readonly maxTelemetryWindows: number;
  readonly maxTelemetrySignersPerWindow: number;
  readonly maxTelemetryIssuersPerWindow: number;
  readonly maxTelemetryProposalGroupsPerWindow: number;
}

export interface CapacityWarning {
  readonly band: CapacityBand;
  readonly utilizationRatio: number;
  readonly databaseSizeBytes: number;
  readonly operatingStorageBudgetBytes: number;
  readonly message: string;
}

export interface ResourceStatusResponse {
  readonly bedstoneId: string | null;
  readonly databaseSizeBytes: number;
  readonly operatingStorageBudgetBytes: number;
  readonly recoveryReserveBytes: number;
  readonly utilizationRatio: number;
  readonly capacityBand: CapacityBand;
  readonly limits: ResolvedBedstoneResourceLimits;
  readonly openStagesCount: number;
  readonly totalStagesCount: number;
  readonly artifactCount: number;
  readonly pendingOutboxCount: number;
  readonly deliveredOutboxCount: number;
  readonly deadLetteredOutboxCount: number;
  readonly tombstoneCount: number;
  readonly inlineBlobCount: number;
  readonly inlineBlobBytes: number;
  readonly orphanBlobCount: number;
  readonly r2OrphanCount: number;
  readonly r2OrphanBytes: number;
  readonly inFlightOperations: number;
  readonly inFlightBytes: number;
  readonly nextAlarmAt: number | null;
}

const DEFAULT_MAX_JSON_REQUEST_BYTES_INTERNAL = 16 * 1024 * 1024;
const DEFAULT_MAX_BLOB_REQUEST_BYTES_INTERNAL = 32 * 1024 * 1024;
const DEFAULT_MAX_BLOB_MAP_ENTRIES_INTERNAL = 4_096;

function posInt(value: unknown, fallback: number, min = 1): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  const truncated = Math.trunc(value);
  return truncated >= min ? truncated : fallback;
}

function clampedInt(
  value: unknown,
  fallback: number,
  min: number,
  max: number,
): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  const truncated = Math.trunc(value);
  return Math.min(max, Math.max(min, truncated));
}

function nonNegInt(value: unknown, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  const truncated = Math.trunc(value);
  return truncated >= 0 ? truncated : fallback;
}

function ratio(value: unknown, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  if (value <= 0 || value > 1) return fallback;
  return value;
}

const NUMERIC_LIMIT_KEYS: ReadonlySet<string> = new Set<
  Exclude<keyof BedstoneResourceLimits, "bandThresholds">
>([
  "maxJsonRequestBytes",
  "maxBlobRequestBytes",
  "maxBlobMapEntries",
  "inlineBlobMaxBytes",
  "maxSqliteRowBytes",
  "maxManifestBytes",
  "maxTreeFiles",
  "maxPathMetadataBytes",
  "maxConcurrentOperations",
  "maxInFlightBytes",
  "bodyIdleTimeoutMs",
  "bodyReadTimeoutMs",
  "rateWindowMs",
  "repoMaxRequestsPerWindow",
  "repoMaxWritesPerWindow",
  "repoMaxIngressBytesPerWindow",
  "signerMaxWritesPerWindow",
  "issuerMaxWritesPerWindow",
  "maxOpenStagesPerRepo",
  "maxOpenStagesPerSigner",
  "maxOpenStagesPerIssuer",
  "maxR2UploadBytesPerWindow",
  "maxR2OrphanBytes",
  "maxInlineOrphanBytes",
  "operatingStorageBudgetBytes",
  "recoveryReserveBytes",
  "deliveredOutboxRetentionMs",
  "maxPendingOutboxEvents",
  "backgroundCleanupBatchSize",
  "backgroundCleanupOutboxBatchSize",
  "telemetryWindowSeconds",
  "maxTelemetryWindows",
  "maxTelemetrySignersPerWindow",
  "maxTelemetryIssuersPerWindow",
  "maxTelemetryProposalGroupsPerWindow",
]);
const BAND_THRESHOLD_KEYS: ReadonlySet<string> = new Set<
  keyof StorageBandThresholds
>([
  "elevatedEnter",
  "elevatedExit",
  "constrainedEnter",
  "constrainedExit",
  "criticalEnter",
  "criticalExit",
]);

/** Operator-supplied resource limits cannot be read; the host refuses to run on defaults the operator did not choose. */
export class ResourceLimitsConfigError extends Error {
  constructor(detail: string) {
    super(`Invalid BEDSTONE_RESOURCE_LIMITS: ${detail}`);
    this.name = "ResourceLimitsConfigError";
  }
}

function assertPlainObject(value: unknown, label: string): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new ResourceLimitsConfigError(`${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

function assertValidLimits(value: unknown): BedstoneResourceLimits {
  const limits = assertPlainObject(value, "value");
  for (const [key, entry] of Object.entries(limits)) {
    if (entry === undefined) continue;
    if (key === "bandThresholds") {
      for (const [band, threshold] of Object.entries(
        assertPlainObject(entry, "bandThresholds"),
      )) {
        if (!BAND_THRESHOLD_KEYS.has(band)) {
          throw new ResourceLimitsConfigError(`unknown key "bandThresholds.${band}"`);
        }
        if (
          threshold !== undefined &&
          (typeof threshold !== "number" || !(threshold > 0 && threshold <= 1))
        ) {
          throw new ResourceLimitsConfigError(
            `"bandThresholds.${band}" must be a ratio above 0 and at most 1`,
          );
        }
      }
      continue;
    }
    if (!NUMERIC_LIMIT_KEYS.has(key)) {
      throw new ResourceLimitsConfigError(`unknown key "${key}"`);
    }
    if (typeof entry !== "number" || !Number.isFinite(entry) || entry < 0) {
      throw new ResourceLimitsConfigError(`"${key}" must be a non-negative number`);
    }
  }
  return limits as BedstoneResourceLimits;
}

/**
 * Reads limits from a JSON string or an object. JSON is operator configuration, so anything malformed, misspelled, or
 * mistyped throws `ResourceLimitsConfigError` instead of silently falling back to the 8 GB defaults.
 */
export function parseResourceLimitsInput(
  raw?: BedstoneResourceLimits | string | null,
): BedstoneResourceLimits | null {
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") return raw;
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new ResourceLimitsConfigError("value is not valid JSON");
  }
  return assertValidLimits(parsed);
}

export function resolveResourceLimits(
  override?: BedstoneResourceLimits | string | null,
  envDefault?: BedstoneResourceLimits | string | null,
): ResolvedBedstoneResourceLimits {
  const base = parseResourceLimitsInput(envDefault);
  if (base !== null) assertValidLimits(base);
  const top = parseResourceLimitsInput(override);
  const merged: BedstoneResourceLimits = {
    ...(base ?? {}),
    ...(top ?? {}),
    ...(base?.bandThresholds || top?.bandThresholds
      ? {
          bandThresholds: {
            ...(base?.bandThresholds ?? {}),
            ...(top?.bandThresholds ?? {}),
          },
        }
      : {}),
  };

  const operatingStorageBudgetBytes = posInt(
    merged.operatingStorageBudgetBytes,
    DEFAULT_OPERATING_STORAGE_BUDGET_BYTES,
    4_096,
  );

  // Auto-scale recoveryReserveBytes cleanly when operatingStorageBudgetBytes is tightened in tests/Free tier
  const autoReserve = Math.min(
    DEFAULT_RECOVERY_RESERVE_BYTES,
    Math.floor(operatingStorageBudgetBytes * 0.05),
  );
  const rawReserve =
    merged.recoveryReserveBytes !== undefined
      ? nonNegInt(merged.recoveryReserveBytes, autoReserve)
      : autoReserve;
  const recoveryReserveBytes = Math.min(
    rawReserve,
    Math.max(0, Math.floor(operatingStorageBudgetBytes * 0.5)),
  );

  const bt = merged.bandThresholds;
  const elevatedEnter = ratio(bt?.elevatedEnter, DEFAULT_ELEVATED_ENTER_RATIO);
  const elevatedExit = Math.min(
    ratio(bt?.elevatedExit, DEFAULT_ELEVATED_EXIT_RATIO),
    elevatedEnter,
  );
  const constrainedEnter = Math.max(
    ratio(bt?.constrainedEnter, DEFAULT_CONSTRAINED_ENTER_RATIO),
    elevatedEnter,
  );
  const constrainedExit = Math.min(
    ratio(bt?.constrainedExit, DEFAULT_CONSTRAINED_EXIT_RATIO),
    constrainedEnter,
  );
  const criticalEnter = Math.max(
    ratio(bt?.criticalEnter, DEFAULT_CRITICAL_ENTER_RATIO),
    constrainedEnter,
  );
  const criticalExit = Math.min(
    ratio(bt?.criticalExit, DEFAULT_CRITICAL_EXIT_RATIO),
    criticalEnter,
  );

  const maxSqliteRowBytes = Math.min(
    posInt(merged.maxSqliteRowBytes, DEFAULT_MAX_SQLITE_ROW_BYTES, 1_024),
    CF_DO_SQLITE_MAX_ROW_BYTES,
  );

  return {
    maxJsonRequestBytes: posInt(
      merged.maxJsonRequestBytes,
      DEFAULT_MAX_JSON_REQUEST_BYTES_INTERNAL,
      1_024,
    ),
    maxBlobRequestBytes: posInt(
      merged.maxBlobRequestBytes,
      DEFAULT_MAX_BLOB_REQUEST_BYTES_INTERNAL,
      1_024,
    ),
    maxBlobMapEntries: posInt(
      merged.maxBlobMapEntries,
      DEFAULT_MAX_BLOB_MAP_ENTRIES_INTERNAL,
      1,
    ),
    inlineBlobMaxBytes: clampedInt(
      merged.inlineBlobMaxBytes,
      DEFAULT_INLINE_BLOB_MAX_BYTES,
      MIN_INLINE_BLOB_MAX_BYTES,
      MAX_INLINE_BLOB_MAX_BYTES,
    ),
    maxSqliteRowBytes,
    maxManifestBytes: Math.min(
      posInt(merged.maxManifestBytes, DEFAULT_MAX_MANIFEST_BYTES, 1_024),
      maxSqliteRowBytes,
    ),
    maxTreeFiles: posInt(merged.maxTreeFiles, DEFAULT_MAX_TREE_FILES, 1),
    maxPathMetadataBytes: posInt(
      merged.maxPathMetadataBytes,
      DEFAULT_MAX_PATH_METADATA_BYTES,
      256,
    ),
    maxConcurrentOperations: posInt(
      merged.maxConcurrentOperations,
      DEFAULT_MAX_CONCURRENT_OPERATIONS,
      1,
    ),
    maxInFlightBytes: posInt(
      merged.maxInFlightBytes,
      DEFAULT_MAX_IN_FLIGHT_BYTES,
      4_096,
    ),
    bodyIdleTimeoutMs: posInt(
      merged.bodyIdleTimeoutMs,
      DEFAULT_BODY_IDLE_TIMEOUT_MS,
    ),
    bodyReadTimeoutMs: posInt(
      merged.bodyReadTimeoutMs,
      DEFAULT_BODY_READ_TIMEOUT_MS,
    ),
    rateWindowMs: posInt(merged.rateWindowMs, DEFAULT_RATE_WINDOW_MS, 100),
    repoMaxRequestsPerWindow: posInt(
      merged.repoMaxRequestsPerWindow,
      DEFAULT_REPO_MAX_REQUESTS_PER_WINDOW,
      1,
    ),
    repoMaxWritesPerWindow: posInt(
      merged.repoMaxWritesPerWindow,
      DEFAULT_REPO_MAX_WRITES_PER_WINDOW,
      1,
    ),
    repoMaxIngressBytesPerWindow: posInt(
      merged.repoMaxIngressBytesPerWindow,
      DEFAULT_REPO_MAX_INGRESS_BYTES_PER_WINDOW,
      1_024,
    ),
    signerMaxWritesPerWindow: posInt(
      merged.signerMaxWritesPerWindow,
      DEFAULT_SIGNER_MAX_WRITES_PER_WINDOW,
      1,
    ),
    issuerMaxWritesPerWindow: posInt(
      merged.issuerMaxWritesPerWindow,
      DEFAULT_ISSUER_MAX_WRITES_PER_WINDOW,
      1,
    ),
    maxOpenStagesPerRepo: nonNegInt(
      merged.maxOpenStagesPerRepo,
      DEFAULT_MAX_OPEN_STAGES_PER_REPO,
    ),
    maxOpenStagesPerSigner: nonNegInt(
      merged.maxOpenStagesPerSigner,
      DEFAULT_MAX_OPEN_STAGES_PER_SIGNER,
    ),
    maxOpenStagesPerIssuer: nonNegInt(
      merged.maxOpenStagesPerIssuer,
      DEFAULT_MAX_OPEN_STAGES_PER_ISSUER,
    ),
    maxR2UploadBytesPerWindow: nonNegInt(
      merged.maxR2UploadBytesPerWindow,
      DEFAULT_MAX_R2_UPLOAD_BYTES_PER_WINDOW,
    ),
    maxR2OrphanBytes: nonNegInt(
      merged.maxR2OrphanBytes,
      DEFAULT_MAX_R2_ORPHAN_BYTES,
    ),
    maxInlineOrphanBytes: nonNegInt(
      merged.maxInlineOrphanBytes,
      Math.min(
        DEFAULT_MAX_INLINE_ORPHAN_BYTES,
        Math.floor(operatingStorageBudgetBytes * 0.1),
      ),
    ),
    operatingStorageBudgetBytes,
    recoveryReserveBytes,
    bandThresholds: {
      elevatedEnter,
      elevatedExit,
      constrainedEnter,
      constrainedExit,
      criticalEnter,
      criticalExit,
    },
    deliveredOutboxRetentionMs: nonNegInt(
      merged.deliveredOutboxRetentionMs,
      DEFAULT_DELIVERED_OUTBOX_RETENTION_MS,
    ),
    maxPendingOutboxEvents: nonNegInt(
      merged.maxPendingOutboxEvents,
      DEFAULT_MAX_PENDING_OUTBOX_EVENTS,
    ),
    backgroundCleanupBatchSize: posInt(
      merged.backgroundCleanupBatchSize,
      DEFAULT_BACKGROUND_CLEANUP_BATCH_SIZE,
      1,
    ),
    backgroundCleanupOutboxBatchSize: posInt(
      merged.backgroundCleanupOutboxBatchSize,
      DEFAULT_BACKGROUND_CLEANUP_OUTBOX_BATCH_SIZE,
      1,
    ),
    telemetryWindowSeconds: posInt(
      merged.telemetryWindowSeconds,
      DEFAULT_TELEMETRY_WINDOW_SECONDS,
      1,
    ),
    maxTelemetryWindows: posInt(
      merged.maxTelemetryWindows,
      DEFAULT_MAX_TELEMETRY_WINDOWS,
      1,
    ),
    maxTelemetrySignersPerWindow: posInt(
      merged.maxTelemetrySignersPerWindow,
      DEFAULT_MAX_TELEMETRY_SIGNERS_PER_WINDOW,
      1,
    ),
    maxTelemetryIssuersPerWindow: posInt(
      merged.maxTelemetryIssuersPerWindow,
      DEFAULT_MAX_TELEMETRY_ISSUERS_PER_WINDOW,
      1,
    ),
    maxTelemetryProposalGroupsPerWindow: posInt(
      merged.maxTelemetryProposalGroupsPerWindow,
      DEFAULT_MAX_TELEMETRY_PROPOSAL_GROUPS_PER_WINDOW,
      1,
    ),
  };
}

export function isValidCapacityBand(value: unknown): value is CapacityBand {
  return (
    value === "normal" ||
    value === "elevated" ||
    value === "constrained" ||
    value === "critical"
  );
}

/**
 * Computes the 4-band storage utilization state with hysteresis.
 * Transitions upward immediately on enter thresholds; steps downward only below lower resume thresholds.
 */
export function computeCapacityBand(
  prevBand: CapacityBand,
  databaseSizeBytes: number,
  limits: ResolvedBedstoneResourceLimits,
): { readonly band: CapacityBand; readonly utilizationRatio: number } {
  const budget = Math.max(1, limits.operatingStorageBudgetBytes);
  const safeDbSize = Math.max(0, databaseSizeBytes);
  const utilizationRatio = safeDbSize / budget;
  const t = limits.bandThresholds;

  const reserveRatio = limits.recoveryReserveBytes / budget;
  const effectiveCriticalEnter = Math.max(
    0,
    Math.min(t.criticalEnter, 1 - reserveRatio),
  );
  const effectiveCriticalExit = Math.min(
    t.criticalExit,
    Math.max(0, effectiveCriticalEnter - 0.05),
  );

  // Upward transitions happen immediately to protect storage.
  if (
    utilizationRatio >= effectiveCriticalEnter ||
    safeDbSize >= budget - limits.recoveryReserveBytes
  ) {
    return { band: "critical", utilizationRatio };
  }
  if (prevBand === "critical" && utilizationRatio >= effectiveCriticalExit) {
    return { band: "critical", utilizationRatio };
  }

  if (utilizationRatio >= t.constrainedEnter) {
    return { band: "constrained", utilizationRatio };
  }
  if (
    (prevBand === "constrained" || prevBand === "critical") &&
    utilizationRatio >= t.constrainedExit
  ) {
    return { band: "constrained", utilizationRatio };
  }

  if (utilizationRatio >= t.elevatedEnter) {
    return { band: "elevated", utilizationRatio };
  }
  if (
    (prevBand === "elevated" ||
      prevBand === "constrained" ||
      prevBand === "critical") &&
    utilizationRatio >= t.elevatedExit
  ) {
    return { band: "elevated", utilizationRatio };
  }

  return { band: "normal", utilizationRatio };
}

export function buildCapacityWarning(
  band: CapacityBand,
  utilizationRatio: number,
  databaseSizeBytes: number,
  operatingStorageBudgetBytes: number,
): CapacityWarning | undefined {
  if (band === "normal") return undefined;
  const pct = (utilizationRatio * 100).toFixed(1);
  const message =
    band === "elevated"
      ? `Storage utilization is elevated (${pct}% of operating budget); bounded cleanup scheduled`
      : band === "constrained"
        ? `Storage utilization is constrained (${pct}% of operating budget); speculative stages and standalone blob uploads paused`
        : `Storage utilization is critical (${pct}% of operating budget); only recovery and critical completion writes admitted`;
  return {
    band,
    utilizationRatio,
    databaseSizeBytes,
    operatingStorageBudgetBytes,
    message,
  };
}

interface WindowSample {
  at: number;
  amount: number;
}

const EXACT_SAMPLE_CAP = 512;
const SUB_BUCKETS = 64;

/**
 * Exact-when-small, strictly bounded O(64)-memory sliding-window counter.
 * Supports millisecond-accurate sliding windows for normal volumes and
 * automatically coalesces into 64 sub-buckets under high burst volume.
 */
export class SlidingWindowCounter {
  private samples: WindowSample[] = [];
  private total = 0;

  private prune(nowMs: number, windowMs: number): void {
    const cutoff = nowMs - windowMs;
    if (this.samples.length === 0) return;
    let removeCount = 0;
    let removedTotal = 0;
    while (
      removeCount < this.samples.length &&
      this.samples[removeCount]!.at <= cutoff
    ) {
      removedTotal += this.samples[removeCount]!.amount;
      removeCount++;
    }
    if (removeCount > 0) {
      this.samples.splice(0, removeCount);
      this.total = Math.max(0, this.total - removedTotal);
    }
  }

  private coalesce(windowMs: number): void {
    if (this.samples.length <= EXACT_SAMPLE_CAP) return;
    const bucketWidth = Math.max(1, Math.ceil(windowMs / SUB_BUCKETS));
    const coalesced: WindowSample[] = [];
    for (const s of this.samples) {
      const bucketAt = Math.floor(s.at / bucketWidth) * bucketWidth;
      const last = coalesced[coalesced.length - 1];
      if (last && last.at === bucketAt) {
        last.amount += s.amount;
      } else {
        coalesced.push({ at: bucketAt, amount: s.amount });
      }
    }
    this.samples = coalesced;
  }

  current(nowMs: number, windowMs: number): number {
    this.prune(nowMs, windowMs);
    return this.total;
  }

  check(
    nowMs: number,
    windowMs: number,
    amount: number,
    limit: number,
  ): { readonly allowed: boolean; readonly current: number; readonly retryAfterMs: number } {
    this.prune(nowMs, windowMs);
    if (this.total + amount <= limit) {
      return { allowed: true, current: this.total, retryAfterMs: 0 };
    }
    const excess = this.total + amount - limit;
    let freed = 0;
    let releaseAt = nowMs + windowMs;
    for (const s of this.samples) {
      freed += s.amount;
      if (freed >= excess) {
        releaseAt = s.at + windowMs;
        break;
      }
    }
    const retryAfterMs = Math.max(1, Math.min(windowMs, Math.ceil(releaseAt - nowMs)));
    return { allowed: false, current: this.total, retryAfterMs };
  }

  record(nowMs: number, windowMs: number, amount: number): void {
    if (amount <= 0) return;
    this.prune(nowMs, windowMs);
    const last = this.samples[this.samples.length - 1];
    if (last && last.at === nowMs) {
      last.amount += amount;
    } else if (last && nowMs < last.at) {
      // Handle non-monotonic explicit test timestamps cleanly without corrupting order
      last.amount += amount;
    } else {
      this.samples.push({ at: nowMs, amount });
    }
    this.total += amount;
    if (this.samples.length > EXACT_SAMPLE_CAP) {
      this.coalesce(windowMs);
    }
  }

  /** Takes back an amount recorded earlier, newest samples first. */
  refund(amount: number): void {
    let left = amount;
    while (left > 0) {
      const last = this.samples[this.samples.length - 1];
      if (last === undefined) return;
      const taken = Math.min(last.amount, left);
      last.amount -= taken;
      left -= taken;
      this.total -= taken;
      if (last.amount === 0) this.samples.pop();
    }
  }

  isEmpty(nowMs: number, windowMs: number): boolean {
    this.prune(nowMs, windowMs);
    return this.samples.length === 0;
  }
}

/**
 * Bounded per-key (signer / issuer) sliding window map.
 * Strictly caps tracked keys to prevent high-cardinality memory exhaustion.
 */
export class BoundedKeyedSlidingWindow {
  private readonly map = new Map<string, SlidingWindowCounter>();
  private readonly maxKeys: number;

  constructor(maxKeys = 4_096) {
    this.maxKeys = maxKeys;
  }

  check(
    key: string,
    nowMs: number,
    windowMs: number,
    amount: number,
    limit: number,
  ): { readonly allowed: boolean; readonly current: number; readonly retryAfterMs: number } {
    const counter = this.map.get(key);
    if (!counter) {
      return amount <= limit
        ? { allowed: true, current: 0, retryAfterMs: 0 }
        : { allowed: false, current: 0, retryAfterMs: windowMs };
    }
    const res = counter.check(nowMs, windowMs, amount, limit);
    if (counter.isEmpty(nowMs, windowMs)) {
      this.map.delete(key);
    }
    return res;
  }

  record(key: string, nowMs: number, windowMs: number, amount: number): void {
    let counter = this.map.get(key);
    if (!counter) {
      if (this.map.size >= this.maxKeys) {
        this.evict(nowMs, windowMs);
      }
      counter = new SlidingWindowCounter();
      this.map.set(key, counter);
    } else {
      // Refresh LRU position
      this.map.delete(key);
      this.map.set(key, counter);
    }
    counter.record(nowMs, windowMs, amount);
  }

  /** Checks and records in one step, so concurrent callers cannot all pass the same check. */
  reserve(
    key: string,
    nowMs: number,
    windowMs: number,
    amount: number,
    limit: number,
  ): { readonly allowed: boolean; readonly current: number; readonly retryAfterMs: number } {
    const res = this.check(key, nowMs, windowMs, amount, limit);
    if (res.allowed) this.record(key, nowMs, windowMs, amount);
    return res;
  }

  refund(key: string, amount: number): void {
    this.map.get(key)?.refund(amount);
  }

  private evict(nowMs: number, windowMs: number): void {
    for (const [k, c] of this.map.entries()) {
      if (c.isEmpty(nowMs, windowMs)) {
        this.map.delete(k);
      }
    }
    if (this.map.size >= this.maxKeys) {
      const oldest = this.map.keys().next().value;
      if (oldest !== undefined) {
        this.map.delete(oldest);
      }
    }
  }
}

export interface InFlightReservation {
  readonly reservedBytes: number;
  addBytes(
    deltaBytes: number,
    maxInFlightBytes: number,
    band: CapacityBand,
  ): Result<void, CapacityExceededError>;
  /** Takes an operation slot; `priority` may also use the slots held back for policy submissions. */
  beginOperation(
    limits: ResolvedBedstoneResourceLimits,
    band: CapacityBand,
    priority: boolean,
  ): Result<void, RateLimitedError>;
  release(): void;
}

/**
 * In-memory per-DO concurrency & byte reservation tracker.
 * Strictly non-persistent so abandoned reservations never survive DO restarts,
 * and every handle releases idempotently in `finally`.
 */
export class InFlightReservationManager {
  private operations = 0;
  private bytes = 0;

  get inFlightOperations(): number {
    return this.operations;
  }

  get inFlightBytes(): number {
    return this.bytes;
  }

  /** Opens a byte-only reservation for a request body that is still arriving; it holds no operation slot. */
  open(): InFlightReservation {
    let heldBytes = 0;
    let holdsOperation = false;
    let released = false;
    const manager = this;
    return {
      get reservedBytes(): number {
        return heldBytes;
      },
      addBytes(deltaBytes, maxInFlightBytes, band) {
        if (released || deltaBytes <= 0) return ok(undefined);
        const delta = Math.trunc(deltaBytes);
        if (manager.bytes + delta > maxInFlightBytes) {
          return err(
            capacityExceededError({
              resource: "in_flight_bytes",
              capacityBand: band,
              retryable: true,
              retryAfterMs: 500,
              limitBytes: maxInFlightBytes,
              message: `Repository exceeded maximum concurrent in-flight byte budget (${maxInFlightBytes} bytes)`,
              nextAction: "Wait for concurrent uploads to finish, reduce request size or concurrency, and retry",
            }),
          );
        }
        manager.bytes += delta;
        heldBytes += delta;
        return ok(undefined);
      },
      beginOperation(limits, band, priority) {
        if (released || holdsOperation) return ok(undefined);
        const ceiling =
          limits.maxConcurrentOperations +
          (priority ? PRIORITY_OPERATION_SLOTS : 0);
        if (manager.operations + 1 > ceiling) {
          return err(
            rateLimitedError({
              scope: "concurrency",
              retryAfterMs: 250,
              capacityBand: band,
              limitCount: limits.maxConcurrentOperations,
              message: `Repository exceeded maximum concurrent in-flight operations (${limits.maxConcurrentOperations})`,
              nextAction: "Wait briefly and retry with backoff",
            }),
          );
        }
        manager.operations += 1;
        holdsOperation = true;
        return ok(undefined);
      },
      release() {
        if (released) return;
        released = true;
        if (holdsOperation) manager.operations -= 1;
        manager.bytes -= heldBytes;
        heldBytes = 0;
      },
    };
  }

  /** Takes an operation slot and its bytes together, for payloads that are already in memory. */
  acquire(
    initialBytes: number,
    limits: ResolvedBedstoneResourceLimits,
    band: CapacityBand,
    priority = false,
  ): Result<InFlightReservation, RateLimitedError | CapacityExceededError> {
    const reservation = this.open();
    const operation = reservation.beginOperation(limits, band, priority);
    if (!operation.ok) return operation;
    const bytes = reservation.addBytes(
      initialBytes,
      limits.maxInFlightBytes + (priority ? PRIORITY_IN_FLIGHT_BYTES : 0),
      band,
    );
    if (!bytes.ok) {
      reservation.release();
      return bytes;
    }
    return ok(reservation);
  }
}

const UTF8_ENCODER = new TextEncoder();

export function utf8ByteLength(text: string): number {
  return UTF8_ENCODER.encode(text).byteLength;
}

export function extractArtifactTree(artifact: SignedArtifact): FileTree | undefined {
  if (artifact.kind === "inception") return artifact.initial_tree;
  if (artifact.kind === "commit" || artifact.kind === "stage") return artifact.tree;
  if (artifact.kind === "promote") return artifact.tree;
  return undefined;
}

/**
 * Checks canonical manifest bytes, projected SQLite row sizes, file count, and path metadata bytes
 * against configured host limits safely below SQLite's 8 MB (decimal) row ceiling.
 */
export function checkArtifactPayloadBounds(
  artifact: SignedArtifact,
  canonicalJson: string,
  limits: ResolvedBedstoneResourceLimits,
  band?: CapacityBand,
): Result<
  { readonly manifestBytes: number; readonly projectedSqliteRowBytes: number },
  PayloadTooLargeError
> {
  const manifestBytes = utf8ByteLength(canonicalJson);
  if (manifestBytes > limits.maxManifestBytes) {
    return err(
      payloadTooLargeError({
        resource: "manifest_bytes",
        limitBytes: limits.maxManifestBytes,
        actualBytes: manifestBytes,
        capacityBand: band,
        message: `Canonical manifest size (${manifestBytes} bytes) exceeds host limit of ${limits.maxManifestBytes} bytes`,
        nextAction: "Split large changes into smaller commits/stages or reduce metadata size",
      }),
    );
  }

  const parentsBytes =
    artifact.kind === "inception"
      ? 2
      : utf8ByteLength(JSON.stringify(artifact.parents));
  const projectedArtifactRowBytes = manifestBytes + parentsBytes + 512;
  if (projectedArtifactRowBytes > limits.maxSqliteRowBytes) {
    return err(
      payloadTooLargeError({
        resource: "sqlite_row",
        limitBytes: limits.maxSqliteRowBytes,
        actualBytes: projectedArtifactRowBytes,
        capacityBand: band,
        message: `Projected SQLite artifacts row (${projectedArtifactRowBytes} bytes) exceeds safe host limit of ${limits.maxSqliteRowBytes} bytes`,
        nextAction: "Reduce manifest size or split files across smaller artifacts",
      }),
    );
  }

  const tree = extractArtifactTree(artifact);
  if (tree !== undefined) {
    const entries = Object.entries(tree);
    if (entries.length > limits.maxTreeFiles) {
      return err(
        payloadTooLargeError({
          resource: "tree_files",
          limitBytes: limits.maxSqliteRowBytes,
          limitCount: limits.maxTreeFiles,
          actualBytes: manifestBytes,
          capacityBand: band,
          message: `Artifact tree contains ${entries.length} files, exceeding host limit of ${limits.maxTreeFiles} files`,
          nextAction: "Reduce tree file count or partition files across repositories",
        }),
      );
    }

    let pathMetaBytes = 0;
    for (const [path, entry] of entries) {
      pathMetaBytes += utf8ByteLength(path) + entry.sha256.length + entry.mode.length + 32;
      if (pathMetaBytes > limits.maxPathMetadataBytes) {
        return err(
          payloadTooLargeError({
            resource: "path_metadata_bytes",
            limitBytes: limits.maxPathMetadataBytes,
            actualBytes: pathMetaBytes,
            capacityBand: band,
            message: `Artifact tree path metadata (${pathMetaBytes} bytes) exceeds host limit of ${limits.maxPathMetadataBytes} bytes`,
            nextAction: "Shorten file paths or reduce file count in this tree",
          }),
        );
      }
    }

    if (artifact.kind === "stage") {
      const stageTreeBytes = utf8ByteLength(JSON.stringify(artifact.tree));
      const stageRowBytes =
        stageTreeBytes + utf8ByteLength(artifact.summary) + 512;
      if (stageRowBytes > limits.maxSqliteRowBytes) {
        return err(
          payloadTooLargeError({
            resource: "sqlite_row",
            limitBytes: limits.maxSqliteRowBytes,
            actualBytes: stageRowBytes,
            capacityBand: band,
            message: `Projected SQLite stages row (${stageRowBytes} bytes) exceeds safe host limit of ${limits.maxSqliteRowBytes} bytes`,
            nextAction: "Reduce staged tree metadata size or split into smaller stages",
          }),
        );
      }
    }
  }

  return ok({
    manifestBytes,
    projectedSqliteRowBytes: projectedArtifactRowBytes,
  });
}

/**
 * Checks whether a policy artifact appears to revoke one or more currently-active signers
 * without adding new signers. It says nothing about the rest of the policy, so capacity decisions use
 * `isContainmentPolicyChange` instead.
 * Full cryptographic emergency revocation verification still runs inside @bedstone/core.
 */
export function isEmergencyRevocationCandidate(
  artifact: SignedArtifact,
  activePolicy: Policy | undefined,
): boolean {
  if (artifact.kind !== "policy" || activePolicy === undefined) return false;
  const prevSigners = activePolicy.signers;
  const nextSigners = artifact.policy.signers;
  const prevKeys = Object.keys(prevSigners);
  const nextKeys = Object.keys(nextSigners);
  if (prevKeys.length !== nextKeys.length) return false;
  let revokedAtLeastOne = false;
  for (const id of nextKeys) {
    if (!Object.hasOwn(prevSigners, id)) return false;
    const prev = prevSigners[id]!;
    const next = nextSigners[id]!;
    if (prev.revoked === true && next.revoked !== true) return false;
    if (prev.revoked !== true && next.revoked === true) {
      revokedAtLeastOne = true;
    }
  }
  return revokedAtLeastOne;
}

/**
 * Highest database size this write may grow to. Containment may use the whole operating budget, promotions may use
 * three quarters of the recovery reserve, and every other write (approvals included) stops where the reserve begins.
 */
export function storageCeilingBytes(
  artifact: SignedArtifact,
  activePolicy: Policy | undefined,
  limits: ResolvedBedstoneResourceLimits,
): number {
  const { operatingStorageBudgetBytes: budget, recoveryReserveBytes: reserve } = limits;
  if (isContainmentPolicyChange(artifact, activePolicy)) return budget;
  const held = artifact.kind === "promote" ? Math.ceil(reserve / 4) : reserve;
  return Math.max(0, budget - held);
}

/** Manifest text is stored again in projection tables and FTS5; measured growth is about 2.2x plus page rounding. */
const MANIFEST_GROWTH_FACTOR = 2.5;
const FTS_GROWTH_FACTOR = 1.5;
const SQLITE_WRITE_OVERHEAD_BYTES = 2_048;

/** Projects how much a committed artifact grows the database, including projection and full-text copies. */
export function projectArtifactGrowthBytes(
  manifestBytes: number,
  newInlineBlobBytes: readonly number[],
  maxIndexedCharsPerBlob: number,
): number {
  let bytes =
    Math.ceil(manifestBytes * MANIFEST_GROWTH_FACTOR) +
    SQLITE_WRITE_OVERHEAD_BYTES;
  for (const size of newInlineBlobBytes) {
    bytes +=
      size +
      128 +
      Math.ceil(Math.min(size, maxIndexedCharsPerBlob) * FTS_GROWTH_FACTOR);
  }
  return bytes;
}

/**
 * Operations admitted inside the critical storage band, each up to its own `storageCeilingBytes`:
 * approvals, promotions, and key containment policies.
 */
export function isCriticalWrite(
  artifact: SignedArtifact,
  activePolicy: Policy | undefined,
): boolean {
  if (artifact.kind === "approval" || artifact.kind === "promote") {
    return true;
  }
  if (artifact.kind === "policy") {
    return isContainmentPolicyChange(artifact, activePolicy);
  }
  return false;
}

export function isSqliteFullError(error: unknown): boolean {
  if (error === null || error === undefined) return false;
  if (typeof error === "object") {
    const code = (error as { code?: unknown }).code;
    if (code === "SQLITE_FULL") return true;
  }
  const msg = error instanceof Error ? error.message : String(error);
  const lower = msg.toLowerCase();
  return (
    msg.includes("SQLITE_FULL") ||
    lower.includes("database or disk is full") ||
    lower.includes("sqlite_full")
  );
}

export function rateLimitedError(params: {
  readonly scope: RateLimitedError["scope"];
  readonly retryAfterMs: number;
  readonly message: string;
  readonly nextAction: string;
  readonly capacityBand?: CapacityBand;
  readonly limitCount?: number;
  readonly limitBytes?: number;
}): RateLimitedError {
  return {
    code: "RateLimited",
    message: params.message,
    retryable: true,
    retryAfterMs: Math.max(1, Math.trunc(params.retryAfterMs)),
    scope: params.scope,
    ...(params.capacityBand !== undefined
      ? { capacityBand: params.capacityBand }
      : {}),
    ...(params.limitCount !== undefined ? { limitCount: params.limitCount } : {}),
    ...(params.limitBytes !== undefined ? { limitBytes: params.limitBytes } : {}),
    nextAction: params.nextAction,
  };
}

export function capacityExceededError(params: {
  readonly resource: CapacityExceededError["resource"];
  readonly capacityBand: CapacityBand;
  readonly retryable: boolean;
  readonly message: string;
  readonly nextAction: string;
  readonly retryAfterMs?: number;
  readonly limitBytes?: number;
  readonly limitCount?: number;
  readonly currentCount?: number;
  readonly httpStatus?: 408 | 429 | 503 | 507;
}): CapacityExceededError {
  return {
    code: "CapacityExceeded",
    message: params.message,
    retryable: params.retryable,
    ...(params.retryAfterMs !== undefined
      ? { retryAfterMs: Math.max(1, Math.trunc(params.retryAfterMs)) }
      : {}),
    ...(params.limitBytes !== undefined ? { limitBytes: params.limitBytes } : {}),
    ...(params.limitCount !== undefined ? { limitCount: params.limitCount } : {}),
    ...(params.currentCount !== undefined
      ? { currentCount: params.currentCount }
      : {}),
    capacityBand: params.capacityBand,
    resource: params.resource,
    nextAction: params.nextAction,
    ...(params.httpStatus !== undefined ? { httpStatus: params.httpStatus } : {}),
  };
}

export function payloadTooLargeError(params: {
  readonly resource: PayloadTooLargeError["resource"];
  readonly limitBytes: number;
  readonly message: string;
  readonly nextAction: string;
  readonly actualBytes?: number;
  readonly limitCount?: number;
  readonly capacityBand?: CapacityBand;
}): PayloadTooLargeError {
  return {
    code: "PayloadTooLarge",
    message: params.message,
    retryable: false,
    limitBytes: params.limitBytes,
    ...(params.actualBytes !== undefined
      ? { actualBytes: params.actualBytes }
      : {}),
    ...(params.limitCount !== undefined ? { limitCount: params.limitCount } : {}),
    resource: params.resource,
    ...(params.capacityBand !== undefined
      ? { capacityBand: params.capacityBand }
      : {}),
    nextAction: params.nextAction,
  };
}
