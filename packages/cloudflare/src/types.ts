import type {
  AlertProjection,
  ApprovalProjection,
  ArtifactKind,
  BedstoneError,
  FileEntry,
  FileTree,
  NoteProjection,
  Policy,
  SignedArtifact,
  SignedCheckpoint,
  StageProjection,
  TicketProjection,
  TreeDiff,
  VerifiedDelegationAttribution,
  VerifiedRepoState,
} from "@bedstone/core";
import {
  DEFAULT_INLINE_BLOB_MAX_BYTES,
  type BedstoneHostError,
  type BedstoneRateLimitBinding,
  type BedstoneResourceLimits,
  type CapacityWarning,
} from "./resources.js";

export {
  CAPACITY_BANDS,
  CF_DO_DEFAULT_CPU_MS,
  CF_DO_SQLITE_FREE_MAX_BYTES,
  CF_DO_SQLITE_MAX_ROW_BYTES,
  CF_DO_SQLITE_PAID_MAX_BYTES,
  CF_ISOLATE_MEMORY_BYTES,
  CF_MAX_OUTGOING_CONNECTIONS,
  DEFAULT_BACKGROUND_CLEANUP_BATCH_SIZE,
  DEFAULT_BACKGROUND_CLEANUP_OUTBOX_BATCH_SIZE,
  DEFAULT_MAX_TELEMETRY_ISSUERS_PER_WINDOW,
  DEFAULT_MAX_TELEMETRY_PROPOSAL_GROUPS_PER_WINDOW,
  DEFAULT_MAX_TELEMETRY_SIGNERS_PER_WINDOW,
  DEFAULT_MAX_TELEMETRY_WINDOWS,
  DEFAULT_TELEMETRY_WINDOW_SECONDS,
  DEFAULT_CONSTRAINED_ENTER_RATIO,
  DEFAULT_CONSTRAINED_EXIT_RATIO,
  DEFAULT_CRITICAL_ENTER_RATIO,
  DEFAULT_CRITICAL_EXIT_RATIO,
  DEFAULT_DELIVERED_OUTBOX_RETENTION_MS,
  DEFAULT_ELEVATED_ENTER_RATIO,
  DEFAULT_ELEVATED_EXIT_RATIO,
  DEFAULT_INLINE_BLOB_MAX_BYTES,
  DEFAULT_ISSUER_MAX_WRITES_PER_WINDOW,
  DEFAULT_MAX_CONCURRENT_OPERATIONS,
  DEFAULT_MAX_IN_FLIGHT_BYTES,
  DEFAULT_MAX_MANIFEST_BYTES,
  DEFAULT_MAX_OPEN_STAGES_PER_ISSUER,
  DEFAULT_MAX_OPEN_STAGES_PER_REPO,
  DEFAULT_MAX_OPEN_STAGES_PER_SIGNER,
  DEFAULT_MAX_PATH_METADATA_BYTES,
  DEFAULT_MAX_PENDING_OUTBOX_EVENTS,
  DEFAULT_MAX_R2_ORPHAN_BYTES,
  DEFAULT_MAX_R2_UPLOAD_BYTES_PER_WINDOW,
  DEFAULT_MAX_SQLITE_ROW_BYTES,
  DEFAULT_MAX_TREE_FILES,
  DEFAULT_OPERATING_STORAGE_BUDGET_BYTES,
  DEFAULT_RATE_WINDOW_MS,
  DEFAULT_RECOVERY_RESERVE_BYTES,
  DEFAULT_REPO_MAX_INGRESS_BYTES_PER_WINDOW,
  DEFAULT_REPO_MAX_REQUESTS_PER_WINDOW,
  DEFAULT_REPO_MAX_WRITES_PER_WINDOW,
  DEFAULT_SIGNER_MAX_WRITES_PER_WINDOW,
  FREE_TIER_OPERATING_STORAGE_BUDGET_BYTES,
  HOST_CAPACITY_ERROR_CODES,
  MAX_INLINE_BLOB_MAX_BYTES,
  MIN_INLINE_BLOB_MAX_BYTES,
  isHostCapacityError,
  resolveResourceLimits,
  type BedstoneHostError,
  type BedstoneRateLimitBinding,
  type BedstoneRateLimitOutcome,
  type BedstoneResourceLimits,
  type CapacityBand,
  type CapacityExceededError,
  type CapacityWarning,
  type HostCapacityError,
  type HostCapacityErrorCode,
  type PayloadTooLargeError,
  type RateLimitedError,
  type ResolvedBedstoneResourceLimits,
  type ResolvedStorageBandThresholds,
  type ResourceStatusResponse,
  type StorageBandThresholds,
} from "./resources.js";

/** Default threshold for blobs stored inline in DO SQLite (256 KiB); blobs > inlineBlobMaxBytes spill to R2. */
export const INLINE_BLOB_MAX_BYTES = DEFAULT_INLINE_BLOB_MAX_BYTES;

/** Default page size for GET /files prefix listing. */
export const LIST_FILES_DEFAULT_LIMIT = 256 as const;
/** Maximum entries per page when GET /files uses inline=true. */
export const LIST_FILES_MAX_INLINE_FILES = 256 as const;
/** Maximum entries per page when GET /files uses inline=false. */
export const LIST_FILES_MAX_META_FILES = 1000 as const;
/** Maximum cumulative raw inline payload bytes returned in a single GET /files?inline=true page (4 MiB). */
export const LIST_FILES_MAX_INLINE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_PENDING_OUTBOX_LIMIT = 100 as const;
export const MAX_PENDING_OUTBOX_LIMIT = 1000 as const;
/** Maximum allowed HTTP JSON request body size for POST /inception and POST /artifacts (16 MiB). */
export const MAX_JSON_REQUEST_BYTES = 16 * 1024 * 1024;
/** Maximum allowed HTTP raw blob body size for PUT /blobs (32 MiB). */
export const MAX_BLOB_REQUEST_BYTES = 32 * 1024 * 1024;
/** Maximum entries allowed in a JSON blobs map on POST /inception or POST /artifacts. */
export const MAX_BLOB_MAP_ENTRIES = 4096 as const;
/** Maximum allowed character length for GET /search and search() queries. */
export const MAX_SEARCH_QUERY_CHARS = 4096 as const;
/** Default grace period before unreferenced standalone PUT /blobs uploads are GC'd (1 hour). */
export const DEFAULT_ORPHAN_BLOB_GRACE_MS = 60 * 60 * 1000;
/** Default maximum delivery attempts before a failing outbox row is dead-lettered. */
export const DEFAULT_OUTBOX_MAX_ATTEMPTS = 5 as const;

export {
  TELEMETRY_REFUSAL_CATEGORIES,
  TELEMETRY_THRESHOLD_TRIGGERS,
  type GetProposalActivityRequest,
  type ProposalActivityGroup,
  type ProposalActivityResponse,
  type PurgeTelemetryResult,
  type TelemetryProposalGroupIdentity,
  type TelemetryRefusalCategory,
  type TelemetryThresholdCallback,
  type TelemetryThresholdConfig,
  type TelemetryThresholdHook,
  type TelemetryThresholdNotification,
  type TelemetryThresholdTrigger,
  type TelemetryWindowBounds,
} from "./telemetry.js";

export const CAPABILITY_SCOPES = [
  "read",
  "stage",
  "append",
  "promote",
  "telemetry",
] as const;
export type CapabilityScope = (typeof CAPABILITY_SCOPES)[number];

export type CapabilityTokenAlgorithm = "ed25519" | "hs256";

export interface CapabilityTokenPayload {
  readonly bedstoneId: string;
  readonly scopes: readonly CapabilityScope[];
  readonly keyId: string;
  /** Epoch milliseconds when this token expires. No 60s minimum floor. */
  readonly expiresAt: number;
  /** Optional epoch milliseconds when this token was issued. */
  readonly issuedAt?: number;
  /** Limits the token to the repository stored under this key, even before that repository has an inception. */
  readonly repoKey?: string;
}

export interface CapabilityTokenVerifierConfig {
  /** UTF-8 secret or raw bytes for HMAC-SHA256 (hs256) capability tokens. */
  readonly hmacSecret?: string | Uint8Array;
  /** Base64url-encoded 32-byte raw or SPKI DER Ed25519 public key (or CryptoKey) for ed25519 capability tokens. */
  readonly ed25519PublicKey?: string | CryptoKey;
  /** Optional explicit allowlist of accepted token algorithms (prevents cross-algorithm confusion). */
  readonly allowedAlgorithms?: readonly CapabilityTokenAlgorithm[];
  /** Algorithm-specific key lookup for HMAC-SHA256 tokens (preferred over generic resolveKey). */
  readonly resolveHmacKey?: (
    keyId: string,
  ) => Promise<string | Uint8Array | CryptoKey | null> | string | Uint8Array | CryptoKey | null;
  /** Algorithm-specific key lookup for Ed25519 tokens (preferred over generic resolveKey). */
  readonly resolveEd25519Key?: (
    keyId: string,
  ) => Promise<string | Uint8Array | CryptoKey | null> | string | Uint8Array | CryptoKey | null;
  /** Optional key lookup by keyId for multi-key Ed25519 or HMAC verification. Implementations MUST branch strictly on algorithm. */
  readonly resolveKey?: (
    keyId: string,
    algorithm: CapabilityTokenAlgorithm,
  ) => Promise<string | Uint8Array | CryptoKey | null> | string | Uint8Array | CryptoKey | null;
}

export interface ClaimCheckEvent {
  readonly bedstoneId: string;
  readonly seq: number;
  readonly digest: string;
  readonly kind: ArtifactKind;
  readonly ref?: string;
  readonly actorKeyId: string;
  readonly delegation?: {
    readonly issuerId: string;
    readonly delegateId: string;
    readonly certDigest: string;
  };
  readonly summary: string;
  readonly occurredAt: number;
}

export interface BedstoneQueueBinding {
  send(message: unknown, options?: unknown): Promise<void>;
}

export interface BedstoneOutboxEmitter {
  emit(event: ClaimCheckEvent): Promise<void> | void;
}

export interface BedstoneEnv {
  readonly BEDSTONE_DO: DurableObjectNamespace;
  readonly BEDSTONE_BLOBS: R2Bucket;
  readonly BEDSTONE_EVENTS?: BedstoneQueueBinding;
  /** Optional Cloudflare Workers Rate Limit binding enforced at Worker ingress when bound. */
  readonly BEDSTONE_RATE_LIMITER?: BedstoneRateLimitBinding;
  /** Optional host resource limits override (JSON string from wrangler vars or object). */
  readonly BEDSTONE_RESOURCE_LIMITS?: string | BedstoneResourceLimits;
  readonly BEDSTONE_TOKEN_HMAC_SECRET?: string;
  readonly BEDSTONE_TOKEN_ED25519_PUBLIC_KEY?: string;
  readonly BEDSTONE_EXPECTED_ORIGIN?: string;
  /** Set to "true" to enable the Worker's post-auth edge cache for R2-backed blobs (see `edgeBlobCache`). */
  readonly BEDSTONE_EDGE_BLOB_CACHE?: string;
  readonly BEDSTONE_REQUIRE_TOKENS?: string;
  /**
   * Set to "true" to refuse capability tokens without a `repoKey`, so a token for one repository can never be used to
   * create another one under a different key. Recommended when several tenants share a deployment.
   */
  readonly BEDSTONE_REQUIRE_REPO_KEY_BINDING?: string;
  readonly BEDSTONE_CHECKPOINT_ED25519_PRIVATE_KEY?: string;
  readonly BEDSTONE_CHECKPOINT_SIGNER_ID?: string;
}

export interface CheckpointSignerConfig {
  readonly signerId: string;
  readonly privateKey: CryptoKey | string;
}

export interface GetCheckpointResponse {
  readonly bedstoneId: string;
  readonly digest: string;
  readonly checkpoint: SignedCheckpoint;
}

export interface AuthContext {
  readonly token?: string;
  readonly nowMs?: number;
}

export interface InceptionRequest extends AuthContext {
  readonly artifact?: unknown;
  readonly rawJson?: string;
  /** Optional blobs keyed by sha256 to persist alongside inception. */
  readonly blobs?: Readonly<Record<string, Uint8Array>>;
}

export interface SubmitArtifactRequest extends AuthContext {
  readonly artifact?: unknown;
  readonly rawJson?: string;
  /** Optional blobs keyed by sha256 to persist prior to SQLite commit. */
  readonly blobs?: Readonly<Record<string, Uint8Array>>;
  /** Enforce signer [notBefore, notAfter] against live host clock in addition to artifact.signed_at (default: true). */
  readonly enforceClockWindow?: boolean;
  /** Enforce non-branch policy_ref === currentActivePolicyHead at live ingestion (default: true). */
  readonly requireActivePolicyHead?: boolean;
  /** Optional explicit expected policy_ref digest for live ingestion. */
  readonly expectedPolicyRef?: string;
}

export interface SubmitArtifactResponse {
  readonly seq: number;
  readonly digest: string;
  readonly bedstoneId: string;
  readonly kind: ArtifactKind;
  readonly ref?: string;
  readonly verifiedSigners: readonly string[];
  readonly delegation?: VerifiedDelegationAttribution;
  readonly event: ClaimCheckEvent;
  readonly capacityWarning?: CapacityWarning;
}

export interface PutBlobRequest extends AuthContext {
  readonly bytes: Uint8Array;
  readonly expectedSha256?: string;
  /** Required only when spilling a > inlineBlobMaxBytes blob to R2 before inception has run. */
  readonly bedstoneId?: string;
}

export interface PutBlobResponse {
  readonly sha256: string;
  readonly size: number;
  readonly storage: "inline" | "r2";
  readonly r2Key?: string;
  readonly capacityWarning?: CapacityWarning;
}

export interface GetBlobRequest extends AuthContext {
  readonly sha256: string;
}

export interface GetBlobResponse {
  readonly sha256: string;
  readonly size: number;
  readonly bytes: Uint8Array;
  readonly storage: "inline" | "r2";
}

export interface ReadRequest extends AuthContext {}

export interface GetStateRequest extends ReadRequest {
  /** When false, omits the heavy trees map while keeping refs, policy, stages, tickets, notes, alerts, and approvals. Defaults to true. */
  readonly includeTrees?: boolean;
}

export interface RefsSummaryResponse {
  readonly bedstoneId: string;
  readonly inceptionDigest: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly refs: Readonly<Record<string, string>>;
  readonly activePolicyDigest: string;
  readonly artifactCount: number;
  readonly filesCountByRef: Readonly<Record<string, number>>;
  readonly openStagesCount: number;
  readonly ticketsCount: number;
  readonly notesCount: number;
  readonly alertsCount: number;
  readonly approvalsCount: number;
}

export interface ListFilesRequest extends ReadRequest {
  readonly ref?: string;
  readonly prefix?: string;
  readonly inline?: boolean;
  readonly limit?: number;
  readonly cursor?: string;
}

export interface ListedFileEntry {
  readonly path: string;
  readonly sha256: string;
  readonly size: number;
  readonly mode: string;
  readonly storage?: "inline" | "r2";
  readonly inline?: boolean;
  readonly encoding?: "utf8" | "base64";
  readonly content?: string;
}

export interface ListFilesResponse {
  readonly bedstoneId: string;
  readonly ref: string;
  readonly prefix: string;
  readonly entries: readonly ListedFileEntry[];
  readonly count: number;
  readonly inline: boolean;
  readonly inlineBytes: number;
  readonly truncated: boolean;
  readonly nextCursor: string | null;
}

export interface GetHistoryRequest extends ReadRequest {
  readonly ref?: string;
  readonly kind?: ArtifactKind | readonly ArtifactKind[];
  readonly limit?: number;
  readonly cursor?: number;
  readonly reverse?: boolean;
}

export interface HistoryEntry {
  readonly seq: number;
  readonly digest: string;
  readonly kind: ArtifactKind;
  readonly ref?: string;
  readonly parents: readonly string[];
  readonly policyRef?: string;
  readonly signedAt: number;
  readonly summary: string;
  readonly message?: string;
  readonly signers: readonly string[];
  readonly delegation?: VerifiedDelegationAttribution;
  readonly stageId?: string;
  readonly baseCommit?: string;
  readonly stageDigest?: string;
  readonly ticketId?: string;
}

export interface HistoryResponse {
  readonly bedstoneId: string;
  readonly totalArtifacts: number;
  readonly count: number;
  readonly entries: readonly HistoryEntry[];
  readonly nextCursor: number | null;
}

export interface DiffRequest extends ReadRequest {
  readonly from: string;
  readonly to: string;
}

export interface GetStageGatesRequest extends ReadRequest {
  readonly stageDigest: string;
  readonly ref?: string;
}

export interface DiffEndpointInfo {
  readonly label: string;
  readonly kind: "ref" | "stage" | "artifact";
  readonly digest: string;
}

export interface DiffResponse {
  readonly bedstoneId: string;
  readonly from: DiffEndpointInfo;
  readonly to: DiffEndpointInfo;
  readonly diff: TreeDiff;
}

export interface AdminRequest extends AuthContext {}

export interface GetFileRequest extends AuthContext {
  readonly ref?: string;
  readonly path: string;
  readonly includeContent?: boolean;
}

export interface GetFileResponse {
  readonly ref: string;
  readonly path: string;
  readonly entry: FileEntry;
  readonly storage?: "inline" | "r2";
  readonly bytes?: Uint8Array;
}

export type SearchEntityKind = "file" | "ticket" | "note" | "alert" | "stage";

export interface SearchRequest extends AuthContext {
  readonly query: string;
  readonly kind?: SearchEntityKind;
  readonly ref?: string;
  readonly limit?: number;
}

export interface SearchHit {
  readonly entityKind: SearchEntityKind;
  readonly entityId: string;
  readonly ref?: string;
  readonly title: string;
  readonly snippet: string;
  readonly rank: number;
}

export interface SearchResponse {
  readonly query: string;
  readonly hits: readonly SearchHit[];
}

export interface RepoStateResponse {
  readonly bedstoneId: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly inceptionDigest: string;
  readonly refs: Readonly<Record<string, string>>;
  readonly trees: Readonly<Record<string, FileTree>>;
  readonly activePolicy: Policy;
  readonly activePolicyDigest: string;
  readonly policyByRef: Readonly<Record<string, Policy>>;
  readonly stages: Readonly<Record<string, StageProjection>>;
  readonly tickets: Readonly<Record<string, TicketProjection>>;
  readonly notes: readonly NoteProjection[];
  readonly alerts: Readonly<Record<string, AlertProjection>>;
  readonly approvals: readonly ApprovalProjection[];
  readonly artifactCount: number;
  readonly pendingOutboxCount: number;
}

export type RepoStateWithoutTreesResponse = Omit<RepoStateResponse, "trees">;

export interface VerifyAndRebuildResult {
  readonly bedstoneId: string;
  readonly artifactCount: number;
  readonly divergenceDetected: boolean;
  readonly divergentFields: readonly string[];
  readonly rebuilt: boolean;
  readonly state: VerifiedRepoState;
}

export interface GcStagesRequest extends AuthContext {
  /** Grace period in milliseconds before unreferenced standalone PUT /blobs uploads are reclaimed (default: 1 hour). */
  readonly orphanBlobGraceMs?: number;
  /** Optional upper bound on stages deleted in a single GC pass (for bounded cleanup). */
  readonly maxStages?: number;
  /** Optional upper bound on expired delivered outbox rows pruned in a single GC pass. */
  readonly pruneDeliveredOutboxLimit?: number;
}

export interface GcStagesResult {
  readonly deletedStages: readonly string[];
  readonly deletedInlineBlobs: readonly string[];
  readonly deletedR2Blobs: readonly string[];
  readonly prunedDeliveredOutboxCount?: number;
  readonly nextAlarmAt: number | null;
}

export interface GetPendingOutboxRequest extends AuthContext {
  readonly limit?: number;
  readonly cursor?: number;
}

export interface PendingOutboxPage {
  readonly events: readonly ClaimCheckEvent[];
  readonly nextCursor: number | null;
  readonly limit: number;
}

export interface DrainOutboxRequest extends AuthContext {
  readonly limit?: number;
  /** Maximum attempts before a failing outbox event is dead-lettered (default: 5). */
  readonly maxAttempts?: number;
  /** Explicit opt-in to mark events delivered when no emitter/queue binding is configured. */
  readonly acknowledgeWithoutSink?: boolean;
  /**
   * What to do first with up to `limit` events that ran out of delivery attempts: `"retry"` queues them again with
   * fresh attempts, `"discard"` deletes them.
   */
  readonly deadLetters?: "retry" | "discard";
}

export interface DrainOutboxResult {
  readonly deliveredCount: number;
  readonly failedCount?: number;
  readonly deadLetteredCount?: number;
  readonly redrivenCount?: number;
  readonly discardedCount?: number;
  readonly remainingCount: number;
  readonly events: readonly ClaimCheckEvent[];
}

export interface ExportBundleResponse {
  readonly bedstoneId: string;
  readonly ndjson: string;
  readonly artifactCount: number;
  readonly blobCount: number;
  readonly sha256: string;
  readonly checkpointDigest?: string;
  readonly checkpointVersion?: number;
}

export interface ArtifactRowRecord {
  readonly seq: number;
  readonly digest: string;
  readonly kind: ArtifactKind;
  readonly parentDigests: readonly string[];
  readonly rawJson: string;
  readonly artifact: SignedArtifact;
  readonly createdAt: number;
}

export function bedstoneErrorToHttpStatus(error: BedstoneHostError): number {
  switch (error.code) {
    case "InvalidManifest":
      return 400;
    case "KeyExpired":
    case "KeyRevoked":
    case "UserVerificationRequired":
    case "DeviceBoundKeyRequired":
      return 401;
    case "SelfAuthorization":
    case "InsufficientRole":
    case "QuorumNotMet":
    case "BindingMismatch":
      return 403;
    case "HeadMismatch":
      return 409;
    case "PayloadTooLarge":
      return 413;
    case "DigestMismatch":
      return 422;
    case "RateLimited":
      return 429;
    case "CapacityExceeded":
      return error.httpStatus ?? 507;
    case "CorruptProjection":
      return 500;
  }
}
