import type {
  AppendedEntry,
  Blame,
  ChangeBounds,
  DelegationAttribution,
  ExplainStatus,
  Explanation,
  FileEntry,
  KeyType,
  LaneState,
  LogDiff,
  Policy,
  RefMode,
  Result,
  StageArtifact,
  StageGateEvaluation,
  StateFingerprint,
  Subject,
  Timeline,
  TimelineFilter,
  TreeContentChanges,
  TreeDiff,
  Artifact,
} from "@bedstone/core";
import type { Budgets, CapacityBand } from "./limits.js";
import type { Accepted, Erasure, GcResult, RebuildResult, SignedCheckpoint } from "./repository.js";
import type { SearchPage } from "./search.js";
import type { Telemetry } from "./telemetry.js";
import type { TokenClaims } from "./tokens.js";

export interface Health {
  readonly status: "ok";
  readonly protocolVersion: "0.3";
  readonly crypto: { readonly keyTypes: Readonly<Record<KeyType, boolean>> };
}

export interface Resources {
  readonly protocolVersion: "0.3";
  readonly crypto: Health["crypto"];
  readonly capabilities: {
    readonly search: boolean;
    readonly tokens: boolean;
    readonly multiRepo: boolean;
    readonly edgeBlobCache: boolean;
  };
  readonly budgets: Budgets;
  readonly usage: {
    readonly storageBytes: number;
    readonly openStages: number;
    readonly pendingOutboxEvents: number;
    readonly capacityBand: CapacityBand;
  };
}

export interface RefEntry {
  readonly ref: string;
  readonly mode: RefMode;
  readonly head?: string;
}

export interface Refs {
  readonly activePolicyDigest: string;
  readonly refs: readonly RefEntry[];
}

/** Durable state only, so the state fingerprint covers all of it. */
export interface DurableState extends Refs {
  readonly repoId: string;
  readonly activePolicy: Policy;
  /** Sorted by topic, then series. */
  readonly lanes: readonly LaneState[];
  readonly fingerprint: StateFingerprint;
}

export interface FingerprintAnswer {
  readonly fingerprint: StateFingerprint;
  readonly logId: string;
  readonly atSeq: number;
}

export interface StoredArtifact {
  readonly seq: number;
  readonly digest: string;
  readonly manifest: Artifact;
}

export interface BlobUpload {
  readonly sha256: string;
  readonly size: number;
}

export interface ListedFile extends FileEntry {
  readonly path: string;
  /** Over HTTP this is base64url. */
  readonly bytes?: Uint8Array;
}

export interface FileList {
  /** The artifact whose tree was read. */
  readonly digest: string;
  readonly ref?: string;
  readonly treeDigest: string;
  readonly files: readonly ListedFile[];
  readonly nextCursor?: string;
}

export interface FileContent extends FileEntry {
  readonly digest: string;
  readonly path: string;
  readonly bytes: Uint8Array;
}

export const STAGE_STATUSES = [
  "integrated",
  "superseded",
  "expired",
  "head_advanced",
  "rejected",
  "awaiting_approval",
  "ready_to_promote",
] as const satisfies readonly ExplainStatus[];
export type StageStatus = (typeof STAGE_STATUSES)[number];

export interface StageSummary {
  readonly digest: string;
  readonly seq: number;
  readonly signedAt: number;
  readonly targetRef: string;
  readonly refMode: RefMode;
  readonly baseCommit: string;
  readonly treeDigest?: string;
  readonly entriesDigest?: string;
  readonly summary: string;
  readonly stageId?: string;
  readonly ttlMs?: number;
  readonly sourceStages?: readonly string[];
  readonly authorKeyIds: readonly string[];
  readonly delegation?: Omit<DelegationAttribution, "claims">;
  readonly durable: boolean;
  readonly status: StageStatus;
  readonly manifest?: StageArtifact;
}

export interface StageList {
  readonly asOfMs: number;
  readonly stages: readonly StageSummary[];
  readonly nextAfterSeq?: number;
}

export interface ListFilesInput {
  readonly subject: Subject;
  readonly prefix?: string;
  readonly inline?: number;
  readonly limit?: number;
  readonly cursor?: string;
}

export interface GetStagesInput {
  readonly targetRef?: string;
  readonly authorKeyId?: string;
  readonly delegation?: string;
  readonly status?: StageStatus;
  readonly asOfMs?: number;
  readonly afterSeq?: number;
  readonly limit?: number;
  readonly includeManifest?: boolean;
}

export type BlameInput =
  | { readonly subject: Subject; readonly path: string }
  | { readonly subject: Subject; readonly start: number; readonly end: number };

export interface SearchInput {
  readonly q: string;
  readonly ref?: string;
  readonly digest?: string;
  readonly pathPrefix?: string;
  readonly kinds?: readonly ("file" | "record")[];
  readonly limit?: number;
  readonly cursor?: string;
}

export interface ExportBundleInput {
  /** With 0, or without it, the bundle is full. */
  readonly sinceSeq?: number;
  readonly logId?: string;
  readonly baseStateFingerprint?: string;
  readonly checkpointsAfter?: number;
  readonly blobs?: "all" | "none";
}

export interface CheckpointList {
  /** In ascending version. */
  readonly checkpoints: readonly SignedCheckpoint[];
  /** Present when more follow. */
  readonly nextAfterVersion?: number;
}

export type CreateTokenRequest = Pick<TokenClaims, "subject" | "scopes" | "refs" | "pathPrefixes"> & { readonly ttlMs?: number };

export interface IssuedToken {
  readonly token: string;
  readonly expiresAt: number;
}

type None = Readonly<Record<string, never>>;
type Op<Input, Output> = { readonly input: Input; readonly output: Output };

/** Everything the host does, with the input and the result of each. HTTP routes and actions both call these (§21.1, §21.2). */
export interface Operations {
  submitArtifact: Op<Artifact, Accepted>;
  putBlob: Op<Uint8Array, BlobUpload>;
  getBlob: Op<{ readonly sha256: string }, Uint8Array>;
  getArtifact: Op<{ readonly digest: string }, StoredArtifact>;
  listFiles: Op<ListFilesInput, FileList>;
  getFile: Op<{ readonly subject: Subject; readonly path: string }, FileContent>;
  getState: Op<None, DurableState>;
  getFingerprint: Op<{ readonly atSeq?: number }, FingerprintAnswer>;
  getRefs: Op<None, Refs>;
  getStages: Op<GetStagesInput, StageList>;
  getStageGates: Op<{ readonly digest: string; readonly asOfMs?: number }, StageGateEvaluation>;
  getLogEntries: Op<{ readonly ref: string; readonly start: number; readonly end: number }, readonly AppendedEntry[]>;
  getTimeline: Op<TimelineFilter, Timeline>;
  diff: Op<{ readonly from: string; readonly to: string; readonly bounds?: { readonly maxEntries?: number } }, TreeDiff | LogDiff>;
  changes: Op<{ readonly from: string; readonly to: string; readonly bounds?: Partial<ChangeBounds> }, TreeContentChanges>;
  blame: Op<BlameInput, Blame>;
  explainArtifact: Op<
    { readonly subject: Subject; readonly asOfMs?: number; readonly bounds?: Partial<ChangeBounds> },
    Explanation
  >;
  search: Op<SearchInput, SearchPage>;
  /** Its lines. An action returns them as one string. */
  exportBundle: Op<ExportBundleInput, AsyncGenerator<Result<string>>>;
  getCheckpoint: Op<None, SignedCheckpoint>;
  getCheckpoints: Op<{ readonly afterVersion: number; readonly limit?: number }, CheckpointList>;
  getHealth: Op<None, Health>;
  getResources: Op<None, Resources>;
  getTelemetry: Op<None, Telemetry>;
  gcStages: Op<None, GcResult>;
  verifyAndRebuild: Op<None, RebuildResult>;
  createToken: Op<CreateTokenRequest, IssuedToken>;
  erase: Op<{ readonly repoId: string }, Erasure>;
}

export type OperationName = keyof Operations;
