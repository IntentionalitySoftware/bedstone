import type { ArtifactKind, Role } from "./types.js";

export type Result<T, E = BedstoneError> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };

export function ok<T>(value: T): { readonly ok: true; readonly value: T } {
  return { ok: true, value };
}

export function err<E>(error: E): { readonly ok: false; readonly error: E } {
  return { ok: false, error };
}

/** The four outcomes of §1.3, plus the sync and integrity results of §20.3. */
export type ErrorClass =
  | "protocol_rejection"
  | "evidence_missing"
  | "environment"
  | "host_refusal"
  | "sync_integrity";

/** Every error code of §20 with its outcome class and HTTP status. */
export const ERROR_CODES = {
  InvalidManifest: { class: "protocol_rejection", httpStatus: 400 },
  DigestMismatch: { class: "protocol_rejection", httpStatus: 422 },
  BindingMismatch: { class: "protocol_rejection", httpStatus: 422 },
  SignatureInvalid: { class: "protocol_rejection", httpStatus: 422 },
  DuplicateArtifact: { class: "protocol_rejection", httpStatus: 409 },
  PolicyRefStale: { class: "protocol_rejection", httpStatus: 409 },
  HeadMismatch: { class: "protocol_rejection", httpStatus: 409 },
  ClockSkew: { class: "protocol_rejection", httpStatus: 409 },
  RefModeMismatch: { class: "protocol_rejection", httpStatus: 422 },
  InsufficientRole: { class: "protocol_rejection", httpStatus: 422 },
  KeyExpired: { class: "protocol_rejection", httpStatus: 422 },
  KeyRevoked: { class: "protocol_rejection", httpStatus: 422 },
  KeyTypeNotAllowed: { class: "protocol_rejection", httpStatus: 422 },
  UserVerificationRequired: { class: "protocol_rejection", httpStatus: 422 },
  DeviceBoundKeyRequired: { class: "protocol_rejection", httpStatus: 422 },
  QuorumNotMet: { class: "protocol_rejection", httpStatus: 422 },
  DelegationInvalid: { class: "protocol_rejection", httpStatus: 422 },
  DelegationExpired: { class: "protocol_rejection", httpStatus: 422 },
  DelegationRevoked: { class: "protocol_rejection", httpStatus: 422 },
  DelegationScopeExceeded: { class: "protocol_rejection", httpStatus: 422 },
  ReferenceUnresolved: { class: "evidence_missing", httpStatus: 424 },
  BlobUnavailable: { class: "evidence_missing", httpStatus: 424 },
  CheckpointRequired: { class: "evidence_missing", httpStatus: 424 },
  NotFound: { class: "evidence_missing", httpStatus: 404 },
  CursorStale: { class: "sync_integrity", httpStatus: 409 },
  BundleTruncated: { class: "sync_integrity", httpStatus: 422 },
  CorruptProjection: { class: "sync_integrity", httpStatus: 500 },
  UnsupportedAlgorithm: { class: "environment", httpStatus: 501 },
  Unauthorized: { class: "host_refusal", httpStatus: 401 },
  Forbidden: { class: "host_refusal", httpStatus: 403 },
  StageCollected: { class: "host_refusal", httpStatus: 410 },
  RepositoryErased: { class: "host_refusal", httpStatus: 410 },
  PayloadTooLarge: { class: "host_refusal", httpStatus: 413 },
  RateLimited: { class: "host_refusal", httpStatus: 429 },
  CapacityExceeded: { class: "host_refusal", httpStatus: 507 },
} as const satisfies Record<string, { readonly class: ErrorClass; readonly httpStatus: number }>;

export type BedstoneErrorCode = keyof typeof ERROR_CODES;

export function errorClass(code: BedstoneErrorCode): ErrorClass {
  return ERROR_CODES[code].class;
}

export function errorHttpStatus(code: BedstoneErrorCode): number {
  return ERROR_CODES[code].httpStatus;
}

export type QuorumReason =
  | "insufficient_signatures"
  | "distinct_from_author"
  | "unmet_gates"
  | "active_rejection"
  | "lockout";

export interface UnmetGate {
  readonly scope: string;
  readonly pathPrefixes?: readonly string[];
  readonly required: number;
  readonly achieved: number;
  readonly distinctFromAuthor: boolean;
}

export type NextAction =
  | { readonly kind: "request_approval"; readonly scope: string }
  | { readonly kind: "promote"; readonly stageDigest: string; readonly ref: string }
  | { readonly kind: "restage"; readonly ref: string; readonly head?: string }
  | {
      readonly kind: "collect_quorum_signatures";
      readonly required: number;
      readonly achieved: number;
      readonly roles: readonly Role[];
    };

export interface QuorumNotMetError {
  readonly code: "QuorumNotMet";
  readonly message: string;
  readonly reason: QuorumReason;
  readonly required?: number;
  readonly achieved?: number;
  readonly stageDigest?: string;
  readonly evaluatedPolicy?: string;
  readonly unmetGates?: readonly UnmetGate[];
  readonly nextActions?: readonly NextAction[];
}

export interface UnsupportedAlgorithmError {
  readonly code: "UnsupportedAlgorithm";
  readonly message: string;
  readonly keyType: string;
  readonly operation: "verify" | "sign" | "generateKey";
}

export interface ReferenceUnresolvedError {
  readonly code: "ReferenceUnresolved";
  readonly message: string;
  readonly digest: string;
}

export interface BlobUnavailableError {
  readonly code: "BlobUnavailable";
  readonly message: string;
  readonly sha256: string;
}

export interface StageCollectedError {
  readonly code: "StageCollected";
  readonly message: string;
  readonly digest: string;
}

export interface RateLimitedError {
  readonly code: "RateLimited";
  readonly message: string;
  readonly retryAfterMs: number;
}

/** An error whose detail members are diagnostic only (§20). */
export interface PlainError {
  readonly code: Exclude<
    BedstoneErrorCode,
    | "QuorumNotMet"
    | "UnsupportedAlgorithm"
    | "ReferenceUnresolved"
    | "BlobUnavailable"
    | "StageCollected"
    | "RateLimited"
  >;
  readonly message: string;
  readonly path?: string;
  readonly kind?: ArtifactKind;
  readonly keyId?: string;
  readonly digest?: string;
  readonly ref?: string;
  readonly expected?: string;
  readonly actual?: string;
}

export type BedstoneError =
  | PlainError
  | QuorumNotMetError
  | UnsupportedAlgorithmError
  | ReferenceUnresolvedError
  | BlobUnavailableError
  | StageCollectedError
  | RateLimitedError;

export function invalid(message: string, path?: string): PlainError {
  return { code: "InvalidManifest", message, ...(path !== undefined ? { path } : {}) };
}
