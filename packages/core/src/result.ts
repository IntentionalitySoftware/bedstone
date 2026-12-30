import type {
  ArtifactKind,
  ExplainNextAction,
  Role,
  UnmetGateDetail,
} from "./types.js";

export type Result<T, E = BedstoneError> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly error: E };

export function ok<T>(value: T): { readonly ok: true; readonly value: T } {
  return { ok: true, value };
}

export function err<E>(error: E): { readonly ok: false; readonly error: E } {
  return { ok: false, error };
}

export const BEDSTONE_ERROR_CODES = [
  "SelfAuthorization",
  "InsufficientRole",
  "BindingMismatch",
  "UserVerificationRequired",
  "DeviceBoundKeyRequired",
  "KeyExpired",
  "KeyRevoked",
  "QuorumNotMet",
  "HeadMismatch",
  "DigestMismatch",
  "InvalidManifest",
  "CorruptProjection",
] as const;

export type BedstoneErrorCode = (typeof BEDSTONE_ERROR_CODES)[number];

export interface SelfAuthorizationError {
  readonly code: "SelfAuthorization";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly signerId?: string;
}

export interface InsufficientRoleError {
  readonly code: "InsufficientRole";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly signerId?: string;
  readonly signerRoles?: readonly Role[];
  readonly requiredRoles?: readonly Role[];
  readonly kind?: ArtifactKind;
  readonly ref?: string;
}

export interface BindingMismatchError {
  readonly code: "BindingMismatch";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly field?: string;
  readonly expected?: string;
  readonly actual?: string;
}

export interface UserVerificationRequiredError {
  readonly code: "UserVerificationRequired";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly signerId?: string;
}

export interface DeviceBoundKeyRequiredError {
  readonly code: "DeviceBoundKeyRequired";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly signerId?: string;
}

export interface KeyExpiredError {
  readonly code: "KeyExpired";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly signerId?: string;
  readonly timestamp?: number;
  readonly notBefore?: number;
  readonly notAfter?: number;
}

export interface KeyRevokedError {
  readonly code: "KeyRevoked";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly signerId?: string;
  readonly revokedAt?: number;
}

export interface QuorumNotMetError {
  readonly code: "QuorumNotMet";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly required?: number;
  readonly achieved?: number;
  readonly reason?: string;
  readonly stageDigest?: string;
  readonly evaluatedPolicy?: string;
  readonly unmetGates?: readonly UnmetGateDetail[];
  readonly nextActions?: readonly ExplainNextAction[];
}

export interface HeadMismatchError {
  readonly code: "HeadMismatch";
  readonly message: string;
  readonly artifactDigest?: string;
  readonly ref?: string;
  readonly expectedHead?: string | null;
  readonly actualParent?: string;
}

export interface DigestMismatchError {
  readonly code: "DigestMismatch";
  readonly message: string;
  readonly expected?: string;
  readonly actual?: string;
  readonly target?: string;
}

export interface InvalidManifestError {
  readonly code: "InvalidManifest";
  readonly message: string;
  readonly path?: string;
  readonly artifactDigest?: string;
}

export interface CorruptProjectionError {
  readonly code: "CorruptProjection";
  readonly message: string;
  readonly field?: string;
  readonly expected?: string;
  readonly actual?: string;
}

export type BedstoneError =
  | SelfAuthorizationError
  | InsufficientRoleError
  | BindingMismatchError
  | UserVerificationRequiredError
  | DeviceBoundKeyRequiredError
  | KeyExpiredError
  | KeyRevokedError
  | QuorumNotMetError
  | HeadMismatchError
  | DigestMismatchError
  | InvalidManifestError
  | CorruptProjectionError;
