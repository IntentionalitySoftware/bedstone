export const PROTOCOL_VERSION = "0.3";
/**
 * The version of this package. A host that remembers which release verified a stored log names it, so that a release
 * which corrects a rule verifies the log again.
 */
export const CORE_VERSION = "0.3.0";

export const ARTIFACT_KINDS = [
  "inception",
  "policy",
  "commit",
  "stage",
  "approval",
  "promote",
  "delegation",
  "revocation",
  "record",
] as const;
export type ArtifactKind = (typeof ARTIFACT_KINDS)[number];

export const ROLES = ["promoter", "steward", "contributor", "stage", "observer", "approver"] as const;
export type Role = (typeof ROLES)[number];

export const KEY_TYPES = ["ml-dsa-65", "ecdsa-p384", "ecdsa-p256", "ed25519", "webauthn-es256"] as const;
export type KeyType = (typeof KEY_TYPES)[number];
export type ClassicalKeyType = Exclude<KeyType, "ml-dsa-65">;

export const KEY_PROFILES = [
  ...KEY_TYPES,
  "ecdsa-p384+ml-dsa-65",
  "ecdsa-p256+ml-dsa-65",
  "ed25519+ml-dsa-65",
  "webauthn-es256+ml-dsa-65",
] as const;
export type KeyProfile = (typeof KEY_PROFILES)[number];

export const OPERATIONAL_KINDS = ["stage", "approval", "record", "delegation"] as const;
export type OperationalKind = (typeof OPERATIONAL_KINDS)[number];

export const DELEGATABLE_KINDS = ["stage", "record"] as const;
export type DelegatableKind = (typeof DELEGATABLE_KINDS)[number];

/** The names `allowedKeyTypesByKind` may use: the nine kinds and `checkpoint`. */
export type SigningKind = ArtifactKind | "checkpoint";

export type RefMode = "tree" | "log";
export type StringMap = Readonly<Record<string, string>>;

export interface FileEntry {
  readonly sha256: string;
  readonly size: number;
  readonly mode: string;
}
export type FileTree = Readonly<Record<string, FileEntry>>;

/** How a tree differs from its base tree (§5.3). At least one member is present. */
export interface TreeDelta {
  /** Files that are added or replaced. */
  readonly set?: FileTree;
  /** Files that are deleted, in ascending order. */
  readonly remove?: readonly string[];
}

/** A tree written in full or as a delta. Exactly one of `tree` and `treeDelta` is present (§5.3). */
interface TreeContent {
  readonly refMode: "tree";
  readonly tree?: FileTree;
  readonly treeDelta?: TreeDelta;
  /** The digest of the complete tree, in both forms. */
  readonly treeDigest: string;
}

export interface LogEntry {
  readonly sha256: string;
  readonly size: number;
  readonly type?: string;
}

export interface KeyMaterial {
  readonly type: KeyType;
  readonly publicKey: string;
  readonly companion?: { readonly type: "ml-dsa-65"; readonly publicKey: string };
}

export interface KeyEntry extends KeyMaterial {
  readonly id: string;
  readonly credentialId?: string;
  readonly roles: readonly Role[];
  readonly notBefore?: number;
  readonly notAfter?: number;
  readonly approvalScopes?: readonly string[];
}

export interface QuorumRule {
  readonly k: number;
  readonly roles?: readonly Role[];
  readonly distinctFromAuthor?: boolean;
}

export interface PathRule {
  readonly prefix: string;
  readonly allowedRoles: readonly Role[];
}

export interface ApprovalGate {
  readonly scope: string;
  readonly k: number;
  readonly roles?: readonly Role[];
  readonly refs?: readonly string[];
  /** Narrows the gate to stages that change a path one of these covers (§8.1). */
  readonly pathPrefixes?: readonly string[];
  readonly requireWebAuthn?: boolean;
  readonly deviceBoundOnly?: boolean;
  readonly distinctFromAuthor?: boolean;
}

export interface Policy {
  readonly keys: Readonly<Record<string, KeyEntry>>;
  readonly promotionQuorum: QuorumRule;
  readonly policyQuorum?: QuorumRule;
  readonly emergencyRevocation?: { readonly k: number; readonly roles: readonly Role[] };
  readonly protectedRefs?: readonly string[];
  readonly commitRolesByRef?: Readonly<Record<string, readonly Role[]>>;
  readonly pathRules?: readonly PathRule[];
  readonly kindRoles?: Readonly<Partial<Record<OperationalKind, readonly Role[]>>>;
  readonly topicRoles?: Readonly<Record<string, readonly Role[]>>;
  readonly pinRoles?: readonly Role[];
  readonly allowedKeyTypes?: readonly KeyProfile[];
  readonly allowedKeyTypesByKind?: Readonly<Partial<Record<SigningKind, readonly KeyProfile[]>>>;
  readonly deviceBoundOnly?: boolean;
  readonly approvalGates?: readonly ApprovalGate[];
  readonly approvalGateExecutorRoles?: readonly Role[];
  readonly checkpointPolicy?: { readonly keyIds: readonly string[]; readonly k?: number };
  readonly refModes?: Readonly<Record<string, RefMode>>;
  readonly maxDelegationTtlMs?: number;
  /** Replaces the `allowedOrigins` of the inception artifact for what this policy governs (§3.6). */
  readonly allowedOrigins?: readonly string[];
  readonly policySource?: {
    readonly repoId: string;
    readonly artifactDigest: string;
    readonly profile?: string;
  };
}

export interface SignerRef {
  readonly keyId: string;
  readonly delegation?: string;
}

export interface SignatureEntry {
  readonly type: KeyType;
  readonly sig: string;
  readonly authenticatorData?: string;
  readonly clientDataJson?: string;
  readonly credentialId?: string;
  readonly companion?: { readonly type: "ml-dsa-65"; readonly sig: string };
}

interface RootMembers {
  readonly version: typeof PROTOCOL_VERSION;
  readonly signedAt: number;
  readonly signers: readonly SignerRef[];
  readonly signatures: readonly SignatureEntry[];
}

interface CommonMembers extends RootMembers {
  readonly repoId: string;
  readonly policyRef: string;
}

export interface InceptionArtifact extends RootMembers {
  readonly kind: "inception";
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly policy: Policy;
  readonly tree: FileTree;
  readonly treeDigest: string;
  readonly metadata?: StringMap;
  /** A signed claim that core never resolves (§5.2). */
  readonly forkedFrom?: { readonly repoId: string; readonly artifactDigest: string; readonly stateFingerprint?: string };
}

export interface PolicyArtifact extends CommonMembers {
  readonly kind: "policy";
  readonly policy: Policy;
  readonly reason?: string;
}

interface CommitMembers extends CommonMembers {
  readonly kind: "commit";
  readonly ref: string;
  readonly parents: readonly string[];
  readonly message: string;
  readonly trailers?: StringMap;
}
export interface TreeCommitArtifact extends CommitMembers, TreeContent {}
export interface LogCommitArtifact extends CommitMembers {
  readonly refMode: "log";
  readonly entries: readonly LogEntry[];
  readonly entriesDigest: string;
  readonly logLength: number;
}
export type CommitArtifact = TreeCommitArtifact | LogCommitArtifact;

interface StageMembers extends CommonMembers {
  readonly kind: "stage";
  readonly targetRef: string;
  readonly baseCommit: string;
  readonly summary: string;
  readonly stageId?: string;
  readonly ttlMs?: number;
}
export interface TreeStageArtifact extends StageMembers, TreeContent {
  readonly sourceStages?: readonly string[];
}
export interface LogStageArtifact extends StageMembers {
  readonly refMode: "log";
  readonly entries: readonly LogEntry[];
  readonly entriesDigest: string;
  readonly sourceStages?: undefined;
}
export type StageArtifact = TreeStageArtifact | LogStageArtifact;

export interface ApprovalArtifact extends CommonMembers {
  readonly kind: "approval";
  readonly targetDigest: string;
  readonly decision: "approved" | "rejected";
  readonly scope?: string;
  readonly comment?: string;
}

interface PromoteMembers extends CommonMembers {
  readonly kind: "promote";
  readonly ref: string;
  readonly parents: readonly string[];
  readonly sourceStages: readonly string[];
  readonly approvalDigests?: readonly string[];
  readonly message?: string;
}
export interface TreePromoteArtifact extends PromoteMembers {
  readonly refMode: "tree";
  readonly treeDigest: string;
}
export interface LogPromoteArtifact extends PromoteMembers {
  readonly refMode: "log";
  readonly entriesDigest: string;
  readonly logLength: number;
}
export type PromoteArtifact = TreePromoteArtifact | LogPromoteArtifact;

export interface Attachment {
  readonly sha256: string;
  readonly size: number;
  readonly name?: string;
  readonly type?: string;
}

/** An artifact of another repository. Core never resolves it (§5.10). */
export interface ExternalTarget {
  readonly repoId: string;
  readonly digest: string;
}

export interface RecordArtifact extends CommonMembers {
  readonly kind: "record";
  readonly topic: string;
  readonly schema?: string;
  readonly series?: string;
  readonly prevRecordDigest?: string;
  readonly targetDigests: readonly string[];
  /** The record lives exactly as long as the stages it targets (§11.7). */
  readonly ephemeral?: true;
  readonly externalTargets?: readonly ExternalTarget[];
  readonly payload: Readonly<Record<string, unknown>>;
  readonly attachments?: readonly Attachment[];
}

export interface DelegationArtifact extends CommonMembers {
  readonly kind: "delegation";
  readonly issuerKeyId: string;
  readonly delegateKeyId: string;
  readonly delegateKey: KeyMaterial;
  readonly allowedKinds: readonly DelegatableKind[];
  readonly allowedRefs?: readonly string[];
  readonly targetDigests?: readonly string[];
  readonly allowedPathPrefixes?: readonly string[];
  readonly allowedTopics?: readonly string[];
  readonly maxStageTtlMs?: number;
  readonly notBefore: number;
  readonly expiresAt: number;
  readonly claims?: StringMap;
}

export interface RevocationArtifact extends CommonMembers {
  readonly kind: "revocation";
  readonly keyIds?: readonly string[];
  readonly delegations?: readonly string[];
  readonly reason?: string;
}

export type Artifact =
  | InceptionArtifact
  | PolicyArtifact
  | CommitArtifact
  | StageArtifact
  | ApprovalArtifact
  | PromoteArtifact
  | DelegationArtifact
  | RevocationArtifact
  | RecordArtifact;

/** An artifact before its signatures exist. Its `signers` are already fixed (§3.3). */
export type Unsigned<T> = T extends unknown ? Omit<T, "signatures"> : never;

export interface FingerprintValues {
  readonly stateFingerprint: string;
  readonly durableCount: number;
  readonly durableOrderDigest: string;
  readonly governanceDigest: string;
  readonly recordsDigest: string;
  readonly refsDigest: string;
}

/** The result of §14.1. */
export interface StateFingerprint extends FingerprintValues {
  readonly version: typeof PROTOCOL_VERSION;
  readonly repoId: string;
}

export interface Checkpoint {
  readonly version: typeof PROTOCOL_VERSION;
  readonly type: "checkpoint";
  readonly repoId: string;
  readonly checkpointVersion: number;
  readonly prevCheckpointDigest?: string;
  readonly signedAt: number;
  readonly policyRef: string;
  readonly refs: Readonly<Record<string, string>>;
  readonly fingerprint: FingerprintValues;
  readonly timestampProof?: { readonly authority: string; readonly token: string };
  readonly signers: readonly SignerRef[];
  readonly signatures: readonly SignatureEntry[];
}

export interface CheckpointPin {
  readonly repoId: string;
  readonly checkpointVersion: number;
  readonly checkpointDigest: string;
  readonly activePolicyDigest: string;
  readonly refs: Readonly<Record<string, string>>;
  readonly durableCount: number;
  readonly durableOrderDigest: string;
  readonly stateFingerprint: string;
}

/** Names one artifact: by digest, or as the head of a ref (§18). */
export type Subject = { readonly digest: string } | { readonly ref: string };

/** Who a delegated artifact is attributed to (§9.4). */
export interface DelegationAttribution {
  readonly delegationDigest: string;
  readonly issuerKeyId: string;
  readonly delegateKeyId: string;
  readonly claims?: StringMap;
}

/** Where blobs are read from. A Map of digest to bytes is one. */
export interface BlobSource {
  get(
    sha256: string,
  ): Uint8Array | null | undefined | Promise<Uint8Array | null | undefined>;
}
