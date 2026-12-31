export const FORMAT_VERSION = 1 as const;

export const ARTIFACT_KINDS = [
  "inception",
  "policy",
  "commit",
  "stage",
  "promote",
  "ticket_delta",
  "note",
  "alert",
  "approval",
] as const;

export type ArtifactKind = (typeof ARTIFACT_KINDS)[number];

export const DELEGATABLE_ARTIFACT_KINDS = [
  "stage",
  "ticket_delta",
  "note",
  "alert",
] as const;

export type DelegatableArtifactKind =
  (typeof DELEGATABLE_ARTIFACT_KINDS)[number];

/** Kinds whose allowed signer roles `Policy.kindRoles` may set. Every other kind has its own policy fields. */
export const KIND_ROLES_ARTIFACT_KINDS = [
  "stage",
  "ticket_delta",
  "note",
  "alert",
  "approval",
] as const;

export type KindRolesArtifactKind = (typeof KIND_ROLES_ARTIFACT_KINDS)[number];

export interface DelegationAuthority {
  readonly allowedKinds: readonly DelegatableArtifactKind[];
  readonly maxTtlMs: number;
  readonly allowedPathPrefixes?: readonly string[];
  readonly allowedTargetRefs?: readonly string[];
  readonly allowedBaseCommits?: readonly string[];
  readonly maxStageTtlMs?: number;
}

export const ROLES = [
  "promoter",
  "steward",
  "contributor",
  "stage",
  "observer",
  "approver",
] as const;

export type Role = (typeof ROLES)[number];

export const KEY_ALGORITHMS = ["ed25519", "webauthn-es256"] as const;

export type KeyAlgorithm = (typeof KEY_ALGORITHMS)[number];

export const TICKET_STATUSES = [
  "open",
  "in_progress",
  "blocked",
  "resolved",
  "closed",
] as const;

export type TicketStatus = (typeof TICKET_STATUSES)[number];

export const ALERT_SEVERITIES = [
  "info",
  "low",
  "medium",
  "high",
  "critical",
] as const;

export type AlertSeverity = (typeof ALERT_SEVERITIES)[number];

export const APPROVAL_DECISIONS = ["approved", "rejected"] as const;

export type ApprovalDecision = (typeof APPROVAL_DECISIONS)[number];

/** Canonical approval scope symbol format: lowercase alphanumeric start followed by up to 63 chars in [a-z0-9._:+-]. */
export const APPROVAL_SCOPE_RE = /^[a-z0-9][a-z0-9._:+-]{0,63}$/;

export interface FileEntry {
  readonly sha256: string;
  readonly size: number;
  readonly mode: string;
}

export type FileTree = Readonly<Record<string, FileEntry>>;

export interface Ed25519PublicKeyJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  /** Base64url-encoded 32-byte Ed25519 public key coordinate. */
  readonly x: string;
}

export interface EcdsaP256PublicKeyJwk {
  readonly kty: "EC";
  readonly crv: "P-256";
  /** Base64url-encoded 32-byte P-256 x coordinate. */
  readonly x: string;
  /** Base64url-encoded 32-byte P-256 y coordinate. */
  readonly y: string;
}

export type SignerPublicKey =
  | string
  | Ed25519PublicKeyJwk
  | EcdsaP256PublicKeyJwk;

export interface SignerEntry {
  readonly id: string;
  readonly algorithm: KeyAlgorithm;
  /** WebCrypto-importable public key: Ed25519 raw/SPKI base64url or JWK { kty: "OKP", crv: "Ed25519", x }; webauthn-es256 JWK { kty: "EC", crv: "P-256", x, y } (or raw/SPKI base64url). */
  readonly public_key: SignerPublicKey;
  readonly credential_id?: string;
  readonly roles: readonly Role[];
  /** Inclusive epoch ms lower bound for key validity. */
  readonly notBefore?: number;
  /** Inclusive epoch ms upper bound for key validity. */
  readonly notAfter?: number;
  /** When true, key is revoked under this policy. */
  readonly revoked?: boolean;
  /** Optional epoch ms revocation timestamp. */
  readonly revokedAt?: number;
  /** Optional explicit 1-hop delegation issuer authority (never implied by roles). */
  readonly delegation?: DelegationAuthority;
  /** Optional canonical approval scope symbols this signer is authorized to satisfy. */
  readonly approvalScopes?: readonly string[];
}

export interface ApprovalGate {
  readonly scope: string;
  readonly k: number;
  readonly roles?: readonly Role[];
  readonly refs?: readonly string[];
  readonly requireWebAuthn?: boolean;
  readonly deviceBoundOnly?: boolean;
  readonly distinctFromAuthor?: boolean;
}

export interface PolicySource {
  readonly bedstoneId: string;
  readonly artifactDigest: string;
  readonly profile?: string;
}

export interface QuorumRule {
  readonly k: number;
  readonly roles?: readonly Role[];
  readonly distinctFromAuthor?: boolean;
}

export interface EmergencyRevocationRule {
  readonly k: number;
  readonly roles: readonly Role[];
}

export interface CheckpointPolicy {
  readonly signerIds: readonly string[];
  readonly k?: number;
}

export interface PathRule {
  readonly prefix: string;
  readonly allowedRoles: readonly Role[];
}

export interface Policy {
  readonly signers: Readonly<Record<string, SignerEntry>>;
  readonly promotionQuorum: QuorumRule;
  readonly policyQuorum?: QuorumRule;
  readonly emergencyRevocation?: EmergencyRevocationRule;
  readonly protectedRefs?: readonly string[];
  readonly commitRolesByRef?: Readonly<Record<string, readonly Role[]>>;
  readonly pathRules?: readonly PathRule[];
  readonly kindRoles?: Readonly<Partial<Record<KindRolesArtifactKind, readonly Role[]>>>;
  readonly deviceBoundOnly?: boolean;
  readonly approvalGates?: readonly ApprovalGate[];
  readonly approvalGateExecutorRoles?: readonly Role[];
  readonly policySource?: PolicySource;
  readonly checkpointPolicy?: CheckpointPolicy;
}

export interface Ed25519Signature {
  readonly algorithm: "ed25519";
  readonly signer_id: string;
  /** Base64url 64-byte Ed25519 signature over UTF-8 bytes of artifact_digest. */
  readonly signature: string;
}

export interface WebAuthnEs256Signature {
  readonly algorithm: "webauthn-es256";
  readonly signer_id: string;
  readonly credential_id?: string;
  /** Base64url WebAuthn authenticatorData bytes (>= 37 bytes). */
  readonly authenticator_data: string;
  /** Base64url UTF-8 JSON bytes of clientDataJSON. */
  readonly client_data_json: string;
  /** Base64url ASN.1 DER ECDSA P-256 signature. */
  readonly signature: string;
}

export type DirectArtifactSignature = Ed25519Signature | WebAuthnEs256Signature;

export interface DelegationCertificateUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly type: "delegation_cert";
  readonly bedstone_id: string;
  readonly issuer_id: string;
  readonly policy_ref: string;
  readonly delegate_id: string;
  readonly delegate_algorithm: "ed25519";
  readonly delegate_public_key: string | Ed25519PublicKeyJwk;
  readonly allowed_kinds: readonly DelegatableArtifactKind[];
  readonly allowed_path_prefixes?: readonly string[];
  readonly allowed_target_refs?: readonly string[];
  readonly allowed_base_commits?: readonly string[];
  readonly max_stage_ttl_ms?: number;
  readonly issued_at: number;
  readonly not_before: number;
  readonly not_after: number;
  readonly claims?: Readonly<Record<string, string>>;
}

export interface DelegationCertificate extends DelegationCertificateUnsigned {
  readonly issuer_signature: Ed25519Signature | WebAuthnEs256Signature;
}

export interface DelegatedEd25519Signature {
  readonly algorithm: "delegated-ed25519";
  readonly signer_id: string;
  readonly delegation: DelegationCertificate;
  readonly signature: string;
}

export type ArtifactSignature =
  | Ed25519Signature
  | WebAuthnEs256Signature
  | DelegatedEd25519Signature;

export interface VerifiedDelegationAttribution {
  readonly issuerId: string;
  readonly delegateId: string;
  readonly certDigest: string;
  readonly claims?: Readonly<Record<string, string>>;
}

export interface InceptionManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "inception";
  readonly signed_at: number;
  readonly rp_id: string;
  readonly allowed_origins: readonly string[];
  readonly policy: Policy;
  readonly initial_tree?: FileTree;
  readonly tree_digest?: string;
  readonly metadata?: Readonly<Record<string, string>>;
}

export interface PolicyManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "policy";
  readonly bedstone_id: string;
  readonly ref: string;
  readonly parents: readonly string[];
  readonly policy_ref?: string;
  readonly signed_at: number;
  readonly policy: Policy;
  readonly reason?: string;
}

export interface CommitManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "commit";
  readonly bedstone_id: string;
  readonly ref: string;
  readonly parents: readonly string[];
  readonly policy_ref?: string;
  readonly signed_at: number;
  readonly tree: FileTree;
  readonly tree_digest: string;
  readonly message: string;
  readonly trailers?: Readonly<Record<string, string>>;
}

export interface StageManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "stage";
  readonly bedstone_id: string;
  readonly policy_ref: string;
  readonly stage_id: string;
  readonly base_commit: string;
  readonly parents: readonly string[];
  readonly signed_at: number;
  readonly tree: FileTree;
  readonly tree_digest: string;
  readonly summary: string;
  readonly ttl_ms?: number;
  readonly target_ref?: string;
}

export interface PromoteManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "promote";
  readonly bedstone_id: string;
  readonly ref: string;
  readonly parents: readonly string[];
  readonly policy_ref?: string;
  readonly signed_at: number;
  readonly stage_digest: string;
  readonly approval_digests?: readonly string[];
  readonly tree?: FileTree;
  readonly tree_digest: string;
  readonly message?: string;
}

export type TicketFieldValue = string | number | boolean | null;

export interface TicketDeltaManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "ticket_delta";
  readonly bedstone_id: string;
  readonly policy_ref: string;
  readonly parents: readonly string[];
  readonly signed_at: number;
  readonly ticket_id: string;
  readonly prev_ticket_delta?: string;
  readonly title?: string;
  readonly status?: TicketStatus;
  readonly fields?: Readonly<Record<string, TicketFieldValue>>;
  readonly linked_digests?: readonly string[];
  readonly comment?: string;
}

export interface NoteManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "note";
  readonly bedstone_id: string;
  readonly policy_ref: string;
  readonly parents: readonly string[];
  readonly signed_at: number;
  readonly title?: string;
  readonly body: string;
  readonly target_digests?: readonly string[];
  readonly tags?: readonly string[];
}

export interface AlertManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "alert";
  readonly bedstone_id: string;
  readonly policy_ref: string;
  readonly parents: readonly string[];
  readonly signed_at: number;
  readonly severity: AlertSeverity;
  readonly code: string;
  readonly message: string;
  readonly target_digests: readonly string[];
  readonly evidence_ref?: string;
  readonly resolves_alert?: string;
}

export interface ApprovalManifestUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly kind: "approval";
  readonly bedstone_id: string;
  readonly policy_ref: string;
  readonly parents: readonly string[];
  readonly signed_at: number;
  readonly target_digest: string;
  readonly decision: ApprovalDecision;
  readonly scope?: string;
  readonly comment?: string;
}

export type UnsignedArtifact =
  | InceptionManifestUnsigned
  | PolicyManifestUnsigned
  | CommitManifestUnsigned
  | StageManifestUnsigned
  | PromoteManifestUnsigned
  | TicketDeltaManifestUnsigned
  | NoteManifestUnsigned
  | AlertManifestUnsigned
  | ApprovalManifestUnsigned;

export type WithSignatures<T extends UnsignedArtifact> = T & {
  readonly signatures: readonly ArtifactSignature[];
};

export type InceptionArtifact = WithSignatures<InceptionManifestUnsigned>;
export type PolicyArtifact = WithSignatures<PolicyManifestUnsigned>;
export type CommitArtifact = WithSignatures<CommitManifestUnsigned>;
export type StageArtifact = WithSignatures<StageManifestUnsigned>;
export type PromoteArtifact = WithSignatures<PromoteManifestUnsigned>;
export type TicketDeltaArtifact = WithSignatures<TicketDeltaManifestUnsigned>;
export type NoteArtifact = WithSignatures<NoteManifestUnsigned>;
export type AlertArtifact = WithSignatures<AlertManifestUnsigned>;
export type ApprovalArtifact = WithSignatures<ApprovalManifestUnsigned>;

export type SignedArtifact =
  | InceptionArtifact
  | PolicyArtifact
  | CommitArtifact
  | StageArtifact
  | PromoteArtifact
  | TicketDeltaArtifact
  | NoteArtifact
  | AlertArtifact
  | ApprovalArtifact;

export interface VerifiedArtifactEntry {
  readonly seq: number;
  readonly digest: string;
  readonly artifact: SignedArtifact;
  readonly verifiedSigners: readonly string[];
  readonly delegation?: VerifiedDelegationAttribution;
}

export interface StageProjection {
  readonly digest: string;
  readonly stageId: string;
  readonly baseCommit: string;
  readonly policyRef: string;
  readonly tree: FileTree;
  readonly treeDigest: string;
  readonly summary: string;
  readonly authorIds: readonly string[];
  readonly signedAt: number;
  readonly ttlMs?: number;
  readonly targetRef?: string;
  readonly status: "open" | "promoted" | "superseded";
  readonly promotedByDigest?: string;
  readonly delegation?: VerifiedDelegationAttribution;
}

export interface TicketComment {
  readonly digest: string;
  readonly authorIds: readonly string[];
  readonly body: string;
  readonly signedAt: number;
  readonly delegation?: VerifiedDelegationAttribution;
}

export interface TicketProjection {
  readonly ticketId: string;
  readonly title: string;
  readonly status: TicketStatus;
  readonly fields: Readonly<Record<string, TicketFieldValue>>;
  readonly linkedDigests: readonly string[];
  readonly comments: readonly TicketComment[];
  readonly deltas: readonly string[];
  readonly lastDeltaDigest?: string;
  readonly createdAt: number;
  readonly updatedAt: number;
  readonly delegation?: VerifiedDelegationAttribution;
}

export interface NoteProjection {
  readonly digest: string;
  readonly policyRef: string;
  readonly title?: string;
  readonly body: string;
  readonly targetDigests: readonly string[];
  readonly tags: readonly string[];
  readonly authorIds: readonly string[];
  readonly signedAt: number;
  readonly delegation?: VerifiedDelegationAttribution;
}

export interface AlertProjection {
  readonly digest: string;
  readonly policyRef: string;
  readonly severity: AlertSeverity;
  readonly code: string;
  readonly message: string;
  readonly targetDigests: readonly string[];
  readonly evidenceRef?: string;
  readonly resolvesAlert?: string;
  readonly resolved: boolean;
  readonly resolvedByDigest?: string;
  readonly authorIds: readonly string[];
  readonly signedAt: number;
  readonly delegation?: VerifiedDelegationAttribution;
}

export interface ApprovalProjection {
  readonly digest: string;
  readonly policyRef: string;
  readonly targetDigest: string;
  readonly decision: ApprovalDecision;
  readonly scope?: string;
  readonly comment?: string;
  readonly approverIds: readonly string[];
  readonly algorithm: KeyAlgorithm;
  readonly deviceBound: boolean;
  readonly signedAt: number;
}

export interface StageGateApprovalDetail {
  readonly digest: string;
  readonly signerId: string;
  readonly algorithm: KeyAlgorithm;
  readonly deviceBound: boolean;
  readonly signedAt: number;
}

export interface StageGateStatus {
  readonly scope: string;
  readonly required: number;
  readonly achieved: number;
  readonly satisfied: boolean;
  readonly requireWebAuthn: boolean;
  readonly deviceBoundOnly: boolean;
  readonly distinctFromAuthor: boolean;
  readonly approvals: readonly StageGateApprovalDetail[];
  readonly rejectedBy: readonly string[];
}

export interface StageGateEvaluation {
  readonly bedstoneId: string;
  /** Every applicable gate is satisfied and the stage is not rejected. Says nothing about expiry or the ref head. */
  readonly ready: boolean;
  /** An unsatisfied gate, or a stage no gate applies to, has an active rejection. */
  readonly rejected: boolean;
  readonly stageDigest: string;
  readonly targetRef: string;
  readonly missingScopes: readonly string[];
  readonly gates: readonly StageGateStatus[];
  /** Active rejections of a stage no gate applies to, in log order. Empty when gates apply. */
  readonly ungatedRejectionDigests: readonly string[];
}

export interface UnmetGateDetail {
  readonly scope: string;
  readonly required: number;
  readonly achieved: number;
  readonly distinctFromAuthor: boolean;
}

export type ExplainNextAction =
  | {
      readonly kind: "request_approval";
      readonly scope: string;
    }
  | {
      readonly kind: "promote";
      readonly stageDigest: string;
      readonly ref?: string;
    }
  | {
      readonly kind: "restage";
      readonly ref: string;
      readonly head: string;
    }
  | {
      readonly kind: "collect_quorum_signatures";
      readonly required: number;
      readonly achieved: number;
      readonly roles?: readonly Role[];
    };

export interface RepoProjection {
  readonly bedstoneId: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly refs: Readonly<Record<string, string>>;
  readonly trees: Readonly<Record<string, FileTree>>;
  readonly activePolicy: Policy;
  readonly activePolicyDigest: string;
  readonly policyByRef: Readonly<Record<string, Policy>>;
  readonly policyDigestByRef: Readonly<Record<string, string>>;
  readonly policyAtArtifact: Readonly<Record<string, Policy>>;
  readonly policyDigestAtArtifact: Readonly<Record<string, string>>;
  readonly stages: Readonly<Record<string, StageProjection>>;
  readonly tickets: Readonly<Record<string, TicketProjection>>;
  readonly notes: readonly NoteProjection[];
  readonly alerts: Readonly<Record<string, AlertProjection>>;
  readonly approvals: readonly ApprovalProjection[];
}

export interface VerifiedRepoState extends RepoProjection {
  readonly inceptionDigest: string;
  readonly artifacts: readonly VerifiedArtifactEntry[];
  readonly artifactByDigest: Readonly<Record<string, VerifiedArtifactEntry>>;
}

export const PERMANENT_NON_BRANCH_KINDS = [
  "ticket_delta",
  "note",
  "alert",
  "approval",
] as const;

export type PermanentNonBranchKind =
  (typeof PERMANENT_NON_BRANCH_KINDS)[number];

export interface CheckpointTimestampProof {
  readonly authority: string;
  readonly token: string;
}

export interface CheckpointUnsigned {
  readonly format: typeof FORMAT_VERSION;
  readonly type: "checkpoint";
  readonly bedstone_id: string;
  /** Independent, strictly monotonically increasing version (1, 2, 3, ...). NEVER decremented by gcStages(). */
  readonly checkpoint_version: number;
  /** Digest of the immediately preceding checkpoint (omitted iff checkpoint_version === 1). */
  readonly prev_checkpoint_digest?: string;
  readonly signed_at: number;
  /** Policy digest authorizing checkpoint signers (must equal active_policy_digest). */
  readonly policy_ref: string;
  readonly active_policy_digest: string;
  /** Complete map of committed ref heads (ref -> digest). */
  readonly refs: Readonly<Record<string, string>>;
  /** SHA-256 of canonical JCS log-ordered array of digests of all permanent non-branch artifacts (ticket_delta, note, alert, approval). Deliberately excludes GC-able unpromoted stages! */
  readonly permanent_non_branch_digest: string;
  readonly permanent_non_branch_count: number;
  /** Optional informational digest of currently open stages (not required to be monotonic across GC). */
  readonly open_stages_digest?: string;
  /** Optional trusted timestamp anchor (always optional; never required by default). */
  readonly timestamp_proof?: CheckpointTimestampProof;
}

export interface SignedCheckpoint extends CheckpointUnsigned {
  readonly signatures: readonly DirectArtifactSignature[];
}

export interface PinnedCheckpoint {
  readonly bedstoneId: string;
  readonly checkpointVersion: number;
  readonly checkpointDigest: string;
  readonly activePolicyDigest: string;
  readonly refs: Readonly<Record<string, string>>;
  readonly permanentNonBranchCount: number;
  readonly permanentNonBranchDigest: string;
}

export interface PermanentNonBranchDigest {
  readonly digest: string;
  readonly count: number;
}

export interface VerifiedCheckpointResult {
  readonly checkpointDigest: string;
  readonly checkpoint: SignedCheckpoint;
  readonly nextPin: PinnedCheckpoint;
  readonly verifiedSigners: readonly string[];
}

export const BEDSTONE_ID_PREFIX = "bedstone:" as const;

export function formatBedstoneId(inceptionDigest: string): string {
  return `${BEDSTONE_ID_PREFIX}${inceptionDigest}`;
}

export function parseBedstoneId(bedstoneId: string): string | null {
  if (!bedstoneId.startsWith(BEDSTONE_ID_PREFIX)) {
    return null;
  }
  const digest = bedstoneId.slice(BEDSTONE_ID_PREFIX.length);
  if (!/^[0-9a-f]{64}$/.test(digest)) {
    return null;
  }
  return digest;
}
