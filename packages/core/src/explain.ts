import { changeBounds, describeChanges, type Change, type ChangeBounds, type ContentChanges, type EvidenceGap } from "./changes.js";
import { boolean, defined, integer, object, oneOf, own } from "./checks.js";
import { compareCodeUnits } from "./encoding.js";
import { err, invalid, ok, type NextAction, type Result } from "./errors.js";
import { digest as digestShape } from "./grammar.js";
import { isTimestamp, summarizeGates, type EvaluationContext, type GateReport, type GateSummary } from "./gates.js";
import { isDeviceBound, keyMaterials, keyProfile, sameKey } from "./keys.js";
import { allowedProfiles, holdsRole, isInWindow, isProfileAllowed, kindRoles } from "./policy.js";
import {
  attributionOf,
  authorKeyIds,
  computeStateFingerprint,
  entriesOf,
  governingPolicy,
  isDelegationRevoked,
  isKeyRevoked,
  isTreeArtifact,
  issuerAtIssue,
  laneKey,
  policyRefOf,
  requireEntry,
  resolveSubject,
  treeOf,
  type ContentArtifact,
  type RepositoryState,
  type VerifiedEntry,
} from "./state.js";
import type {
  ApprovalArtifact,
  Artifact,
  ArtifactKind,
  Attachment,
  BlobSource,
  CommitArtifact,
  DelegatableKind,
  DelegationArtifact,
  DelegationAttribution,
  ExternalTarget,
  FileTree,
  InceptionArtifact,
  KeyProfile,
  LogEntry,
  Policy,
  PolicyArtifact,
  PromoteArtifact,
  RecordArtifact,
  RefMode,
  RevocationArtifact,
  StageArtifact,
  StringMap,
  Subject,
} from "./types.js";

export const EXPLAIN_SCHEMA_VERSION = 2;

const SOURCES = ["local", "bundle", "remote"] as const;

export type ExplainSource = (typeof SOURCES)[number];

export type ExplainStatus =
  | "integrated"
  | "superseded"
  | "expired"
  | "head_advanced"
  | "rejected"
  | "awaiting_approval"
  | "ready_to_promote"
  | "promoted"
  | "committed"
  | "approved"
  | "active"
  | "historical"
  | "recorded"
  | "revoked"
  | "inactive";

/** What the caller established about the checkpoint of this state (§15). */
export interface ExplainCheckpoint {
  readonly status: "verified" | "absent" | "present_unverified";
  readonly digest?: string;
  readonly version?: number;
  /** Whether the checkpoint was verified against a pin. */
  readonly pinned?: boolean;
}

export interface ExplainInput {
  readonly state: RepositoryState;
  readonly subject: Subject;
  readonly asOfMs: number;
  readonly source: ExplainSource;
  readonly expectedId?: string;
  readonly checkpoint?: ExplainCheckpoint;
  readonly bounds?: Partial<ChangeBounds>;
  readonly blobs?: BlobSource;
}

export interface ExplainSubject {
  readonly kind: ArtifactKind;
  readonly digest: string;
  readonly seq: number;
  readonly signedAt: number;
  readonly authorKeyIds: readonly string[];
  readonly delegation?: DelegationAttribution;
  readonly requestedRef?: string;
  readonly ref?: string;
  readonly refMode?: RefMode;
  readonly stageId?: string;
  readonly sourceStages?: readonly string[];
  readonly targetDigest?: string;
  readonly topic?: string;
  readonly series?: string;
}

export interface ExplainBasis {
  readonly source: ExplainSource;
  readonly evaluation: "open_stage" | "historical_promotion" | "historical_commit" | "decision" | "artifact";
  readonly asOfMs: number;
  readonly repoId: string;
  readonly repositoryVerified: true;
  readonly expectedIdMatched: true | null;
  readonly checkpoint: ExplainCheckpoint["status"];
  readonly checkpointDigest?: string;
  readonly checkpointVersion?: number;
  readonly freshness: "pinned" | "unpinned" | "unknown";
  readonly stateFingerprint: string;
  readonly evaluatedPolicy: string;
  readonly policySignerKeyIds: readonly string[];
  readonly baseCommit?: string;
  readonly head?: string;
  readonly headMatchesBase?: boolean;
  readonly stagePolicy?: string;
  readonly integratedBy?: string;
}

export interface ExplainPromotion {
  readonly promoteDigest: string;
  readonly seq: number;
  readonly signedAt: number;
  readonly resultingRef: string;
  readonly refMode: RefMode;
  readonly sourceStages: readonly string[];
  readonly stageAuthorKeyIds: readonly string[];
  readonly stageDelegation?: DelegationAttribution;
  readonly lineage?: readonly string[];
  readonly executorKeyIds: readonly string[];
  readonly governingPolicy: string;
  readonly approvalDigests: readonly string[];
  readonly message?: string;
}

export interface ExplainDecision {
  readonly verdict: "approved" | "rejected";
  readonly scope?: string;
  readonly targetDigest: string;
  readonly targetKind: ArtifactKind;
  readonly targetStatus: ExplainStatus;
  readonly comment?: string;
  readonly approverKeyId: string;
  readonly profile: KeyProfile;
  readonly deviceBound: boolean;
}

export interface PolicyDetails {
  readonly keyIds: readonly string[];
  readonly revokedKeyIds: readonly string[];
  readonly allowedKeyTypes: readonly KeyProfile[];
  readonly allowedKeyTypesByKind?: Policy["allowedKeyTypesByKind"];
  /** The origins in force under the policy (§3.6). */
  readonly allowedOrigins: readonly string[];
  readonly policySource?: Policy["policySource"];
  readonly forkedFrom?: InceptionArtifact["forkedFrom"];
  readonly replacedBy?: string;
}

export interface RecordDetails {
  readonly schema?: string;
  readonly targetDigests: readonly string[];
  readonly pinned: readonly string[];
  readonly attachments: readonly Attachment[];
  readonly externalTargets?: readonly ExternalTarget[];
  readonly ephemeral?: true;
  readonly lane?: { readonly head: string; readonly length: number; readonly position: number };
}

export type InactiveReason =
  | "issuer_missing"
  | "issuer_rotated"
  | "delegation_role_removed"
  | "key_type_not_allowed"
  | "issuer_outside_window"
  | "not_yet_valid";

export interface DelegationDetails {
  readonly issuerKeyId: string;
  readonly delegateKeyId: string;
  readonly delegateProfile: KeyProfile;
  readonly allowedKinds: readonly DelegatableKind[];
  readonly notBefore: number;
  readonly expiresAt: number;
  readonly claims?: StringMap;
  readonly revokedBy?: string;
  readonly inactiveReason?: InactiveReason;
}

export interface RevocationDetails {
  readonly keyIds: readonly string[];
  readonly delegations: readonly string[];
  readonly cascadedDelegations: readonly string[];
}

export type ExplainedEntry = LogEntry & { readonly index?: number };

/** The result of §19.2. */
export interface Explanation {
  readonly schemaVersion: typeof EXPLAIN_SCHEMA_VERSION;
  readonly subject: ExplainSubject;
  readonly basis: ExplainBasis;
  readonly status: ExplainStatus;
  readonly durable: boolean;
  readonly changes: readonly Change[];
  readonly entries: readonly ExplainedEntry[];
  readonly gates: readonly GateReport[];
  readonly implicitGate?: GateReport;
  readonly nextActions: readonly NextAction[];
  readonly evidenceGaps: readonly EvidenceGap[];
  readonly truncated: boolean;
  readonly extensions: Readonly<Record<string, never>>;
  readonly promotion?: ExplainPromotion;
  readonly decision?: ExplainDecision;
  readonly details?: PolicyDetails | RecordDetails | DelegationDetails | RevocationDetails;
}

const sourceShape = oneOf(SOURCES);
const checkpointShape = object(
  { status: oneOf(["verified", "absent", "present_unverified"]) },
  { digest: digestShape, version: integer(1), pinned: boolean },
);

/** The members of a result that depend on the kind of the subject. */
type Findings = Pick<Explanation, "status"> &
  Partial<Omit<Explanation, "schemaVersion" | "subject" | "basis" | "durable" | "extensions">> & {
    readonly basis: Pick<ExplainBasis, "evaluation" | "evaluatedPolicy"> & Partial<ExplainBasis>;
  };

interface Reader {
  readonly state: RepositoryState;
  readonly asOfMs: number;
  readonly bounds: ChangeBounds;
  readonly blobs: BlobSource | undefined;
}

/**
 * Explains one artifact: what it is, what it changed, and its standing at `asOfMs` (§19). It is a
 * pure function of its input and never reads a clock.
 */
export async function explainArtifact(input: ExplainInput): Promise<Result<Explanation>> {
  const { state, subject, asOfMs, source, expectedId, checkpoint = { status: "absent" } } = input;
  if (!isTimestamp(asOfMs)) return err(invalid("asOfMs is a timestamp", "asOfMs"));
  const malformed = sourceShape(source, "source") ?? checkpointShape(defined(checkpoint), "checkpoint");
  if (malformed) return err(invalid(malformed.message, malformed.path));
  const bounds = changeBounds(input.bounds);
  if (!bounds.ok) return bounds;
  if (expectedId !== undefined && expectedId !== state.repoId) {
    return err({
      code: "DigestMismatch",
      message: "This is not the expected repository",
      expected: expectedId,
      actual: state.repoId,
    });
  }
  const resolved = resolveSubject(state, subject);
  if (!resolved.ok) return resolved;
  const entry = state.entries.get(resolved.value.digest)!;
  const reader: Reader = { state, asOfMs, bounds: bounds.value, blobs: input.blobs };
  const findings = await examine(reader, entry);
  if (!findings.ok) return findings;
  const { basis, ...rest } = findings.value;
  return ok({
    schemaVersion: EXPLAIN_SCHEMA_VERSION,
    subject: describeSubject(state, entry, resolved.value.ref),
    basis: {
      source,
      asOfMs,
      repoId: state.repoId,
      repositoryVerified: true,
      expectedIdMatched: expectedId === undefined ? null : true,
      checkpoint: checkpoint.status,
      ...(checkpoint.digest !== undefined ? { checkpointDigest: checkpoint.digest } : {}),
      ...(checkpoint.version !== undefined ? { checkpointVersion: checkpoint.version } : {}),
      freshness: checkpoint.pinned === undefined ? "unknown" : checkpoint.pinned ? "pinned" : "unpinned",
      stateFingerprint: computeStateFingerprint(state).stateFingerprint,
      policySignerKeyIds: authorKeyIds(state.entries.get(basis.evaluatedPolicy)!.artifact),
      ...basis,
    },
    durable: state.durableAt.has(entry.digest),
    changes: [],
    entries: [],
    gates: [],
    nextActions: [],
    evidenceGaps: [],
    truncated: false,
    extensions: {},
    ...rest,
  });
}

function describeSubject(
  state: RepositoryState,
  { digest, seq, artifact }: VerifiedEntry,
  requestedRef: string | undefined,
): ExplainSubject {
  const delegation = attributionOf(state, artifact);
  return {
    kind: artifact.kind,
    digest,
    seq,
    signedAt: artifact.signedAt,
    authorKeyIds: authorKeyIds(artifact),
    ...(delegation ? { delegation } : {}),
    ...(requestedRef !== undefined ? { requestedRef } : {}),
    ...subjectMembers(artifact),
  };
}

function subjectMembers(artifact: Artifact): Partial<ExplainSubject> {
  switch (artifact.kind) {
    case "commit":
    case "promote":
      return { ref: artifact.ref, refMode: artifact.refMode };
    case "stage":
      return {
        ref: artifact.targetRef,
        refMode: artifact.refMode,
        ...(artifact.stageId !== undefined ? { stageId: artifact.stageId } : {}),
        ...(artifact.sourceStages ? { sourceStages: artifact.sourceStages } : {}),
      };
    case "approval":
      return { targetDigest: artifact.targetDigest };
    case "record":
      return { topic: artifact.topic, ...(artifact.series !== undefined ? { series: artifact.series } : {}) };
    default:
      return {};
  }
}

type EntryOf<T extends Artifact> = VerifiedEntry<T>;

async function examine(reader: Reader, entry: VerifiedEntry): Promise<Result<Findings>> {
  const { state } = reader;
  const { artifact } = entry;
  const governed = { evaluation: "artifact", evaluatedPolicy: policyRefOf(entry) } as const;
  switch (artifact.kind) {
    case "stage": {
      const stage = entry as EntryOf<StageArtifact>;
      const { promotedBy } = state.stages.get(entry.digest)!;
      return promotedBy === undefined
        ? examineOpenStage(reader, stage)
        : examinePromotion(reader, state.entries.get(promotedBy) as EntryOf<PromoteArtifact>, stage);
    }
    case "promote": {
      const first = state.entries.get(artifact.sourceStages[0]!) as EntryOf<StageArtifact>;
      return examinePromotion(reader, entry as EntryOf<PromoteArtifact>, first, { asPromotion: true });
    }
    case "commit":
      return examineCommit(reader, entry as EntryOf<CommitArtifact>);
    case "approval":
      return ok(examineDecision(reader, entry as EntryOf<ApprovalArtifact>));
    case "inception":
    case "policy": {
      const content = artifact.kind === "inception" ? await treeChanges(reader, {}, artifact.tree) : ok({});
      if (!content.ok) return content;
      return ok({
        basis: governed,
        status: state.activePolicyDigest === entry.digest ? "active" : "historical",
        ...content.value,
        details: policyDetails(state, entry as EntryOf<InceptionArtifact | PolicyArtifact>),
      });
    }
    case "record":
      return ok({ basis: governed, status: "recorded", details: recordDetails(state, entry as EntryOf<RecordArtifact>) });
    case "delegation":
      return ok(examineDelegation(reader, entry as EntryOf<DelegationArtifact>));
    case "revocation":
      return ok({
        basis: governed,
        status: "recorded",
        details: revocationDetails(state, entry as EntryOf<RevocationArtifact>),
      });
  }
}

function treeChanges({ blobs, bounds }: Reader, before: FileTree, after: FileTree): Promise<Result<ContentChanges>> {
  return describeChanges(before, after, blobs, bounds);
}

function logContent(
  { bounds }: Reader,
  entries: readonly LogEntry[],
  firstIndex?: number,
): Pick<Findings, "entries" | "truncated"> {
  return {
    entries: entries
      .slice(0, bounds.maxChanges)
      .map((entry, i) => ({ ...(firstIndex !== undefined ? { index: firstIndex + i } : {}), ...entry })),
    truncated: entries.length > bounds.maxChanges,
  };
}

/** What a commit, promotion, or stage did to its ref (§19.4). */
async function contentOf(
  reader: Reader,
  artifact: CommitArtifact | PromoteArtifact | StageArtifact,
  firstIndex?: number,
): Promise<Result<Partial<Findings>>> {
  const { state } = reader;
  if (artifact.refMode === "log") return ok(logContent(reader, entriesOf(state, artifact), firstIndex));
  const before = state.getEntry(artifact.kind === "stage" ? artifact.baseCommit : artifact.parents[0]!)!.artifact;
  const beforeTree = isTreeArtifact(before) ? treeOf(state, before as ContentArtifact) : {};
  return treeChanges(reader, beforeTree, treeOf(state, artifact));
}

function gatesOf({ gates, implicitGate }: GateSummary): Pick<Explanation, "gates" | "implicitGate"> {
  return { gates, ...(implicitGate ? { implicitGate } : {}) };
}

/** The gates of an open stage under the active policy, as `evaluateStageGates` evaluates them (§8.8). */
function openStageGates({ state, asOfMs }: Reader, { digest }: EntryOf<StageArtifact>): GateSummary {
  const context: EvaluationContext = {
    state,
    stageDigest: digest,
    policy: state.activePolicy,
    at: asOfMs,
    bound: state.log.length,
  };
  return summarizeGates(context);
}

async function examineOpenStage(reader: Reader, entry: EntryOf<StageArtifact>): Promise<Result<Findings>> {
  const { state } = reader;
  const { digest, artifact: stage } = entry;
  const content = await contentOf(reader, stage);
  if (!content.ok) return content;
  const summary = openStageGates(reader, entry);
  const head = state.getRef(stage.targetRef)?.head;
  const { integratedBy } = state.stages.get(digest)!;
  return ok({
    basis: {
      evaluation: "open_stage",
      evaluatedPolicy: state.activePolicyDigest,
      baseCommit: stage.baseCommit,
      ...(head !== undefined ? { head } : {}),
      headMatchesBase: head === stage.baseCommit,
      stagePolicy: stage.policyRef,
      ...(integratedBy !== undefined ? { integratedBy } : {}),
    },
    ...openStageStanding(reader, entry, summary),
    ...content.value,
    ...gatesOf(summary),
  });
}

/** The first row of the open stage precedence that holds (§19.3). */
function openStageStanding(
  { state, asOfMs }: Reader,
  { digest, position, artifact: stage }: EntryOf<StageArtifact>,
  { rejected, ready, missingScopes }: GateSummary,
): Pick<Explanation, "status" | "nextActions"> {
  const ref = stage.targetRef;
  const head = state.getRef(ref)?.head;
  const restage: readonly NextAction[] = [{ kind: "restage", ref, ...(head !== undefined ? { head } : {}) }];
  if (state.stages.get(digest)!.integratedBy !== undefined) return { status: "integrated", nextActions: [] };
  if (stage.refMode === "tree") {
    const superseded = state.log
      .slice(position + 1)
      .some(({ artifact }) => artifact.kind === "promote" && artifact.ref === ref && artifact.parents[0] === stage.baseCommit);
    if (superseded) return { status: "superseded", nextActions: restage };
  }
  if (stage.ttlMs !== undefined && stage.signedAt + stage.ttlMs <= asOfMs) return { status: "expired", nextActions: restage };
  if (stage.refMode === "tree" && head !== undefined && head !== stage.baseCommit) {
    return { status: "head_advanced", nextActions: restage };
  }
  if (rejected) return { status: "rejected", nextActions: [] };
  return ready
    ? { status: "ready_to_promote", nextActions: [{ kind: "promote", stageDigest: digest, ref }] }
    : {
        status: "awaiting_approval",
        nextActions: missingScopes.map((scope) => ({ kind: "request_approval", scope })),
      };
}

/** Explains a promotion, or a promoted stage, from the log up to the promotion (§19.3). */
async function examinePromotion(
  reader: Reader,
  { digest, seq, position, artifact: promote }: EntryOf<PromoteArtifact>,
  stage: EntryOf<StageArtifact>,
  { asPromotion = false }: { readonly asPromotion?: boolean } = {},
): Promise<Result<Findings>> {
  const { state } = reader;
  let firstIndex: number | undefined;
  if (promote.refMode === "log") {
    firstIndex = promote.logLength - entriesOf(state, promote).length;
    for (const source of asPromotion ? [] : promote.sourceStages.slice(0, promote.sourceStages.indexOf(stage.digest))) {
      firstIndex += entriesOf(state, requireEntry(state, source, "stage").artifact).length;
    }
  }
  const content = await contentOf(reader, asPromotion ? promote : stage.artifact, firstIndex);
  if (!content.ok) return content;
  const context: EvaluationContext = {
    state,
    stageDigest: stage.digest,
    policy: governingPolicy(state, promote),
    at: promote.signedAt,
    bound: position,
    candidates: new Set(promote.approvalDigests),
  };
  const baseCommit = asPromotion ? promote.parents[0] : stage.artifact.baseCommit;
  const stageDelegation = attributionOf(state, stage.artifact);
  const lineage = [...state.stages.get(stage.digest)!.lineage].sort(
    (a, b) => state.entries.get(a)!.position - state.entries.get(b)!.position,
  );
  return ok({
    basis: {
      evaluation: "historical_promotion",
      evaluatedPolicy: promote.policyRef,
      ...(baseCommit !== undefined ? { baseCommit } : {}),
      head: digest,
      stagePolicy: stage.artifact.policyRef,
    },
    status: "promoted",
    ...content.value,
    ...gatesOf(summarizeGates(context)),
    promotion: {
      promoteDigest: digest,
      seq,
      signedAt: promote.signedAt,
      resultingRef: promote.ref,
      refMode: promote.refMode,
      sourceStages: promote.sourceStages,
      stageAuthorKeyIds: authorKeyIds(stage.artifact),
      ...(stageDelegation ? { stageDelegation } : {}),
      ...(lineage.length > 0 ? { lineage } : {}),
      executorKeyIds: authorKeyIds(promote),
      governingPolicy: promote.policyRef,
      approvalDigests: promote.approvalDigests ?? [],
      ...(promote.message !== undefined ? { message: promote.message } : {}),
    },
  });
}

async function examineCommit(reader: Reader, { digest, artifact: commit }: EntryOf<CommitArtifact>): Promise<Result<Findings>> {
  const firstIndex = commit.refMode === "log" ? commit.logLength - commit.entries.length : undefined;
  const content = await contentOf(reader, commit, firstIndex);
  if (!content.ok) return content;
  const [baseCommit] = commit.parents;
  return ok({
    basis: {
      evaluation: "historical_commit",
      evaluatedPolicy: commit.policyRef,
      ...(baseCommit !== undefined ? { baseCommit } : {}),
      head: digest,
    },
    status: "committed",
    ...content.value,
  });
}

function stageStatus(reader: Reader, stage: EntryOf<StageArtifact>): ExplainStatus {
  return reader.state.stages.get(stage.digest)!.promotedBy !== undefined
    ? "promoted"
    : openStageStanding(reader, stage, openStageGates(reader, stage)).status;
}

function examineDecision(reader: Reader, { artifact: approval }: EntryOf<ApprovalArtifact>): Findings {
  const { state } = reader;
  const target = state.entries.get(approval.targetDigest) as EntryOf<StageArtifact>;
  const { keyId } = approval.signers[0]!;
  return {
    basis: { evaluation: "decision", evaluatedPolicy: approval.policyRef },
    status: approval.decision,
    decision: {
      verdict: approval.decision,
      ...(approval.scope !== undefined ? { scope: approval.scope } : {}),
      targetDigest: approval.targetDigest,
      targetKind: target.artifact.kind,
      targetStatus: stageStatus(reader, target),
      ...(approval.comment !== undefined ? { comment: approval.comment } : {}),
      approverKeyId: keyId,
      profile: keyProfile(own(governingPolicy(state, approval).keys, keyId)!),
      deviceBound: isDeviceBound(approval.signatures[0]!),
    },
  };
}

function policyDetails(
  state: RepositoryState,
  { digest, position, artifact }: EntryOf<InceptionArtifact | PolicyArtifact>,
): PolicyDetails {
  const { policy } = artifact;
  const forkedFrom = artifact.kind === "inception" ? artifact.forkedFrom : undefined;
  const keyIds = Object.keys(policy.keys).sort(compareCodeUnits);
  const replacedBy = state.log
    .slice(position + 1)
    .find(({ artifact: later }) => later.kind === "policy" && later.policyRef === digest)?.digest;
  return {
    keyIds,
    revokedKeyIds: keyIds.filter((keyId) => isKeyRevoked(state, policy.keys[keyId]!)),
    // No member of allowedKeyTypesByKind applies to an unnamed kind, so this is the general list.
    allowedKeyTypes: allowedProfiles({ ...policy, allowedKeyTypesByKind: {} }, "stage"),
    ...(policy.allowedKeyTypesByKind ? { allowedKeyTypesByKind: policy.allowedKeyTypesByKind } : {}),
    allowedOrigins: policy.allowedOrigins ?? state.allowedOrigins,
    ...(policy.policySource ? { policySource: policy.policySource } : {}),
    ...(forkedFrom ? { forkedFrom } : {}),
    ...(replacedBy !== undefined ? { replacedBy } : {}),
  };
}

function recordDetails(state: RepositoryState, { digest, position, artifact: record }: EntryOf<RecordArtifact>): RecordDetails {
  const { schema, series, topic, targetDigests, attachments = [], externalTargets, ephemeral } = record;
  const lane = series === undefined ? undefined : state.lanes.get(laneKey(topic, series));
  let place = 0;
  for (let at: string | undefined = digest; at !== undefined; place++) {
    at = requireEntry(state, at, "record").artifact.prevRecordDigest;
  }
  return {
    ...(schema !== undefined ? { schema } : {}),
    targetDigests,
    // A target that became durable at the record's own position was not durable before it.
    pinned: targetDigests.filter((target) => state.durableAt.get(target) === position),
    attachments,
    ...(externalTargets ? { externalTargets } : {}),
    ...(ephemeral ? { ephemeral } : {}),
    ...(lane ? { lane: { head: lane.head, length: lane.length, position: place } } : {}),
  };
}

/** The first row of the delegation precedence that holds (§19.3). */
function examineDelegation({ state, asOfMs }: Reader, { digest, artifact: delegation }: EntryOf<DelegationArtifact>): Findings {
  const { issuerKeyId, delegateKeyId, delegateKey, allowedKinds, notBefore, expiresAt, claims } = delegation;
  const revoked = isDelegationRevoked(state, digest);
  const revokedBy = revoked ? revocationOf(state, digest, delegation) : undefined;
  const expired = asOfMs >= expiresAt;
  const inactiveReason = revoked || expired ? undefined : inactiveReasonOf(state, delegation, asOfMs);
  return {
    basis: { evaluation: "artifact", evaluatedPolicy: state.activePolicyDigest },
    status: revoked ? "revoked" : expired ? "expired" : inactiveReason ? "inactive" : "active",
    details: {
      issuerKeyId,
      delegateKeyId,
      delegateProfile: keyProfile(delegateKey),
      allowedKinds,
      notBefore,
      expiresAt,
      ...(claims ? { claims } : {}),
      ...(revokedBy !== undefined ? { revokedBy } : {}),
      ...(inactiveReason ? { inactiveReason } : {}),
    },
  };
}

/**
 * The revocation that revoked the delegation: the earliest that names it, its issuer key, or its
 * delegate key. These are the routes of `isDelegationRevoked`.
 */
function revocationOf(state: RepositoryState, digest: string, delegation: DelegationArtifact): string | undefined {
  const materials = [issuerAtIssue(state, delegation), delegation.delegateKey].flatMap(keyMaterials);
  const routes = [state.revokedDelegations.get(digest), ...materials.map((material) => state.revokedMaterials.get(material))];
  return routes.flatMap((route) => route ?? []).sort((a, b) => a.position - b.position)[0]?.by;
}

function inactiveReasonOf(
  state: RepositoryState,
  delegation: DelegationArtifact,
  asOfMs: number,
): InactiveReason | undefined {
  const policy = state.activePolicy;
  const issuer = own(policy.keys, delegation.issuerKeyId);
  if (!issuer) return "issuer_missing";
  if (!sameKey(issuer, issuerAtIssue(state, delegation))) return "issuer_rotated";
  if (!holdsRole(issuer, kindRoles(policy, "delegation"))) return "delegation_role_removed";
  const delegateAllowed = delegation.allowedKinds.some((kind) => isProfileAllowed(policy, kind, delegation.delegateKey));
  if (!isProfileAllowed(policy, "delegation", issuer) || !delegateAllowed) return "key_type_not_allowed";
  if (!isInWindow(issuer, asOfMs)) return "issuer_outside_window";
  return asOfMs < delegation.notBefore ? "not_yet_valid" : undefined;
}

function revocationDetails(
  state: RepositoryState,
  { position, artifact: { keyIds = [], delegations = [] } }: EntryOf<RevocationArtifact>,
): RevocationDetails {
  const cascaded = state.log.slice(0, position).filter(
    ({ digest, artifact }) =>
      artifact.kind === "delegation" &&
      !delegations.includes(digest) &&
      isDelegationRevoked(state, digest, position) &&
      !isDelegationRevoked(state, digest, position - 1),
  );
  return { keyIds, delegations, cascadedDelegations: cascaded.map(({ digest }) => digest).sort(compareCodeUnits) };
}
