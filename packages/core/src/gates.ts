import { own } from "./checks.js";
import type { BedstoneError, NextAction, QuorumNotMetError, Result, UnmetGate } from "./errors.js";
import { err, invalid, ok } from "./errors.js";
import { isDigest } from "./grammar.js";
import { isDeviceBound, keyMaterials, keyProfile, sameKey, sharesMaterial } from "./keys.js";
import {
  applicableGates,
  gatesForPaths,
  holdsRole,
  implicitGate,
  isInWindow,
  isProfileAllowed,
  kindRoles,
  promotionQuorum,
  type EffectiveGate,
} from "./policy.js";
import {
  compareDecisions,
  entryOf,
  governingPolicy,
  isKeyRevoked,
  notFound,
  requireEntry,
  treeOf,
  type ContentArtifact,
  type RepositoryState,
  type VerifiedEntry,
} from "./state.js";
import { changedPaths } from "./trees.js";
import type {
  ApprovalArtifact,
  KeyEntry,
  KeyMaterial,
  KeyProfile,
  Policy,
  PromoteArtifact,
  StageArtifact,
} from "./types.js";

type Decision = VerifiedEntry<ApprovalArtifact>;

/** The authors of a stage for `distinctFromAuthor` (§8.5). */
interface Authors {
  readonly keyIds: ReadonlySet<string>;
  readonly materials: ReadonlySet<string>;
}

function authorsOf(state: RepositoryState, stageDigest: string, evaluating: Policy): Authors {
  const keyIds = new Set<string>();
  const materials = new Set<string>();
  const add = (keyId: string, ...keys: readonly (KeyMaterial | undefined)[]): void => {
    keyIds.add(keyId);
    for (const key of keys) {
      for (const material of key ? keyMaterials(key) : []) materials.add(material);
    }
  };
  for (const digest of [stageDigest, ...state.stages.get(stageDigest)!.lineage]) {
    const { artifact } = requireEntry(state, digest, "stage");
    const policies = [governingPolicy(state, artifact), evaluating];
    for (const { keyId, delegation } of artifact.signers) {
      add(keyId, ...policies.map((policy) => own(policy.keys, keyId)));
      if (delegation === undefined) continue;
      const certificate = requireEntry(state, delegation, "delegation").artifact;
      add(certificate.delegateKeyId, certificate.delegateKey);
      add(certificate.issuerKeyId, ...policies.map((policy) => own(policy.keys, certificate.issuerKeyId)));
    }
  }
  return { keyIds, materials };
}

function isAuthor(authors: Authors, key: KeyEntry): boolean {
  return authors.keyIds.has(key.id) || keyMaterials(key).some((material) => authors.materials.has(material));
}

/** The paths a tree-mode stage adds, removes, or changes relative to its base (§8.1). */
export function stagedPaths(state: RepositoryState, stage: StageArtifact): readonly string[] {
  const base = state.getEntry(stage.baseCommit)!.artifact as ContentArtifact;
  return changedPaths(treeOf(state, base), treeOf(state, stage));
}

/** The gates of a policy that apply to a stage (§8.1). */
export function gatesOfStage(state: RepositoryState, policy: Policy, stage: StageArtifact): readonly EffectiveGate[] {
  const gates = applicableGates(policy, stage.targetRef);
  return stage.refMode === "tree" && gates.some(({ pathPrefixes }) => pathPrefixes)
    ? gatesForPaths(gates, stagedPaths(state, stage))
    : gates;
}

/** The inputs that every gate of one evaluation shares (§8.4). */
export interface EvaluationContext {
  readonly state: RepositoryState;
  readonly stageDigest: string;
  readonly policy: Policy;
  /** The evaluation time `t`. */
  readonly at: number;
  /** The host clock, in live mode only (§7.1, live check 4). */
  readonly nowMs?: number;
  /** The last log position whose decisions and revocations are seen. */
  readonly bound: number;
  /** The approvals that may count, or undefined for every decision of the stage. */
  readonly candidates?: ReadonlySet<string>;
}

interface CountedDecision {
  readonly decision: Decision;
  readonly key: KeyEntry;
}

export interface GateOutcome {
  readonly gate: EffectiveGate;
  /** The latest counting approval of each key, in decision order. */
  readonly approvals: readonly CountedDecision[];
  /** The latest active rejection of each key, in decision order. */
  readonly rejections: readonly CountedDecision[];
  readonly satisfied: boolean;
  /** Approvals that fail only the device-bound rule. */
  readonly notDeviceBound: readonly CountedDecision[];
  /** Approvals that fail only because their key is an author of the stage. */
  readonly byAuthors: readonly CountedDecision[];
}

function evaluateGate(context: EvaluationContext, gate: EffectiveGate): GateOutcome {
  const { state, stageDigest, policy, at, nowMs, bound, candidates } = context;
  const decisions = (state.decisions.get(stageDigest) ?? []).filter(({ position }) => position <= bound);
  const authors = gate.distinctFromAuthor ? authorsOf(state, stageDigest, policy) : undefined;
  const approvalRoles = kindRoles(policy, "approval");

  const signedWith = ({ artifact }: Decision): KeyEntry =>
    own(governingPolicy(state, artifact).keys, artifact.signers[0]!.keyId)!;
  /** The signer's entry under the evaluating policy, when it may decide for this gate. */
  const deciderOf = ({ artifact }: Decision): KeyEntry | undefined => {
    const key = own(policy.keys, artifact.signers[0]!.keyId);
    if (!key || isKeyRevoked(state, key, bound)) return undefined;
    if (!holdsRole(key, gate.roles) || !holdsRole(key, approvalRoles)) return undefined;
    return gate.scope === undefined || key.approvalScopes?.includes(gate.scope) ? key : undefined;
  };
  const isRelevantRejection = ({ artifact: { decision, scope } }: Decision): boolean =>
    decision === "rejected" && (scope === undefined || scope === gate.scope);

  // Two decisions are by one key when their signers share a material, whatever ID or profile each
  // had (§6.3). Ranks are places in decision order.
  const lastRejection = new Map<string, number>();
  const lastApproval = new Map<string, number>();
  const note = (ranks: Map<string, number>, decision: Decision, rank: number): void => {
    for (const material of keyMaterials(signedWith(decision))) ranks.set(material, rank);
  };
  const isLast = (ranks: ReadonlyMap<string, number>, decision: Decision, rank: number): boolean =>
    keyMaterials(signedWith(decision)).every((material) => (ranks.get(material) ?? -1) < rank);

  for (const [rank, decision] of decisions.entries()) {
    if (isRelevantRejection(decision)) note(lastRejection, decision, rank);
  }

  const approvals = new Map<string, CountedDecision>();
  const notDeviceBound = new Map<string, CountedDecision>();
  const byAuthors = new Map<string, CountedDecision>();
  for (const [rank, decision] of decisions.entries()) {
    const { digest, artifact } = decision;
    if (artifact.decision !== "approved" || artifact.scope !== gate.scope || candidates?.has(digest) === false) continue;
    const key = deciderOf(decision);
    const counts =
      key &&
      sameKey(key, signedWith(decision)) &&
      isProfileAllowed(policy, "approval", key) &&
      isInWindow(key, artifact.signedAt) &&
      isInWindow(key, at) &&
      (nowMs === undefined || isInWindow(key, nowMs)) &&
      (!gate.requireWebAuthn || artifact.signatures[0]!.type === "webauthn-es256") &&
      isLast(lastRejection, decision, rank);
    if (!counts) continue;
    const excluded = authors !== undefined && isAuthor(authors, key);
    if (gate.deviceBoundOnly && !isDeviceBound(artifact.signatures[0]!)) {
      if (!excluded) notDeviceBound.set(key.id, { decision, key });
    } else if (excluded) {
      byAuthors.set(key.id, { decision, key });
    } else {
      approvals.set(key.id, { decision, key });
      note(lastApproval, decision, rank);
    }
  }

  const rejections = new Map<string, CountedDecision>();
  for (const [rank, decision] of decisions.entries()) {
    const key = isRelevantRejection(decision) ? deciderOf(decision) : undefined;
    if (!key || !sharesMaterial(key, signedWith(decision)) || (authors && isAuthor(authors, key))) continue;
    if (isLast(lastApproval, decision, rank)) rejections.set(key.id, { decision, key });
  }

  const inDecisionOrder = (counted: ReadonlyMap<string, CountedDecision>): readonly CountedDecision[] =>
    [...counted.values()].sort((a, b) => compareDecisions(a.decision, b.decision));
  return {
    gate,
    approvals: inDecisionOrder(approvals),
    rejections: inDecisionOrder(rejections),
    satisfied: approvals.size >= gate.k,
    notDeviceBound: [...notDeviceBound.values()].filter(({ key }) => !approvals.has(key.id)),
    byAuthors: [...byAuthors.values()],
  };
}

/** One gate as §8.8 reports it. `evaluateStageGates` and `explain` share this shape. */
export interface GateReport {
  readonly scope?: string;
  readonly pathPrefixes?: readonly string[];
  readonly required: number;
  readonly achieved: number;
  readonly satisfied: boolean;
  readonly requireWebAuthn: boolean;
  readonly deviceBoundOnly: boolean;
  readonly distinctFromAuthor: boolean;
  readonly approvals: readonly {
    readonly digest: string;
    readonly keyId: string;
    readonly profile: KeyProfile;
    readonly deviceBound: boolean;
    readonly signedAt: number;
  }[];
  readonly rejections: readonly { readonly digest: string; readonly keyId: string; readonly signedAt: number }[];
}

function report({ gate, approvals, rejections, satisfied }: GateOutcome): GateReport {
  return {
    ...(gate.scope !== undefined ? { scope: gate.scope } : {}),
    ...(gate.pathPrefixes ? { pathPrefixes: gate.pathPrefixes } : {}),
    required: gate.k,
    achieved: approvals.length,
    satisfied,
    requireWebAuthn: gate.requireWebAuthn,
    deviceBoundOnly: gate.deviceBoundOnly,
    distinctFromAuthor: gate.distinctFromAuthor,
    approvals: approvals.map(({ decision, key }) => ({
      digest: decision.digest,
      keyId: key.id,
      profile: keyProfile(key),
      deviceBound: isDeviceBound(decision.artifact.signatures[0]!),
      signedAt: decision.artifact.signedAt,
    })),
    rejections: rejections.map(({ decision, key }) => ({
      digest: decision.digest,
      keyId: key.id,
      signedAt: decision.artifact.signedAt,
    })),
  };
}

export interface GateSummary {
  readonly ready: boolean;
  readonly rejected: boolean;
  readonly missingScopes: readonly string[];
  readonly gates: readonly GateReport[];
  readonly implicitGate?: GateReport;
}

/** The scopes of some gates, each once, in policy order. */
function scopesOf(outcomes: readonly GateOutcome[]): readonly string[] {
  return [...new Set(outcomes.map(({ gate }) => gate.scope!))];
}

/** Evaluates every gate that applies to the stage, or the implicit gate when none does (§8.8). */
export function summarizeGates(context: EvaluationContext): GateSummary {
  const { state, stageDigest, policy } = context;
  const gates = gatesOfStage(state, policy, requireEntry(state, stageDigest, "stage").artifact);
  if (gates.length === 0) {
    const implicit = evaluateGate(context, implicitGate(context.policy));
    const rejected = implicit.rejections.length > 0 && !implicit.satisfied;
    return { ready: !rejected, rejected, missingScopes: [], gates: [], implicitGate: report(implicit) };
  }
  const outcomes = gates.map((gate) => evaluateGate(context, gate));
  const unmet = outcomes.filter(({ satisfied }) => !satisfied);
  return {
    ready: unmet.length === 0,
    rejected: unmet.some(({ rejections }) => rejections.length > 0),
    missingScopes: scopesOf(unmet),
    gates: outcomes.map(report),
  };
}

/** The result of §8.8. */
export interface StageGateEvaluation extends GateSummary {
  readonly repoId: string;
  readonly stageDigest: string;
  readonly targetRef: string;
  readonly evaluatedPolicy: string;
  readonly asOfMs: number;
}

export function isTimestamp(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0;
}

/** Evaluates the approval gates of a stage that has not been promoted, at an explicit time (§8.8). */
export function evaluateStageGates(
  state: RepositoryState,
  stageDigest: string,
  asOfMs: number,
): Result<StageGateEvaluation> {
  if (!isTimestamp(asOfMs)) return err(invalid("asOfMs is a timestamp", "asOfMs"));
  if (!isDigest(stageDigest)) return err(invalid("stageDigest is a digest", "stageDigest"));
  if (!state.getEntry(stageDigest)) return err(notFound(`No artifact ${stageDigest}`));
  const stage = entryOf(state, stageDigest, "stage");
  if (!stage) return err(invalid(`${stageDigest} is not a stage`, "stageDigest"));
  if (state.stages.get(stageDigest)!.promotedBy !== undefined) {
    return err({ code: "BindingMismatch", message: "The stage was promoted, and explain reports its evaluation" });
  }
  const { targetRef } = stage.artifact;
  const context = { state, stageDigest, policy: state.activePolicy, at: asOfMs, bound: state.log.length };
  return ok({
    repoId: state.repoId,
    stageDigest,
    targetRef,
    evaluatedPolicy: state.activePolicyDigest,
    asOfMs,
    ...summarizeGates(context),
  });
}

/** What a promotion is evaluated with beyond its own content. */
export interface PromotionContext {
  readonly state: RepositoryState;
  readonly promote: PromoteArtifact;
  readonly policy: Policy;
  readonly signerKeys: readonly KeyEntry[];
  /** Whether a key satisfies `pathRules` for the changes of the promotion. */
  readonly mayChangePaths: (key: KeyEntry) => boolean;
  readonly nowMs?: number;
}

/** Evaluates the gates and quorums of a promotion, one source stage at a time (§8.3). */
export function authorizePromotion(context: PromotionContext): BedstoneError | undefined {
  const { state, promote, policy, nowMs } = context;
  for (const stageDigest of promote.sourceStages) {
    const gates = gatesOfStage(state, policy, requireEntry(state, stageDigest, "stage").artifact);
    const evaluation: EvaluationContext = {
      state,
      stageDigest,
      policy,
      at: promote.signedAt,
      bound: state.log.length,
      candidates: new Set(promote.approvalDigests),
      ...(nowMs !== undefined ? { nowMs } : {}),
    };
    const failure = gates.length > 0 ? checkGated(context, evaluation, gates) : checkUngated(context, evaluation);
    if (failure) return failure;
  }
  return undefined;
}

function quorumNotMet(
  { promote }: PromotionContext,
  stageDigest: string,
  detail: Pick<QuorumNotMetError, "message" | "reason" | "required" | "achieved"> & {
    readonly unmetGates?: readonly UnmetGate[];
    readonly nextActions?: readonly NextAction[];
  },
): QuorumNotMetError {
  return {
    code: "QuorumNotMet",
    stageDigest,
    evaluatedPolicy: promote.policyRef,
    unmetGates: [],
    nextActions: [],
    ...detail,
  };
}

const DEVICE_BOUND_REQUIRED: BedstoneError = {
  code: "DeviceBoundKeyRequired",
  message: "The approvals would suffice if they came from device-bound keys",
};

function checkGated(
  context: PromotionContext,
  evaluation: EvaluationContext,
  gates: readonly EffectiveGate[],
): BedstoneError | undefined {
  const { state, promote, policy, signerKeys } = context;
  const { stageDigest } = evaluation;
  const unmet = gates.map((gate) => evaluateGate(evaluation, gate)).filter(({ satisfied }) => !satisfied);
  const [first] = unmet;
  if (first) {
    if (first.gate.deviceBoundOnly && first.approvals.length + first.notDeviceBound.length >= first.gate.k) {
      return DEVICE_BOUND_REQUIRED;
    }
    return quorumNotMet(context, stageDigest, {
      message: `Gate ${first.gate.scope} is not satisfied`,
      reason: "unmet_gates",
      required: first.gate.k,
      achieved: first.approvals.length,
      unmetGates: unmet.map(({ gate, approvals }) => ({
        scope: gate.scope!,
        ...(gate.pathPrefixes ? { pathPrefixes: gate.pathPrefixes } : {}),
        required: gate.k,
        achieved: approvals.length,
        distinctFromAuthor: gate.distinctFromAuthor,
      })),
      nextActions: scopesOf(unmet).map((scope) => ({ kind: "request_approval", scope })),
    });
  }
  const authors = policy.promotionQuorum.distinctFromAuthor ? authorsOf(state, stageDigest, policy) : undefined;
  const standing = signerKeys.filter((key) => !authors || !isAuthor(authors, key));
  if (standing.some((key) => holdsRole(key, policy.approvalGateExecutorRoles ?? []))) return undefined;
  const quorum = promotionQuorum(policy);
  const counted = standing.filter((key) => holdsRole(key, quorum.roles));
  if (counted.length >= quorum.k) return undefined;
  return quorumNotMet(context, stageDigest, {
    message: "The gates are satisfied, and the promotion lacks a promotion quorum",
    reason: standing.length < signerKeys.length ? "distinct_from_author" : "insufficient_signatures",
    required: quorum.k,
    achieved: counted.length,
    nextActions: [{ kind: "promote", stageDigest, ref: promote.ref }],
  });
}

function checkUngated(context: PromotionContext, evaluation: EvaluationContext): BedstoneError | undefined {
  const { state, policy, signerKeys, mayChangePaths } = context;
  const { stageDigest } = evaluation;
  const gate = implicitGate(policy);

  const everyDecision = evaluateGate({ ...evaluation, candidates: undefined }, gate);
  if (everyDecision.rejections.length > 0 && !everyDecision.satisfied) {
    return quorumNotMet(context, stageDigest, {
      message: "The stage has an active rejection",
      reason: "active_rejection",
      required: gate.k,
      achieved: everyDecision.approvals.length,
    });
  }

  const authors = gate.distinctFromAuthor ? authorsOf(state, stageDigest, policy) : undefined;
  const cited = evaluateGate(evaluation, gate);
  const eligible = (counted: readonly CountedDecision[]): readonly string[] =>
    counted.filter(({ key }) => mayChangePaths(key)).map(({ key }) => key.id);
  const signing = signerKeys.filter((key) => !authors || !isAuthor(authors, key));
  const seats = new Set([...signing.map((key) => key.id), ...eligible(cited.approvals)]);
  if (seats.size >= gate.k) return undefined;
  if (gate.deviceBoundOnly && new Set([...seats, ...eligible(cited.notDeviceBound)]).size >= gate.k) {
    return DEVICE_BOUND_REQUIRED;
  }
  const excluded = signing.length < signerKeys.length || eligible(cited.byAuthors).length > 0;
  return quorumNotMet(context, stageDigest, {
    message: "The promotion lacks a promotion quorum",
    reason: excluded ? "distinct_from_author" : "insufficient_signatures",
    required: gate.k,
    achieved: seats.size,
    nextActions: [
      { kind: "collect_quorum_signatures", required: gate.k, achieved: seats.size, roles: gate.roles },
    ],
  });
}
