import { own } from "./checks.js";
import type { BedstoneError, NextAction, QuorumNotMetError, Result, UnmetGate } from "./errors.js";
import { err, invalid, ok } from "./errors.js";
import { isDigest } from "./grammar.js";
import { isDeviceBound, keyMaterials, keyProfile, sameKey } from "./keys.js";
import {
  applicableGates,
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
  type RepositoryState,
  type VerifiedEntry,
} from "./state.js";
import type { ApprovalArtifact, KeyEntry, KeyMaterial, KeyProfile, Policy, PromoteArtifact } from "./types.js";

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

  // Every policy key has distinct materials, so a key ID identifies one key fingerprint here. A
  // decision belongs to it when the signer's key had the same fingerprint under its own policy.
  const byKey = new Map<string, { key: KeyEntry; decisions: Decision[] }>();
  for (const decision of decisions) {
    const { keyId } = decision.artifact.signers[0]!;
    const key = own(policy.keys, keyId);
    if (!key || !sameKey(key, signedWith(decision)) || isKeyRevoked(state, key, bound)) continue;
    if (!holdsRole(key, gate.roles) || !holdsRole(key, approvalRoles)) continue;
    if (gate.scope !== undefined && !key.approvalScopes?.includes(gate.scope)) continue;
    const group = byKey.get(keyId) ?? { key, decisions: [] };
    group.decisions.push(decision);
    byKey.set(keyId, group);
  }

  const approvals: CountedDecision[] = [];
  const rejections: CountedDecision[] = [];
  const notDeviceBound: CountedDecision[] = [];
  const byAuthors: CountedDecision[] = [];
  for (const { key, decisions: ranked } of byKey.values()) {
    const excluded = authors !== undefined && isAuthor(authors, key);
    const isRejection = ({ artifact: { decision, scope } }: Decision): boolean =>
      decision === "rejected" && (scope === undefined || scope === gate.scope);
    const activeRejection = ranked.findLast(isRejection);
    // The key may have signed its last rejection under another ID that an earlier policy gave it.
    const lastRejection = decisions.findLast((decision) => isRejection(decision) && sameKey(key, signedWith(decision)));
    const eligible =
      isProfileAllowed(policy, "approval", key) &&
      isInWindow(key, at) &&
      (nowMs === undefined || isInWindow(key, nowMs));
    // Only approvals after the key's last relevant rejection can count, so a counting approval
    // always lifts that rejection as well.
    const standing = ranked.filter(
      ({ digest, artifact }, i) =>
        eligible &&
        (!lastRejection || compareDecisions(lastRejection, ranked[i]!) < 0) &&
        artifact.decision === "approved" &&
        artifact.scope === gate.scope &&
        (candidates?.has(digest) ?? true) &&
        isInWindow(key, artifact.signedAt) &&
        (!gate.requireWebAuthn || artifact.signatures[0]!.type === "webauthn-es256"),
    );
    const counting = standing.findLast(
      ({ artifact }) => !gate.deviceBoundOnly || isDeviceBound(artifact.signatures[0]!),
    );
    if (excluded) {
      if (counting) byAuthors.push({ decision: counting, key });
    } else if (counting) {
      approvals.push({ decision: counting, key });
    } else {
      if (standing.length > 0) notDeviceBound.push({ decision: standing.at(-1)!, key });
      if (activeRejection) rejections.push({ decision: activeRejection, key });
    }
  }
  const inDecisionOrder = (counted: CountedDecision[]): readonly CountedDecision[] =>
    counted.sort((a, b) => compareDecisions(a.decision, b.decision));
  return {
    gate,
    approvals: inDecisionOrder(approvals),
    rejections: inDecisionOrder(rejections),
    satisfied: approvals.length >= gate.k,
    notDeviceBound,
    byAuthors,
  };
}

/** One gate as §8.8 reports it. `evaluateStageGates` and `explain` share this shape. */
export interface GateReport {
  readonly scope?: string;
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

/** Evaluates every gate that applies to a ref, or the implicit gate when none does (§8.8). */
export function summarizeGates(context: EvaluationContext, ref: string): GateSummary {
  const gates = applicableGates(context.policy, ref);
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
    missingScopes: unmet.map(({ gate }) => gate.scope!),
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
    ...summarizeGates(context, targetRef),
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
  const gates = applicableGates(policy, promote.ref);
  for (const stageDigest of promote.sourceStages) {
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
        required: gate.k,
        achieved: approvals.length,
        distinctFromAuthor: gate.distinctFromAuthor,
      })),
      nextActions: unmet.map(({ gate }) => ({ kind: "request_approval", scope: gate.scope! })),
    });
  }
  if (signerKeys.some((key) => holdsRole(key, policy.approvalGateExecutorRoles ?? []))) return undefined;
  const quorum = promotionQuorum(policy);
  const promoters = signerKeys.filter((key) => holdsRole(key, quorum.roles));
  const authors = policy.promotionQuorum.distinctFromAuthor ? authorsOf(state, stageDigest, policy) : undefined;
  const counted = promoters.filter((key) => !authors || !isAuthor(authors, key));
  if (counted.length >= quorum.k) return undefined;
  return quorumNotMet(context, stageDigest, {
    message: "The gates are satisfied, and the promotion lacks a promotion quorum",
    reason: counted.length < promoters.length ? "distinct_from_author" : "insufficient_signatures",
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
