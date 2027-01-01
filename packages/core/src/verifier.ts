import { decodeArtifact, namedBlobs, type DecodedArtifact, type JsonInput } from "./artifacts.js";
import { own } from "./checks.js";
import { digestJson, sha256Hex } from "./encoding.js";
import { err, invalid, ok, type BedstoneError, type PlainError, type Result } from "./errors.js";
import { authorizePromotion, gatesOfStage, isTimestamp, stagedPaths } from "./gates.js";
import { LIMITS, prefixCovers } from "./grammar.js";
import { keyMaterials, keyProfile, sameKey, verifySignatureEntry } from "./keys.js";
import { checkOrigins } from "./origins.js";
import {
  applicableGates,
  commitRoles,
  eligibilityCounts,
  holdsRole,
  isInWindow,
  isProfileAllowed,
  isProtectedRef,
  kindRoles,
  pinRoles,
  policyQuorum,
  promotionQuorum,
  recordRoles,
} from "./policy.js";
import {
  StateBuilder,
  baseOf,
  canLackDurability,
  entriesOf,
  governingPolicy,
  isDelegationRevoked,
  isKeyRevoked,
  isTreeArtifact,
  issuerAtIssue,
  laneKey,
  lineageOf,
  pinsOf,
  requireEntry,
  treeOf,
  type RepositoryState,
  type VerifiedEntry,
} from "./state.js";
import { applyTreeDeltas, changedPaths, fileInsideFile, pathMetadataBytes } from "./trees.js";
import type {
  Artifact,
  ArtifactKind,
  BlobSource,
  CommitArtifact,
  DelegationArtifact,
  FileTree,
  KeyEntry,
  KeyMaterial,
  KeyProfile,
  Policy,
  PolicyArtifact,
  PromoteArtifact,
  RecordArtifact,
  RefMode,
  RevocationArtifact,
  Role,
  SignatureEntry,
  SigningKind,
  StageArtifact,
} from "./types.js";

const MAX_CLOCK_SKEW_MS = 300_000;

export interface VerifyOptions {
  /** When supplied, every blob an artifact names is fetched and checked (§7.9). */
  readonly blobs?: BlobSource;
  /** The trusted repository ID. */
  readonly expectedId?: string;
}

interface Context extends VerifyOptions {
  /** The state before the artifact, or undefined for the first one. */
  readonly state: RepositoryState | undefined;
  /** The host clock. Present in live mode only (§7.1). */
  readonly nowMs?: number;
}

function reject(code: PlainError["code"], message: string, detail: Partial<PlainError> = {}): PlainError {
  return { ...detail, code, message };
}

const binding = (message: string, detail?: Partial<PlainError>): PlainError => reject("BindingMismatch", message, detail);

/**
 * Runs every check of §7.4 to §7.9 on a decoded artifact, in the normative order, and returns the
 * first failure. It changes nothing.
 */
async function checkArtifactInState(decoded: DecodedArtifact, context: Context): Promise<BedstoneError | undefined> {
  const { artifact, digest } = decoded;
  const placement = checkPlacement(decoded, context);
  if (placement) return placement;

  const { state } = context;
  const policy = artifact.kind === "inception" ? artifact.policy : state!.activePolicy;
  const authenticated = await authenticate(decoded, policy, context);
  if (!authenticated.ok) return authenticated.error;
  const signer = authenticated.value;

  if (artifact.kind !== "inception") {
    const reference = checkReferences(state!, artifact);
    if (reference) return reference;
    const kind = await checkKind(state!, artifact, policy, context.nowMs);
    if (kind) return kind;
  }
  const authorization = checkAuthorization(state, artifact, policy, signer, context.nowMs);
  if (authorization) return authorization;
  return context.blobs && checkBlobs(digest, artifact, context.blobs);
}

/** §7.4 */
function checkPlacement({ digest, artifact }: DecodedArtifact, context: Context): PlainError | undefined {
  const { state, expectedId, nowMs } = context;
  if (state?.getEntry(digest)) return reject("DuplicateArtifact", "The artifact is already in the log", { digest });
  if (artifact.kind === "inception") {
    if (state) return binding("An inception artifact is only the first artifact of a log");
    const repoId = `bedstone:${digest}`;
    if (expectedId !== undefined && expectedId !== repoId) {
      return reject("DigestMismatch", "This is not the expected repository", { expected: expectedId, actual: repoId });
    }
  } else {
    if (!state) return invalid("The first artifact of a log is its inception artifact");
    if (artifact.repoId !== state.repoId) return binding("The artifact belongs to another repository");
  }
  if (nowMs !== undefined && artifact.signedAt > nowMs + MAX_CLOCK_SKEW_MS) {
    return reject("ClockSkew", "signedAt is too far ahead of the host clock");
  }
  return artifact.kind !== "inception" && artifact.policyRef !== state!.activePolicyDigest
    ? reject("PolicyRefStale", "policyRef is not the active policy", {
        expected: state!.activePolicyDigest,
        actual: artifact.policyRef,
      })
    : undefined;
}

/** The authenticated signers: the policy keys that signed, or the one delegation that was used. */
type Authenticated =
  | { readonly keys: readonly KeyEntry[]; readonly delegation?: undefined }
  | { readonly keys: readonly []; readonly delegation: DelegationArtifact };

/** §7.5 */
async function authenticate(
  { digest, artifact }: DecodedArtifact,
  policy: Policy,
  { state, nowMs }: Context,
): Promise<Result<Authenticated>> {
  const relyingParty = {
    rpId: artifact.kind === "inception" ? artifact.rpId : state!.rpId,
    allowedOrigins:
      policy.allowedOrigins ?? (artifact.kind === "inception" ? artifact.allowedOrigins : state!.allowedOrigins),
    deviceBoundOnly: policy.deviceBoundOnly === true,
  };
  const delegationDigest = artifact.signers[0]!.delegation;
  if (delegationDigest !== undefined) {
    const delegation = checkDelegatedSigner(state!, artifact, policy, delegationDigest, nowMs);
    if (!delegation.ok) return delegation;
    const { delegateKey } = delegation.value;
    const verified = await verifySignatureEntry(delegateKey, artifact.signatures[0]!, digest, relyingParty);
    return verified.ok ? ok({ keys: [], delegation: delegation.value }) : verified;
  }
  const keys: KeyEntry[] = [];
  for (const [i, { keyId }] of artifact.signers.entries()) {
    const key = checkPolicySigner(state, policy, keyId, artifact.signedAt, nowMs);
    if (!key.ok) return key;
    const usable =
      checkKeyType(policy, artifact.kind, key.value) ?? checkSignatureShape(key.value, artifact.signatures[i]!);
    if (usable) return err(usable);
    keys.push(key.value);
  }
  for (const [i, key] of keys.entries()) {
    const verified = await verifySignatureEntry(key, artifact.signatures[i]!, digest, relyingParty);
    if (!verified.ok) return verified;
  }
  return ok({ keys });
}

/** Steps 1 to 3 of §7.5 pass 1. Checkpoints use them too. */
export function checkPolicySigner(
  state: RepositoryState | undefined,
  policy: Policy,
  keyId: string,
  signedAt: number,
  nowMs?: number,
): Result<KeyEntry> {
  const key = own(policy.keys, keyId);
  if (!key) return err(reject("InsufficientRole", `Key ${keyId} is not registered`, { keyId }));
  if (state && isKeyRevoked(state, key)) return err(reject("KeyRevoked", `Key ${keyId} is revoked`, { keyId }));
  return isInWindow(key, signedAt) && (nowMs === undefined || isInWindow(key, nowMs))
    ? ok(key)
    : err(reject("KeyExpired", `Key ${keyId} is outside its validity window`, { keyId }));
}

export function checkKeyType(policy: Policy, kind: SigningKind, key: KeyMaterial): PlainError | undefined {
  return isProfileAllowed(policy, kind, key)
    ? undefined
    : reject("KeyTypeNotAllowed", `The policy does not allow ${keyProfile(key)} for ${kind}`);
}

/** Rules 1 to 3 of §3.3: the signature entry has the form its key requires. */
export function checkSignatureShape(
  key: KeyMaterial & { readonly credentialId?: string },
  entry: SignatureEntry,
): PlainError | undefined {
  if (entry.type !== key.type) return binding(`A ${key.type} key cannot make a ${entry.type} signature`);
  if (entry.companion?.type !== key.companion?.type) {
    return binding("The signature and its key do not have the same companion");
  }
  if (key.credentialId !== undefined && entry.credentialId !== undefined && key.credentialId !== entry.credentialId) {
    return binding("The signature names another credential");
  }
  return undefined;
}

/** Steps 1 to 7 of §9.3. */
function checkDelegatedSigner(
  state: RepositoryState,
  artifact: Artifact,
  policy: Policy,
  delegationDigest: string,
  nowMs: number | undefined,
): Result<DelegationArtifact> {
  const referenced = state.getEntry(delegationDigest);
  if (!referenced) return err(unresolved(delegationDigest));
  const delegation = referenced.artifact;
  if (delegation.kind !== "delegation") return err(binding("The signer's delegation is not a delegation artifact"));
  const { issuerKeyId, delegateKeyId, delegateKey } = delegation;
  if (artifact.signers[0]!.keyId !== delegateKeyId) {
    return err(reject("DelegationInvalid", "The signer is not the delegate"));
  }
  if (isDelegationRevoked(state, delegationDigest)) {
    return err(reject("DelegationRevoked", "The delegation, its issuer, or its delegate key is revoked"));
  }
  const issuer = own(policy.keys, issuerKeyId);
  if (!issuer || !sameKey(issuer, issuerAtIssue(state, delegation))) {
    return err(reject("DelegationInvalid", "The issuer key is no longer registered as it was at issue"));
  }
  if (!holdsRole(issuer, kindRoles(policy, "delegation"))) {
    return err(reject("DelegationInvalid", "The issuer key can no longer delegate"));
  }
  const usableAt = (at: number): boolean =>
    isInWindow(issuer, at) && at >= delegation.notBefore && at < delegation.expiresAt;
  if (!usableAt(artifact.signedAt) || (nowMs !== undefined && !usableAt(nowMs))) {
    return err(reject("DelegationExpired", "The artifact is outside the delegation's window or its issuer's"));
  }
  const unusable =
    checkKeyType(policy, "delegation", issuer) ??
    checkKeyType(policy, artifact.kind, delegateKey) ??
    checkSignatureShape(delegateKey, artifact.signatures[0]!);
  return unusable ? err(unusable) : ok(delegation);
}

function unresolved(digest: string): BedstoneError {
  return { code: "ReferenceUnresolved", message: `${digest} is not in the log at an earlier position`, digest };
}

type Reference = readonly [digest: string, permitted: readonly ArtifactKind[] | "any"];

const CONTENT: readonly ArtifactKind[] = ["inception", "commit", "promote"];

/** Every reference an artifact makes, in the order of the table in §5.13. */
function referencesOf(artifact: Exclude<Artifact, { kind: "inception" }>): readonly Reference[] {
  const to = (digests: readonly string[] | undefined, permitted: Reference[1]): readonly Reference[] =>
    (digests ?? []).map((digest) => [digest, permitted]);
  const common = [
    ...to([artifact.policyRef], ["inception", "policy"]),
    ...to(artifact.signers.flatMap(({ delegation }) => delegation ?? []), ["delegation"]),
  ];
  switch (artifact.kind) {
    case "commit":
      return [...common, ...to(artifact.parents, CONTENT)];
    case "stage":
      return [...common, ...to([artifact.baseCommit], CONTENT), ...to(artifact.sourceStages, ["stage"])];
    case "approval":
      return [...common, ...to([artifact.targetDigest], ["stage"])];
    case "promote":
      return [
        ...common,
        ...to(artifact.parents, CONTENT),
        ...to(artifact.sourceStages, ["stage"]),
        ...to(artifact.approvalDigests, ["approval"]),
      ];
    case "record":
      return [
        ...common,
        ...to(artifact.targetDigests, artifact.ephemeral ? ["stage"] : "any"),
        ...to(artifact.prevRecordDigest === undefined ? [] : [artifact.prevRecordDigest], ["record"]),
      ];
    case "revocation":
      return [...common, ...to(artifact.delegations, ["delegation"])];
    default:
      return common;
  }
}

/** §7.6 */
function checkReferences(
  state: RepositoryState,
  artifact: Exclude<Artifact, { kind: "inception" }>,
): BedstoneError | undefined {
  const resolved: (readonly [VerifiedEntry, Reference[1]])[] = [];
  for (const [digest, permitted] of referencesOf(artifact)) {
    const entry = state.entries.get(digest);
    if (!entry) return unresolved(digest);
    resolved.push([entry, permitted]);
  }
  for (const [{ digest, artifact: target }, permitted] of resolved) {
    if (permitted !== "any" && !permitted.includes(target.kind)) {
      return binding(`A ${artifact.kind} cannot reference a ${target.kind} there`, { digest });
    }
    if (target.kind === "record" && canLackDurability(target) && !state.durableAt.has(digest)) {
      return binding("An ephemeral record cannot be referenced before it is durable", { digest });
    }
  }
  for (const [{ digest, artifact: target }] of resolved) {
    if (artifact.signedAt < target.signedAt) return binding("The artifact is signed before one it references", { digest });
  }
  return undefined;
}

/** §7.7 */
function checkKind(
  state: RepositoryState,
  artifact: Exclude<Artifact, { kind: "inception" }>,
  policy: Policy,
  nowMs: number | undefined,
): BedstoneError | undefined | Promise<BedstoneError | undefined> {
  switch (artifact.kind) {
    case "policy":
      return checkPolicyUpdate(state, artifact);
    case "commit":
      return checkCommit(state, artifact, policy);
    case "stage":
      return checkStage(state, artifact);
    case "approval":
      return undefined;
    case "promote":
      return checkPromote(state, artifact, nowMs);
    case "record":
      return checkRecord(state, artifact);
    case "delegation":
      return checkDelegation(state, artifact, policy);
    case "revocation":
      return checkRevocation(state, artifact, policy);
  }
}

const modeMismatch = (ref: string): PlainError => reject("RefModeMismatch", `The ref mode of ${ref} differs`, { ref });
const headMismatch = (message: string, ref?: string): PlainError =>
  reject("HeadMismatch", message, ref !== undefined ? { ref } : {});

function refModeOf(state: RepositoryState, ref: string): RefMode {
  return state.getRef(ref)?.mode ?? "tree";
}

function lockout(message: string): BedstoneError {
  return { code: "QuorumNotMet", message, reason: "lockout" };
}

function checkPolicyUpdate(state: RepositoryState, { policy, signedAt }: PolicyArtifact): BedstoneError | undefined {
  const origin = checkOrigins(policy.allowedOrigins, state.rpId, "$.policy.allowedOrigins");
  if (origin) return invalid(origin.message, origin.path);
  const declared = Object.entries(policy.refModes ?? {});
  for (const [ref, mode] of declared) {
    const established = state.getRef(ref)?.mode;
    if (established !== undefined && established !== mode) return modeMismatch(ref);
  }
  const added = declared.filter(([ref]) => !state.getRef(ref)).length;
  if (state.refs.size + added > LIMITS.establishedRefs) return tooManyRefs();
  const short = eligibilityCounts(policy, signedAt, (key) => !isKeyRevoked(state, key)).find(
    ({ required, eligible }) => eligible < required,
  );
  return short && lockout(`${short.what} cannot be met without revoked keys`);
}

function tooManyRefs(): PlainError {
  return binding(`A repository has at most ${LIMITS.establishedRefs} refs`);
}

/** The head step that `commit` and `promote` share (§7.7, §8.2). */
function checkHead(state: RepositoryState, { ref, refMode, parents }: CommitArtifact | PromoteArtifact): PlainError | undefined {
  const established = state.getRef(ref);
  if (established?.head !== undefined) {
    return parents[0] === established.head ? undefined : headMismatch(`The first parent is not the head of ${ref}`, ref);
  }
  if (refMode === "log") {
    return parents.length === 0 ? undefined : binding("The first artifact on a log ref has no parent", { ref });
  }
  return !established && state.refs.size >= LIMITS.establishedRefs ? tooManyRefs() : undefined;
}

/** The checks of §5.3 on a tree written as a delta. */
async function checkTreeDelta(
  state: RepositoryState,
  artifact: CommitArtifact | StageArtifact,
  ref: string,
): Promise<PlainError | undefined> {
  if (artifact.refMode === "log" || !artifact.treeDelta) return undefined;
  const { treeDelta, treeDigest } = artifact;
  if (state.getRef(ref)?.head === undefined) return binding("The first content of a ref is a full tree", { ref });
  const base = treeAt(state, baseOf(artifact));
  const absent = treeDelta.remove?.find((path) => !Object.hasOwn(base, path));
  if (absent !== undefined) return binding(`${absent} is not in the base tree`);
  const tree = applyTreeDeltas(base, [treeDelta]);
  const inside = fileInsideFile(tree);
  if (inside !== undefined) return binding(`A parent of ${inside} is a file in the reconstructed tree`);
  if (Object.keys(tree).length > LIMITS.deltaTreeFiles || pathMetadataBytes(tree) > LIMITS.deltaTreePathMetadataBytes) {
    return binding("The reconstructed tree is too large to be written as a delta");
  }
  const actual = await digestJson(tree);
  if (!actual.ok) return actual.error as PlainError;
  return actual.value === treeDigest
    ? undefined
    : reject("DigestMismatch", "treeDigest is not the digest of the reconstructed tree", {
        expected: treeDigest,
        actual: actual.value,
      });
}

async function checkCommit(
  state: RepositoryState,
  commit: CommitArtifact,
  policy: Policy,
): Promise<PlainError | undefined> {
  const { ref } = commit;
  if (commit.refMode !== refModeOf(state, ref)) return modeMismatch(ref);
  const head = checkHead(state, commit);
  if (head) return head;
  if (commit.refMode === "tree" && !commit.parents.every((parent) => isTreeArtifact(state.getEntry(parent)?.artifact))) {
    return binding("Every parent of a tree-mode commit is a tree artifact");
  }
  const needsPromotion =
    applicableGates(policy, ref).length > 0 ||
    (isProtectedRef(policy, ref) && policy.promotionQuorum.distinctFromAuthor === true);
  if (needsPromotion) return reject("InsufficientRole", `${ref} does not take direct commits`, { ref });
  if (commit.refMode === "log" && commit.logLength !== logLengthOf(state, ref) + commit.entries.length) {
    return binding("logLength does not match the ref and the appended entries");
  }
  return checkTreeDelta(state, commit, ref);
}

/** The number of entries on a log ref (§6.2). */
export function logLengthOf(state: RepositoryState, ref: string): number {
  const head = state.getRef(ref)?.head;
  const artifact = head === undefined ? undefined : state.getEntry(head)?.artifact;
  return artifact && "logLength" in artifact ? artifact.logLength : 0;
}

async function checkStage(state: RepositoryState, stage: StageArtifact): Promise<PlainError | undefined> {
  if (stage.refMode !== refModeOf(state, stage.targetRef)) return modeMismatch(stage.targetRef);
  if (stage.refMode === "tree" && !isTreeArtifact(state.getEntry(stage.baseCommit)?.artifact)) {
    return binding("The base of a tree-mode stage is a tree artifact");
  }
  for (const source of stage.sourceStages ?? []) {
    if (requireEntry(state, source, "stage").artifact.targetRef !== stage.targetRef) {
      return binding("A source stage targets another ref", { digest: source });
    }
  }
  return lineageOf(state, stage).size > LIMITS.lineage
    ? binding(`The lineage of a stage has at most ${LIMITS.lineage} stages`)
    : checkTreeDelta(state, stage, stage.targetRef);
}

/** §8.2 */
async function checkPromote(
  state: RepositoryState,
  promote: PromoteArtifact,
  nowMs: number | undefined,
): Promise<BedstoneError | undefined> {
  const { ref, refMode, parents, signedAt } = promote;
  const stages = promote.sourceStages.map((digest) => requireEntry(state, digest, "stage"));
  if (refMode !== refModeOf(state, ref) || stages.some(({ artifact }) => artifact.refMode !== refMode)) {
    return modeMismatch(ref);
  }
  if (stages.some(({ artifact }) => artifact.targetRef !== ref)) return binding("A source stage targets another ref");
  if (refMode === "tree" && state.getRef(ref)?.head === undefined) {
    if (!isTreeArtifact(state.getEntry(parents[0]!)?.artifact)) return binding("The branch point is not a tree artifact");
  }
  const head = checkHead(state, promote);
  if (head) return head;
  for (const { digest } of stages) {
    if (state.stages.get(digest)!.promotedBy !== undefined) return binding("A stage is promoted only once", { digest });
  }
  const revoked = checkStageSigners(state, promote.sourceStages);
  if (revoked) return revoked;
  for (const { digest, artifact: stage } of stages) {
    if (stage.ttlMs === undefined) continue;
    const expired = signedAt - stage.signedAt >= stage.ttlMs || (nowMs !== undefined && nowMs >= stage.signedAt + stage.ttlMs);
    if (expired) return binding("The stage has expired", { digest });
  }
  const shape = await checkPromoteShape(state, promote, stages.map(({ artifact }) => artifact));
  if (shape) return shape;
  for (const digest of promote.approvalDigests ?? []) {
    const { decision, targetDigest } = requireEntry(state, digest, "approval").artifact;
    if (decision !== "approved" || !promote.sourceStages.includes(targetDigest)) {
      return binding("A cited decision is not an approval of a source stage", { digest });
    }
  }
  return undefined;
}

/** Step 5 of §8.2: whoever signed each stage, or a stage in its lineage, has not been revoked since. */
function checkStageSigners(state: RepositoryState, sources: readonly string[]): PlainError | undefined {
  const reached = new Set(sources.flatMap((digest) => [digest, ...state.stages.get(digest)!.lineage]));
  const stages = [...reached].map((digest) => requireEntry(state, digest, "stage"));
  for (const { digest, artifact: stage } of stages) {
    const { keys } = governingPolicy(state, stage);
    const revoked = stage.signers.find(
      ({ keyId, delegation }) => delegation === undefined && isKeyRevoked(state, own(keys, keyId)!),
    );
    if (revoked) return reject("KeyRevoked", "A key that signed the stage is revoked", { digest, keyId: revoked.keyId });
  }
  for (const { digest, artifact: stage } of stages) {
    const { delegation } = stage.signers[0]!;
    if (delegation !== undefined && isDelegationRevoked(state, delegation)) {
      return reject("DelegationRevoked", "The delegation that signed the stage is revoked", { digest });
    }
  }
  return undefined;
}

/** Step 7 of §8.2. */
async function checkPromoteShape(
  state: RepositoryState,
  promote: PromoteArtifact,
  stages: readonly StageArtifact[],
): Promise<PlainError | undefined> {
  if (promote.refMode === "tree") {
    const [stage] = stages;
    if (stage?.refMode !== "tree" || promote.treeDigest !== stage.treeDigest) {
      return binding("treeDigest differs from the stage's");
    }
    return stage.baseCommit === promote.parents[0]
      ? undefined
      : headMismatch("The stage is not based on the head of the ref", promote.ref);
  }
  const entries = stages.flatMap((stage) => entriesOf(state, stage));
  if (entries.length > LIMITS.entries) return binding(`A promotion appends at most ${LIMITS.entries} entries`);
  const digest = await digestJson(entries);
  if (!digest.ok || digest.value !== promote.entriesDigest) return binding("entriesDigest differs from the stages' entries");
  return promote.logLength === logLengthOf(state, promote.ref) + entries.length
    ? undefined
    : binding("logLength does not match the ref and the appended entries");
}

/** §11.3 */
function checkRecord(state: RepositoryState, record: RecordArtifact): PlainError | undefined {
  const { topic, series, prevRecordDigest } = record;
  if (prevRecordDigest !== undefined) {
    const previous = requireEntry(state, prevRecordDigest, "record").artifact;
    if (previous.topic !== topic || previous.series !== series) return binding("The predecessor is in another lane");
  }
  const lane = series === undefined ? undefined : state.lanes.get(laneKey(topic, series));
  if (lane && prevRecordDigest !== lane.head) return headMismatch("prevRecordDigest is not the head of the lane");
  return pinsOf(state, record).length > LIMITS.pins
    ? binding(`A record makes at most ${LIMITS.pins} pins`)
    : undefined;
}

/** §9.2 */
function checkDelegation(state: RepositoryState, delegation: DelegationArtifact, policy: Policy): PlainError | undefined {
  const { delegateKeyId, delegateKey, notBefore, expiresAt } = delegation;
  if (own(policy.keys, delegateKeyId)) return reject("DelegationInvalid", "The delegate has the ID of a policy key");
  const registered = new Set(Object.values(policy.keys).flatMap(keyMaterials));
  if (keyMaterials(delegateKey).some((material) => registered.has(material)) || isKeyRevoked(state, delegateKey)) {
    return reject("DelegationInvalid", "The delegate key is a policy key or is revoked");
  }
  if (policy.allowedKeyTypes && !policy.allowedKeyTypes.includes(keyProfile(delegateKey) as KeyProfile)) {
    return reject("KeyTypeNotAllowed", `The policy does not allow ${keyProfile(delegateKey)}`);
  }
  return expiresAt - notBefore > (policy.maxDelegationTtlMs ?? LIMITS.durationMs)
    ? reject("DelegationInvalid", "The delegation lasts longer than the policy allows")
    : undefined;
}

/** §10.1 */
function checkRevocation(state: RepositoryState, revocation: RevocationArtifact, policy: Policy): BedstoneError | undefined {
  const keys: KeyEntry[] = [];
  for (const keyId of revocation.keyIds ?? []) {
    const key = own(policy.keys, keyId);
    if (!key) return binding(`Key ${keyId} is not registered`, { keyId });
    keys.push(key);
  }
  for (const key of keys) {
    if (keyMaterials(key).every((material) => state.revokedMaterials.has(material))) {
      return binding(`Key ${key.id} is already revoked`, { keyId: key.id });
    }
  }
  for (const digest of revocation.delegations ?? []) {
    if (isDelegationRevoked(state, digest)) return binding("The delegation is already revoked", { digest });
  }
  const targets = new Set(keys);
  const before = eligibilityCounts(policy, revocation.signedAt, (key) => !isKeyRevoked(state, key));
  const after = eligibilityCounts(policy, revocation.signedAt, (key) => !isKeyRevoked(state, key) && !targets.has(key));
  const short = after.find(({ required, eligible }, i) => eligible < required && before[i]!.eligible >= required);
  return short && lockout(`The revocation would leave ${short.what} without enough keys`);
}

/** §7.8 */
function checkAuthorization(
  state: RepositoryState | undefined,
  artifact: Artifact,
  policy: Policy,
  { keys, delegation }: Authenticated,
  nowMs: number | undefined,
): BedstoneError | undefined {
  if (delegation) return checkDelegatedScope(state!, artifact as StageArtifact | RecordArtifact, policy, delegation);
  const requireRoles = (roles: readonly Role[]): PlainError | undefined => {
    const key = keys.find((candidate) => !holdsRole(candidate, roles));
    return key && reject("InsufficientRole", `Key ${key.id} lacks a role for this ${artifact.kind}`, { keyId: key.id });
  };
  const requireCount = (required: number): BedstoneError | undefined =>
    keys.length >= required ? undefined : insufficientSignatures(required, keys.length);
  switch (artifact.kind) {
    case "inception":
    case "policy": {
      const quorum = policyQuorum(policy);
      return requireRoles(quorum.roles) ?? requireCount(quorum.k);
    }
    case "commit": {
      const required = isProtectedRef(policy, artifact.ref) ? promotionQuorum(policy).k : 1;
      return (
        requireRoles(commitRoles(policy, artifact.ref)) ??
        checkPathRules(policy, keys, changedPathsOn(state!, artifact)) ??
        requireCount(required)
      );
    }
    case "promote": {
      // Path prefixes are ignored in log mode, so the gates are the same for every source stage (§8.3).
      const first = requireEntry(state!, artifact.sourceStages[0]!, "stage").artifact;
      const executors = gatesOfStage(state!, policy, first).length > 0 ? policy.approvalGateExecutorRoles : undefined;
      const paths = changedPathsOn(state!, artifact);
      return (
        requireRoles([...promotionQuorum(policy).roles, ...(executors ?? [])]) ??
        checkPathRules(policy, keys, paths) ??
        authorizePromotion({
          state: state!,
          promote: artifact,
          policy,
          signerKeys: keys,
          mayChangePaths: (key) => checkPathRules(policy, [key], paths) === undefined,
          ...(nowMs !== undefined ? { nowMs } : {}),
        })
      );
    }
    case "revocation":
      return authorizeRevocation(state!, artifact, policy, keys);
    case "stage":
    case "approval":
    case "delegation":
      return requireRoles(kindRoles(policy, artifact.kind));
    case "record":
      return (
        requireRoles(recordRoles(policy, artifact.topic)) ??
        (pinsOf(state!, artifact).length > 0 ? requireRoles(pinRoles(policy)) : undefined)
      );
  }
}

function insufficientSignatures(required: number, achieved: number): BedstoneError {
  return {
    code: "QuorumNotMet",
    message: `${required} signatures are required and ${achieved} count`,
    reason: "insufficient_signatures",
    required,
    achieved,
  };
}

/** The changed paths of a tree-mode commit or promote, against the ref's tree or its branch point (§7.8). */
function changedPathsOn(state: RepositoryState, artifact: CommitArtifact | PromoteArtifact): readonly string[] {
  return artifact.refMode === "tree"
    ? changedPaths(treeAt(state, artifact.parents[0]!), treeOf(state, artifact))
    : [];
}

function treeAt(state: RepositoryState, digest: string): FileTree {
  const { artifact } = state.getEntry(digest)!;
  return treeOf(state, artifact as CommitArtifact);
}

function checkPathRules(policy: Policy, keys: readonly KeyEntry[], paths: readonly string[]): PlainError | undefined {
  const rules = (policy.pathRules ?? []).filter(({ prefix }) => paths.some((path) => prefixCovers(prefix, path)));
  for (const key of keys) {
    const denied = rules.find(({ allowedRoles }) => !holdsRole(key, allowedRoles));
    if (denied) {
      return reject("InsufficientRole", `Key ${key.id} may not change ${denied.prefix}`, { keyId: key.id });
    }
  }
  return undefined;
}

/** §10.3 */
function authorizeRevocation(
  state: RepositoryState,
  revocation: RevocationArtifact,
  policy: Policy,
  keys: readonly KeyEntry[],
): BedstoneError | undefined {
  const withdrawsOwnDelegations =
    revocation.keyIds === undefined &&
    keys.length === 1 &&
    revocation.delegations!.every((digest) => {
      const { artifact } = requireEntry(state, digest, "delegation");
      return artifact.issuerKeyId === keys[0]!.id && sameKey(issuerAtIssue(state, artifact), keys[0]!);
    });
  if (withdrawsOwnDelegations) return undefined;

  const quorum = policyQuorum(policy);
  const governing = [...quorum.roles, ...promotionQuorum(policy).roles];
  const emergency = (revocation.keyIds ?? []).some((keyId) => holdsRole(own(policy.keys, keyId)!, governing))
    ? undefined
    : policy.emergencyRevocation;
  const unauthorized = keys.find((key) => !holdsRole(key, [...quorum.roles, ...(emergency?.roles ?? [])]));
  if (unauthorized) {
    return reject("InsufficientRole", `Key ${unauthorized.id} may not revoke these targets`, { keyId: unauthorized.id });
  }
  const policyKeys = keys.filter((key) => holdsRole(key, quorum.roles)).length;
  const emergencyKeys = emergency ? keys.filter((key) => holdsRole(key, emergency.roles)).length : 0;
  if (policyKeys >= quorum.k || (emergency && emergencyKeys >= emergency.k)) return undefined;
  return emergency && emergencyKeys > 0 && policyKeys === 0
    ? insufficientSignatures(emergency.k, emergencyKeys)
    : insufficientSignatures(quorum.k, policyKeys);
}

/** Step 9 of §9.3, with the bounds of §9.1. */
function checkDelegatedScope(
  state: RepositoryState,
  artifact: StageArtifact | RecordArtifact,
  policy: Policy,
  delegation: DelegationArtifact,
): PlainError | undefined {
  const exceeded = (message: string): PlainError => reject("DelegationScopeExceeded", message);
  const allows = (bound: readonly string[] | undefined, value: string): boolean => bound?.includes(value) ?? true;
  const { allowedRefs, targetDigests, allowedPathPrefixes, allowedTopics, maxStageTtlMs } = delegation;
  const issuer = own(policy.keys, delegation.issuerKeyId)!;
  if (!delegation.allowedKinds.includes(artifact.kind)) return exceeded(`The delegation does not cover ${artifact.kind}`);
  const roles = artifact.kind === "stage" ? kindRoles(policy, "stage") : recordRoles(policy, artifact.topic);
  if (!holdsRole(issuer, roles)) return exceeded("The issuer may not sign this artifact itself");

  if (artifact.kind === "stage") {
    if (!allows(allowedRefs, artifact.targetRef)) return exceeded("The target ref is not listed");
    if (![artifact.baseCommit, ...(artifact.sourceStages ?? [])].every((digest) => allows(targetDigests, digest))) {
      return exceeded("The base or a source stage is not listed");
    }
    if (allowedPathPrefixes) {
      const inScope =
        artifact.refMode === "tree" &&
        stagedPaths(state, artifact).every((path) => allowedPathPrefixes.some((prefix) => prefixCovers(prefix, path)));
      if (!inScope) return exceeded("The stage changes more than the listed paths");
    }
    return maxStageTtlMs !== undefined && (artifact.ttlMs === undefined || artifact.ttlMs > maxStageTtlMs)
      ? exceeded("The stage lives longer than the delegation allows")
      : undefined;
  }

  if (targetDigests && (artifact.targetDigests.length === 0 || !artifact.targetDigests.every((digest) => allows(targetDigests, digest)))) {
    return exceeded("A record target is not listed");
  }
  if (!allows(allowedTopics, artifact.topic)) return exceeded("The topic is not listed");
  const pins = pinsOf(state, artifact).length > 0;
  return pins && (!holdsRole(issuer, pinRoles(policy)) || !targetDigests)
    ? exceeded("The delegation may not pin these targets")
    : undefined;
}

/** §7.9 */
async function checkBlobs(digest: string, artifact: Artifact, blobs: BlobSource): Promise<BedstoneError | undefined> {
  for (const { sha256, size } of namedBlobs(artifact)) {
    const bytes = await blobs.get(sha256);
    if (!bytes) return { code: "BlobUnavailable", message: `Blob ${sha256} is not available`, sha256 };
    if (bytes.length !== size || (await sha256Hex(bytes)) !== sha256) {
      return reject("DigestMismatch", `Blob ${sha256} does not match the artifact that names it`, { digest });
    }
  }
  return undefined;
}

/** One artifact of a log, with the sequence number and digest its bundle record gave it. */
export interface LogItem {
  readonly artifact: JsonInput;
  readonly digest?: string;
  /** Defaults to one more than the previous item, starting at 1. */
  readonly seq?: number;
}

/** Verifies decoded artifacts in order on top of `state`, and applies each one that passes. */
export async function appendVerified(
  state: StateBuilder | undefined,
  items: Iterable<DecodedArtifact & { readonly seq: number }>,
  options: VerifyOptions,
): Promise<Result<StateBuilder | undefined>> {
  let current = state;
  for (const item of items) {
    const failure = await checkArtifactInState(item, { ...options, state: current });
    if (failure) return err(failure);
    if (current) await current.apply(item.digest, item.artifact, item.seq);
    else if (item.artifact.kind === "inception") current = await StateBuilder.begin(item.digest, item.artifact, item.seq);
  }
  return ok(current);
}

/** Offline verification: replays an ordered log and returns its state (§7.1). It never reads a clock. */
export async function verifyRepository(
  log: Iterable<LogItem> | AsyncIterable<LogItem>,
  options: VerifyOptions = {},
): Promise<Result<RepositoryState>> {
  let state: StateBuilder | undefined;
  let lastSeq = 0;
  for await (const item of log) {
    const seq = item.seq ?? lastSeq + 1;
    if (!Number.isSafeInteger(seq) || seq <= lastSeq) return err(invalid("seq does not increase", "seq"));
    lastSeq = seq;
    const decoded = await decodeArtifact(item.artifact, item.digest);
    if (!decoded.ok) return decoded;
    const next = await appendVerified(state, [{ ...decoded.value, seq }], options);
    if (!next.ok) return next;
    state = next.value;
  }
  return state ? ok(state) : err(invalid("A log begins with its inception artifact"));
}

export interface CandidateOptions extends VerifyOptions {
  /** The host clock. Omit it to run only the offline checks. */
  readonly nowMs?: number;
}

/**
 * Live acceptance: checks one new artifact against the state of a log (§7.1). It runs every offline
 * check, in the same order, plus the five live checks when `nowMs` is given. Pass `undefined` as the
 * state to check an inception artifact. Nothing is applied: `appendArtifact` does that.
 */
export async function verifyCandidate(
  state: RepositoryState | undefined,
  candidate: JsonInput,
  options: CandidateOptions = {},
): Promise<Result<DecodedArtifact>> {
  if (options.nowMs !== undefined && !isTimestamp(options.nowMs)) return err(invalid("nowMs is a timestamp", "nowMs"));
  const decoded = await decodeArtifact(candidate);
  if (!decoded.ok) return decoded;
  const failure = await checkArtifactInState(decoded.value, { ...options, state });
  return failure ? err(failure) : decoded;
}

/**
 * Appends an artifact that `verifyCandidate` accepted against exactly this state, at `seq`.
 *
 * - **It changes `state` in place** and returns the same object. Nothing can undo that, so a caller that stores the
 *   artifact first and may fail there appends to the state only once the artifact is stored. Pass `undefined` for the
 *   inception artifact, and the new state is returned.
 * - **It checks nothing about the artifact.** `verified` has to be the value `verifyCandidate` returned for this state,
 *   with no other artifact appended in between: against another state the same artifact may be invalid, and appending
 *   it anyway gives a state that no verifier reaches.
 * - **It throws on misuse**, which is a mistake in the caller and not a property of the artifact: a first artifact that
 *   is not an inception, a state that this module did not build, or a `seq` that is not greater than the last one. A
 *   throw for `seq` or for the kind of the first artifact leaves the state unchanged.
 */
export async function appendArtifact(
  state: RepositoryState | undefined,
  verified: DecodedArtifact,
  seq: number,
): Promise<RepositoryState> {
  if (!state) {
    if (verified.artifact.kind !== "inception") throw new Error("A log begins with its inception artifact");
    return StateBuilder.begin(verified.digest, verified.artifact, seq);
  }
  if (!(state instanceof StateBuilder)) throw new Error("This state was not built by this module");
  if (seq <= state.log.at(-1)!.seq) throw new Error("seq does not increase");
  await state.apply(verified.digest, verified.artifact, seq);
  return state;
}
