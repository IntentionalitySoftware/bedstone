import { defined, own } from "./checks.js";
import { compareCodeUnits, digestJson, sha256Hex } from "./encoding.js";
import { err, invalid, ok, type PlainError, type Result } from "./errors.js";
import { isDigest, isRefName } from "./grammar.js";
import { keyMaterials } from "./keys.js";
import { applyTreeDeltas } from "./trees.js";
import {
  PROTOCOL_VERSION,
  type ApprovalArtifact,
  type Artifact,
  type CommitArtifact,
  type DelegationArtifact,
  type DelegationAttribution,
  type FileTree,
  type FingerprintValues,
  type InceptionArtifact,
  type KeyEntry,
  type KeyMaterial,
  type LogEntry,
  type Policy,
  type PolicyArtifact,
  type PromoteArtifact,
  type RecordArtifact,
  type RefMode,
  type StageArtifact,
  type StateFingerprint,
  type Subject,
  type TreeDelta,
} from "./types.js";

/** One verified artifact in the log. */
export interface VerifiedEntry<T extends Artifact = Artifact> {
  /** Host sequence number (§16.1). */
  readonly seq: number;
  /** Index in the log (§6.1). */
  readonly position: number;
  readonly digest: string;
  readonly artifact: T;
}

export interface RefState {
  readonly mode: RefMode;
  readonly head?: string;
}

export interface StageState {
  /** Every stage reachable through `sourceStages` (§8.7). */
  readonly lineage: ReadonlySet<string>;
  readonly promotedBy?: string;
  readonly integratedBy?: string;
}

export interface LaneState {
  readonly topic: string;
  readonly series: string;
  readonly head: string;
  readonly length: number;
}

/** Where a revocation took effect. */
export interface RevokedAt {
  readonly position: number;
  /** The `revocation` artifact. */
  readonly by: string;
}

/** What `diff` and `blame` read (§18). A verified state is one. A host can implement it over its indexes. */
export interface ArtifactStore {
  getEntry(digest: string): Pick<VerifiedEntry, "seq" | "digest" | "artifact"> | undefined;
  getRef(name: string): RefState | undefined;
  /** The complete tree of a content artifact, when the store holds it. Without it, deltas are replayed. */
  getTree?(digest: string): FileTree | undefined;
}

/** Repository state (§6.2): a pure function of the log. Treat it as read-only. */
export interface RepositoryState extends ArtifactStore {
  readonly repoId: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly activePolicyDigest: string;
  readonly activePolicy: Policy;
  /** The log, in order. */
  readonly log: readonly VerifiedEntry[];
  readonly entries: ReadonlyMap<string, VerifiedEntry>;
  /** Every ref with an established mode (§12.1). */
  readonly refs: ReadonlyMap<string, RefState>;
  readonly stages: ReadonlyMap<string, StageState>;
  /** Keyed by `laneKey(topic, series)`. */
  readonly lanes: ReadonlyMap<string, LaneState>;
  /** Keyed by public key bytes in base64url, which identify a key material (§3.2). */
  readonly revokedMaterials: ReadonlyMap<string, RevokedAt>;
  readonly revokedDelegations: ReadonlyMap<string, RevokedAt>;
  /** For each target, the approvals that name it, in decision order (§6.3). */
  readonly decisions: ReadonlyMap<string, readonly VerifiedEntry<ApprovalArtifact>[]>;
  readonly durableOrder: readonly string[];
  /** The position at which each durable artifact became durable (§13.1). */
  readonly durableAt: ReadonlyMap<string, number>;
  /** `durableRuns[n]` is the durable-order running digest over the first `n` durable artifacts. */
  readonly durableRuns: readonly string[];
  /** The fingerprint after each artifact that changed it, in order of `seq` (§14.4). */
  readonly fingerprints: readonly FingerprintAt[];
}

export interface FingerprintAt {
  readonly seq: number;
  readonly values: FingerprintValues;
}

export function laneKey(topic: string, series: string): string {
  return `${topic}\n${series}`;
}

export function notFound(message: string): PlainError {
  return { code: "NotFound", message };
}

/** The artifact at `digest` when it is present and of `kind`. */
export function entryOf<K extends Artifact["kind"]>(
  store: ArtifactStore,
  digest: string,
  kind: K,
): (ReturnType<ArtifactStore["getEntry"]> & { readonly artifact: Extract<Artifact, { kind: K }> }) | undefined {
  const entry = store.getEntry(digest);
  return entry?.artifact.kind === kind ? (entry as never) : undefined;
}

/** Like `entryOf`, for a reference that verification has already resolved. */
export function requireEntry<K extends Artifact["kind"]>(
  store: ArtifactStore,
  digest: string,
  kind: K,
): NonNullable<ReturnType<typeof entryOf<K>>> {
  const entry = entryOf(store, digest, kind);
  if (!entry) throw new Error(`The store lacks ${kind} ${digest}, which a verified artifact references`);
  return entry;
}

export type ContentArtifact = InceptionArtifact | CommitArtifact | PromoteArtifact;

export function isContent(artifact: Artifact): artifact is ContentArtifact {
  return artifact.kind === "inception" || artifact.kind === "commit" || artifact.kind === "promote";
}

export function modeOf(artifact: ContentArtifact | StageArtifact): RefMode {
  return artifact.kind === "inception" ? "tree" : artifact.refMode;
}

/** An inception, or a commit or promote in tree mode (§6.3). */
export function isTreeArtifact(artifact: Artifact | undefined): boolean {
  return artifact !== undefined && isContent(artifact) && modeOf(artifact) === "tree";
}

/** The artifact that writes the tree a content artifact or stage has: itself, or the stage a promote lands. */
export function treeWriterOf(
  store: ArtifactStore,
  artifact: ContentArtifact | StageArtifact,
): Exclude<ContentArtifact, PromoteArtifact> | StageArtifact {
  return artifact.kind === "promote" ? requireEntry(store, artifact.sourceStages[0]!, "stage").artifact : artifact;
}

/** The artifact whose tree a commit or stage is a change to (§5.3). */
export function baseOf(artifact: CommitArtifact | StageArtifact): string {
  return artifact.kind === "stage" ? artifact.baseCommit : artifact.parents[0]!;
}

/** The complete tree of a tree artifact or of a tree-mode stage (§12.3). It is empty in log mode. */
export function treeOf(store: ArtifactStore, artifact: ContentArtifact | StageArtifact): FileTree {
  const deltas: TreeDelta[] = [];
  for (let at = artifact; ; ) {
    const writer = treeWriterOf(store, at);
    if (writer.kind === "inception") return applyTreeDeltas(writer.tree, deltas.reverse());
    if (writer.refMode === "log") return {};
    if (writer.tree) return applyTreeDeltas(writer.tree, deltas.reverse());
    deltas.push(writer.treeDelta!);
    const base = baseOf(writer);
    const held = store.getTree?.(base);
    if (held) return applyTreeDeltas(held, deltas.reverse());
    at = store.getEntry(base)!.artifact as ContentArtifact;
  }
}

/** The complete tree of the artifact at `digest`, in whichever form it writes it (§18). */
export function resolveTree(store: ArtifactStore, digest: string): Result<FileTree, PlainError> {
  const artifact = store.getEntry(digest)?.artifact;
  if (!artifact) return err(notFound(`No artifact ${digest}`));
  if (!isContent(artifact) && artifact.kind !== "stage") return err(invalid(`A ${artifact.kind} has no tree`));
  return modeOf(artifact) === "tree"
    ? ok(treeOf(store, artifact))
    : err({ code: "RefModeMismatch", message: "An artifact in log mode has no tree" });
}

/** Whether an artifact can be in a log without being durable (§13.1). */
export function canLackDurability(artifact: Artifact): boolean {
  return artifact.kind === "stage" || artifact.kind === "approval" || (artifact.kind === "record" && artifact.ephemeral === true);
}

/** The entries a log-mode commit, stage, or promote carries or lands (§12.4). */
export function entriesOf(store: ArtifactStore, artifact: ContentArtifact | StageArtifact): readonly LogEntry[] {
  if ("entries" in artifact) return artifact.entries;
  return artifact.kind === "promote" && artifact.refMode === "log"
    ? artifact.sourceStages.flatMap((stage) => entriesOf(store, requireEntry(store, stage, "stage").artifact))
    : [];
}

/** The ref a content artifact is on. */
export function refOf(artifact: ContentArtifact): string {
  return artifact.kind === "inception" ? "main" : artifact.ref;
}

/** The policy a policy-carrying artifact established. */
export function policyAt(store: ArtifactStore, digest: string): Policy {
  const artifact = store.getEntry(digest)?.artifact;
  if (artifact?.kind !== "inception" && artifact?.kind !== "policy") {
    throw new Error(`The store lacks policy ${digest}, which a verified artifact references`);
  }
  return artifact.policy;
}

/** The policy that governed an artifact (§7.4). */
export function governingPolicy(store: ArtifactStore, artifact: Artifact): Policy {
  return artifact.kind === "inception" ? artifact.policy : policyAt(store, artifact.policyRef);
}

export function policyRefOf(entry: { readonly digest: string; readonly artifact: Artifact }): string {
  return entry.artifact.kind === "inception" ? entry.digest : entry.artifact.policyRef;
}

/** The attribution of a delegated artifact (§9.4). */
export function attributionOf(store: ArtifactStore, artifact: Artifact): DelegationAttribution | undefined {
  const delegationDigest = artifact.signers[0]?.delegation;
  if (delegationDigest === undefined) return undefined;
  const { issuerKeyId, delegateKeyId, claims } = requireEntry(store, delegationDigest, "delegation").artifact;
  return { delegationDigest, issuerKeyId, delegateKeyId, ...(claims ? { claims } : {}) };
}

export function authorKeyIds(artifact: Artifact): readonly string[] {
  return artifact.signers.map((signer) => signer.keyId);
}

/** The key an issuer held when it issued a delegation (§9.3). */
export function issuerAtIssue(store: ArtifactStore, delegation: DelegationArtifact): KeyEntry {
  return own(governingPolicy(store, delegation).keys, delegation.issuerKeyId)!;
}

const END_OF_LOG = Number.POSITIVE_INFINITY;

/** A key is revoked when any of its materials is (§6.3), as of a log position. */
export function isKeyRevoked(state: RepositoryState, key: KeyMaterial, bound: number = END_OF_LOG): boolean {
  return keyMaterials(key).some((material) => {
    const revoked = state.revokedMaterials.get(material);
    return revoked !== undefined && revoked.position <= bound;
  });
}

/** A delegation is revoked directly, through its issuer key, or through its delegate key (§6.3). */
export function isDelegationRevoked(state: RepositoryState, digest: string, bound: number = END_OF_LOG): boolean {
  const direct = state.revokedDelegations.get(digest);
  if (direct && direct.position <= bound) return true;
  const { artifact } = requireEntry(state, digest, "delegation");
  return isKeyRevoked(state, issuerAtIssue(state, artifact), bound) || isKeyRevoked(state, artifact.delegateKey, bound);
}

/** Ascending `signedAt`, then digest (§6.3). */
export function compareDecisions(a: VerifiedEntry, b: VerifiedEntry): number {
  return a.artifact.signedAt - b.artifact.signedAt || compareCodeUnits(a.digest, b.digest);
}

/** Resolves a typed subject (§18). Core never guesses whether a string is a digest or a ref. */
export function resolveSubject<S extends ArtifactStore>(
  store: S,
  subject: Subject,
): Result<{ readonly digest: string; readonly ref?: string }> {
  const names = typeof subject === "object" && subject !== null ? Object.keys(defined(subject)) : [];
  if (names.length === 1 && names[0] === "digest" && isDigest((subject as { digest: unknown }).digest)) {
    const { digest } = subject as { digest: string };
    return store.getEntry(digest) ? ok({ digest }) : err(notFound(`No artifact ${digest}`));
  }
  if (names.length === 1 && names[0] === "ref" && isRefName((subject as { ref: unknown }).ref)) {
    const { ref } = subject as { ref: string };
    const head = store.getRef(ref)?.head;
    return head !== undefined ? ok({ digest: head, ref }) : err(notFound(`Ref ${ref} has no head`));
  }
  return err(invalid("A subject is { digest } or { ref }", "subject"));
}

const EMPTY_RUN = { durable: "bedstone.durable-order", governance: "bedstone.governance", records: "bedstone.records" };

async function startRun(type: string, repoId: string): Promise<string> {
  return `sha256:${await sha256Hex(JSON.stringify({ repoId, type, version: PROTOCOL_VERSION }))}`;
}

/** One step of a running digest (§14.1). */
export async function extendRunningDigest(run: string, digest: string): Promise<string> {
  return `sha256:${await sha256Hex(`["${run}","${digest}"]`)}`;
}

async function prefixedDigest(structure: object): Promise<string> {
  const digest = await digestJson(structure);
  if (!digest.ok) throw new Error(digest.error.message);
  return `sha256:${digest.value}`;
}

async function computeRefsDigest(repoId: string, refs: ReadonlyMap<string, RefState>): Promise<string> {
  const sorted = [...refs].sort(([a], [b]) => compareCodeUnits(a, b));
  return prefixedDigest({
    type: "bedstone.refs",
    version: PROTOCOL_VERSION,
    repoId,
    refs: sorted.map(([ref, { mode, head }]) => ({ ref, mode, head })),
  });
}

/**
 * The mutable form of `RepositoryState`. It applies artifacts that already passed every check of §7
 * and decides nothing itself.
 */
export class StateBuilder implements RepositoryState {
  readonly repoId: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  activePolicyDigest: string;
  activePolicy: Policy;
  readonly log: VerifiedEntry[] = [];
  readonly entries = new Map<string, VerifiedEntry>();
  readonly refs = new Map<string, RefState>();
  readonly stages = new Map<string, StageState>();
  readonly lanes = new Map<string, LaneState>();
  readonly revokedMaterials = new Map<string, RevokedAt>();
  readonly revokedDelegations = new Map<string, RevokedAt>();
  readonly decisions = new Map<string, VerifiedEntry<ApprovalArtifact>[]>();
  readonly durableOrder: string[] = [];
  readonly durableAt = new Map<string, number>();
  readonly durableRuns: string[] = [];
  readonly fingerprints: FingerprintAt[] = [];
  /** The complete tree of the head of each tree ref, by the digest of the head. */
  private readonly headTrees = new Map<string, FileTree>();
  /** For each stage that is not durable, the ephemeral records that target it, in log order. */
  private readonly ephemeralRecords = new Map<string, string[]>();
  private governanceRun = "";
  private recordsRun = "";
  private refsDigest = "";

  private constructor(digest: string, inception: InceptionArtifact) {
    this.repoId = `bedstone:${digest}`;
    this.rpId = inception.rpId;
    this.allowedOrigins = inception.allowedOrigins;
    this.activePolicyDigest = digest;
    this.activePolicy = inception.policy;
  }

  /** The state after a verified inception artifact. */
  static async begin(digest: string, inception: InceptionArtifact, seq: number): Promise<StateBuilder> {
    const state = new StateBuilder(digest, inception);
    state.durableRuns.push(await startRun(EMPTY_RUN.durable, state.repoId));
    state.governanceRun = await startRun(EMPTY_RUN.governance, state.repoId);
    state.recordsRun = await startRun(EMPTY_RUN.records, state.repoId);
    await state.apply(digest, inception, seq);
    return state;
  }

  getEntry(digest: string): VerifiedEntry | undefined {
    return this.entries.get(digest);
  }

  getRef(name: string): RefState | undefined {
    return this.refs.get(name);
  }

  getTree(digest: string): FileTree | undefined {
    return this.headTrees.get(digest);
  }

  /**
   * Applies one verified artifact (§7.10) and updates the durable order and the fingerprint. With `recorded`, the
   * fingerprint after the artifact is taken from there and not computed.
   */
  async apply(digest: string, artifact: Artifact, seq: number, recorded?: FingerprintValues): Promise<void> {
    const entry: VerifiedEntry = { seq, position: this.log.length, digest, artifact };
    this.log.push(entry);
    this.entries.set(digest, entry);
    let refsChanged = false;
    let durable: readonly string[] = [digest];
    switch (artifact.kind) {
      case "inception":
        this.moveHead("main", digest, artifact);
        this.declareModes(artifact.policy);
        refsChanged = true;
        break;
      case "policy":
        this.activePolicyDigest = digest;
        this.activePolicy = artifact.policy;
        refsChanged = this.declareModes(artifact.policy);
        break;
      case "commit":
        this.moveHead(artifact.ref, digest, artifact);
        refsChanged = true;
        break;
      case "stage":
        this.stages.set(digest, { lineage: lineageOf(this, artifact) });
        durable = [];
        break;
      case "approval":
        this.insertDecision(entry as VerifiedEntry<ApprovalArtifact>);
        durable = this.durableAt.has(artifact.targetDigest) ? [digest] : [];
        break;
      case "promote":
        durable = this.closure(digest, artifact.sourceStages);
        this.markPromoted(digest, artifact.sourceStages);
        this.moveHead(artifact.ref, digest, artifact);
        refsChanged = true;
        break;
      case "record":
        durable = artifact.ephemeral
          ? this.holdEphemeral(digest, artifact)
          : this.closure(digest, this.stagesPinnedBy(artifact));
        this.extendLane(digest, artifact);
        break;
      case "delegation":
        break;
      case "revocation": {
        const at: RevokedAt = { position: entry.position, by: digest };
        for (const keyId of artifact.keyIds ?? []) {
          for (const material of keyMaterials(own(this.policyBefore(artifact).keys, keyId)!)) {
            if (!this.revokedMaterials.has(material)) this.revokedMaterials.set(material, at);
          }
        }
        for (const delegation of artifact.delegations ?? []) {
          if (!this.revokedDelegations.has(delegation)) this.revokedDelegations.set(delegation, at);
        }
        break;
      }
    }
    if (durable.length > 0) await this.extendFingerprint(entry, durable, refsChanged, recorded);
  }

  private moveHead(ref: string, digest: string, artifact: ContentArtifact): void {
    const mode = modeOf(artifact);
    // A delta is read against the head it replaces, so the new tree is built before the old one goes.
    if (mode === "tree") this.headTrees.set(digest, treeOf(this, artifact));
    const previous = this.refs.get(ref)?.head;
    if (previous !== undefined) this.headTrees.delete(previous);
    this.refs.set(ref, { mode, head: digest });
  }

  /** What an ephemeral record makes durable: itself, when all of its targets already are (§13.1). */
  private holdEphemeral(digest: string, { targetDigests }: RecordArtifact): readonly string[] {
    const open = targetDigests.filter((target) => !this.durableAt.has(target));
    for (const stage of open) this.ephemeralRecords.set(stage, [...(this.ephemeralRecords.get(stage) ?? []), digest]);
    return open.length === 0 ? [digest] : [];
  }

  private policyBefore(artifact: { readonly policyRef: string }): Policy {
    return policyAt(this, artifact.policyRef);
  }

  private declareModes(policy: PolicyArtifact["policy"]): boolean {
    let changed = false;
    for (const [ref, mode] of Object.entries(policy.refModes ?? {})) {
      if (this.refs.has(ref)) continue;
      this.refs.set(ref, { mode });
      changed = true;
    }
    return changed;
  }

  private insertDecision(entry: VerifiedEntry<ApprovalArtifact>): void {
    const ranked = this.decisions.get(entry.artifact.targetDigest) ?? [];
    let at = ranked.length;
    while (at > 0 && compareDecisions(ranked[at - 1]!, entry) > 0) at--;
    ranked.splice(at, 0, entry);
    this.decisions.set(entry.artifact.targetDigest, ranked);
  }

  private markPromoted(promote: string, sources: readonly string[]): void {
    for (const source of sources) {
      const stage = this.stages.get(source)!;
      this.stages.set(source, { ...stage, promotedBy: promote });
    }
    for (const source of sources) {
      for (const ancestor of this.stages.get(source)!.lineage) {
        const stage = this.stages.get(ancestor)!;
        if (stage.promotedBy === undefined && stage.integratedBy === undefined) {
          this.stages.set(ancestor, { ...stage, integratedBy: promote });
        }
      }
    }
  }

  private extendLane(digest: string, { topic, series }: RecordArtifact): void {
    if (series === undefined) return;
    const key = laneKey(topic, series);
    this.lanes.set(key, { topic, series, head: digest, length: (this.lanes.get(key)?.length ?? 0) + 1 });
  }

  /** The stages a record targets, directly or through an approval of one. */
  private stagesPinnedBy(record: RecordArtifact): readonly string[] {
    return record.targetDigests.flatMap((target) => {
      const { artifact } = this.entries.get(target)!;
      const named = artifact.kind === "approval" ? artifact.targetDigest : target;
      return this.stages.has(named) ? [named] : [];
    });
  }

  /**
   * What an artifact that lands or pins these stages makes durable, in the order of §13.1: stages,
   * approvals, the artifact itself, and ephemeral records, each group in log order.
   */
  private closure(digest: string, sources: readonly string[]): readonly string[] {
    const stages = new Set<string>();
    for (const source of sources) {
      for (const stage of [source, ...this.stages.get(source)!.lineage]) {
        if (!this.durableAt.has(stage)) stages.add(stage);
      }
    }
    const approvals = [...stages].flatMap((stage) => this.decisions.get(stage) ?? []);
    const inLogOrder = (digests: readonly string[]): readonly string[] =>
      digests.toSorted((a, b) => this.entries.get(a)!.position - this.entries.get(b)!.position);
    const settled = (target: string): boolean => stages.has(target) || this.durableAt.has(target);
    const records = new Set([...stages].flatMap((stage) => this.ephemeralRecords.get(stage) ?? []));
    const complete = [...records].filter((record) =>
      requireEntry(this, record, "record").artifact.targetDigests.every(settled),
    );
    for (const stage of stages) this.ephemeralRecords.delete(stage);
    return [...inLogOrder([...stages]), ...inLogOrder(approvals.map(({ digest: approval }) => approval)), digest, ...inLogOrder(complete)];
  }

  private async extendFingerprint(
    entry: VerifiedEntry,
    durable: readonly string[],
    refsChanged: boolean,
    recorded?: FingerprintValues,
  ): Promise<void> {
    const { kind } = entry.artifact;
    for (const [index, digest] of durable.entries()) {
      this.durableOrder.push(digest);
      this.durableAt.set(digest, entry.position);
      this.durableRuns.push(
        recorded && index === durable.length - 1
          ? recorded.durableOrderDigest
          : await extendRunningDigest(this.durableRuns.at(-1)!, digest),
      );
      if (!recorded && this.entries.get(digest)!.artifact.kind === "record") {
        this.recordsRun = await extendRunningDigest(this.recordsRun, digest);
      }
    }
    if (recorded) {
      this.governanceRun = recorded.governanceDigest;
      this.recordsRun = recorded.recordsDigest;
      this.refsDigest = recorded.refsDigest;
      this.fingerprints.push({ seq: entry.seq, values: recorded });
      return;
    }
    if (kind === "policy" || kind === "delegation" || kind === "revocation") {
      this.governanceRun = await extendRunningDigest(this.governanceRun, entry.digest);
    }
    if (refsChanged) this.refsDigest = await computeRefsDigest(this.repoId, this.refs);
    this.fingerprints.push({ seq: entry.seq, values: await this.fingerprintValues(this.refsDigest) });
  }

  private async fingerprintValues(refsDigest: string): Promise<FingerprintValues> {
    const parts = {
      durableCount: this.durableOrder.length,
      durableOrderDigest: this.durableRuns.at(-1)!,
      governanceDigest: this.governanceRun,
      recordsDigest: this.recordsRun,
      refsDigest,
    };
    const stateFingerprint = await prefixedDigest({
      type: "bedstone.state",
      version: PROTOCOL_VERSION,
      repoId: this.repoId,
      ...parts,
    });
    return { stateFingerprint, ...parts };
  }

  /** Whether the last fingerprint is the one that the refs and the durable order of this state have. */
  async hasLastFingerprint(): Promise<boolean> {
    const { values } = this.fingerprints.at(-1)!;
    const refsDigest = await computeRefsDigest(this.repoId, this.refs);
    const { stateFingerprint, durableCount } = await this.fingerprintValues(refsDigest);
    return stateFingerprint === values.stateFingerprint && durableCount === values.durableCount && refsDigest === values.refsDigest;
  }
}

/** The stages reachable from a stage through `sourceStages` (§8.7). */
export function lineageOf(state: RepositoryState, stage: StageArtifact): ReadonlySet<string> {
  const lineage = new Set<string>();
  for (const source of stage.sourceStages ?? []) {
    lineage.add(source);
    for (const ancestor of state.stages.get(source)?.lineage ?? []) lineage.add(ancestor);
  }
  return lineage;
}

/** The targets a record would make durable: stages, and approvals of such stages (§11.3). */
export function pinsOf(state: RepositoryState, record: RecordArtifact): readonly string[] {
  if (record.ephemeral) return [];
  return record.targetDigests.filter((target) => {
    const kind = state.getEntry(target)?.artifact.kind;
    return (kind === "stage" || kind === "approval") && !state.durableAt.has(target);
  });
}

function fingerprintOf(state: RepositoryState, values: FingerprintValues): StateFingerprint {
  return { version: PROTOCOL_VERSION, repoId: state.repoId, ...values };
}

/** The fingerprint of the current state (§14.1). */
export function computeStateFingerprint(state: RepositoryState): StateFingerprint {
  return fingerprintOf(state, state.fingerprints.at(-1)!.values);
}

/** The fingerprint after every artifact with a `seq` of at most `seq` (§14.3). */
export function stateFingerprintAt(state: RepositoryState, seq: number): Result<StateFingerprint> {
  if (!Number.isSafeInteger(seq) || seq < 1) return err(invalid("A position is an integer from 1", "atSeq"));
  let low = 0;
  let high = state.fingerprints.length;
  while (low < high) {
    const middle = (low + high) >> 1;
    if (state.fingerprints[middle]!.seq <= seq) low = middle + 1;
    else high = middle;
  }
  return low === 0
    ? err({ code: "CursorStale", message: `The log has no state at seq ${seq}` })
    : ok(fingerprintOf(state, state.fingerprints[low - 1]!.values));
}

/**
 * The state after the artifacts of `state` with a `seq` of at most `seq`. They were verified when
 * `state` was built, so they are applied again without repeating any check.
 */
export async function stateAt(state: RepositoryState, seq: number): Promise<RepositoryState | undefined> {
  return replay(state.log.filter((entry) => entry.seq <= seq));
}

/** An entry of a stored log, with the fingerprint that was recorded after it if it changed the fingerprint (§14.4). */
export interface RecordedEntry {
  readonly seq: number;
  readonly digest: string;
  readonly artifact: Artifact;
  readonly fingerprint?: FingerprintValues;
}

const FINGERPRINT_DIGESTS = ["stateFingerprint", "durableOrderDigest", "governanceDigest", "recordsDigest", "refsDigest"] as const;

/** Whether a recorded fingerprint has every member of one, each of its type. */
function isFingerprintValues(recorded: unknown): recorded is FingerprintValues {
  if (typeof recorded !== "object" || recorded === null) return false;
  const values = recorded as Partial<FingerprintValues>;
  return Number.isSafeInteger(values.durableCount) && FINGERPRINT_DIGESTS.every((name) => typeof values[name] === "string");
}

function sameFingerprint(computed: FingerprintValues, recorded: FingerprintValues | undefined): boolean {
  return (
    recorded !== undefined &&
    recorded.durableCount === computed.durableCount &&
    FINGERPRINT_DIGESTS.every((name) => recorded[name] === computed[name])
  );
}

/** Whether the tree a delta changes is the tree of an artifact that is in the log already, as verification requires. */
function hasBase(state: StateBuilder, artifact: Artifact): boolean {
  if ((artifact.kind !== "commit" && artifact.kind !== "stage") || artifact.refMode !== "tree" || artifact.tree) return true;
  return state.getEntry(baseOf(artifact)) !== undefined;
}

/**
 * Builds the state of a log that `verifyRepository` accepted earlier, from the log and the fingerprints it led to.
 *
 * This verifies no signature and no rule, and it takes the recorded fingerprints as they are and does not compute them
 * again: that is what makes it fast, at a handful of digests for a log of any length. So the caller MUST know that
 * every entry, fingerprint included, is the one that was stored when the log was verified, for example by a digest over
 * all stored rows that it compares before it uses the result, as the Rivet host does with `rows_digest`. A host may use
 * this to load its own storage again. Whatever came from anywhere else goes through `verifyRepository`.
 *
 * What it does check costs nothing: every `seq` is an integer from 1 and greater than the one before, no artifact
 * comes twice or refers to one the log lacks, an artifact has a recorded fingerprint exactly when it changed the
 * fingerprint, each recorded fingerprint has the members of one and the number of durable artifacts that the state
 * has by then, the first fingerprint is the one computed for the inception artifact, and the last state fingerprint
 * is the one that the refs and the recorded digests give. A digest in an earlier fingerprint that was changed is not
 * found here. Returns undefined, and never throws, when the log and the fingerprints do not fit together, and for
 * entries that are not entries at all.
 */
export async function restoreRepository(
  log: Iterable<RecordedEntry> | AsyncIterable<RecordedEntry>,
): Promise<RepositoryState | undefined> {
  try {
    let state: StateBuilder | undefined;
    let lastSeq = 0;
    for await (const { seq, digest, artifact, fingerprint } of log) {
      if (!Number.isSafeInteger(seq) || seq <= lastSeq || typeof digest !== "string") return undefined;
      if (fingerprint !== undefined && !isFingerprintValues(fingerprint)) return undefined;
      lastSeq = seq;
      if (!state) {
        if (artifact?.kind !== "inception") return undefined;
        state = await StateBuilder.begin(digest, artifact, seq);
        // This one is computed, so a log of one artifact is held to its fingerprint too.
        if (!sameFingerprint(state.fingerprints[0]!.values, fingerprint)) return undefined;
        continue;
      }
      if (state.getEntry(digest) || !hasBase(state, artifact)) return undefined;
      const before = state.fingerprints.length;
      await state.apply(digest, artifact, seq, fingerprint);
      const changed = state.fingerprints.length !== before;
      if (changed !== (fingerprint !== undefined)) return undefined;
      if (fingerprint !== undefined && fingerprint.durableCount !== state.durableOrder.length) return undefined;
    }
    return state && (await state.hasLastFingerprint()) ? state : undefined;
  } catch {
    // Entries that were changed can be anything, and applying them can fail in any way.
    return undefined;
  }
}

/** Applies entries that were already verified, in this order. Returns undefined for no entries. */
export async function replay(
  entries: readonly Pick<VerifiedEntry, "seq" | "digest" | "artifact">[],
): Promise<StateBuilder | undefined> {
  const [first, ...rest] = entries;
  if (!first || first.artifact.kind !== "inception") return undefined;
  const state = await StateBuilder.begin(first.digest, first.artifact, first.seq);
  for (const { digest, artifact, seq } of rest) await state.apply(digest, artifact, seq);
  return state;
}
