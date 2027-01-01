import {
  DEFAULT_CHANGE_BOUNDS,
  applyTreeDeltas,
  blame,
  canonicalizeJcs,
  changedPaths,
  changes,
  compareCodeUnits,
  computeStateFingerprint,
  decodeArtifact,
  detectKeyTypeSupport,
  diff,
  encodeBundleLines,
  evaluateStageGates,
  explainArtifact,
  logEntries,
  namedBlobs,
  ok,
  parseStrictJson,
  prefixCovers,
  resolveTree,
  sha256Hex,
  stateFingerprintAt,
  timeline,
  utf8Decode,
  utf8Encode,
  type Artifact,
  type ArtifactKind,
  type BedstoneError,
  type ChangeBounds,
  type FileTree,
  type KeyType,
  type Policy,
  type RepositoryState,
  type Result,
  type Signer,
  type StageArtifact,
  type Subject,
} from "@bedstone/core";
import type { BedstoneBlobStore } from "./blob-store.js";
import { BlobStoreError, RepositoryBlobs } from "./blobs.js";
import { BodyIntake, Held, jsonBytes } from "./body.js";
import * as check from "./check.js";
import { checkShape, isRecord, type Shape } from "./check.js";
import {
  blobUnavailable,
  forbidden,
  invalidRequest,
  isDatabaseFull,
  rateLimited,
  refuse,
  stageCollected,
  unauthorized,
  type Refusal,
} from "./errors.js";
import { capacityBand, isGovernance, resolveLimits, storageCeiling, type CapacityBand, type Limits, type ResourceLimits } from "./limits.js";
import { STAGE_STATUSES, type FileList, type GetStagesInput, type ListedFile, type OperationName, type Operations, type RefEntry, type StageList, type StageStatus, type StageSummary } from "./operations.js";
import { Outbox, type BedstoneEvent, type OutboxEmitter } from "./outbox.js";
import { ByteBudget, KeyedWindows, SlidingWindow, Slots } from "./rates.js";
import { Repository, freeze, type Accepted, type Loaded } from "./repository.js";
import { decodeCursor, encodeCursor, search } from "./search.js";
import { DatabaseBusyError, type BedstoneDatabase } from "./sql.js";
import { TelemetryCounters } from "./telemetry.js";
import { DEFAULT_TTL_MS, TokenVerifier, createToken, tokenRequestShape, type TokenClaims, type TokenKeys, type TokenScope } from "./tokens.js";

export interface BedstoneHostOptions {
  /** The keys that access tokens are checked against. Every caller needs a token (§21.8). */
  readonly tokens: TokenKeys;
  /** Overrides of the host budgets of §21.6. An unknown key or a value out of range throws `ResourceLimitsConfigError`. */
  readonly resourceLimits?: ResourceLimits;
  /** Where blobs over `inlineBlobMaxBytes` go. Without one, every blob stays in the actor's database. */
  readonly blobStore?: BedstoneBlobStore;
  /**
   * Checkpoint keys that this host holds, by key ID. It signs when the `checkpointPolicy` of the active policy can be met
   * with them. A signer runs inside a database transaction, so it has to answer quickly.
   */
  readonly checkpointSigners?: Readonly<Record<string, Signer>>;
  /** Receives an event for every accepted artifact (§21.10). */
  readonly outboxEmitter?: OutboxEmitter;
  /** The clock. Default: `Date.now`. */
  readonly now?: () => number;
}

export interface HostPorts {
  readonly database: BedstoneDatabase;
  /** Unique per actor. It separates repositories that share one blob store. */
  readonly blobNamespace: string;
  /** The name under which this repository is stored. */
  readonly repoKey: string;
  /** Runs `maintain` after this many milliseconds, also if the actor sleeps until then. Replaces the call before. */
  readonly scheduleMaintenance: (delayMs: number) => Promise<void>;
  /** Keeps the actor awake for work that no request waits for. */
  readonly inBackground: (work: Promise<void>) => void;
  readonly broadcast?: (event: BedstoneEvent) => Promise<void>;
}

/** An authenticated caller. */
interface Caller {
  readonly claims: TokenClaims;
  readonly tokenId: string;
}

interface Definition<K extends OperationName> {
  /** One of these is enough. Undefined: no token is needed. */
  readonly scopes?: readonly TokenScope[];
  readonly shape?: Shape;
  /** Whether everything the request returns is inside what a confined token names (§21.8). Default: never. */
  readonly within?: (claims: TokenClaims, input: Operations[K]["input"]) => boolean;
  /** Takes one of `maxConcurrentOperations`. */
  readonly heavy?: boolean;
  /** Counts the answer against `maxInFlightBytes`. What `run` reads for it is counted there. */
  readonly sized?: boolean;
  readonly run: (input: Operations[K]["input"], caller: Caller) => Promise<Result<Operations[K]["output"]>>;
}

const SUBMIT_SCOPES = ["stage", "approve", "record", "promote"] as const satisfies readonly TokenScope[];
const SCOPE_OF: Readonly<Partial<Record<string, TokenScope>>> = { stage: "stage", approval: "approve", record: "record" };
/** Operation slots that only policies, revocations, and a rebuild may use. */
const GOVERNANCE_SLOTS = 4;
const FILE_PAGE_BYTES = 4_194_304;
const FILE_PAGE = 256;
/** What each file adds to the path metadata of a tree, beyond its path (§5.3). */
const ENTRY_METADATA_BYTES = 102;
/** Maintenance that is overdue, because something failed, is tried again after this long. */
const RETRY_MS = 60_000;
/** Stages that one `GET /stages` looks at. The page then ends, even if it is not full. */
const MAX_SCANNED_STAGES = 1_000;

const limit = check.integer(1, 1000);
const bounds = { bounds: check.any };
const subject = { subject: check.any };

function isConfined({ refs, pathPrefixes }: TokenClaims): boolean {
  return refs !== undefined || pathPrefixes !== undefined;
}

/** Whether a request that names a ref, and maybe a path, stays inside the token. */
function covers({ refs, pathPrefixes }: TokenClaims, named: unknown, path?: string): boolean {
  const ref = isRecord(named) && typeof named["ref"] === "string" ? named["ref"] : undefined;
  return (
    ref !== undefined &&
    (refs?.includes(ref) ?? true) &&
    (pathPrefixes === undefined || (path !== undefined && pathPrefixes.some((prefix) => prefixCovers(prefix, path))))
  );
}

/** The complete tree a tree-mode commit, stage, or inception would have, when its base is in the log. */
function treeOfCandidate(state: RepositoryState | undefined, artifact: Artifact): FileTree | undefined {
  if (artifact.kind === "inception") return artifact.tree;
  if ((artifact.kind !== "commit" && artifact.kind !== "stage") || artifact.refMode !== "tree") return undefined;
  if (artifact.tree) return artifact.tree;
  const base = baseTreeOf(state, artifact);
  return base && applyTreeDeltas(base, [artifact.treeDelta!]);
}

function treeAt(state: RepositoryState | undefined, digest: string | undefined): FileTree | undefined {
  const tree = state && digest !== undefined ? resolveTree(state, digest) : undefined;
  return tree?.ok ? tree.value : undefined;
}

function baseTreeOf(state: RepositoryState | undefined, artifact: Artifact): FileTree | undefined {
  return treeAt(state, artifact.kind === "stage" ? artifact.baseCommit : "parents" in artifact ? artifact.parents[0] : undefined);
}

/** Whether a submission is inside what a confined token names. Whatever cannot be told from the request is not. */
function submissionWithin(claims: TokenClaims, state: RepositoryState, artifact: Artifact): boolean {
  const { refs, pathPrefixes } = claims;
  const listed = (ref: string): boolean => refs?.includes(ref) ?? true;
  if (artifact.kind === "approval" || artifact.kind === "record") {
    const targets = artifact.kind === "approval" ? [artifact.targetDigest] : artifact.targetDigests;
    const onListedRef = (digest: string): boolean => {
      const target = state.getEntry(digest)?.artifact;
      if (target?.kind === "stage") return listed(target.targetRef);
      return (target?.kind === "commit" || target?.kind === "promote") && listed(target.ref);
    };
    return pathPrefixes === undefined && targets.length > 0 && targets.every(onListedRef);
  }
  if (artifact.kind !== "stage" && artifact.kind !== "commit" && artifact.kind !== "promote") return false;
  if (!listed(artifact.kind === "stage" ? artifact.targetRef : artifact.ref)) return false;
  if (pathPrefixes === undefined) return true;
  if (artifact.refMode !== "tree") return false;
  // A digest on another ref is as unknown to the token as one that the repository does not hold.
  const base = state.getEntry(artifact.kind === "stage" ? artifact.baseCommit : artifact.parents[0]!)?.artifact;
  const isListedTree =
    base?.kind === "inception"
      ? listed("main")
      : (base?.kind === "commit" || base?.kind === "promote") && base.refMode === "tree" && listed(base.ref);
  const source = artifact.kind === "promote" ? state.getEntry(artifact.sourceStages[0]!)?.artifact : undefined;
  if (!isListedTree || (artifact.kind === "promote" && !(source?.kind === "stage" && source.refMode === "tree" && source.targetRef === artifact.ref))) {
    return false;
  }
  const before = baseTreeOf(state, artifact);
  const after = artifact.kind === "promote" ? treeAt(state, artifact.sourceStages[0]) : treeOfCandidate(state, artifact);
  return (
    before !== undefined &&
    after !== undefined &&
    changedPaths(before, after).every((path) => pathPrefixes.some((prefix) => prefixCovers(prefix, path)))
  );
}

/** The key types a policy registers or allows. */
function keyTypesOf({ keys, allowedKeyTypes = [], allowedKeyTypesByKind = {} }: Policy): Set<KeyType> {
  const profiles = [
    ...Object.values(keys).flatMap(({ type, companion }) => [type, ...(companion ? [companion.type] : [])]),
    ...allowedKeyTypes,
    ...Object.values(allowedKeyTypesByKind).flat(),
  ];
  return new Set(profiles.flatMap((profile) => profile.split("+") as KeyType[]));
}

/** One Bedstone repository in one actor. */
export class BedstoneHost {
  readonly limits: Limits;
  readonly bodies: BodyIntake;
  private readonly now: () => number;
  private readonly sql: BedstoneDatabase;
  private readonly blobs: RepositoryBlobs;
  private readonly outbox: Outbox;
  private readonly repository: Repository;
  private readonly telemetry: TelemetryCounters;
  private readonly tokens: TokenVerifier;
  private readonly operations: { readonly [K in OperationName]: Definition<K> };
  private keyTypes!: Readonly<Record<KeyType, boolean>>;
  private band: CapacityBand = "normal";

  private readonly inFlight: ByteBudget;
  /** Writes and heavy reads have separate places, so that readers cannot keep writers out. */
  private readonly writeSlots: Slots;
  private readonly readSlots: Slots;
  private readonly reads: SlidingWindow;
  private readonly writeRequests: SlidingWindow;
  private readonly writes: SlidingWindow;
  private readonly ingress: SlidingWindow;
  private readonly uploads: SlidingWindow;
  private readonly signers: KeyedWindows;
  private readonly issuers: KeyedWindows;
  /** Keyed by token, so that the holder of one can only use up their own allowance. */
  private readonly control: KeyedWindows;
  /** Submissions per token that were not accepted. Until a signature is checked, the key it names must not pay for it. */
  private readonly unproven: KeyedWindows;

  private readonly activeWrites = new Set<Promise<unknown>>();
  private erasing = false;
  private maintenanceAt: number | undefined;
  private probe: Promise<unknown> | undefined;

  private constructor(
    options: BedstoneHostOptions,
    private readonly ports: HostPorts,
  ) {
    this.now = options.now ?? Date.now;
    this.limits = resolveLimits(options.resourceLimits);
    this.tokens = new TokenVerifier(options.tokens);
    const { budgets } = this.limits;
    this.sql = ports.database;
    this.blobs = new RepositoryBlobs(this.sql, options.blobStore, ports.blobNamespace, budgets);
    this.outbox = new Outbox(this.sql, options.outboxEmitter, ports.broadcast, budgets);
    this.repository = new Repository(this.sql, this.blobs, this.outbox, budgets, ports.repoKey, options.checkpointSigners ?? {});
    this.telemetry = new TelemetryCounters(this.sql, this.limits, this.now);
    this.inFlight = new ByteBudget(budgets.maxInFlightBytes);
    this.bodies = new BodyIntake(this.inFlight, this.limits);
    this.writeSlots = new Slots(budgets.maxConcurrentOperations);
    this.readSlots = new Slots(budgets.maxConcurrentOperations);
    const window = (): SlidingWindow => new SlidingWindow(budgets.rateWindowMs);
    [this.reads, this.writeRequests, this.writes, this.ingress, this.uploads] = [window(), window(), window(), window(), window()];
    const keyed = (): KeyedWindows => new KeyedWindows(budgets.rateWindowMs);
    [this.signers, this.issuers, this.control, this.unproven] = [keyed(), keyed(), keyed(), keyed()];
    this.operations = this.define();
  }

  static async open(options: BedstoneHostOptions, ports: HostPorts): Promise<BedstoneHost> {
    const host = new BedstoneHost(options, ports);
    host.keyTypes = await detectKeyTypeSupport();
    await host.repository.open();
    if (host.repository.isErased) host.telemetry.stop();
    return host;
  }

  get repoId(): string | undefined {
    return this.repository.repoId;
  }

  /** Runs one operation for the holder of `token`. `load` reads the input, and is called only for a caller with the scope. */
  async call<K extends OperationName>(
    name: K,
    token: string | undefined,
    load: () => Result<unknown> | Promise<Result<unknown>>,
  ): Promise<Result<Operations[K]["output"]>> {
    const result = await this.guard(() => this.perform(name, token, load));
    if (!result.ok) this.telemetry.refused(result.error.code);
    return result;
  }

  private async perform<K extends OperationName>(
    name: K,
    token: string | undefined,
    load: () => Result<unknown> | Promise<Result<unknown>>,
  ): Promise<Result<Operations[K]["output"]>> {
    const operation = this.operations[name] as Definition<K>;
    if (!operation.scopes) {
      const loaded = await load();
      return loaded.ok ? operation.run(loaded.value as never, undefined as never) : loaded;
    }
    // None of this touches the database, so a flood without a token cannot fill the queue that writers wait in.
    const caller = await this.authenticate(token);
    if (!caller) return unauthorized();
    const { claims } = caller;
    if (!operation.scopes.some((scope) => claims.scopes.includes(scope))) return forbidden();
    if (this.repository.isErased) return refuse("RepositoryErased", "The repository was erased from this host");
    const isWrite = name === "submitArtifact" || name === "putBlob";
    const limited = isWrite ? undefined : this.chargeRequest(caller);
    if (limited) return limited;

    const loaded = await load();
    if (!loaded.ok) return loaded;
    const input = loaded.value as Operations[K]["input"];
    const malformed = isWrite ? undefined : checkShape(input, operation.shape ?? {});
    if (malformed) return malformed;
    if (isConfined(claims) && !isWrite && !operation.within?.(claims, input)) return forbidden();
    const answer = async (): Promise<Result<Operations[K]["output"]>> => {
      const result = await operation.run(input, caller);
      return operation.sized && result.ok ? this.holding(jsonBytes(result.value), async () => result) : result;
    };
    if (!operation.heavy) return answer();
    const slot = this.readSlots.take();
    if (!slot.ok) return slot;
    try {
      return await answer();
    } finally {
      slot.value();
    }
  }

  /** Turns trouble of the host into refusals that say so, and never into a statement about an artifact. */
  private async guard<T>(run: () => Promise<Result<T>>): Promise<Result<T>> {
    try {
      return await run();
    } catch (error) {
      if (error instanceof DatabaseBusyError) return rateLimited(error.message, 1_000);
      if (error instanceof BlobStoreError) {
        console.error(error.message, error.cause);
        return error.isWrite ? refuse("CapacityExceeded", "The blob store is not available") : blobUnavailable(error.sha256);
      }
      if (isDatabaseFull(error)) return refuse("CapacityExceeded", "The database is full, and nothing was written");
      // §20 has one code for a fault of the host itself. What went wrong is in its log, and no business of the caller.
      console.error("Bedstone could not finish a request", error);
      return refuse("CorruptProjection", "The host could not finish the request");
    }
  }

  private async authenticate(token: string | undefined): Promise<Caller | undefined> {
    const verified = token === undefined ? undefined : await this.tokens.verify(token, this.now());
    if (!verified) return undefined;
    const { claims } = verified;
    const { repoId } = this.repository;
    if (claims.repoKey !== undefined && claims.repoKey !== this.ports.repoKey) return undefined;
    // Before the inception only the repoKey can say which repository a token is for.
    if (repoId === undefined ? claims.repoKey === undefined : claims.repoId !== undefined && claims.repoId !== repoId) return undefined;
    return { claims, tokenId: verified.id };
  }

  /**
   * Whether a client may open a connection, subscribe, and stay connected. Events name every ref, so a confined token is
   * not enough. All three ask the same question, and none is rate limited: RivetKit 3.1.3 reconnects without end when a
   * client is let in and then refused its subscription.
   */
  async canConnect(token: string | undefined): Promise<boolean> {
    const caller = await this.authenticate(token);
    return caller !== undefined && caller.claims.scopes.includes("read") && !isConfined(caller.claims);
  }

  private chargeRequest({ claims, tokenId }: Caller): Refusal | undefined {
    const { repoMaxRequestsPerWindow: max } = this.limits.budgets;
    const nowMs = this.now();
    this.telemetry.count({ reads: 1 });
    if (!claims.scopes.includes("read")) {
      const wait = this.control.reserve(tokenId, nowMs, max);
      return wait > 0 ? rateLimited("This token has made too many requests", wait) : undefined;
    }
    const wait = this.reads.waitFor(nowMs, 1, max);
    if (wait > 0) return rateLimited("The repository has had too many reads", wait);
    this.reads.record(nowMs, 1);
    return undefined;
  }

  private chargeWrite(bytes: number): Refusal | undefined {
    const { repoMaxRequestsPerWindow, repoMaxWritesPerWindow, repoMaxIngressBytesPerWindow } = this.limits.budgets;
    const nowMs = this.now();
    const wait = Math.max(
      this.writeRequests.waitFor(nowMs, 1, repoMaxRequestsPerWindow),
      this.writes.waitFor(nowMs, 1, repoMaxWritesPerWindow),
      this.ingress.waitFor(nowMs, bytes, repoMaxIngressBytesPerWindow),
    );
    if (wait > 0) return rateLimited("The repository has had too many writes", wait);
    this.writeRequests.record(nowMs, 1);
    this.writes.record(nowMs, 1);
    this.ingress.record(nowMs, bytes);
    return undefined;
  }

  private refundWrite(bytes: number): void {
    this.writes.refund(1);
    this.ingress.refund(bytes);
  }

  /** Runs a write that an erasure waits for. */
  private async track<T>(run: () => Promise<Result<T>>): Promise<Result<T>> {
    if (this.erasing) return rateLimited("The repository is being erased", 1_000);
    const work = run();
    this.activeWrites.add(work);
    try {
      return await work;
    } finally {
      this.activeWrites.delete(work);
    }
  }

  private async checkStorage(kind: ArtifactKind | "blob", bytes: number): Promise<Refusal | undefined> {
    return (await this.sql.sizeBytes()) + bytes > storageCeiling(kind, this.limits.budgets)
      ? refuse("CapacityExceeded", "The repository has used up its storage budget")
      : undefined;
  }

  /**
   * Live acceptance (§21.5). An action passes the artifact as a value, and HTTP its canonical bytes.
   */
  private async submit(input: unknown, { claims, tokenId }: Caller): Promise<Result<Accepted>> {
    const { expectedId, creates, body } = input instanceof SubmittedBody ? input : new SubmittedBody(input);
    const text = body instanceof Uint8Array ? utf8Decode(body) : isRecord(body) ? canonicalizeJcs(body) : invalidRequest("An artifact is an object");
    if (!text.ok) return text;
    const manifest = text.value;
    const parsed = parseStrictJson(manifest);
    if (!parsed.ok) return parsed;
    const kind = (isRecord(parsed.value) ? parsed.value["kind"] : undefined) as ArtifactKind;
    if (Object.hasOwn(this.limits.budgets.maxManifestBytesByKind, kind) && !claims.scopes.includes(SCOPE_OF[kind] ?? "promote")) {
      return forbidden();
    }
    const governance = isGovernance(kind);
    const bytes = utf8Encode(manifest).length;
    this.telemetry.count({ writes: 1, bytesIn: bytes });
    if (governance) return this.verifyAndAppend(manifest, kind, bytes, { creates, expectedId }, claims);
    const wait = this.unproven.reserve(tokenId, this.now(), this.limits.budgets.signerMaxWritesPerWindow);
    if (wait > 0) return rateLimited("This token has submitted too many artifacts that were not accepted", wait);
    const limited = this.chargeWrite(bytes);
    if (limited) {
      this.unproven.refund(tokenId);
      return limited;
    }
    let accepted = false;
    try {
      const submitted = await this.verifyAndAppend(manifest, kind, bytes, { creates, expectedId }, claims);
      accepted = submitted.ok;
      return submitted;
    } finally {
      // What was not accepted counts against its token alone, and not against the writes that everyone shares.
      if (accepted) this.unproven.refund(tokenId);
      else this.refundWrite(bytes);
    }
  }

  private async verifyAndAppend(
    manifest: string,
    kind: ArtifactKind,
    bytes: number,
    { creates, expectedId }: { readonly creates: boolean | undefined; readonly expectedId: string | undefined },
    claims: TokenClaims,
  ): Promise<Result<Accepted>> {
    const { budgets } = this.limits;
    const governance = isGovernance(kind);
    if (bytes > (budgets.maxManifestBytesByKind[kind] ?? budgets.maxManifestBytesByKind.stage)) {
      return refuse("PayloadTooLarge", `A ${kind} has at most ${budgets.maxManifestBytesByKind[kind]} bytes here`);
    }
    if (creates !== undefined && creates !== (kind === "inception")) {
      return invalidRequest("An inception artifact goes to /inception, and every other one to /artifacts", "kind");
    }

    const slot = this.writeSlots.take(governance ? GOVERNANCE_SLOTS : 0);
    if (!slot.ok) return slot;
    try {
      const decoded = await decodeArtifact(manifest);
      if (!decoded.ok) return isConfined(claims) ? forbidden() : decoded;
      const { artifact, digest } = decoded.value;
      if (isConfined(claims)) {
        const within = await this.repository.read(({ state }) => ok(submissionWithin(claims, state, artifact)));
        if (!within.ok && within.error.code !== "NotFound") return within;
        if (!within.ok || !within.value) return forbidden();
      }
      const createdId = `bedstone:${digest}`;
      if (artifact.kind === "inception" && claims.repoId !== undefined && claims.repoId !== createdId) return unauthorized();
      const unsupported = artifact.kind === "inception" || artifact.kind === "policy" ? this.checkKeyTypes(artifact.policy) : undefined;
      if (unsupported) return unsupported;
      const submitted = await this.repository.submit(
        {
          decoded: decoded.value,
          manifest,
          ...(expectedId !== undefined ? { expectedId } : {}),
          lane: governance ? "priority" : "ordinary",
          admit: (loaded) => this.admit(loaded, artifact, bytes),
          accepted: () => this.chargeSigners(artifact),
        },
        this.now,
      );
      if (!submitted.ok) {
        const { code, message } = submitted.error;
        // The error names the active policy, which only a reader may know.
        return code === "PolicyRefStale" && !claims.scopes.includes("read") ? { ok: false, error: { code, message } as BedstoneError } : submitted;
      }
      await this.afterWrite();
      return submitted;
    } finally {
      slot.value();
    }
  }

  /** A host never accepts a policy that it could not verify signatures under (§21.4). */
  private checkKeyTypes(policy: Policy): Refusal | undefined {
    const keyType = [...keyTypesOf(policy)].find((type) => !this.keyTypes[type]);
    return keyType === undefined
      ? undefined
      : { ok: false, error: { code: "UnsupportedAlgorithm", message: `This runtime cannot verify ${keyType}`, keyType, operation: "verify" } };
  }

  /** The admission limits of §21.6. Only storage may keep a policy or a revocation out. */
  private async admit(loaded: Loaded | undefined, artifact: Artifact, bytes: number): Promise<Refusal | undefined> {
    const { budgets } = this.limits;
    const full = await this.checkStorage(artifact.kind, bytes);
    if (full || isGovernance(artifact.kind)) return full;
    if (await this.outbox.isFull()) return refuse("CapacityExceeded", "Too many outbox events are not delivered yet");

    const nowMs = this.now();
    const issuer = this.issuerOf(loaded, artifact);
    const wait = Math.max(
      issuer === undefined ? 0 : this.issuers.waitFor(issuer, nowMs, 1, budgets.issuerMaxWritesPerWindow),
      ...artifact.signers.map(({ keyId }) => this.signers.waitFor(keyId, nowMs, 1, budgets.signerMaxWritesPerWindow)),
    );
    if (wait > 0) return rateLimited("A signer of this artifact has had too many artifacts accepted", wait);

    const tree = treeOfCandidate(loaded?.state, artifact);
    if (tree) {
      const paths = Object.keys(tree);
      const metadata = paths.reduce((total, path) => total + utf8Encode(path).length + ENTRY_METADATA_BYTES, 0);
      if (paths.length > budgets.maxTreeFiles || metadata > budgets.maxPathMetadataBytes) {
        return refuse("PayloadTooLarge", "The complete tree exceeds maxTreeFiles or maxPathMetadataBytes");
      }
    }
    return loaded && this.checkStageQuotas(loaded, artifact, issuer);
  }

  private checkStageQuotas({ open }: Loaded, artifact: Artifact, issuer: string | undefined): Refusal | undefined {
    const { budgets } = this.limits;
    if (artifact.kind === "record" && artifact.ephemeral) {
      const crowded = artifact.targetDigests.some(
        (target) => (open.get(target)?.ephemeralRecords ?? -1) >= budgets.maxEphemeralRecordsPerStage,
      );
      return crowded ? refuse("CapacityExceeded", "A targeted stage has too many ephemeral records") : undefined;
    }
    if (artifact.kind !== "stage") return undefined;
    const stages = [...open.values()];
    const crowded =
      stages.length >= budgets.maxOpenStagesPerRepo ||
      (issuer !== undefined && stages.filter((stage) => stage.issuer === issuer).length >= budgets.maxOpenStagesPerIssuer) ||
      artifact.signers.some(
        ({ keyId }) => stages.filter((stage) => stage.signers.includes(keyId)).length >= budgets.maxOpenStagesPerSigner,
      );
    return crowded ? refuse("CapacityExceeded", "Too many stages are open") : undefined;
  }

  private issuerOf(loaded: Loaded | undefined, artifact: Artifact): string | undefined {
    const delegation = artifact.signers[0]!.delegation;
    const issued = delegation === undefined ? undefined : loaded?.state.getEntry(delegation)?.artifact;
    return issued?.kind === "delegation" ? issued.issuerKeyId : undefined;
  }

  private chargeSigners(artifact: Artifact): void {
    const nowMs = this.now();
    for (const { keyId } of artifact.signers) this.signers.record(keyId, nowMs, 1);
    const issuer = this.issuerOf(this.repository.current, artifact);
    if (issuer !== undefined) this.issuers.record(issuer, nowMs, 1);
  }

  private async putBlob(input: unknown): Promise<Result<{ sha256: string; size: number }>> {
    const { bytes, expected } = input instanceof UploadedBlob ? input : { bytes: input, expected: undefined };
    if (!(bytes instanceof Uint8Array)) return invalidRequest("A blob is bytes");
    const { maxBlobRequestBytes, maxExternalUploadBytesPerWindow } = this.limits.budgets;
    this.telemetry.count({ writes: 1, bytesIn: bytes.length });
    if (bytes.length > maxBlobRequestBytes) return refuse("PayloadTooLarge", `A blob has at most ${maxBlobRequestBytes} bytes here`);
    const limited = this.chargeWrite(bytes.length);
    if (limited) return limited;
    const slot = this.writeSlots.take();
    if (!slot.ok) return slot;
    try {
      const external = this.blobs.isExternal(bytes.length);
      const sha256 = await sha256Hex(bytes);
      if (expected !== undefined && expected !== sha256) {
        return refuse("DigestMismatch", "The body does not have the digest in the path", { expected, actual: sha256 });
      }
      const stored = await this.blobs.put(sha256, bytes, this.now(), async () => {
        if (!external) return this.checkStorage("blob", bytes.length);
        const wait = this.uploads.waitFor(this.now(), bytes.length, maxExternalUploadBytesPerWindow);
        if (wait > 0) return rateLimited("Too many bytes were written to the blob store", wait);
        this.uploads.record(this.now(), bytes.length);
        return this.checkStorage("blob", 0);
      });
      if (stored.ok) await this.schedule();
      return stored;
    } finally {
      slot.value();
    }
  }

  /** Signs a checkpoint if one is due, schedules what comes later, and delivers events without making the caller wait. */
  private async afterWrite(): Promise<void> {
    try {
      await this.checkpoint();
      await this.schedule();
    } catch (error) {
      // The artifact is committed. Whatever failed here is done by the next maintenance run.
      console.error("Bedstone follow-up work failed", error);
    }
    const failed = (error: unknown): void => console.error("Bedstone event delivery failed", error);
    this.ports.inBackground(this.outbox.deliver(this.now).catch(failed).then(() => this.schedule()).catch(failed));
  }

  private async checkpoint(): Promise<void> {
    const dueAt = this.repository.checkpointDueAt(this.now());
    if (dueAt === undefined || dueAt > this.now()) return;
    const signed = await this.repository.signCheckpoint(this.now());
    if (!signed.ok) console.error(`Bedstone could not sign a checkpoint: ${signed.error.code}: ${signed.error.message}`);
  }

  /** Everything the host does by itself: collection, checkpoints, and events that could not be delivered. */
  async maintain(): Promise<void> {
    this.maintenanceAt = undefined;
    try {
      if (this.repository.isErased) {
        await this.blobs.deleteLeftovers();
      } else if (this.repository.repoId !== undefined) {
        const collected = await this.repository.collect(this.now());
        // The stages that were due stay, and `schedule` finds them overdue and asks for another run.
        if (!collected.ok) console.error(`Bedstone could not collect stages: ${collected.error.code}: ${collected.error.message}`);
        await this.checkpoint();
        await this.outbox.deliver(this.now);
        await this.outbox.prune(this.now());
      } else {
        await this.blobs.collect(this.now());
      }
    } finally {
      await this.schedule();
    }
  }

  private async schedule(): Promise<void> {
    const nowMs = this.now();
    // A stage that another open stage integrates waits for that one, so the first to be collected is never such a stage.
    // One that is overdue stays in the list: it expired while maintenance ran, or could not be collected, and is tried again.
    const { state, open } = this.repository.current ?? {};
    const integrated = new Set([...(open?.keys() ?? [])].flatMap((digest) => [...state!.stages.get(digest)!.lineage]));
    const expiries = [...(open ?? [])].flatMap(([digest, { expiresAt }]) => (integrated.has(digest) ? [] : [expiresAt]));
    const orphanAt = await this.blobs.nextOrphanAt();
    const due = [
      ...expiries,
      // Nothing is left to wait for after an erasure, so what could not be deleted then is overdue.
      orphanAt !== undefined && this.repository.isErased ? nowMs : orphanAt,
      this.outbox.nextAttemptAt(),
      await this.outbox.nextPruneAt(),
      this.repository.checkpointDueAt(nowMs),
    ].filter((at) => at !== undefined);
    if (due.length === 0) return;
    const first = due.reduce((a, b) => Math.min(a, b));
    const at = first <= nowMs ? nowMs + RETRY_MS : first;
    const previous = this.maintenanceAt;
    if (previous !== undefined && previous <= at) return;
    // Set before the call, so that a later time that is asked for meanwhile does not replace this one.
    this.maintenanceAt = at;
    try {
      await this.ports.scheduleMaintenance(at - nowMs);
    } catch (error) {
      // Nothing was scheduled, and the next call has to ask again.
      if (this.maintenanceAt === at) this.maintenanceAt = previous;
      throw error;
    }
  }

  flush(): Promise<void> {
    return this.telemetry.flush();
  }

  /** Reads state in one step. */
  private view<T>(run: (loaded: Loaded) => Result<T>): Promise<Result<T>> {
    return this.repository.read(run);
  }

  /** Reads a copy of the state, for work with more than one step. */
  private copy<T>(run: (state: RepositoryState, loaded: Loaded) => Promise<Result<T>>): Promise<Result<T>> {
    return this.repository.read((loaded) => run(freeze(loaded.state), { ...loaded }));
  }

  /** A digest the host collected is `StageCollected`, and not merely unknown (§21.1). */
  private async named<T>(result: Promise<Result<T>>, ...digests: readonly unknown[]): Promise<Result<T>> {
    const settled = await result;
    if (settled.ok || settled.error.code !== "NotFound") return settled;
    const collected = await this.repository.tombstoned(digests.filter((digest): digest is string => typeof digest === "string"));
    return collected === undefined ? settled : stageCollected(collected);
  }

  /** Counts response bytes against `maxInFlightBytes` while they are being put together. */
  private async holding<T>(bytes: number, run: () => Promise<Result<T>>): Promise<Result<T>> {
    const held = new Held(this.inFlight);
    const refused = held.add(bytes);
    if (refused) return refused;
    try {
      return await run();
    } finally {
      held.release();
    }
  }

  /** Runs `work` with blobs as evidence, and counts each one until the work is done. */
  private async comparing<T>(work: (blobs: { get(sha256: string): Promise<Uint8Array | undefined> }) => Promise<Result<T>>): Promise<Result<T>> {
    const held = new Held(this.inFlight);
    let refused: Refusal | undefined;
    try {
      const result = await work({
        get: async (sha256) => {
          refused ??= held.add((await this.blobs.sizeOf(sha256)) ?? 0);
          return refused ? undefined : this.evidence.get(sha256);
        },
      });
      return refused ?? result;
    } finally {
      held.release();
    }
  }

  /** The bounds of §19.1 that a request gives, up to what this host allows (§21.6). Core checks everything else. */
  private changeBounds(given: unknown): Result<Partial<ChangeBounds>> {
    if (given !== undefined && !isRecord(given)) return ok(given as Partial<ChangeBounds>);
    const { maxDiffChanges, maxDiffJsonBytes, maxDiffPatchBytes } = this.limits.budgets;
    const ceilings = { maxChanges: maxDiffChanges, maxJsonBytes: maxDiffJsonBytes, maxTextPatchBytes: maxDiffPatchBytes };
    const allowed: Record<string, unknown> = { ...given };
    for (const [name, max] of Object.entries(ceilings) as [keyof ChangeBounds, number][]) {
      const value = allowed[name] ?? Math.min(DEFAULT_CHANGE_BOUNDS[name], max);
      if (typeof value === "number" && value > max) return refuse("PayloadTooLarge", `${name} is at most ${max} on this host`);
      allowed[name] = value;
    }
    return ok(allowed as Partial<ChangeBounds>);
  }

  private define(): { readonly [K in OperationName]: Definition<K> } {
    const read = ["read"] as const;
    const admin = ["admin"] as const;
    const always = (): boolean => true;
    const digestOf = (value: Subject): unknown => ("digest" in Object(value) ? (value as { digest: unknown }).digest : undefined);
    return {
      submitArtifact: { scopes: SUBMIT_SCOPES, run: (input, caller) => this.track(() => this.submit(input, caller)) },
      putBlob: { scopes: ["stage", "record", "promote"], run: (bytes) => this.track(() => this.putBlob(bytes)) },
      getBlob: {
        scopes: read,
        shape: { required: { sha256: check.digest } },
        run: async ({ sha256 }) => {
          const size = await this.blobs.sizeOf(sha256);
          if (size === undefined) return refuse("NotFound", `No blob ${sha256}`);
          return this.holding(size, async () => {
            const bytes = await this.blobs.get(sha256);
            return bytes ? ok(bytes) : blobUnavailable(sha256);
          });
        },
      },
      getArtifact: {
        scopes: read,
        sized: true,
        shape: { required: { digest: check.digest } },
        run: ({ digest }) =>
          this.named(
            this.view(({ state }) => {
              const entry = state.getEntry(digest);
              return entry ? ok({ seq: entry.seq, digest, manifest: entry.artifact }) : refuse("NotFound", `No artifact ${digest}`);
            }),
            digest,
          ),
      },
      listFiles: {
        scopes: read,
        sized: true,
        shape: {
          required: subject,
          optional: { prefix: check.pathPrefix, inline: check.integer(1, 1_048_576), limit, cursor: check.text(1, 65_536) },
        },
        within: (claims, input) => covers(claims, input.subject, input.prefix),
        heavy: true,
        run: (input) => this.named(this.listFiles(input), digestOf(input.subject)),
      },
      getFile: {
        scopes: read,
        shape: { required: { ...subject, path: check.pathPrefix } },
        within: (claims, input) => covers(claims, input.subject, input.path),
        run: async ({ subject: of, path }) => {
          const found = await this.named(
            this.view(({ state }) => {
              const tree = this.treeOf(state, of);
              if (!tree.ok) return tree;
              const file = Object.hasOwn(tree.value.tree, path) ? tree.value.tree[path] : undefined;
              return file ? ok({ digest: tree.value.digest, file }) : refuse("NotFound", `The tree has no file ${path}`);
            }),
            digestOf(of),
          );
          if (!found.ok) return found;
          const { digest, file } = found.value;
          return this.holding(file.size, async () => {
            const bytes = await this.blobs.get(file.sha256);
            return bytes ? ok({ digest, path, ...file, bytes }) : blobUnavailable(file.sha256);
          });
        },
      },
      getState: {
        scopes: read,
        sized: true,
        run: () =>
          this.view(({ state }) =>
            ok({
              repoId: state.repoId,
              activePolicyDigest: state.activePolicyDigest,
              activePolicy: state.activePolicy,
              refs: refsOf(state),
              lanes: [...state.lanes.values()].sort(
                (a, b) => compareCodeUnits(a.topic, b.topic) || compareCodeUnits(a.series, b.series),
              ),
              fingerprint: computeStateFingerprint(state),
            }),
          ),
      },
      getFingerprint: {
        scopes: read,
        shape: { optional: { atSeq: check.integer(1) } },
        within: always,
        run: ({ atSeq }) =>
          this.view(({ state, logId, lastSeq }) => {
            const at = atSeq ?? lastSeq;
            if (at > lastSeq) return refuse("CursorStale", `The log ends at seq ${lastSeq}`);
            const fingerprint = stateFingerprintAt(state, at);
            return fingerprint.ok ? ok({ fingerprint: fingerprint.value, logId, atSeq: at }) : fingerprint;
          }),
      },
      getRefs: {
        scopes: read,
        sized: true,
        within: always,
        run: (_, { claims }) =>
          this.view(({ state }) =>
            ok({
              activePolicyDigest: state.activePolicyDigest,
              refs: refsOf(state).filter(({ ref }) => claims.refs?.includes(ref) ?? true),
            }),
          ),
      },
      getStages: {
        scopes: read,
        sized: true,
        shape: {
          optional: {
            targetRef: check.refName,
            authorKeyId: check.keyId,
            delegation: check.digest,
            status: check.oneOf(STAGE_STATUSES),
            asOfMs: check.integer(),
            afterSeq: check.integer(),
            limit,
            includeManifest: check.boolean,
          },
        },
        within: (claims, { targetRef }) => claims.pathPrefixes === undefined && covers(claims, { ref: targetRef }),
        heavy: true,
        run: (input) => this.view(({ state }) => this.listStages(state, input)),
      },
      getStageGates: {
        scopes: read,
        sized: true,
        shape: { required: { digest: check.digest }, optional: { asOfMs: check.integer() } },
        run: ({ digest, asOfMs = this.now() }) => this.named(this.view(({ state }) => evaluateStageGates(state, digest, asOfMs)), digest),
      },
      getLogEntries: {
        scopes: read,
        sized: true,
        shape: { required: { ref: check.refName, start: check.integer(), end: check.integer() } },
        within: (claims, input) => covers(claims, input),
        run: ({ ref, start, end }) => this.view(({ state }) => logEntries(state, ref, start, end)),
      },
      getTimeline: {
        scopes: read,
        sized: true,
        // Core checks the filter.
        shape: {
          optional: Object.fromEntries(
            ["ref", "kind", "topic", "series", "authorKeyId", "targetDigest", "externalTarget", "sinceSeq", "beforeSeq", "order", "limit"].map(
              (name) => [name, check.any],
            ),
          ),
        },
        heavy: true,
        run: (filter) => this.view(({ state }) => timeline(state, filter)),
      },
      diff: {
        scopes: read,
        sized: true,
        shape: { required: { from: check.digest, to: check.digest }, optional: bounds },
        heavy: true,
        run: ({ from, to, bounds: within }) => this.named(this.view(({ state }) => diff(state, from, to, within)), from, to),
      },
      changes: {
        scopes: read,
        sized: true,
        shape: { required: { from: check.digest, to: check.digest }, optional: bounds },
        heavy: true,
        run: async ({ from, to, bounds: given }) => {
          const within = this.changeBounds(given);
          if (!within.ok) return within;
          return this.named(
            this.comparing((blobs) => this.copy((state) => changes(state, from, to, { blobs, bounds: within.value }))),
            from,
            to,
          );
        },
      },
      blame: {
        scopes: read,
        sized: true,
        shape: { required: subject, optional: { path: check.any, start: check.integer(), end: check.integer() } },
        within: (claims, input) => covers(claims, input.subject, "path" in input ? input.path : undefined),
        heavy: true,
        run: async (input) => {
          const named = input as { path?: string; start?: number; end?: number };
          const isRange = named.start !== undefined && named.end !== undefined && named.path === undefined;
          const isPath = typeof named.path === "string" && named.start === undefined && named.end === undefined;
          if (!isRange && !isPath) return invalidRequest("Blame takes either path, or start and end", "path");
          const target = isPath ? named.path! : { start: named.start!, end: named.end! };
          return this.named(this.view(({ state }) => blame(state, input.subject, target)), digestOf(input.subject));
        },
      },
      explainArtifact: {
        scopes: read,
        sized: true,
        shape: { required: subject, optional: { ...bounds, asOfMs: check.integer() } },
        heavy: true,
        run: async ({ subject: of, asOfMs = this.now(), bounds: given }) => {
          const within = this.changeBounds(given);
          if (!within.ok) return within;
          return this.named(
            this.comparing((blobs) => this.copy(async (state, { lastSeq }) => {
              const [latest] = await this.repository.checkpoints(0, lastSeq, 1, "DESC");
              return explainArtifact({
                state,
                subject: of,
                asOfMs,
                source: "remote",
                // The host verified it when it signed it, and it has no pin of its own.
                ...(latest
                  ? {
                      checkpoint: {
                        status: "verified",
                        digest: latest.digest,
                        version: latest.checkpoint.checkpointVersion,
                        pinned: false,
                      },
                    }
                  : {}),
                bounds: within.value,
                blobs,
              });
            })),
            digestOf(of),
          );
        },
      },
      search: {
        scopes: read,
        sized: true,
        shape: {
          required: { q: check.text(1, 4096) },
          optional: {
            ref: check.refName,
            digest: check.digest,
            pathPrefix: check.pathPrefix,
            kinds: check.distinct(check.oneOf(["file", "record"])),
            limit: check.integer(1, 100),
            cursor: check.text(1, 65_536),
          },
        },
        heavy: true,
        run: async ({ ref, digest, kinds = ["file", "record"], limit: size = 20, ...input }) => {
          if (ref !== undefined && digest !== undefined) return invalidRequest("Search takes at most one of ref and digest", "digest");
          return this.named(
            this.copy(async (state) => {
              const tree = this.treeOf(state, digest !== undefined ? { digest } : { ref: ref ?? "main" });
              if (!tree.ok) return tree;
              return search({ sql: this.sql, blobs: this.blobs }, state, { ...input, ...tree.value, kinds, limit: size });
            }),
            digest,
          );
        },
      },
      exportBundle: {
        scopes: read,
        shape: {
          optional: {
            sinceSeq: check.integer(),
            logId: check.logId,
            baseStateFingerprint: check.fingerprint,
            checkpointsAfter: check.integer(),
            blobs: check.oneOf(["all", "none"]),
          },
        },
        run: (input) => this.openBundle(input),
      },
      getCheckpoint: {
        scopes: read,
        sized: true,
        run: async () => {
          const latest = await this.repository.latestCheckpoint();
          return latest ? ok(latest) : refuse("NotFound", "The host has no signed checkpoint");
        },
      },
      getCheckpoints: {
        scopes: read,
        sized: true,
        shape: { required: { afterVersion: check.integer() }, optional: { limit } },
        run: async ({ afterVersion, limit: size = 100 }) => {
          const found = await this.repository.checkpoints(afterVersion, undefined, size + 1);
          const checkpoints = found.slice(0, size);
          const last = checkpoints.at(-1);
          return ok({ checkpoints, ...(last && found.length > size ? { nextAfterVersion: last.checkpoint.checkpointVersion } : {}) });
        },
      },
      getHealth: {
        run: async () => {
          // Anyone may ask, so callers share one statement instead of filling the queue that writers wait in.
          await (this.probe ??= this.sql.exec("SELECT 1").finally(() => (this.probe = undefined)));
          const missing = (Object.keys(this.keyTypes) as KeyType[]).filter((type) => !this.keyTypes[type]);
          return missing.length === Object.keys(this.keyTypes).length
            ? {
                ok: false,
                error: { code: "UnsupportedAlgorithm", message: "This runtime cannot verify signatures", keyType: missing[0]!, operation: "verify" },
              }
            : ok({ status: "ok", protocolVersion: "0.3", crypto: { keyTypes: this.keyTypes } });
        },
      },
      getResources: {
        scopes: read,
        within: always,
        run: async () => {
          const open = await this.view(({ open: stages }) => ok(stages.size));
          const storageBytes = await this.sql.sizeBytes();
          this.band = capacityBand(this.band, storageBytes, this.limits.budgets);
          return ok({
            protocolVersion: "0.3",
            crypto: { keyTypes: this.keyTypes },
            capabilities: { search: true, tokens: this.tokens.signingKey !== undefined, multiRepo: false, edgeBlobCache: false },
            budgets: this.limits.budgets,
            usage: {
              storageBytes,
              openStages: open.ok ? open.value : 0,
              pendingOutboxEvents: await this.outbox.pending(),
              capacityBand: this.band,
            },
          });
        },
      },
      getTelemetry: { scopes: ["telemetry"], run: async () => ok(await this.telemetry.read()) },
      gcStages: {
        scopes: admin,
        run: () =>
          this.track(async () => {
            const collected = await this.repository.collect(this.now());
            await this.schedule();
            return collected;
          }),
      },
      verifyAndRebuild: {
        scopes: admin,
        run: () =>
          this.track(async () => {
            // Neither readers nor ordinary writers can keep the operator from repairing the repository.
            const slot = this.writeSlots.take(GOVERNANCE_SLOTS);
            if (!slot.ok) return slot;
            try {
              return await this.repository.rebuild();
            } finally {
              slot.value();
            }
          }),
      },
      createToken: {
        scopes: admin,
        shape: tokenRequestShape,
        run: async ({ ttlMs = DEFAULT_TTL_MS, ...request }) => {
          const { signingKey } = this.tokens;
          const { repoId } = this.repository;
          if (!signingKey || repoId === undefined) return refuse("NotFound", "This host does not issue tokens for this repository");
          const issuedAt = this.now();
          const token = await createToken({ ...request, repoId, repoKey: this.ports.repoKey, ttlMs, issuedAt }, signingKey);
          return token.ok ? ok({ token: token.value, expiresAt: issuedAt + ttlMs }) : token;
        },
      },
      erase: { scopes: admin, shape: { required: { repoId: check.repoId } }, run: ({ repoId }) => this.erase(repoId) },
    };
  }

  /** Blobs as evidence: one that the blob store cannot deliver now is missing, which the result then says. */
  private readonly evidence = {
    get: async (sha256: string): Promise<Uint8Array | undefined> => {
      try {
        return await this.blobs.get(sha256);
      } catch (error) {
        if (error instanceof BlobStoreError) return undefined;
        throw error;
      }
    },
  };

  private async erase(repoId: string): Promise<Result<Operations["erase"]["output"]>> {
    if (this.erasing) return rateLimited("The repository is being erased", 1_000);
    this.erasing = true;
    try {
      // A write in progress may still be putting a blob where the erasure would not find it.
      await Promise.allSettled(this.activeWrites);
      const erased = await this.repository.erase(repoId, this.now());
      if (!erased.ok) return erased;
      this.telemetry.stop();
      await this.blobs.deleteLeftovers();
      await this.schedule();
      return erased;
    } finally {
      this.erasing = false;
    }
  }

  private treeOf(state: RepositoryState, of: Subject): Result<{ readonly digest: string; readonly tree: FileTree; readonly ref?: string }> {
    const names = isRecord(of) ? Object.keys(of) : [];
    const { digest, ref } = of as { digest?: unknown; ref?: unknown };
    if (names.length !== 1 || !(check.digest(digest) || check.refName(ref))) {
      return invalidRequest("A subject is exactly one of digest and ref", "subject");
    }
    const resolved = (digest ?? state.getRef(ref as string)?.head) as string | undefined;
    if (resolved === undefined) return refuse("NotFound", `Ref ${String(ref)} has no head`);
    const tree = resolveTree(state, resolved);
    return tree.ok ? ok({ digest: resolved, tree: tree.value, ...(ref !== undefined ? { ref: ref as string } : {}) }) : tree;
  }

  private async listFiles(input: Operations["listFiles"]["input"]): Promise<Result<FileList>> {
    const { inline, prefix, cursor, limit: size = FILE_PAGE } = input;
    if (inline !== undefined && size > FILE_PAGE) return invalidRequest(`With inline, limit is at most ${FILE_PAGE}`, "limit");
    const page = await this.view(({ state }) => {
      const found = this.treeOf(state, input.subject);
      if (!found.ok) return found;
      const { digest, tree, ref } = found.value;
      const position = cursor === undefined ? undefined : decodeCursor(cursor);
      if (cursor !== undefined && !(position?.length === 2 && position.every((part) => typeof part === "string"))) {
        return invalidRequest("The cursor is not one that this host returned", "cursor");
      }
      if (position && position[0] !== digest) return refuse("CursorStale", "The ref has moved since the cursor was returned");
      const after = position?.[1] as string | undefined;
      const paths = Object.keys(tree)
        .filter((path) => (prefix === undefined || prefixCovers(prefix, path)) && (after === undefined || compareCodeUnits(path, after) > 0))
        .sort(compareCodeUnits);
      const files: { path: string; sha256: string; size: number; mode: string }[] = [];
      let bytes = 0;
      for (const path of paths.slice(0, size)) {
        const file = tree[path]!;
        const carried = inline !== undefined && file.size <= inline ? file.size : 0;
        if (bytes + carried > FILE_PAGE_BYTES) break;
        bytes += carried;
        files.push({ path, ...file });
      }
      const { artifact } = state.getEntry(digest)!;
      return ok({
        bytes,
        list: {
          digest,
          ...(ref !== undefined ? { ref } : {}),
          treeDigest: (artifact as StageArtifact & { treeDigest: string }).treeDigest,
          files,
          ...(files.length < paths.length ? { nextCursor: encodeCursor([digest, files.at(-1)!.path]) } : {}),
        },
      });
    });
    if (!page.ok) return page;
    const { list, bytes } = page.value;
    if (inline === undefined) return ok(list);
    return this.holding(bytes, async () => {
      const files: ListedFile[] = [];
      for (const file of list.files) {
        if (file.size > inline) {
          files.push(file);
          continue;
        }
        const content = await this.blobs.get(file.sha256);
        if (!content) return blobUnavailable(file.sha256);
        files.push({ ...file, bytes: content });
      }
      return ok({ ...list, files });
    });
  }

  /** Every stage that no promotion lists, with the status that `explain` gives it. */
  private listStages(state: RepositoryState, input: GetStagesInput): Result<StageList> {
    const { targetRef, authorKeyId, delegation, status, asOfMs = this.now(), includeManifest, limit: size = 100 } = input;
    const promoted = new Map<string, number>();
    for (const { position, artifact } of state.log) {
      if (artifact.kind === "promote") promoted.set(`${artifact.ref}\n${artifact.parents[0]}`, position);
    }
    const stages: StageSummary[] = [];
    let looked = 0;
    let last = 0;
    let sinceSeq: number | undefined = input.afterSeq ?? 0;
    while (sinceSeq !== undefined) {
      const page = timeline(state, {
        kind: "stage",
        sinceSeq,
        limit: 1000,
        ...(targetRef !== undefined ? { ref: targetRef } : {}),
        ...(authorKeyId !== undefined ? { authorKeyId } : {}),
      });
      if (!page.ok) return page;
      for (const entry of page.value.entries) {
        if (state.stages.get(entry.digest)!.promotedBy !== undefined) continue;
        if (delegation !== undefined && entry.delegation?.delegationDigest !== delegation) continue;
        if (looked++ === MAX_SCANNED_STAGES) return ok({ asOfMs, stages, nextAfterSeq: last });
        const { artifact, position } = state.entries.get(entry.digest)!;
        const stage = artifact as StageArtifact;
        const supersededAt = promoted.get(`${stage.targetRef}\n${stage.baseCommit}`) ?? -1;
        const standing = stageStatus(state, entry.digest, stage, supersededAt > position, asOfMs);
        if (!standing.ok) return standing;
        const isWanted = status === undefined || standing.value === status;
        if (isWanted && stages.length === size) return ok({ asOfMs, stages, nextAfterSeq: last });
        last = entry.seq;
        if (!isWanted) continue;
        const { digest, seq, signedAt, authorKeyIds, durable } = entry;
        const { targetRef: ref, refMode, baseCommit, summary, stageId, ttlMs, sourceStages } = stage;
        stages.push({
          digest,
          seq,
          signedAt,
          targetRef: ref,
          refMode,
          baseCommit,
          ...(stage.refMode === "tree" ? { treeDigest: stage.treeDigest } : { entriesDigest: stage.entriesDigest }),
          summary,
          ...(stageId !== undefined ? { stageId } : {}),
          ...(ttlMs !== undefined ? { ttlMs } : {}),
          ...(sourceStages !== undefined ? { sourceStages } : {}),
          authorKeyIds,
          ...(entry.delegation ? { delegation: entry.delegation } : {}),
          durable,
          status: standing.value,
          ...(includeManifest ? { manifest: stage } : {}),
        });
      }
      sinceSeq = page.value.nextSinceSeq;
    }
    return ok({ asOfMs, stages });
  }

  /**
   * Starts a bundle (§16.6). The first line is read here, so that a refusal is an answer of its own. A bundle that fails
   * later ends without its end record, which every decoder reports as `BundleTruncated`.
   */
  private async openBundle(input: Operations["exportBundle"]["input"]): Promise<Result<AsyncGenerator<Result<string>>>> {
    const { sinceSeq = 0, logId: cursorLog, baseStateFingerprint, checkpointsAfter, blobs = "all" } = input;
    if (sinceSeq > 0 && (cursorLog === undefined || baseStateFingerprint === undefined)) {
      return invalidRequest("A delta request needs logId and baseStateFingerprint", "sinceSeq");
    }
    const slot = this.readSlots.take();
    if (!slot.ok) return slot;
    const held = [slot.value];
    const isErased = (): boolean => this.repository.isErased;
    const release = (): void => {
      held.splice(0).forEach((free) => free());
      // The erasure could not delete the blobs that this bundle still held.
      if (this.repository.isErased) {
        this.ports.inBackground(this.maintain().catch((error) => console.error("Bedstone maintenance failed", error)));
      }
    };
    const opened = await this.copy(async (state, { logId, lastSeq }): Promise<Result<AsyncGenerator<Result<string>>>> => {
      if (sinceSeq > 0 && (cursorLog !== logId || sinceSeq > lastSeq)) {
        return refuse("CursorStale", "The cursor is not a position of this log");
      }
      if (blobs === "all") {
        // Otherwise collection could delete a blob that this bundle has not reached yet.
        held.push(await this.blobs.pin(state.log.flatMap(({ artifact }) => namedBlobs(artifact).map(({ sha256 }) => sha256))));
      }
      const chain =
        checkpointsAfter === undefined
          ? await this.repository.checkpoints(0, lastSeq, 1, "DESC")
          : await this.repository.checkpoints(checkpointsAfter, lastSeq);
      // The offered checkpoint describes a position of the bundle, so an older one is left out with its chain.
      const checkpoints = (chain.at(-1)?.atSeq ?? 0) >= sinceSeq ? chain : [];
      const lines = encodeBundleLines(state, {
        logId,
        toSeq: lastSeq,
        ...(sinceSeq > 0 ? { sinceSeq, baseStateFingerprint: baseStateFingerprint! } : {}),
        blobs: blobs === "none" ? "none" : this.evidence,
        checkpoints,
      });
      const first = await lines.next();
      if (first.done) return refuse("CorruptProjection", "The bundle is empty");
      if (!first.value.ok) return first.value;
      const header = first.value;
      return ok(
        (async function* () {
          try {
            yield header;
            for await (const line of lines) {
              // What was erased is not sent any more. The bundle ends without its end record.
              if (isErased()) return;
              yield line;
            }
          } finally {
            release();
          }
        })(),
      );
    }).catch((error: unknown) => {
      release();
      throw error;
    });
    if (!opened.ok) release();
    return opened;
  }
}

/** A blob that came over HTTP, and the digest its address gave it, if any. */
export class UploadedBlob {
  constructor(
    readonly bytes: Uint8Array,
    readonly expected: string | undefined,
  ) {}
}

/** A manifest that came over HTTP, with what its address said about it. */
export class SubmittedBody {
  constructor(
    readonly body: unknown,
    /** Whether the route creates a repository. */
    readonly creates?: boolean,
    /** The repository ID in the address of an inception. */
    readonly expectedId?: string,
  ) {}
}

function refsOf(state: RepositoryState): readonly RefEntry[] {
  return [...state.refs]
    .sort(([a], [b]) => compareCodeUnits(a, b))
    .map(([ref, { mode, head }]) => ({ ref, mode, ...(head !== undefined ? { head } : {}) }));
}

/** The precedence of §19.3 for a stage that is not promoted. `explain` also compares contents, which a list does not need. */
function stageStatus(
  state: RepositoryState,
  digest: string,
  stage: StageArtifact,
  superseded: boolean,
  asOfMs: number,
): Result<StageStatus> {
  const isTree = stage.refMode === "tree";
  const head = state.getRef(stage.targetRef)?.head;
  if (state.stages.get(digest)!.integratedBy !== undefined) return ok("integrated");
  if (isTree && superseded) return ok("superseded");
  if (stage.ttlMs !== undefined && stage.signedAt + stage.ttlMs <= asOfMs) return ok("expired");
  if (isTree && head !== undefined && head !== stage.baseCommit) return ok("head_advanced");
  const gates = evaluateStageGates(state, digest, asOfMs);
  if (!gates.ok) return gates;
  return ok(gates.value.rejected ? "rejected" : gates.value.ready ? "ready_to_promote" : "awaiting_approval");
}
