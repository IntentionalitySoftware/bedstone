import {
  ARTIFACT_KINDS,
  decodeArtifact,
  detectKeyTypeSupport,
  err,
  namedBlobs,
  sha256Hex,
  treeOf,
  utf8Decode,
  utf8Encode,
  verifyCandidate,
  type Artifact,
  type ArtifactKind,
  type BedstoneError,
  type DecodedArtifact,
  type KeyType,
  type Policy,
  type Result,
} from "@bedstone/core";
import { confineSubmission, requireScope, requireUnconfined } from "./access.js";
import { OperationSlots, RateWindow, WriteLock } from "./admission.js";
import { attribute, prepareTransition } from "./apply.js";
import { BlobStore } from "./blobs.js";
import { Checkpointer } from "./checkpoints.js";
import { collectStages, nextStageAt, openStages } from "./collect.js";
import { errorResponse, invalid, isTransient, must, notFound, Query, Refusal, refuse, unexpected, valueResponse } from "./http.js";
import { BodyIntake, ByteBudget, Reservation, type ReceivedBody } from "./ingress.js";
import { Outbox, type OutboxSink } from "./outbox.js";
import { handleRead, missing, type ReadContext } from "./reads.js";
import { rebuild, type RebuildResult } from "./rebuild.js";
import {
  capacityBand,
  capacityExceeded,
  HostConfigError,
  isContainment,
  payloadTooLarge,
  rateLimited,
  resolveLimits,
  storageCeiling,
  type CapacityBand,
  type ResourceLimits,
} from "./resources.js";
import { createSchema, dropSchema } from "./schema.js";
import { indexPendingFiles, indexRecord } from "./search.js";
import { ContentCache, CorruptStoreError, Store, writeParts } from "./store.js";
import { Telemetry, TELEMETRY_WINDOW_SECONDS } from "./telemetry.js";
import {
  bearerToken,
  DEFAULT_TOKEN_TTL_MS,
  isRepoId,
  issueTokenHs256,
  malformedClaim,
  MAX_TOKEN_TTL_MS,
  scopeFor,
  unauthorized,
  verifyToken,
  type TokenClaims,
} from "./tokens.js";
import {
  ADDRESS_HEADER,
  CLAIM_HEADER,
  describeHost,
  EDGE_LOOKUP_HEADER,
  HOLDS_HEADER,
  SUMMARY_HEADER,
  tokenKeysOf,
  type BedstoneEnv,
} from "./types.js";

/** How long a request waits for a free operation slot, and how many requests of one token may wait. */
const SLOT_WAIT_MS = 30_000;
const MAX_WAITING_PER_TOKEN = 256;
/** Key containment has its own slots, so that no other work can keep it waiting. */
const CONTAINMENT_SLOTS = 2;
const MAX_WAITING_CONTAINMENT_PER_TOKEN = 8;
/** Times a read starts over when artifacts arrive under it, before it makes them wait. */
const OPTIMISTIC_READS = 3;
/** The least delay of an alarm, and the delay after a pass that could not finish its work. */
const ALARM_FLOOR_MS = 1_000;
const ALARM_RETRY_MS = 30_000;
/** Bytes of database that an artifact may take for each byte of its manifest, with its rows and indexes. */
const STORED_BYTES_PER_MANIFEST_BYTE = 2;
/** Path metadata of one file besides its path (§5.3). */
const FILE_METADATA_BYTES = 102;

interface Repository {
  readonly repoId: string;
  readonly logId: string;
  readonly lastSeq: number;
  readonly stateFingerprint: string;
  readonly band: CapacityBand;
}

interface Erased {
  readonly repoId: string;
  readonly erasedAt: number;
  /** Whether every object in object storage is gone too. */
  readonly purged: boolean;
}

/** What a Durable Object says when another asks whether it holds a repository. */
type Standing = "held" | "erased" | "creating" | "absent";

/** What `GET /repos` says about a repository (§21.9). */
export interface RepositorySummary {
  readonly repoId: string;
  readonly alias?: string;
  readonly stateFingerprint: string;
  readonly lastSeq: number;
}

interface Caller {
  readonly claims: TokenClaims;
  /** The name in the path of the request: an alias, or a repository ID. */
  readonly address: string;
  /** Identifies the token in counters, without holding a usable token. */
  readonly id: string;
}

interface Accepted {
  readonly digest: string;
  readonly seq: number;
  readonly logId: string;
  readonly stateFingerprint: string;
}

const isFull = (cause: unknown): boolean => /SQLITE_FULL|database or disk is full/i.test(String(cause));

function treeOfArtifact(store: Store | undefined, artifact: Artifact): Readonly<Record<string, unknown>> | undefined {
  if (artifact.kind === "inception") return artifact.tree;
  if ((artifact.kind !== "commit" && artifact.kind !== "stage") || artifact.refMode !== "tree") return undefined;
  return artifact.tree ?? treeOf(store!, artifact);
}

function policyOf(artifact: Artifact): Policy | undefined {
  return artifact.kind === "inception" || artifact.kind === "policy" ? artifact.policy : undefined;
}

/** The key types a policy registers or allows (§21.4). */
function keyTypesOf(policy: Policy): ReadonlySet<string> {
  const profiles = [...(policy.allowedKeyTypes ?? []), ...Object.values(policy.allowedKeyTypesByKind ?? {}).flat()];
  const registered = Object.values(policy.keys).flatMap(({ type, companion }) => [type, ...(companion ? [companion.type] : [])]);
  return new Set([...registered, ...profiles.flatMap((profile) => profile.split("+"))]);
}

/** One repository. The Worker opens it by the name of the repository, after it has checked the access token. */
export class BedstoneDO implements DurableObject {
  private readonly sql: SqlStorage;
  private readonly limits: ResourceLimits;
  private readonly cache = new ContentCache();
  private readonly blobs: BlobStore;
  private readonly outbox: Outbox;
  private readonly telemetry: Telemetry;
  private readonly checkpointer: Checkpointer;
  private readonly rates: RateWindow;
  private readonly bytes = new ByteBudget();
  private readonly intake: BodyIntake;
  private readonly slots: OperationSlots;
  private readonly containment = new OperationSlots(CONTAINMENT_SLOTS, MAX_WAITING_CONTAINMENT_PER_TOKEN, SLOT_WAIT_MS);
  /** Held while the log changes. */
  private readonly writes = new WriteLock();
  /** Collection, rebuilding, and erasure take turns: each assumes that no artifact disappears under it. */
  private readonly maintenance = new WriteLock();
  private readonly pinnedStages = new Map<string, number>();
  private keyTypes: Promise<Readonly<Record<KeyType, boolean>>> | undefined;

  private hasSchema: boolean;
  private repository: Repository | undefined;
  private store: Store | undefined;
  private erased: Erased | undefined;
  /** In the object named by a repository ID: the alias that was last let create the repository. */
  private alias: string | undefined;
  private isAliasSettled = false;
  /** The repository that an inception in progress creates here. */
  private creating: string | undefined;
  /** Held while this object decides who may create the repository it is named by. */
  private readonly claims = new WriteLock();
  /** Changes whenever an artifact is accepted or collected. */
  private revision = 0;
  private alarmAt: number | undefined;

  constructor(
    protected readonly ctx: DurableObjectState,
    protected readonly env: BedstoneEnv,
  ) {
    this.sql = ctx.storage.sql;
    this.limits = resolveLimits(env.BEDSTONE_RESOURCE_LIMITS);
    const { limits, sql } = this;
    this.rates = new RateWindow(limits.rateWindowMs);
    this.blobs = new BlobStore(sql, env.BEDSTONE_BLOBS, `repositories/${ctx.id.toString()}/`, limits, this.rates, env.BEDSTONE_EDGE_BLOB_CACHE === "true");
    this.outbox = new Outbox(sql, limits, this.outboxSink());
    this.telemetry = new Telemetry(sql);
    this.checkpointer = new Checkpointer(
      env.BEDSTONE_CHECKPOINT_KEYS,
      limits.checkpointIntervalMs,
      limits.maxManifestBytesByKind.checkpoint,
    );
    this.intake = new BodyIntake(this.bytes, limits);
    this.slots = new OperationSlots(limits.maxConcurrentOperations, MAX_WAITING_PER_TOKEN, SLOT_WAIT_MS);

    const tables = new Set(
      sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table'").toArray().map(({ name }) => name),
    );
    this.hasSchema = tables.has("repository");
    if (this.hasSchema) this.load();
    if (tables.has("erased")) {
      const row = sql.exec<{ repo_id: string; erased_at: number; purged: number }>("SELECT * FROM erased").one();
      this.erased = { repoId: row.repo_id, erasedAt: row.erased_at, purged: row.purged === 1 };
    }
    if (tables.has("alias")) this.alias = sql.exec<{ name: string }>("SELECT name FROM alias").one().name;
  }

  /** Where outbox events go. By default that is the queue `BEDSTONE_EVENTS`, when it is bound. */
  protected outboxSink(): OutboxSink | undefined {
    const queue = this.env.BEDSTONE_EVENTS;
    return queue && (async (event) => void (await queue.send(event)));
  }

  private load(): void {
    const [row] = this.sql
      .exec<{ repo_id: string; log_id: string; last_seq: number; state_fingerprint: string; capacity_band: string }>(
        "SELECT repo_id, log_id, last_seq, state_fingerprint, capacity_band FROM repository",
      )
      .toArray();
    if (!row) return;
    this.repository = {
      repoId: row.repo_id,
      logId: row.log_id,
      lastSeq: row.last_seq,
      stateFingerprint: row.state_fingerprint,
      band: row.capacity_band as CapacityBand,
    };
    this.store = new Store(this.sql, row.repo_id, this.cache);
  }

  private get repoKey(): string {
    const { name } = this.ctx.id;
    if (name === undefined) throw new Error("A repository is opened by name");
    return name;
  }

  // Requests

  async fetch(request: Request): Promise<Response> {
    try {
      const claimant = request.headers.get(CLAIM_HEADER);
      if (claimant !== null) return valueResponse(await this.grant(claimant));
      const asked = request.headers.get(HOLDS_HEADER);
      if (asked !== null) return valueResponse(this.standing(asked));
      if (await this.isHeldByAlias()) return await this.peer(this.alias!).fetch(request);
      return await this.handle(request);
    } catch (cause) {
      const error = this.errorOf(cause);
      if (this.repository) this.telemetry.refused(error.code, Date.now());
      return errorResponse(error);
    }
  }

  private errorOf(cause: unknown): BedstoneError {
    if (cause instanceof Refusal) return cause.error;
    if (this.erased) return this.erasedError();
    if (isFull(cause)) return capacityExceeded("The database is full");
    if (cause instanceof CorruptStoreError || cause instanceof HostConfigError) {
      return { code: "CorruptProjection", message: cause.message };
    }
    console.error(cause);
    // The object of the other name of this repository moved or has too much to do, as the Worker says of this one.
    if (isTransient(cause)) return rateLimited("The repository is not available at the moment", 1_000);
    return unexpected();
  }

  private erasedError(): BedstoneError {
    return { code: "RepositoryErased", message: "An administrator erased this repository from this host" };
  }

  /** Checks the token before anything else, and that it is for this repository (§21.8). */
  private async authenticate(request: Request): Promise<Caller> {
    const refused = unauthorized("The request needs an access token for this repository");
    const token = bearerToken(request) ?? refuse(refused);
    const claims = must(await verifyToken(token, tokenKeysOf(this.env), Date.now()));
    const held = this.repository?.repoId ?? this.erased?.repoId ?? (isRepoId(this.repoKey) ? this.repoKey : undefined);
    const isNamed = (name: string): boolean => name === this.repoKey || name === held;
    const isHere =
      claims.repoKey !== undefined
        ? isNamed(claims.repoKey) && (claims.repoId === undefined || held === undefined || claims.repoId === held)
        : held !== undefined && claims.repoId === held;
    const address = request.headers.get(ADDRESS_HEADER) ?? this.repoKey;
    // An inception may be addressed by the ID that it creates. Until then an alias does not know its ID.
    const creates = held === undefined && request.method === "POST" && new URL(request.url).pathname === "/inception";
    if (!isHere || !(isNamed(address) || creates)) refuse(refused);
    return { claims, address, id: token.slice(token.lastIndexOf(".") + 1) };
  }

  // One repository, two names

  private peer(name: string): DurableObjectStub {
    return this.env.BEDSTONE_DO.get(this.env.BEDSTONE_DO.idFromName(name));
  }

  private async askPeer<T>(name: string, header: string, value: string): Promise<T> {
    const response = await this.peer(name).fetch("https://bedstone.invalid/", { headers: { [header]: value } });
    return must((await response.json()) as Result<T, BedstoneError>);
  }

  private standing(repoId: string): Standing {
    if (this.repository?.repoId === repoId) return "held";
    if (this.erased?.repoId === repoId) return "erased";
    return this.creating === repoId ? "creating" : "absent";
  }

  /** What the recorded alias says. Once it holds the repository, or has erased it, that never changes. */
  private async aliasStanding(): Promise<Standing> {
    const alias = this.alias!;
    const standing = await this.askPeer<Standing>(alias, HOLDS_HEADER, this.repoKey);
    if (alias === this.alias && (standing === "held" || standing === "erased")) this.isAliasSettled = true;
    return standing;
  }

  private async isHeldByAlias(): Promise<boolean> {
    if (this.alias === undefined || this.repository || this.erased) return false;
    if (!this.isAliasSettled) await this.aliasStanding();
    return this.isAliasSettled;
  }

  /** Refuses unless nobody else holds or creates the repository that this object is named by. */
  private async requireUnclaimed(claimant?: string): Promise<void> {
    if (this.alias === undefined || this.alias === claimant) return;
    const standing = await this.aliasStanding();
    if (standing === "erased") refuse(this.erasedError());
    if (standing === "creating") refuse(rateLimited("The repository is being created under another name", 1_000));
    if (standing === "held") refuse(this.existsError());
  }

  /**
   * Lets an alias create the repository that this object is named by, and records it, so that requests which name the ID
   * find the alias. An alias that was let and then failed holds nothing, and gives way to the next.
   */
  private grant(alias: string): Promise<null> {
    return this.claims.run(async () => {
      if (this.erased) refuse(this.erasedError());
      if (this.repository) refuse(this.existsError());
      if (this.creating !== undefined) refuse(rateLimited("The repository is being created under another name", 1_000));
      await this.requireUnclaimed(alias);
      if (this.alias === alias) return null;
      this.ctx.storage.transactionSync(() => {
        this.sql.exec("CREATE TABLE IF NOT EXISTS alias (name TEXT NOT NULL)");
        this.sql.exec("DELETE FROM alias");
        this.sql.exec("INSERT INTO alias VALUES (?)", alias);
      });
      this.alias = alias;
      this.isAliasSettled = false;
      return null;
    });
  }

  private existsError(): BedstoneError {
    return { code: "DuplicateArtifact", message: "This host already holds the repository under another name" };
  }

  /**
   * Makes sure that a repository is created once, whatever names it is created under. The object named by its ID decides.
   * `creating` is set before anyone is asked, so that of two creations that meet at least one is refused.
   */
  private async createOnce<T>(repoId: string, create: () => Promise<T>): Promise<T> {
    this.creating = repoId;
    try {
      if (isRepoId(this.repoKey)) await this.claims.run(() => this.requireUnclaimed());
      else await this.askPeer<null>(repoId, CLAIM_HEADER, this.repoKey);
      return await create();
    } finally {
      this.creating = undefined;
    }
  }

  private requirePresent(): { readonly repository: Repository; readonly store: Store } {
    if (this.erased) refuse(this.erasedError());
    const { repository, store } = this;
    return repository && store ? { repository, store } : refuse(notFound("The host has no such repository"));
  }

  private async handle(request: Request): Promise<Response> {
    const caller = await this.authenticate(request);
    const { claims } = caller;
    const url = new URL(request.url);
    const route = decodePath(url.pathname);
    if (request.headers.has(SUMMARY_HEADER)) return valueResponse(this.summary());
    if (request.method === "GET") return this.read(request, url, route, caller);

    const query = (): Query => new Query(url, []);
    switch (`${request.method} ${route}`) {
      case "POST /inception":
      case "POST /artifacts":
        requireScope(claims, "stage", "approve", "record", "promote");
        query();
        try {
          return valueResponse(await this.submit(request, caller, route === "/inception"));
        } catch (cause) {
          // This check comes before the signatures, and its detail is the active policy. Only a reader is told.
          const isStale = cause instanceof Refusal && cause.error.code === "PolicyRefStale";
          if (!isStale || claims.scopes.includes("read")) throw cause;
          const { code, message } = cause.error;
          return refuse({ code, message });
        }
      case "POST /gc-stages":
        this.requireAdmin(claims, query);
        this.requirePresent();
        return valueResponse(await this.collect());
      case "POST /verify-and-rebuild":
        this.requireAdmin(claims, query);
        this.requirePresent();
        return valueResponse(await this.inSlot(caller, () => this.rebuild()));
      case "POST /erase":
        this.requireAdmin(claims, query);
        return valueResponse(await this.erase(await this.jsonBody(request)));
      case "POST /tokens":
        if (!this.env.BEDSTONE_TOKEN_HMAC_SECRET) break;
        this.requireAdmin(claims, query);
        return valueResponse(await this.issueToken(await this.jsonBody(request)));
      default:
        if (request.method === "PUT" && /^\/blobs(?:\/[^/]+)?$/.test(route)) {
          requireScope(claims, "stage", "record", "promote");
          query();
          return valueResponse(await this.upload(request, caller, route.split("/")[2]));
        }
    }
    return refuse(notFound("The host has no such route"));
  }

  private requireAdmin(claims: TokenClaims, query: () => Query): void {
    requireScope(claims, "admin");
    requireUnconfined(claims);
    query();
  }

  private async inSlot<T>({ id }: Caller, work: () => Promise<T>, slots = this.slots): Promise<T> {
    const release = must(await slots.acquire(id));
    try {
      return await work();
    } finally {
      release();
    }
  }

  private charge(key: string, amount: number, max: number, what: string): void {
    must(this.rates.charge(key, amount, max, Date.now(), what));
  }

  // Reads

  private async read(request: Request, url: URL, route: string, caller: Caller): Promise<Response> {
    const { claims } = caller;
    requireScope(claims, route === "/telemetry" ? "telemetry" : "read");
    if (route === "/telemetry") requireUnconfined(claims);
    // What the host can do is no secret of a repository, and a client asks before it creates one. Nothing is used yet.
    if (route === "/resources" && !this.repository && !this.erased) {
      new Query(url, []);
      const usage = { storageBytes: 0, openStages: 0, pendingOutboxEvents: 0, capacityBand: "normal" };
      return valueResponse({ ...describeHost(this.env, await this.supportedKeyTypes(), this.limits), usage });
    }
    this.requirePresent();
    const nowMs = Date.now();
    this.charge("reads", 1, this.limits.repoMaxRequestsPerWindow, "Reading this repository");
    this.telemetry.count("reads", 0, nowMs);
    this.telemetry.flushIfDue(nowMs);
    if (route === "/telemetry") {
      new Query(url, []);
      return valueResponse({ windowSeconds: TELEMETRY_WINDOW_SECONDS, windows: this.telemetry.windows(nowMs) });
    }
    if (route === "/resources") {
      new Query(url, []);
      return valueResponse({ ...describeHost(this.env, await this.supportedKeyTypes(), this.limits), usage: this.usage() });
    }
    // A heavy request waits for its slot first, and then reads the state as it is by then.
    const answer = async (): Promise<Response> => {
      const { repository, store } = this.requirePresent();
      const context: ReadContext = {
        store,
        blobs: this.blobs,
        limits: this.limits,
        logId: repository.logId,
        lastSeq: repository.lastSeq,
        nowMs,
        edgeLookup: request.headers.has(EDGE_LOOKUP_HEADER),
        consistently: (work) => this.consistently(work),
        reserve: (bytes) => this.reserve(bytes),
        pinStages: () => this.pinStages(store),
      };
      return handleRead(context, request, url, route, claims);
    };
    const isHeavy = ["/bundle", "/explain", "/diff", "/search", "/stages"].includes(route);
    return isHeavy ? this.inSlot(caller, answer) : answer();
  }

  /** Runs work that awaits over one state. It starts over when the log changed, and after a few times holds it still. */
  private async consistently<T>(work: () => Promise<T>): Promise<T> {
    for (let attempt = 0; attempt < OPTIMISTIC_READS; attempt++) {
      const { revision } = this;
      try {
        const result = await work();
        if (revision === this.revision) return result;
      } catch (cause) {
        // What failed may have read half of one state and half of the next.
        if (revision === this.revision) throw cause;
      }
    }
    return this.writes.run(work);
  }

  private reserve(bytes: number): () => void {
    const reservation = new Reservation(this.bytes);
    if (!reservation.add(bytes, this.limits.maxInFlightBytes)) {
      refuse(rateLimited("The host holds as many response bytes as it allows", 1_000));
    }
    return () => reservation.release();
  }

  private pinStages(store: Store): () => void {
    const pinned = openStages(store);
    for (const digest of pinned) this.pinnedStages.set(digest, (this.pinnedStages.get(digest) ?? 0) + 1);
    let isReleased = false;
    return () => {
      if (isReleased) return;
      isReleased = true;
      for (const digest of pinned) {
        const left = this.pinnedStages.get(digest)! - 1;
        if (left === 0) this.pinnedStages.delete(digest);
        else this.pinnedStages.set(digest, left);
      }
    };
  }

  private supportedKeyTypes(): Promise<Readonly<Record<KeyType, boolean>>> {
    this.keyTypes ??= detectKeyTypeSupport();
    return this.keyTypes;
  }

  private usage(): object {
    return {
      storageBytes: this.sql.databaseSize,
      openStages: this.countOpenStages(),
      pendingOutboxEvents: this.outbox.pending(),
      capacityBand: this.repository!.band,
    };
  }

  private summary(): RepositorySummary | null {
    if (!this.repository) return null;
    const { repoId, stateFingerprint, lastSeq } = this.repository;
    return { repoId, ...(isRepoId(this.repoKey) ? {} : { alias: this.repoKey }), stateFingerprint, lastSeq };
  }

  // Writes

  private async jsonBody(request: Request): Promise<Readonly<Record<string, unknown>>> {
    const body = must(await this.intake.read(request, 65_536, { json: true }));
    body.release();
    return parseObject(must(utf8Decode(body.bytes)));
  }

  private async submit(request: Request, caller: Caller, isInception: boolean): Promise<Accepted> {
    if (!isInception || this.erased) this.requirePresent();
    const body = must(await this.intake.read(request, this.limits.maxJsonRequestBytes, { json: true }));
    try {
      return await this.submitBody(body, caller, isInception);
    } finally {
      body.release();
    }
  }

  private async submitBody({ bytes }: ReceivedBody, caller: Caller, isInception: boolean): Promise<Accepted> {
    const { claims, id } = caller;
    const text = must(utf8Decode(bytes));
    const artifact = parseObject(text);
    const { kind } = artifact;
    if (!isArtifactKind(kind)) return refuse(invalid("kind is not an artifact kind", "kind"));
    requireScope(claims, scopeFor(kind));
    confineSubmission(claims, artifact, this.store);
    if (isInception && kind !== "inception") refuse(invalid("The first artifact of a log is its inception artifact", "kind"));
    const { limits } = this;
    const maxBytes = limits.maxManifestBytesByKind[kind];
    if (bytes.length > maxBytes) refuse(payloadTooLarge(`A ${kind} is at most ${maxBytes} bytes on this host`));
    if (isContainment(kind)) return this.inSlot(caller, () => this.accept(text, kind, caller), this.containment);

    this.charge("writes", 1, limits.repoMaxRequestsPerWindow, "Writing to this repository");
    // Until an artifact is accepted it counts against its token alone, so that forged and repeated artifacts use up
    // only the allowance of whoever sends them. The charge comes first, so that they cannot all slip through at once.
    const unproven = `unproven:${id}`;
    this.charge(unproven, 1, limits.repoMaxWritesPerWindow, "Refused artifacts of this token");
    const accepted = await this.inSlot(caller, () => this.accept(text, kind, caller));
    this.rates.refund(unproven, 1, Date.now());
    return accepted;
  }

  private tombstoned(digest: string): BedstoneError | undefined {
    if (!this.store) return undefined;
    const error = missing(this.store, digest);
    return error.code === "StageCollected" ? error : undefined;
  }

  /** Steps 2 and 3 of §21.5, except for the blobs. */
  private async verify(text: string, kind: ArtifactKind, { claims, address }: Caller): Promise<Result<DecodedArtifact>> {
    const { store } = this;
    if (kind === "stage" && store?.row("SELECT 1 FROM gc_stage_tombstones LIMIT 1")) {
      const decoded = await decodeArtifact(text);
      const collected = decoded.ok ? this.tombstoned(decoded.value.digest) : undefined;
      if (collected) return err(collected);
    }
    const verified = await verifyCandidate(store, text, {
      nowMs: Date.now(),
      ...(isRepoId(address) ? { expectedId: address } : {}),
    });
    if (!verified.ok) {
      const { error } = verified;
      return error.code === "ReferenceUnresolved" ? err(this.tombstoned(error.digest) ?? error) : verified;
    }
    if (kind === "inception" && claims.repoId !== undefined && claims.repoId !== `bedstone:${verified.value.digest}`) {
      return err(unauthorized("The access token is for another repository than the one this creates"));
    }
    const policy = policyOf(verified.value.artifact);
    if (policy) {
      const supported = await this.supportedKeyTypes();
      const lacking = [...keyTypesOf(policy)].find((type) => !supported[type as KeyType]);
      if (lacking !== undefined) {
        return err({
          code: "UnsupportedAlgorithm",
          message: `This host cannot verify ${lacking} signatures, which the policy uses`,
          keyType: lacking,
          operation: "verify",
        });
      }
    }
    return verified;
  }

  /**
   * Verifies an artifact and appends it. Object storage is asked about blobs while the write lock is free, so a slow
   * answer never holds up another write, and the artifact is verified again if the log changed in the meantime.
   */
  private async accept(text: string, kind: ArtifactKind, caller: Caller): Promise<Accepted> {
    const urgent = isContainment(kind);
    const unpin = this.blobs.pinInFlightBlobs(blobNamesIn(text));
    try {
      // A revocation that does not verify is refused without the lock, so that forged ones cannot hold up the log.
      if (urgent) must(await this.consistently(() => this.verify(text, kind, caller)));
      const first = await this.writes.run(async () => {
        if (this.erased) refuse(this.erasedError());
        const verified = must(await this.verify(text, kind, caller));
        const named = namedBlobs(verified.artifact);
        // The blobs of an inception are looked up before anything else is stored here.
        this.createSchema();
        if (this.blobs.hasExternal(named.map(({ sha256 }) => sha256))) return { verified, named, revision: this.revision };
        return this.append(verified, text, named);
      }, { urgent });
      if (!("named" in first)) return first;
      const unavailable = await this.blobs.check(first.named);
      if (unavailable) refuse(unavailable);
      return await this.writes.run(
        async () =>
          this.append(first.revision === this.revision ? first.verified : must(await this.verify(text, kind, caller)), text),
        { urgent },
      );
    } finally {
      unpin();
    }
  }

  /** Steps 4 and 5 of §21.5. The write lock is held, and the artifact was verified against the state as it is. */
  private async append(
    verified: DecodedArtifact,
    text: string,
    unchecked: ReturnType<typeof namedBlobs> = [],
  ): Promise<Accepted> {
    if (this.erased) refuse(this.erasedError());
    const unavailable = await this.blobs.check(unchecked);
    if (unavailable) refuse(unavailable);
    this.checkTreeBudget(verified.artifact);
    const write = (): Promise<Accepted> => this.write(verified, text);
    return this.repository ? write() : this.createOnce(`bedstone:${verified.digest}`, write);
  }

  private async write(verified: DecodedArtifact, text: string): Promise<Accepted> {
    const { artifact, digest } = verified;
    const { kind } = artifact;
    const bytes = utf8Encode(text);
    const nowMs = Date.now();
    const store = this.store ?? new Store(this.sql, `bedstone:${digest}`, this.cache);
    const refund = await this.admit(store, artifact, bytes.length, nowMs);
    const seq = (this.repository?.lastSeq ?? 0) + 1;
    const logId = this.repository?.logId ?? crypto.randomUUID().replaceAll("-", "");
    let transition: Awaited<ReturnType<typeof prepareTransition>>;
    try {
      this.cache.artifacts.set(digest, artifact, text.length);
      transition = await prepareTransition(store, verified, seq, nowMs);
      const { stateFingerprint } = transition.fingerprint;
      this.ctx.storage.transactionSync(() => {
        this.sql.exec("INSERT INTO log VALUES (?, ?, ?)", seq, digest, nowMs);
        writeParts(this.sql, "manifests", seq, bytes);
        transition.write();
        this.sql.exec(
          `INSERT INTO repository (id, repo_id, repo_key, log_id, last_seq, state_fingerprint) VALUES (1, ?, ?, ?, ?, ?)
           ON CONFLICT (id) DO UPDATE SET last_seq = excluded.last_seq, state_fingerprint = excluded.state_fingerprint`,
          store.repoId,
          this.repoKey,
          logId,
          seq,
          stateFingerprint,
        );
        if (artifact.kind === "record") indexRecord(this.sql, digest, artifact);
        const { changedRefs } = transition;
        this.outbox.add({ repoKey: this.repoKey, logId, seq, kind, digest, changedRefs, stateFingerprint }, nowMs);
      });
    } catch (cause) {
      this.outbox.invalidate();
      refund();
      throw cause;
    }
    const { stateFingerprint } = transition.fingerprint;
    this.revision++;
    this.store = store;
    this.repository = { repoId: store.repoId, logId, lastSeq: seq, stateFingerprint, band: this.repository?.band ?? "normal" };
    this.blobs.invalidateOrphans();
    this.telemetry.count("writes", bytes.length, nowMs);
    this.schedule();
    await this.afterWrite();
    return { digest, seq, logId, stateFingerprint };
  }

  /** What follows an accepted artifact. Its failure never undoes the artifact: the alarm tries again. */
  private async afterWrite(): Promise<void> {
    try {
      this.ctx.storage.transactionSync(() => {
        indexPendingFiles(this.sql, this.blobs);
        this.updateBand();
        this.telemetry.flushIfDue(Date.now());
      });
      await this.signCheckpoint();
    } catch (cause) {
      console.error(`Bedstone left work after an artifact to its alarm: ${String(cause)}`);
    }
    this.ctx.waitUntil(this.deliver());
  }

  private async signCheckpoint(): Promise<void> {
    if (!this.store || !this.repository) return;
    const { lastSeq, stateFingerprint } = this.repository;
    await this.checkpointer.signIfDue(this.store, lastSeq, stateFingerprint, Date.now());
  }

  private async deliver(): Promise<void> {
    if (!this.repository) return;
    try {
      await this.outbox.deliver(this.repoKey, this.repository.logId);
    } catch (cause) {
      // Erasure drops the table under a delivery.
      if (!this.erased) throw cause;
    }
  }

  private updateBand(): void {
    const repository = this.repository!;
    const band = capacityBand(repository.band, this.sql.databaseSize, this.limits);
    if (band === repository.band) return;
    this.sql.exec("UPDATE repository SET capacity_band = ?", band);
    this.repository = { ...repository, band };
  }

  private createSchema(): void {
    if (this.hasSchema) return;
    this.ctx.storage.transactionSync(() => createSchema(this.sql));
    this.hasSchema = true;
  }

  private checkTreeBudget(artifact: Artifact): void {
    const tree = treeOfArtifact(this.store, artifact);
    if (!tree) return;
    const { maxTreeFiles, maxPathMetadataBytes } = this.limits;
    const paths = Object.keys(tree);
    if (paths.length > maxTreeFiles) refuse(payloadTooLarge(`A tree has at most ${maxTreeFiles} files on this host`));
    const metadata = paths.reduce((total, path) => total + utf8Encode(path).length + FILE_METADATA_BYTES, 0);
    if (metadata > maxPathMetadataBytes) {
      refuse(payloadTooLarge(`The path metadata of a tree is at most ${maxPathMetadataBytes} bytes on this host`));
    }
  }

  private countOpenStages(column?: "signer" | "issuer", value?: string): number {
    const where = column ? ` AND ${column} = ?` : "";
    const row = this.store!.row<{ n: number }>(
      `SELECT COUNT(*) AS n FROM $stages WHERE durable = 0${where}`,
      ...(value !== undefined ? [value] : []),
    );
    return row!.n;
  }

  /**
   * The quotas and rates of §21.6. None of them applies to key containment. Returns a function that takes the charges
   * back, for an artifact that was not stored after all.
   */
  private async admit(store: Store, artifact: Artifact, bytes: number, nowMs: number): Promise<() => void> {
    const { kind } = artifact;
    const { limits } = this;
    if (isContainment(kind)) return () => {};
    if (this.sql.databaseSize + bytes * STORED_BYTES_PER_MANIFEST_BYTE > storageCeiling(kind, limits)) {
      refuse(capacityExceeded("The storage budget is used up, except for what is kept for recovery"));
    }
    if (this.outbox.pending() >= limits.maxPendingOutboxEvents) refuse(capacityExceeded("Too many events wait for delivery"));
    const by = artifact.kind === "inception" ? undefined : await attribute(store, artifact);
    if (kind === "stage" && by) {
      const isOver =
        this.countOpenStages() >= limits.maxOpenStagesPerRepo ||
        this.countOpenStages("signer", by.signer) >= limits.maxOpenStagesPerSigner ||
        (by.issuer !== undefined && this.countOpenStages("issuer", by.issuer) >= limits.maxOpenStagesPerIssuer);
      if (isOver) refuse(capacityExceeded("Too many stages are open"));
    }
    if (artifact.kind === "record" && artifact.ephemeral) {
      for (const stage of artifact.targetDigests) {
        const { n } = store.row<{ n: number }>("SELECT COUNT(*) AS n FROM $open_ephemerals WHERE stage = ?", stage)!;
        if (n >= limits.maxEphemeralRecordsPerStage) refuse(capacityExceeded("Too many ephemeral records target one stage"));
      }
    }
    const charges: readonly (readonly [string, number, number, string])[] = [
      ["accepted", 1, limits.repoMaxWritesPerWindow, "Writing to this repository"],
      ["ingress", bytes, limits.repoMaxIngressBytesPerWindow, "Writing bytes to this repository"],
      ...(by ? [[`signer:${by.signer}`, 1, limits.signerMaxWritesPerWindow, "This signer"] as const] : []),
      ...(by?.issuer !== undefined
        ? [[`issuer:${by.issuer}`, 1, limits.issuerMaxWritesPerWindow, "The delegates of this issuer"] as const]
        : []),
    ];
    const charged: (readonly [string, number])[] = [];
    const refund = (): void => charged.forEach(([key, amount]) => this.rates.refund(key, amount, nowMs));
    for (const [key, amount, max, what] of charges) {
      const result = this.rates.charge(key, amount, max, nowMs, what);
      if (!result.ok) {
        refund();
        refuse(result.error);
      }
      charged.push([key, amount]);
    }
    return refund;
  }

  private async upload(request: Request, caller: Caller, expected: string | undefined): Promise<object> {
    if (this.erased) refuse(this.erasedError());
    const { limits } = this;
    this.charge("writes", 1, limits.repoMaxRequestsPerWindow, "Writing to this repository");
    const { bytes, release } = must(await this.intake.read(request, limits.maxBlobRequestBytes, { json: false }));
    try {
      this.charge("accepted", 1, limits.repoMaxWritesPerWindow, "Writing to this repository");
      this.charge("ingress", bytes.length, limits.repoMaxIngressBytesPerWindow, "Writing bytes to this repository");
      const sha256 = await sha256Hex(bytes);
      if (expected !== undefined && expected !== sha256) {
        refuse({ code: "DigestMismatch", message: "The body does not have the digest in the path", expected, actual: sha256 });
      }
      return await this.inSlot(caller, async () => {
        if (this.erased) refuse(this.erasedError());
        const stored = bytes.length <= limits.inlineBlobMaxBytes ? bytes.length : 0;
        if (this.sql.databaseSize + stored > storageCeiling("blob", limits)) {
          refuse(capacityExceeded("The storage budget is used up, except for what is kept for recovery"));
        }
        this.createSchema();
        must(await this.blobs.put(sha256, bytes, Date.now()));
        if (this.erased) refuse(this.erasedError());
        if (this.repository) this.telemetry.count("writes", bytes.length, Date.now());
        this.schedule();
        return { sha256, size: bytes.length };
      });
    } finally {
      release();
    }
  }

  // Administration

  /** Collects every stage that is due, then every orphaned blob (§13.3). */
  private async collect(): Promise<{ readonly collectedStages: number; readonly deletedBlobs: number }> {
    return this.maintenance.run(async () => {
      const nowMs = Date.now();
      let collectedStages = 0;
      for (let isDone = false; !isDone && this.store; ) {
        // Each batch lets writes in between, so that a long collection does not hold them up.
        const batch = await this.writes.run(async () => {
          const pinned = new Set(this.pinnedStages.keys());
          return this.ctx.storage.transactionSync(() => collectStages(this.store!, this.blobs, this.limits, nowMs, pinned));
        });
        collectedStages += batch.length;
        if (batch.length > 0) this.revision++;
        isDone = batch.length === 0;
      }
      let deletedBlobs = 0;
      for (let isDone = false; !isDone && this.hasSchema; ) {
        const { deleted, failed } = await this.blobs.collectOrphans(nowMs);
        deletedBlobs += deleted;
        isDone = failed || deleted === 0;
      }
      if (this.repository) {
        this.outbox.prune(nowMs);
        this.updateBand();
      }
      return { collectedStages, deletedBlobs };
    });
  }

  private rebuild(): Promise<RebuildResult> {
    return this.maintenance.run(async () => {
      const { store } = this.requirePresent();
      const result = await rebuild({
        storage: this.ctx.storage,
        store,
        blobs: this.blobs,
        lastSeq: () => this.repository!.lastSeq,
        recordedFingerprint: () => this.repository!.stateFingerprint,
        exclusively: (work) => this.writes.run(work),
      });
      this.revision++;
      this.schedule();
      return result;
    });
  }

  /** Erases the repository (§21.9). Once the marker is written nothing brings it back. */
  private async erase(body: Readonly<Record<string, unknown>>): Promise<object> {
    const { repoId, ...rest } = body;
    if (typeof repoId !== "string" || !isRepoId(repoId) || Object.keys(rest).length > 0) {
      refuse(invalid("The body is { repoId }", "repoId"));
    }
    const { repository } = this.requirePresent();
    if (repoId !== repository.repoId) refuse({ code: "BindingMismatch", message: "repoId is not the repository addressed" });
    return this.maintenance.run(() =>
      this.writes.run(async () => {
        this.requirePresent();
        const erasedAt = Date.now();
        this.ctx.storage.transactionSync(() => {
          dropSchema(this.sql);
          this.sql.exec("CREATE TABLE erased (repo_id TEXT NOT NULL, erased_at INTEGER NOT NULL, purged INTEGER NOT NULL)");
          this.sql.exec("INSERT INTO erased VALUES (?, ?, 0)", repository.repoId, erasedAt);
        });
        this.erased = { repoId: repository.repoId, erasedAt, purged: false };
        this.repository = undefined;
        this.store = undefined;
        this.hasSchema = false;
        this.revision++;
        this.setAlarm(erasedAt + ALARM_RETRY_MS);
        await this.purge();
        return { repoId: repository.repoId, erasedAt };
      }),
    );
  }

  /** Empties object storage of an erased repository. Until that has worked, the alarm repeats it. */
  private async purge(): Promise<void> {
    try {
      await this.blobs.purge();
      this.sql.exec("UPDATE erased SET purged = 1");
      this.erased = { ...this.erased!, purged: true };
    } catch (cause) {
      console.error(`Bedstone could not empty object storage yet: ${String(cause)}`);
    }
  }

  private async issueToken(body: Readonly<Record<string, unknown>>): Promise<object> {
    const { repoId } = this.requirePresent().repository;
    const { ttlMs = DEFAULT_TOKEN_TTL_MS, ...given } = body;
    if (!Number.isSafeInteger(ttlMs) || (ttlMs as number) < 1 || (ttlMs as number) > MAX_TOKEN_TTL_MS) {
      refuse(invalid(`ttlMs is an integer from 1 to ${MAX_TOKEN_TTL_MS}`, "ttlMs"));
    }
    const reserved = ["repoId", "repoKey", "issuedAt", "expiresAt"].find((name) => Object.hasOwn(given, name));
    if (reserved !== undefined) refuse(invalid(`${reserved} is set by the host`, reserved));
    const issuedAt = Date.now();
    const expiresAt = issuedAt + (ttlMs as number);
    const claims = {
      ...given,
      repoId,
      repoKey: this.repoKey,
      issuedAt,
      expiresAt,
    };
    const malformed = malformedClaim(claims);
    if (malformed !== undefined) refuse(invalid(`${malformed} is malformed, missing, or unknown`, malformed));
    const { scopes } = claims as unknown as TokenClaims;
    if (scopes.includes("admin")) refuse(invalid("An admin token is only issued by the operator", "scopes"));
    const token = await issueTokenHs256(claims as unknown as TokenClaims, this.env.BEDSTONE_TOKEN_HMAC_SECRET!);
    return { token, expiresAt };
  }

  // Background work

  /** Sets the alarm for the next piece of work. It does not await, so it commits together with the write before it. */
  private schedule(floorMs = ALARM_FLOOR_MS): void {
    const { store, repository } = this;
    const nowMs = Date.now();
    const times: (number | undefined)[] = [this.hasSchema ? this.blobs.nextOrphanAt() : undefined];
    if (store && repository) {
      times.push(
        nextStageAt(store, this.limits),
        this.outbox.nextAt(),
        this.checkpointer.dueAt(store, repository.stateFingerprint),
        store.row("SELECT 1 FROM search_pending LIMIT 1") ? nowMs : undefined,
      );
    }
    const due = times.filter((at) => at !== undefined);
    if (due.length > 0) this.setAlarm(Math.max(Math.min(...due), nowMs + floorMs));
  }

  private setAlarm(at: number): void {
    if (this.alarmAt !== undefined && this.alarmAt <= at) return;
    this.alarmAt = at;
    this.ctx.storage.setAlarm(at).catch((cause: unknown) => {
      this.alarmAt = undefined;
      console.error(`Bedstone could not set an alarm: ${String(cause)}`);
    });
  }

  async alarm(): Promise<void> {
    this.alarmAt = undefined;
    if (this.erased) {
      if (!this.erased.purged) await this.purge();
      if (!this.erased.purged) this.setAlarm(Date.now() + ALARM_RETRY_MS);
      return;
    }
    let floorMs = ALARM_FLOOR_MS;
    try {
      await this.writes.run(async () => {
        if (!this.store) return;
        this.ctx.storage.transactionSync(() => indexPendingFiles(this.sql, this.blobs));
        await this.signCheckpoint();
      });
      await this.deliver();
      // A rebuild may run for minutes, and the rest of the work does not wait for it.
      if (!this.maintenance.isHeld) await this.collect();
      const overdue = [this.hasSchema ? this.blobs.nextOrphanAt() : undefined, this.store && nextStageAt(this.store, this.limits)];
      // What is still due is pinned, or object storage refused to delete it.
      if (overdue.some((at) => at !== undefined && at <= Date.now())) floorMs = ALARM_RETRY_MS;
    } catch (cause) {
      if (this.erased) return;
      floorMs = ALARM_RETRY_MS;
      console.error(`Bedstone will repeat its background work: ${String(cause)}`);
    }
    this.schedule(floorMs);
  }
}

function isArtifactKind(kind: unknown): kind is ArtifactKind {
  return (ARTIFACT_KINDS as readonly unknown[]).includes(kind);
}

function decodePath(pathname: string): string {
  try {
    return decodeURIComponent(pathname);
  } catch {
    return refuse(invalid("The path is not valid percent-encoding"));
  }
}

function parseObject(text: string): Readonly<Record<string, unknown>> {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return refuse(invalid("The body is not valid JSON"));
  }
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Readonly<Record<string, unknown>>)
    : refuse(invalid("The body is not a JSON object"));
}

/** Every blob that a manifest may name, found before the manifest is checked. A name too many does no harm. */
function blobNamesIn(text: string): ReadonlySet<string> {
  return new Set(Array.from(text.matchAll(/"sha256":"([0-9a-f]{64})"/g), ([, sha256]) => sha256!));
}
