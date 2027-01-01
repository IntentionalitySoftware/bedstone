import { createHash, type Hash } from "node:crypto";
import {
  appendArtifact,
  buildCheckpoint,
  canonicalizeJcs,
  CORE_VERSION,
  compareCodeUnits,
  computeStateFingerprint,
  err,
  isInWindow,
  isKeyRevoked,
  isProfileAllowed,
  namedBlobs,
  ok,
  restoreRepository,
  signManifest,
  stateAt,
  verifyCandidate,
  verifyCheckpoint,
  verifyRepository,
  type Artifact,
  type BedstoneError,
  type Checkpoint,
  type DecodedArtifact,
  type FingerprintValues,
  type LogItem,
  type RecordArtifact,
  type RecordedEntry,
  type RefState,
  type RepositoryState,
  type Result,
  type Signer,
  type StateFingerprint,
} from "@bedstone/core";
import type { RepositoryBlobs } from "./blobs.js";
import { rateLimited, refuse, stageCollected, type Refusal } from "./errors.js";
import type { Budgets } from "./limits.js";
import type { Outbox } from "./outbox.js";
import { REPOSITORY_TABLES, clearIndex } from "./schema.js";
import { recordText } from "./search.js";
import type { BedstoneDatabase, TransactionLane } from "./sql.js";

export interface Erasure {
  readonly repoId: string;
  readonly erasedAt: number;
}

export interface SignedCheckpoint {
  readonly checkpoint: Checkpoint;
  readonly digest: string;
  readonly atSeq: number;
}

/** An accepted artifact: the cursor after it, and the state fingerprint it led to. */
export interface Accepted {
  readonly digest: string;
  readonly seq: number;
  readonly logId: string;
  readonly stateFingerprint: string;
}

/** What `POST /gc-stages` did. */
export interface GcResult {
  /** How many stages were collected, each with its approvals and ephemeral records. */
  readonly collectedStages: number;
  readonly deletedBlobs: number;
}

/** What `POST /verify-and-rebuild` verified. */
export interface RebuildResult {
  readonly fingerprint: StateFingerprint;
  readonly lastSeq: number;
  readonly artifactCount: number;
  /** The tables whose rows differed from what follows from the log, and were replaced. */
  readonly repaired: readonly string[];
}

/** A stage that is not durable. Only these count against quotas (§13.3). */
export interface OpenStage {
  /** When the host may collect it: its own expiry, or the end of the host's default retention. */
  readonly expiresAt: number;
  readonly expires: "expired" | "retention";
  readonly signers: readonly string[];
  readonly issuer?: string;
  ephemeralRecords: number;
}

export interface Loaded {
  readonly state: RepositoryState;
  readonly logId: string;
  readonly lastSeq: number;
  readonly open: Map<string, OpenStage>;
  /** Over every row of the log in the database. */
  readonly rows: Hash;
}

interface LogRow {
  readonly seq: number;
  readonly digest: string;
  readonly manifest: string;
  readonly ingested_at: number;
  /** The fingerprint values after the artifact, if it changed them. */
  readonly fingerprint: string | null;
}

/** What reading the log leaves behind besides the state. */
interface LogReading {
  readonly ingestedAt: Map<string, number>;
  readonly rows: Hash;
}

export interface Submission {
  readonly decoded: DecodedArtifact;
  /** The canonical manifest with its signatures. */
  readonly manifest: string;
  readonly expectedId?: string;
  readonly lane: TransactionLane;
  /** The admission limits of the host. They run before verification, and again in the transaction that accepts the artifact. */
  readonly admit: (loaded: Loaded | undefined) => Promise<Refusal | undefined>;
  /** Runs in the transaction, after the artifact is written. */
  readonly accepted: () => void;
}

const PAGE = 200;
/**
 * What verified a stored log. Another version verifies it again, because it may have fixed a rule. The rules are those
 * of core, and the core that is installed may be a later one than this package was released with.
 */
export const VERIFIER = `@bedstone/rivet@0.3.0 @bedstone/core@${CORE_VERSION}`;
const newReading = (): LogReading => ({ ingestedAt: new Map(), rows: createHash("sha256") });

function countRow({ ingestedAt, rows }: LogReading, { seq, digest, manifest, ingested_at, fingerprint }: LogRow): void {
  ingestedAt.set(digest, ingested_at);
  rows.update(`${[seq, digest, ingested_at, fingerprint ?? "", manifest.length, manifest].join("\n")}\n`);
}

const jcs = (value: unknown): string => {
  const canonical = canonicalizeJcs(value);
  if (!canonical.ok) throw new Error(canonical.error.message);
  return canonical.value;
};
const corrupt = (message: string): Refusal => refuse("CorruptProjection", message);
const notCreated = (): Refusal => refuse("NotFound", "There is no repository here yet");

/**
 * A copy that later writes do not touch, for reads that take more than one step. Core updates a state in place, and
 * collection replaces it.
 */
export function freeze(state: RepositoryState): RepositoryState {
  const entries = new Map(state.entries);
  const refs = new Map(state.refs);
  return {
    ...state,
    entries,
    refs,
    log: [...state.log],
    stages: new Map(state.stages),
    durableAt: new Map(state.durableAt),
    decisions: new Map([...state.decisions].map(([digest, ranked]) => [digest, [...ranked]])),
    fingerprints: [...state.fingerprints],
    getEntry: (digest) => entries.get(digest),
    getRef: (name) => refs.get(name),
    // The tree of an artifact never changes, so the live state may answer for the copy.
    getTree: (digest) => state.getTree?.(digest),
  };
}

function openStageOf(state: RepositoryState, digest: string, ingestedAt: number, budgets: Budgets): OpenStage {
  const stage = state.getEntry(digest)!.artifact as Extract<Artifact, { kind: "stage" }>;
  const delegation = stage.signers[0]!.delegation;
  const issued = delegation === undefined ? undefined : state.getEntry(delegation)!.artifact;
  return {
    ...(stage.ttlMs === undefined
      ? { expiresAt: ingestedAt + budgets.defaultStageRetentionMs, expires: "retention" }
      : { expiresAt: stage.signedAt + stage.ttlMs, expires: "expired" }),
    signers: stage.signers.map(({ keyId }) => keyId),
    ...(issued?.kind === "delegation" ? { issuer: issued.issuerKeyId } : {}),
    ephemeralRecords: 0,
  };
}

function countEphemeral(open: Map<string, OpenStage>, record: RecordArtifact, change: 1 | -1): void {
  for (const target of record.targetDigests) {
    const stage = open.get(target);
    if (stage) stage.ephemeralRecords += change;
  }
}

/** One repository: its log in SQLite, and the state that core derives from it in memory. */
export class Repository {
  private loaded: Loaded | undefined;
  private loading: Promise<Result<Loaded>> | undefined;
  private id: string | undefined;
  private erasure: Erasure | undefined;
  /** Set while memory is ahead of the database, from the first change until the transaction ends. */
  private applying: Promise<void> | undefined;
  /** Advances with every change of the state. */
  private revision = 0;
  private latest: SignedCheckpoint | undefined;
  /**
   * When this host signed its latest checkpoint, by its own clock. The next one is due an interval after that, and not
   * after the time in the checkpoint, which is later when the policy was signed by a clock that ran ahead. It is kept in
   * memory: after a wake the time in the checkpoint stands in for it.
   */
  private issued: { readonly digest: string; readonly at: number } | undefined;
  /** The form of the signatures that each signer of this host makes, once it has made one. */
  private readonly signatureForms = new Map<string, { readonly type: string; readonly hasCompanion: boolean }>();
  /** Why the stored log cannot be used, until it has been rebuilt. */
  private damage: Refusal | undefined;

  constructor(
    private readonly sql: BedstoneDatabase,
    private readonly blobs: RepositoryBlobs,
    private readonly outbox: Outbox,
    private readonly budgets: Budgets,
    private readonly repoKey: string,
    private readonly checkpointSigners: Readonly<Record<string, Signer>>,
  ) {}

  /** Reads which repository this is. The log is verified when something first needs it. */
  async open(): Promise<void> {
    const [row] = await this.sql.exec<{ repo_id: string; erased_at: number | null }>("SELECT repo_id, erased_at FROM repository");
    if (row && row.erased_at !== null) this.erasure = { repoId: row.repo_id, erasedAt: row.erased_at };
    else this.id = row?.repo_id;
    this.latest = await this.latestCheckpoint();
  }

  /** The repository this actor holds, or held until it was erased. */
  get repoId(): string | undefined {
    return this.erasure?.repoId ?? this.id;
  }

  get isErased(): boolean {
    return this.erasure !== undefined;
  }

  /**
   * Calls `run` with the verified log while no write is half done. What `run` does before its first `await` sees one
   * state; for anything longer it takes a copy with `freeze`. Never call this in a transaction.
   */
  async read<T>(run: (loaded: Loaded) => Result<T> | Promise<Result<T>>): Promise<Result<T>> {
    while (true) {
      const ready = await this.ready();
      if (!ready.ok) return ready;
      if (!this.applying && this.loaded === ready.value) return run(ready.value);
    }
  }

  /** The state as it is, without loading it or waiting for anything. */
  get current(): Loaded | undefined {
    return this.loaded;
  }

  private async ready(): Promise<Result<Loaded>> {
    while (this.applying) await this.applying;
    if (this.erasure) return refuse("RepositoryErased", "The repository was erased from this host");
    if (this.id === undefined) return notCreated();
    if (this.loaded) return ok(this.loaded);
    if (this.damage) return this.damage;
    this.loading ??= this.load(this.id).finally(() => (this.loading = undefined));
    return this.loading;
  }

  private async *rows(reading: LogReading): AsyncGenerator<LogRow> {
    for (let after = 0; ; ) {
      const page = await this.sql.exec<LogRow>(
        `SELECT a.seq, a.digest, a.manifest, a.ingested_at, f.fingerprint FROM artifacts a
         LEFT JOIN fingerprints f ON f.seq = a.seq WHERE a.seq > ? ORDER BY a.seq LIMIT ?`,
        after,
        PAGE,
      );
      for (const row of page) {
        countRow(reading, row);
        yield row;
      }
      if (page.length < PAGE) return;
      after = page.at(-1)!.seq;
    }
  }

  private async readAll(): Promise<LogReading> {
    const reading = newReading();
    for await (const _ of this.rows(reading));
    return reading;
  }

  /** The log as `verifyRepository` reads it. */
  private async *items(reading = newReading()): AsyncGenerator<LogItem> {
    for await (const { seq, digest, manifest } of this.rows(reading)) yield { seq, digest, artifact: manifest };
  }

  private async load(repoId: string): Promise<Result<Loaded>> {
    const startedAt = this.revision;
    const [row] = await this.sql.exec<{ log_id: string; last_seq: number }>("SELECT log_id, last_seq FROM repository");
    const { log_id: logId, last_seq: lastSeq } = row!;
    let reading = newReading();
    let state = await this.restore(repoId, logId, lastSeq, reading);
    const isRestored = state !== undefined;
    if (!state) {
      reading = newReading();
      const verified = await verifyRepository(this.items(reading), { expectedId: repoId });
      if (!verified.ok) {
        return (this.damage = corrupt(`The stored log does not verify: ${verified.error.code}: ${verified.error.message}`));
      }
      state = verified.value;
    }
    const [head] = await this.sql.exec<{ fingerprint: string }>("SELECT fingerprint FROM fingerprints ORDER BY seq DESC LIMIT 1");
    if (head?.fingerprint !== jcs(state.fingerprints.at(-1)!.values)) {
      return (this.damage = corrupt("The stored log does not have the state fingerprint that was recorded for it"));
    }
    if (this.revision !== startedAt) {
      return this.loaded ? ok(this.loaded) : rateLimited("The repository changed while it was loading", 100);
    }
    this.adopt(state, logId, lastSeq, reading);
    const loaded = this.loaded!;
    if (!isRestored) {
      await this.sql
        .transaction("bedstone.verified", () => this.recordVerified())
        .catch((error) => console.error("Bedstone could not record that the log was verified, and will verify it again", error));
    }
    return ok(loaded);
  }

  /**
   * The state of the stored log without verifying it again, if this version verified exactly these rows before. Any
   * difference gives undefined, and the log is then verified in full.
   */
  private async restore(repoId: string, logId: string, lastSeq: number, reading: LogReading): Promise<RepositoryState | undefined> {
    const [mark] = await this.sql.exec<{ verifier: string; log_id: string; last_seq: number; state_fingerprint: string; rows_digest: string }>(
      "SELECT verifier, log_id, last_seq, state_fingerprint, rows_digest FROM verified_log",
    );
    if (mark?.verifier !== VERIFIER || mark.log_id !== logId || mark.last_seq !== lastSeq) return undefined;
    const rows = this.rows(reading);
    try {
      const state = await restoreRepository(
        (async function* (): AsyncGenerator<RecordedEntry> {
          for await (const { seq, digest, manifest, fingerprint } of rows) {
            yield {
              seq,
              digest,
              artifact: JSON.parse(manifest) as Artifact,
              ...(fingerprint !== null ? { fingerprint: JSON.parse(fingerprint) as FingerprintValues } : {}),
            };
          }
        })(),
      );
      const isSame =
        state?.repoId === repoId &&
        reading.rows.copy().digest("hex") === mark.rows_digest &&
        computeStateFingerprint(state).stateFingerprint === mark.state_fingerprint;
      return isSame ? state : undefined;
    } catch {
      // Rows that were changed can be anything. Verification says what is wrong with them.
      return undefined;
    }
  }

  /** Call it in the transaction that changed the log, once memory has the change. */
  private async recordVerified(): Promise<void> {
    if (!this.loaded) return;
    const { state, logId, lastSeq, rows } = this.loaded;
    await this.sql.exec(
      `INSERT OR REPLACE INTO verified_log (id, verifier, log_id, last_seq, state_fingerprint, rows_digest)
       VALUES (1, ?, ?, ?, ?, ?)`,
      VERIFIER,
      logId,
      lastSeq,
      computeStateFingerprint(state).stateFingerprint,
      rows.copy().digest("hex"),
    );
  }

  private adopt(state: RepositoryState, logId: string, lastSeq: number, { ingestedAt, rows }: LogReading): void {
    const open = new Map<string, OpenStage>();
    for (const digest of state.stages.keys()) {
      if (!state.durableAt.has(digest)) open.set(digest, openStageOf(state, digest, ingestedAt.get(digest)!, this.budgets));
    }
    for (const { digest, artifact } of state.log) {
      if (artifact.kind === "record" && artifact.ephemeral && !state.durableAt.has(digest)) countEphemeral(open, artifact, 1);
    }
    this.loaded = { state, logId, lastSeq, open, rows };
  }

  /**
   * Runs a transaction that changes the log. `begin` is called before the first change in memory, which readers then wait
   * out. If the transaction fails after that, memory is dropped and read back from the database.
   */
  private async change<T>(name: string, lane: TransactionLane, run: (begin: () => void) => Promise<T>): Promise<T> {
    let finish: (() => void) | undefined;
    const { id } = this;
    try {
      return await this.sql.transaction(
        name,
        () =>
          run(() => {
            this.revision++;
            this.applying = new Promise((resolve) => (finish = resolve));
          }),
        lane,
      );
    } catch (error) {
      if (finish) {
        this.id = id;
        this.loaded = undefined;
        this.latest = undefined;
      }
      throw error;
    } finally {
      if (finish) {
        this.revision++;
        this.applying = undefined;
        finish();
      }
    }
  }

  async tombstoned(digests: readonly string[]): Promise<string | undefined> {
    const [row] = await this.sql.exec<{ digest: string }>(
      "SELECT t.digest FROM json_each(?) j JOIN gc_stage_tombstones t ON t.digest = j.value ORDER BY j.key LIMIT 1",
      JSON.stringify(digests),
    );
    return row?.digest;
  }

  /** Live acceptance (§21.5), from step 2 on. */
  async submit({ decoded, manifest, expectedId, lane, admit, accepted }: Submission, now: () => number): Promise<Result<Accepted>> {
    const { digest, artifact } = decoded;
    if ((await this.tombstoned([digest])) !== undefined) return stageCollected(digest);
    const unpin = await this.blobs.pin(namedBlobs(artifact).map(({ sha256 }) => sha256));
    try {
      const verify = async (loaded: Loaded | undefined): Promise<BedstoneError | undefined> => {
        const verified = await verifyCandidate(loaded?.state, manifest, {
          nowMs: now(),
          ...(expectedId !== undefined ? { expectedId } : {}),
        });
        if (verified.ok) return undefined;
        const { error } = verified;
        const collected = error.code === "ReferenceUnresolved" && (await this.tombstoned([error.digest])) !== undefined;
        return collected ? stageCollected(error.digest).error : error;
      };

      // Signatures and blobs are checked before the transaction, so that nobody waits for them.
      let revision = this.revision;
      const check = async (loaded: Loaded | undefined): Promise<Result<BedstoneError | undefined>> => {
        ({ revision } = this);
        return (await admit(loaded)) ?? ok(await verify(loaded));
      };
      const first = this.repoId === undefined && artifact.kind === "inception" ? await check(undefined) : await this.read(check);
      if (!first.ok) return first;
      const failure = first.value;
      if (failure && this.revision === revision) return err(failure);
      const missing = failure ? undefined : await this.blobs.check(digest, artifact);
      if (missing) return err(missing);

      return await this.change("bedstone.submit", lane, async (begin): Promise<Result<Accepted>> => {
        if (this.erasure) return refuse("RepositoryErased", "The repository was erased from this host");
        const { loaded } = this;
        if (!loaded && this.id !== undefined) {
          return artifact.kind === "inception" ? err(this.existing(digest)) : rateLimited("The repository is loading", 250);
        }
        if (!loaded && artifact.kind !== "inception") return notCreated();
        // Everything that could have changed since is checked again: the compare-and-sets, and the limits of the host.
        if (this.revision !== revision) {
          const changed = (await verify(loaded)) ?? (failure ? await this.blobs.check(digest, artifact) : undefined);
          if (changed) return err(changed);
        }
        const overLimit = await admit(loaded);
        if (overLimit) return overLimit;
        const appended = await this.append(loaded, decoded, manifest, now(), begin);
        accepted();
        return ok(appended);
      });
    } finally {
      unpin();
    }
  }

  private existing(digest: string): BedstoneError {
    return this.id === `bedstone:${digest}`
      ? { code: "DuplicateArtifact", message: "The artifact is already in the log", digest }
      : { code: "BindingMismatch", message: "An inception artifact is only the first artifact of a log" };
  }

  private async append(
    loaded: Loaded | undefined,
    decoded: DecodedArtifact,
    manifest: string,
    nowMs: number,
    begin: () => void,
  ): Promise<Accepted> {
    const { digest, artifact } = decoded;
    const seq = (loaded?.lastSeq ?? 0) + 1;
    const logId = loaded?.logId ?? Buffer.from(crypto.getRandomValues(new Uint8Array(16))).toString("hex");
    await this.sql.exec("INSERT INTO artifacts (seq, digest, manifest, ingested_at) VALUES (?, ?, ?, ?)", seq, digest, manifest, nowMs);
    await this.blobs.name(seq, artifact);
    if (artifact.kind === "record") {
      await this.sql.exec("INSERT INTO record_search (rowid, text) VALUES (?, ?)", seq, recordText(artifact));
    }

    begin();
    const refsBefore = new Map<string, RefState>(loaded?.state.refs);
    const state = await appendArtifact(loaded?.state, decoded, seq);
    const head = state.fingerprints.at(-1)!;
    const fingerprint = head.seq === seq ? jcs(head.values) : null;
    const reading: LogReading = { ...newReading(), ...(loaded ? { rows: loaded.rows } : {}) };
    countRow(reading, { seq, digest, manifest, ingested_at: nowMs, fingerprint });
    if (loaded) {
      this.loaded = { ...loaded, lastSeq: seq };
      this.trackOpen(this.loaded, decoded, nowMs);
    } else {
      this.id = state.repoId;
      this.adopt(state, logId, seq, reading);
    }

    if (fingerprint !== null) await this.sql.exec("INSERT INTO fingerprints (seq, fingerprint) VALUES (?, ?)", seq, fingerprint);
    await this.recordVerified();
    await this.sql.exec(
      "INSERT INTO repository (id, repo_id, log_id, last_seq) VALUES (1, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET last_seq = excluded.last_seq",
      state.repoId,
      logId,
      seq,
    );
    const changedRefs = [...state.refs]
      .filter(([ref, { mode, head: to }]) => refsBefore.get(ref)?.mode !== mode || refsBefore.get(ref)?.head !== to)
      .map(([ref]) => ref)
      .sort(compareCodeUnits);
    const { stateFingerprint } = head.values;
    await this.outbox.add({ repoKey: this.repoKey, logId, seq, kind: artifact.kind, digest, changedRefs, stateFingerprint });
    return { digest, seq, logId, stateFingerprint };
  }

  private trackOpen({ state, open }: Loaded, { digest, artifact }: DecodedArtifact, nowMs: number): void {
    if (artifact.kind === "stage") open.set(digest, openStageOf(state, digest, nowMs, this.budgets));
    if (artifact.kind === "record" && artifact.ephemeral && !state.durableAt.has(digest)) countEphemeral(open, artifact, 1);
    if (artifact.kind === "promote" || artifact.kind === "record") {
      for (const stage of open.keys()) if (state.durableAt.has(stage)) open.delete(stage);
    }
  }

  /** Discards expired stages that are not durable, with everything that depends on them (§13.3). */
  async collect(nowMs: number): Promise<Result<GcResult>> {
    const ready = await this.ready();
    if (!ready.ok) return ready;
    const collectedStages = await this.change("bedstone.gc", "ordinary", async (begin) => {
      const { loaded } = this;
      if (!loaded) return 0;
      const { state, open } = loaded;
      const expired = new Set([...open].flatMap(([digest, { expiresAt }]) => (expiresAt <= nowMs ? [digest] : [])));
      // Discarding a stage takes every stage that integrates it along, so it waits until those have expired as well.
      for (const digest of open.keys()) {
        if (!expired.has(digest)) for (const source of state.stages.get(digest)!.lineage) expired.delete(source);
      }
      if (expired.size === 0) return 0;

      const isDropped = ({ digest, artifact }: { digest: string; artifact: Artifact }): boolean =>
        expired.has(digest) ||
        (artifact.kind === "approval" && expired.has(artifact.targetDigest)) ||
        (artifact.kind === "record" && artifact.ephemeral === true && artifact.targetDigests.some((target) => expired.has(target)));
      const dropped = state.log.filter(isDropped);
      const seqs = dropped.map(({ seq }) => seq);
      const list = JSON.stringify(seqs);
      await this.blobs.unname(seqs);
      await this.sql.exec("DELETE FROM record_search WHERE rowid IN (SELECT value FROM json_each(?))", list);
      await this.sql.exec("DELETE FROM artifacts WHERE seq IN (SELECT value FROM json_each(?))", list);
      await this.sql.exec(
        `INSERT INTO gc_stage_tombstones (digest, deleted_at, reason)
         SELECT value ->> 0, ?, value ->> 1 FROM json_each(?)`,
        nowMs,
        JSON.stringify([...expired].map((digest) => [digest, open.get(digest)!.expires])),
      );

      const kept = state.log.filter((entry) => !isDropped(entry));
      const next = (await stateAt({ ...state, log: kept }, Number.MAX_SAFE_INTEGER))!;
      const { stateFingerprint } = computeStateFingerprint(next);
      if (stateFingerprint !== computeStateFingerprint(state).stateFingerprint) {
        throw new Error("Collection would have changed the state fingerprint");
      }
      const { rows } = await this.readAll();
      begin();
      for (const digest of expired) open.delete(digest);
      for (const { artifact } of dropped) if (artifact.kind === "record") countEphemeral(open, artifact, -1);
      this.loaded = { ...loaded, state: next, rows };
      await this.recordVerified();
      return expired.size;
    });
    return ok({ collectedStages, deletedBlobs: await this.blobs.collect(nowMs) });
  }

  /** Verifies the whole log and every blob it names, and writes everything that follows from them again. */
  async rebuild(): Promise<Result<RebuildResult>> {
    while (this.applying) await this.applying;
    if (this.erasure) return refuse("RepositoryErased", "The repository was erased from this host");
    const { id: expectedId } = this;
    if (expectedId === undefined) return notCreated();
    const { revision } = this;
    const checked = await verifyRepository(this.items(), { expectedId, blobs: this.blobs });
    if (!checked.ok && this.revision === revision) return checked;

    return this.change("bedstone.rebuild", "ordinary", async (begin): Promise<Result<RebuildResult>> => {
      // Artifacts that arrived meanwhile had their blobs checked when they were accepted.
      const verified = checked.ok && this.revision === revision ? checked : await verifyRepository(this.items(), { expectedId });
      if (!verified.ok) return verified;
      const state = verified.value;
      const [recorded] = await this.sql.exec<{ n: number | null }>("SELECT MAX(fingerprint ->> 'durableCount') AS n FROM fingerprints");
      if ((recorded?.n ?? 0) > state.durableOrder.length) return corrupt("The stored log has lost durable artifacts");

      const before = await this.projections();
      begin();
      this.damage = undefined;
      await this.sql.exec("DELETE FROM fingerprints");
      await this.sql.exec("DELETE FROM artifact_blobs");
      await clearIndex(this.sql, "blob_search");
      await clearIndex(this.sql, "record_search");
      for (const { seq, values } of state.fingerprints) {
        await this.sql.exec("INSERT INTO fingerprints (seq, fingerprint) VALUES (?, ?)", seq, jcs(values));
      }
      for (const { seq, artifact } of state.log) {
        await this.blobs.name(seq, artifact);
        if (artifact.kind === "record") {
          await this.sql.exec("INSERT INTO record_search (rowid, text) VALUES (?, ?)", seq, recordText(artifact));
        }
      }
      await this.blobs.rebuild();
      const [row] = await this.sql.exec<{ log_id: string; last_seq: number }>("SELECT log_id, last_seq FROM repository");
      const after = await this.projections();
      this.adopt(state, row!.log_id, row!.last_seq, await this.readAll());
      await this.recordVerified();
      return ok({
        fingerprint: computeStateFingerprint(state),
        lastSeq: row!.last_seq,
        artifactCount: state.log.length,
        repaired: Object.keys(after).filter((table) => before[table] !== after[table]),
      });
    });
  }

  /** What a rebuild can repair, in a form to compare. An FTS5 index cannot be read back, so the two of them are left out. */
  private async projections(): Promise<Record<string, string>> {
    return {
      artifact_blobs: JSON.stringify(await this.sql.exec("SELECT seq, sha256 FROM artifact_blobs ORDER BY seq, sha256")),
      blobs: JSON.stringify(await this.sql.exec("SELECT sha256 FROM blobs WHERE named = 1 ORDER BY sha256")),
      fingerprints: JSON.stringify(await this.sql.exec("SELECT seq, fingerprint FROM fingerprints ORDER BY seq")),
    };
  }

  /** Removes everything but the repository ID and the time (§21.9). The caller has made sure that no write is in progress. */
  async erase(repoId: string, nowMs: number): Promise<Result<Erasure>> {
    while (this.applying) await this.applying;
    if (this.erasure) return refuse("RepositoryErased", "The repository was erased from this host");
    if (this.id === undefined) return notCreated();
    if (this.id !== repoId) return refuse("BindingMismatch", "This is not the repository at this address");
    await this.sql.exec("PRAGMA secure_delete = ON");
    await this.change("bedstone.erase", "priority", async (begin) => {
      begin();
      for (const table of REPOSITORY_TABLES) await this.sql.exec(`DELETE FROM ${table}`);
      await clearIndex(this.sql, "blob_search");
      await clearIndex(this.sql, "record_search");
      await this.sql.exec("UPDATE blobs SET named = 0");
      await this.sql.exec("UPDATE repository SET log_id = NULL, last_seq = NULL, erased_at = ?", nowMs);
    });
    this.erasure = { repoId, erasedAt: nowMs };
    this.id = undefined;
    this.loaded = undefined;
    this.latest = undefined;
    return ok(this.erasure);
  }

  async latestCheckpoint(): Promise<SignedCheckpoint | undefined> {
    return (await this.checkpoints(0, Number.MAX_SAFE_INTEGER, 1, "DESC"))[0];
  }

  /** Signed checkpoints with a version above `afterVersion`, of positions up to `toSeq`. */
  async checkpoints(
    afterVersion: number,
    toSeq = Number.MAX_SAFE_INTEGER,
    limit = Number.MAX_SAFE_INTEGER,
    order: "ASC" | "DESC" = "ASC",
  ): Promise<readonly SignedCheckpoint[]> {
    const rows = await this.sql.exec<{ at_seq: number; digest: string; checkpoint: string }>(
      `SELECT at_seq, digest, checkpoint FROM checkpoints WHERE version > ? AND at_seq <= ? ORDER BY version ${order} LIMIT ?`,
      afterVersion,
      toSeq,
      limit,
    );
    return rows.map(({ at_seq, digest, checkpoint }) => ({
      checkpoint: JSON.parse(checkpoint) as Checkpoint,
      digest,
      atSeq: at_seq,
    }));
  }

  /** When the next checkpoint is due: undefined when the state has one, or when the host cannot sign one. */
  checkpointDueAt(nowMs: number): number | undefined {
    if (!this.loaded || !this.signersFor(this.loaded.state, nowMs)) return undefined;
    const { stateFingerprint } = computeStateFingerprint(this.loaded.state);
    if (!this.latest) return 0;
    const { checkpoint, digest } = this.latest;
    if (checkpoint.fingerprint.stateFingerprint === stateFingerprint) return undefined;
    return (this.issued?.digest === digest ? this.issued.at : checkpoint.signedAt) + this.budgets.checkpointIntervalMs;
  }

  /** A checkpoint is never signed before the policy it is signed under (§15.2). */
  private checkpointTime(state: RepositoryState, nowMs: number): number {
    return Math.max(nowMs, state.getEntry(state.activePolicyDigest)!.artifact.signedAt);
  }

  /**
   * The keys on this host that can meet the checkpoint quorum of the active policy, or undefined if they cannot. A key
   * counts when a verifier would take its signature on a checkpoint that is signed now (§15.2): it is registered and not
   * revoked, valid at the time of the checkpoint, of a profile that the policy allows for checkpoints, and the signer
   * that the host holds for it signs in the form that the key requires, as far as the host has seen it sign.
   */
  private signersFor(state: RepositoryState, nowMs: number): readonly string[] | undefined {
    const policy = state.activePolicy;
    const { keyIds = [], k = 1 } = policy.checkpointPolicy ?? {};
    const signedAt = this.checkpointTime(state, nowMs);
    const held = keyIds
      .filter((keyId) => {
        const key = Object.hasOwn(policy.keys, keyId) ? policy.keys[keyId] : undefined;
        const form = this.signatureForms.get(keyId);
        return (
          key !== undefined &&
          Object.hasOwn(this.checkpointSigners, keyId) &&
          (form === undefined || (form.type === key.type && form.hasCompanion === (key.companion !== undefined))) &&
          isProfileAllowed(policy, "checkpoint", key) &&
          !isKeyRevoked(state, key) &&
          isInWindow(key, signedAt)
        );
      })
      .slice(0, k);
    return keyIds.length > 0 && held.length === k ? held : undefined;
  }

  /**
   * Signs a checkpoint of the current state. It runs in a transaction, so nothing is accepted between reading the state
   * and storing the checkpoint. A checkpoint that does not verify, for example under a revoked key, is never stored.
   */
  async signCheckpoint(nowMs: number): Promise<Result<void>> {
    return this.sql.transaction("bedstone.checkpoint", () => this.signDueCheckpoint(nowMs));
  }

  private async signDueCheckpoint(nowMs: number): Promise<Result<void>> {
    const { loaded } = this;
    const keyIds = loaded && this.signersFor(loaded.state, nowMs);
    const dueAt = this.checkpointDueAt(nowMs);
    if (!loaded || !keyIds || dueAt === undefined || dueAt > nowMs) return ok(undefined);
    const { state, lastSeq } = loaded;
    const previous = this.latest ?? (await this.latestCheckpoint());
    const unsigned = buildCheckpoint(state, {
      signedAt: this.checkpointTime(state, nowMs),
      signers: keyIds.map((keyId) => ({ keyId })),
      ...(previous
        ? { previous: { checkpointVersion: previous.checkpoint.checkpointVersion, checkpointDigest: previous.digest } }
        : {}),
    });
    if (!unsigned.ok) return unsigned;
    const signed = await signManifest(unsigned.value, keyIds.map((keyId) => this.checkpointSigners[keyId]!));
    if (!signed.ok) return signed;
    const { artifact: checkpoint, digest } = signed.value;
    // A signer is a function, so only what it signs shows which key it holds. One that holds another type of key than
    // the policy registers is left out from now on, and the quorum is met with the others if they suffice.
    let hasLearned = false;
    for (const [i, keyId] of keyIds.entries()) {
      if (this.signatureForms.has(keyId)) continue;
      const { type, companion } = checkpoint.signatures[i]!;
      this.signatureForms.set(keyId, { type, hasCompanion: companion !== undefined });
      hasLearned = true;
    }
    if (hasLearned && this.signersFor(state, nowMs)?.join() !== keyIds.join()) return this.signDueCheckpoint(nowMs);
    const verified = await verifyCheckpoint(state, checkpoint);
    if (!verified.ok) return verified;
    const json = jcs(checkpoint);
    if (json.length > this.budgets.maxManifestBytesByKind.checkpoint) {
      return refuse("PayloadTooLarge", "The checkpoint exceeds maxManifestBytesByKind.checkpoint");
    }
    await this.sql.exec(
      "INSERT INTO checkpoints (version, at_seq, digest, checkpoint) VALUES (?, ?, ?, ?)",
      checkpoint.checkpointVersion,
      lastSeq,
      digest,
      json,
    );
    this.latest = { checkpoint, digest, atSeq: lastSeq };
    this.issued = { digest, at: nowMs };
    return ok(undefined);
  }
}
