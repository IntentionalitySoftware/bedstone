import {
  compareCodeUnits,
  laneKey,
  treeOf,
  utf8Decode,
  type ApprovalArtifact,
  type Artifact,
  type ArtifactKind,
  type FileTree,
  type FingerprintAt,
  type FingerprintValues,
  type LaneState,
  type Policy,
  type RefMode,
  type RefState,
  type RepositoryState,
  type RevokedAt,
  type StageState,
  type VerifiedEntry,
} from "@bedstone/core";
import { LIVE, PART_BYTES } from "./schema.js";

const ARTIFACT_CACHE_BYTES = 12 * 1024 * 1024;
const TREE_CACHE_FILES = 60_000;

/** The derived tables disagree with the log, or the log with itself. It is reported as `CorruptProjection`. */
export class CorruptStoreError extends Error {
  override readonly name = "CorruptStoreError";
}

/** A least-recently-used cache whose entries have a cost. */
class CostCache<T> {
  private readonly items = new Map<string, { readonly value: T; readonly cost: number }>();
  private total = 0;

  constructor(private readonly capacity: number) {}

  get(key: string): T | undefined {
    const item = this.items.get(key);
    if (!item) return undefined;
    this.items.delete(key);
    this.items.set(key, item);
    return item.value;
  }

  set(key: string, value: T, cost: number): void {
    this.delete(key);
    this.items.set(key, { value, cost });
    this.total += cost;
    for (const oldest of this.items.keys()) {
      if (this.total <= this.capacity || oldest === key) break;
      this.delete(oldest);
    }
  }

  delete(key: string): void {
    this.total -= this.items.get(key)?.cost ?? 0;
    this.items.delete(key);
  }
}

/**
 * Parsed artifacts and trees by digest. A digest fixes both, so a live and a shadow store share one cache and nothing
 * in it is ever stale.
 */
export class ContentCache {
  readonly artifacts = new CostCache<Artifact>(ARTIFACT_CACHE_BYTES);
  readonly trees = new CostCache<FileTree>(TREE_CACHE_FILES);
}

type Row = Record<string, SqlStorageValue>;

export function writeParts(sql: SqlStorage, table: string, key: string | number, bytes: Uint8Array): void {
  for (let part = 0; part === 0 || part * PART_BYTES < bytes.length; part++) {
    const slice = bytes.slice(part * PART_BYTES, (part + 1) * PART_BYTES);
    sql.exec(`INSERT INTO ${table} VALUES (?, ?, ?)`, key, part, slice.buffer);
  }
}

function readParts(sql: SqlStorage, table: string, column: string, key: string | number): string | undefined {
  const parts = sql
    .exec<{ bytes: ArrayBuffer }>(`SELECT bytes FROM ${table} WHERE ${column} = ? ORDER BY part`, key)
    .toArray()
    .map(({ bytes }) => new Uint8Array(bytes));
  if (parts.length === 0) return undefined;
  const joined = new Uint8Array(parts.reduce((total, { length }) => total + length, 0));
  let at = 0;
  for (const part of parts) {
    joined.set(part, at);
    at += part.length;
  }
  const text = utf8Decode(joined);
  if (!text.ok) throw new CorruptStoreError(`${table} ${key} is not UTF-8`);
  return text.value;
}

/** A read-only array whose elements are loaded when they are read. It supports only what core uses on it. */
function lazyArray<T>(length: () => number, load: (index: number) => T): readonly T[] {
  const at = (index: number): T | undefined => {
    const place = index < 0 ? length() + index : index;
    return place >= 0 && place < length() ? load(place) : undefined;
  };
  return new Proxy([] as T[], {
    get(_target, name) {
      if (name === "length") return length();
      if (name === "at") return at;
      if (typeof name === "string" && /^[0-9]+$/.test(name)) return at(Number(name));
      throw new CorruptStoreError(`This view of the log does not support ${String(name)}`);
    },
  });
}

/** A read-only map over a table. */
class LazyMap<V> implements ReadonlyMap<string, V> {
  constructor(
    private readonly load: (key: string) => V | undefined,
    private readonly list: () => readonly string[],
    private readonly count: () => number = () => list().length,
  ) {}

  get size(): number {
    return this.count();
  }
  get(key: string): V | undefined {
    return this.load(key);
  }
  has(key: string): boolean {
    return this.load(key) !== undefined;
  }
  keys(): MapIterator<string> {
    return this.list().values();
  }
  *entries(): MapIterator<[string, V]> {
    for (const key of this.list()) yield [key, this.load(key)!];
  }
  *values(): MapIterator<V> {
    for (const [, value] of this.entries()) yield value;
  }
  [Symbol.iterator](): MapIterator<[string, V]> {
    return this.entries();
  }
  forEach(callback: (value: V, key: string, map: ReadonlyMap<string, V>) => void): void {
    for (const [key, value] of this.entries()) callback(value, key, this);
  }
}

/** An artifact that is parsed on the first use of any member except `kind`. */
function lazyArtifact(kind: ArtifactKind, load: () => Artifact): Artifact {
  return new Proxy({} as Artifact, {
    get: (_target, name) => (name === "kind" ? kind : Reflect.get(load(), name)),
    has: (_target, name) => Reflect.has(load(), name),
    ownKeys: () => Reflect.ownKeys(load()),
    getOwnPropertyDescriptor: (_target, name) => Reflect.getOwnPropertyDescriptor(load(), name),
  });
}

/**
 * The state of the repository (§6.2), read from SQLite as core asks for it, so that accepting an artifact costs the same
 * whatever the length of the log. Positions are `seq - 1` here: they keep the order of the log and may have gaps.
 * `scan()` gives a view with dense positions for the functions that walk the log.
 */
export class Store implements RepositoryState {
  private policy: { readonly digest: string; readonly policy: Policy } | undefined;
  private inception: { readonly rpId: string; readonly allowedOrigins: readonly string[] } | undefined;

  constructor(
    readonly sql: SqlStorage,
    readonly repoId: string,
    readonly cache: ContentCache,
    readonly prefix: string = LIVE,
  ) {}

  rows<T extends Row>(query: string, ...bindings: SqlStorageValue[]): T[] {
    return this.sql.exec<T>(query.replaceAll("$", this.prefix), ...bindings).toArray();
  }

  row<T extends Row>(query: string, ...bindings: SqlStorageValue[]): T | undefined {
    return this.rows<T>(query, ...bindings)[0];
  }

  run(query: string, ...bindings: SqlStorageValue[]): void {
    this.sql.exec(query.replaceAll("$", this.prefix), ...bindings);
  }

  get rpId(): string {
    return this.inceptionMembers().rpId;
  }
  get allowedOrigins(): readonly string[] {
    return this.inceptionMembers().allowedOrigins;
  }

  private inceptionMembers(): NonNullable<typeof this.inception> {
    if (!this.inception) {
      const { artifact } = this.entry(this.repoId.slice("bedstone:".length));
      if (artifact.kind !== "inception") throw new CorruptStoreError("The log does not begin with an inception artifact");
      this.inception = { rpId: artifact.rpId, allowedOrigins: artifact.allowedOrigins };
    }
    return this.inception;
  }

  get activePolicyDigest(): string {
    const row = this.row<{ active_policy: string }>("SELECT active_policy FROM $governance");
    if (!row) throw new CorruptStoreError("The repository has no active policy");
    return row.active_policy;
  }

  get activePolicy(): Policy {
    const digest = this.activePolicyDigest;
    if (this.policy?.digest !== digest) {
      const { artifact } = this.entry(digest);
      if (!("policy" in artifact)) throw new CorruptStoreError("The active policy is not a policy");
      this.policy = { digest, policy: artifact.policy };
    }
    return this.policy!.policy;
  }

  get lastSeq(): number {
    return this.row<{ seq: number | null }>("SELECT MAX(seq) AS seq FROM $entries")?.seq ?? 0;
  }

  protected positionOf(seq: number): number {
    return seq - 1;
  }

  protected seqAt(position: number): number | undefined {
    return position + 1;
  }

  get log(): readonly VerifiedEntry[] {
    return lazyArray(
      () => this.lastSeq,
      (position) => {
        const row = this.row<{ digest: string }>("SELECT digest FROM $entries WHERE seq = ?", position + 1);
        return (row && this.getEntry(row.digest))!;
      },
    );
  }

  /** The manifest of an artifact as it is stored: its canonical text. */
  manifestText(seq: number): string {
    const text = readParts(this.sql, "manifests", "seq", seq);
    if (text === undefined) throw new CorruptStoreError(`The log lacks the manifest of seq ${seq}`);
    return text;
  }

  artifact(digest: string, seq: number): Artifact {
    const held = this.cache.artifacts.get(digest);
    if (held) return held;
    const text = this.manifestText(seq);
    let artifact: Artifact;
    try {
      artifact = JSON.parse(text) as Artifact;
    } catch {
      throw new CorruptStoreError(`The manifest of seq ${seq} is not JSON`);
    }
    this.cache.artifacts.set(digest, artifact, text.length);
    return artifact;
  }

  getEntry(digest: string): VerifiedEntry | undefined {
    const row = this.row<{ seq: number }>("SELECT seq FROM $entries WHERE digest = ?", digest);
    if (!row) return undefined;
    const store = this;
    return {
      seq: row.seq,
      position: this.positionOf(row.seq),
      digest,
      get artifact() {
        return store.artifact(digest, row.seq);
      },
    };
  }

  /** An entry that the projections say exists. */
  entry(digest: string): VerifiedEntry {
    const entry = this.getEntry(digest);
    if (!entry) throw new CorruptStoreError(`The store lacks ${digest}`);
    return entry;
  }

  readonly entries: ReadonlyMap<string, VerifiedEntry> = new LazyMap(
    (digest) => this.getEntry(digest),
    () => this.rows<{ digest: string }>("SELECT digest FROM $entries ORDER BY seq").map(({ digest }) => digest),
    () => this.row<{ n: number }>("SELECT COUNT(*) AS n FROM $entries")!.n,
  );

  getRef(name: string): RefState | undefined {
    const row = this.row<{ mode: string; head: string | null }>("SELECT mode, head FROM $refs WHERE name = ?", name);
    return row && { mode: row.mode as RefMode, ...(row.head !== null ? { head: row.head } : {}) };
  }

  readonly refs: ReadonlyMap<string, RefState> = new LazyMap(
    (name) => this.getRef(name),
    () => this.rows<{ name: string }>("SELECT name FROM $refs").map(({ name }) => name).sort(compareCodeUnits),
    () => this.row<{ n: number }>("SELECT COUNT(*) AS n FROM $refs")!.n,
  );

  /** The complete tree of any tree artifact. Keyframes in `trees` bound how many deltas are replayed. */
  getTree(digest: string): FileTree | undefined {
    const held = this.cache.trees.get(digest);
    if (held) return held;
    const text = readParts(this.sql, `${this.prefix}trees`, "digest", digest);
    const tree = text === undefined ? this.replayTree(digest) : (JSON.parse(text) as FileTree);
    if (tree) this.cache.trees.set(digest, tree, Object.keys(tree).length + 1);
    return tree;
  }

  private replayTree(digest: string): FileTree | undefined {
    const artifact = this.getEntry(digest)?.artifact;
    switch (artifact?.kind) {
      case "inception":
        return treeOf(this, artifact);
      case "commit":
      case "promote":
      case "stage":
        // An artifact in log mode has no tree, which is not the same as an empty one.
        return artifact.refMode === "tree" ? treeOf(this, artifact) : undefined;
      default:
        return undefined;
    }
  }

  readonly stages: ReadonlyMap<string, StageState> = new LazyMap(
    (digest) => {
      const row = this.row<{ promoted_by: string | null; integrated_by: string | null }>(
        "SELECT promoted_by, integrated_by FROM $stages WHERE digest = ?",
        digest,
      );
      return (
        row && {
          lineage: this.lineageOf(digest),
          ...(row.promoted_by !== null ? { promotedBy: row.promoted_by } : {}),
          ...(row.integrated_by !== null ? { integratedBy: row.integrated_by } : {}),
        }
      );
    },
    () => this.rows<{ digest: string }>("SELECT digest FROM $stages ORDER BY seq").map(({ digest }) => digest),
  );

  lineageOf(stage: string): ReadonlySet<string> {
    const rows = this.rows<{ ancestor: string }>("SELECT ancestor FROM $lineage WHERE stage = ?", stage);
    return new Set(rows.map(({ ancestor }) => ancestor));
  }

  readonly lanes: ReadonlyMap<string, LaneState> = new LazyMap(
    (key) => {
      const split = key.indexOf("\n");
      const [topic, series] = [key.slice(0, split), key.slice(split + 1)];
      const row = this.row<{ head: string; length: number }>(
        "SELECT head, length FROM $lanes WHERE topic = ? AND series = ?",
        topic,
        series,
      );
      return row && { topic, series, ...row };
    },
    () =>
      this.rows<{ topic: string; series: string }>("SELECT topic, series FROM $lanes")
        .map(({ topic, series }) => laneKey(topic, series))
        .sort(compareCodeUnits),
  );

  private revocations(table: string, column: string): ReadonlyMap<string, RevokedAt> {
    return new LazyMap(
      (key) => {
        const row = this.row<{ by_digest: string; seq: number }>(
          `SELECT by_digest, seq FROM $${table} WHERE ${column} = ?`,
          key,
        );
        return row && { position: this.positionOf(row.seq), by: row.by_digest };
      },
      () => this.rows<{ key: string }>(`SELECT ${column} AS key FROM $${table} ORDER BY seq`).map(({ key }) => key),
    );
  }

  readonly revokedMaterials = this.revocations("revoked_materials", "material");
  readonly revokedDelegations = this.revocations("revoked_delegations", "digest");

  readonly decisions: ReadonlyMap<string, readonly VerifiedEntry<ApprovalArtifact>[]> = new LazyMap(
    (target) => {
      const rows = this.rows<{ digest: string }>(
        "SELECT DISTINCT signed_at, digest FROM $decisions WHERE target = ? ORDER BY signed_at, digest",
        target,
      );
      return rows.length === 0 ? undefined : rows.map(({ digest }) => this.entry(digest) as VerifiedEntry<ApprovalArtifact>);
    },
    () => this.rows<{ target: string }>("SELECT DISTINCT target FROM $decisions").map(({ target }) => target),
  );

  /** The number of durable artifacts. Row 0 of `durable_order` is the start of the running digest. */
  get durableCount(): number {
    return this.row<{ idx: number | null }>("SELECT MAX(idx) AS idx FROM $durable_order")?.idx ?? 0;
  }

  private durableRow(index: number): { readonly digest: string; readonly run: string } {
    return this.row<{ digest: string; run: string }>("SELECT digest, run FROM $durable_order WHERE idx = ?", index)!;
  }

  readonly durableOrder: readonly string[] = lazyArray(
    () => this.durableCount,
    (index) => this.durableRow(index + 1).digest,
  );
  readonly durableRuns: readonly string[] = lazyArray(
    () => this.durableCount + 1,
    (index) => this.durableRow(index).run,
  );

  readonly durableAt: ReadonlyMap<string, number> = new LazyMap(
    (digest) => {
      const row = this.row<{ durable_seq: number | null }>("SELECT durable_seq FROM $entries WHERE digest = ?", digest);
      return typeof row?.durable_seq === "number" ? this.positionOf(row.durable_seq) : undefined;
    },
    () =>
      this.rows<{ digest: string }>("SELECT digest FROM $durable_order WHERE idx > 0 ORDER BY idx").map(
        ({ digest }) => digest,
      ),
  );

  readonly fingerprints: readonly FingerprintAt[] = lazyArray(
    () => (this.row<{ idx: number | null }>("SELECT MAX(idx) AS idx FROM $fingerprints")?.idx ?? -1) + 1,
    (index) => {
      const row = this.row<{ seq: number; json: string }>("SELECT seq, json FROM $fingerprints WHERE idx = ?", index)!;
      return { seq: row.seq, values: JSON.parse(row.json) as FingerprintValues };
    },
  );

  /** A snapshot of the log with dense positions, for the functions of core that walk it. */
  scan(): LogView {
    return new LogView(this);
  }

  /** This state with its log cut down to some entries, for a function that only filters the log. */
  restrictedTo(seqs: readonly number[]): RepositoryState {
    return new LogView(this, seqs);
  }

  /** The log entry of a `seq`, parsed only when it is used. */
  lazyEntry(seq: number, digest: string, kind: ArtifactKind, position: number): VerifiedEntry {
    return { seq, position, digest, artifact: lazyArtifact(kind, () => this.artifact(digest, seq)) };
  }
}

/** A store whose `log` is an array in memory. Every position is an index into it. */
class LogView extends Store {
  private readonly held: readonly VerifiedEntry[];
  private readonly positions: ReadonlyMap<number, number>;

  constructor(store: Store, seqs?: readonly number[]) {
    super(store.sql, store.repoId, store.cache, store.prefix);
    const rows = store.rows<{ seq: number; digest: string; kind: string }>(
      `SELECT seq, digest, kind FROM $entries ${seqs ? "WHERE seq IN (SELECT value FROM json_each(?))" : ""} ORDER BY seq`,
      ...(seqs ? [JSON.stringify(seqs)] : []),
    );
    this.held = rows.map(({ seq, digest, kind }, i) => this.lazyEntry(seq, digest, kind as ArtifactKind, i));
    this.positions = new Map(rows.map(({ seq }, i) => [seq, i]));
  }

  override get log(): readonly VerifiedEntry[] {
    return this.held;
  }

  protected override positionOf(seq: number): number {
    return this.positions.get(seq) ?? this.held.length;
  }
}
