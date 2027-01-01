import {
  base64UrlToBytes,
  canonicalizeJcs,
  compareCodeUnits,
  digestJson,
  extendRunningDigest,
  governingPolicy,
  namedBlobs,
  sha256Hex,
  utf8Encode,
  PROTOCOL_VERSION,
  type Artifact,
  type DecodedArtifact,
  type FingerprintValues,
  type KeyMaterial,
  type PromoteArtifact,
  type RecordArtifact,
  type RefState,
  type StageArtifact,
} from "@bedstone/core";
import { LIVE } from "./schema.js";
import { CorruptStoreError, writeParts, type Store } from "./store.js";

/** A tree is stored in full each time this many deltas follow the last full one. */
const KEYFRAME_INTERVAL = 32;

/** One accepted artifact, ready to be written. */
export interface Transition {
  /** Sorted names of the refs whose head or mode changes (§21.10). */
  readonly changedRefs: readonly string[];
  /** The fingerprint after the artifact. */
  readonly fingerprint: FingerprintValues;
  /** Writes every projection row. It is synchronous: call it in the transaction that appends the artifact. */
  readonly write: () => void;
}

/** The public keys of a key entry. Each is one material (§3.2). */
function publicKeysOf(key: KeyMaterial): readonly string[] {
  return key.companion ? [key.publicKey, key.companion.publicKey] : [key.publicKey];
}

/** The SHA-256 of the bytes of each material of a key (§3.2). */
export async function materialsOf(key: KeyMaterial): Promise<readonly string[]> {
  return Promise.all(
    publicKeysOf(key).map(async (publicKey) => {
      const bytes = base64UrlToBytes(publicKey);
      if (!bytes.ok) throw new CorruptStoreError("A verified key is not base64url");
      return sha256Hex(bytes.value);
    }),
  );
}

/** Who a stage or record counts against in the quotas of §21.6. */
export interface Attribution {
  readonly signer: string;
  readonly issuer?: string;
}

/** The first signer of an accepted artifact and, when it acts through a delegation, the issuer. */
export async function attribute(store: Store, artifact: Exclude<Artifact, { kind: "inception" }>): Promise<Attribution> {
  const [{ keyId, delegation }] = artifact.signers as [Artifact["signers"][number]];
  const first = async (key: KeyMaterial): Promise<string> => (await materialsOf(key))[0]!;
  if (delegation === undefined) return { signer: await first(governingPolicy(store, artifact).keys[keyId]!) };
  const certificate = store.entry(delegation).artifact;
  if (certificate.kind !== "delegation") throw new CorruptStoreError("A signer's delegation is not a delegation");
  const issuer = governingPolicy(store, certificate).keys[certificate.issuerKeyId]!;
  return { signer: await first(certificate.delegateKey), issuer: await first(issuer) };
}

async function prefixedDigest(structure: object): Promise<string> {
  const digest = await digestJson(structure);
  if (!digest.ok) throw new CorruptStoreError(digest.error.message);
  return `sha256:${digest.value}`;
}

function startRun(name: string, repoId: string): Promise<string> {
  return prefixedDigest({ type: `bedstone.${name}`, version: PROTOCOL_VERSION, repoId });
}

/** The digests an artifact points at (§17.1), which the timeline filters by. */
function linksOf(artifact: Artifact): ReadonlySet<string> {
  const links: (string | undefined)[] = [];
  if ("parents" in artifact) links.push(...artifact.parents);
  if ("baseCommit" in artifact) links.push(artifact.baseCommit);
  if ("targetDigest" in artifact) links.push(artifact.targetDigest);
  if ("sourceStages" in artifact) links.push(...(artifact.sourceStages ?? []));
  if ("approvalDigests" in artifact) links.push(...(artifact.approvalDigests ?? []));
  if (artifact.kind === "record") links.push(...artifact.targetDigests, artifact.prevRecordDigest);
  if (artifact.kind === "revocation") links.push(...(artifact.delegations ?? []));
  return new Set(links.filter((link) => link !== undefined));
}

/** The ref a timeline entry shows (§17.1). */
function timelineRef(artifact: Artifact): string | null {
  if (artifact.kind === "stage") return artifact.targetRef;
  return artifact.kind === "commit" || artifact.kind === "promote" ? artifact.ref : null;
}

/** How many deltas separate the tree of an artifact from one that is written in full. */
function deltaDepth(store: Store, artifact: Artifact): number {
  const depthOf = (digest: string): number =>
    store.row<{ depth: number }>("SELECT delta_depth AS depth FROM $entries WHERE digest = ?", digest)!.depth;
  if (artifact.kind === "promote" && artifact.refMode === "tree") return depthOf(artifact.sourceStages[0]!);
  if ((artifact.kind === "commit" || artifact.kind === "stage") && artifact.refMode === "tree" && artifact.treeDelta) {
    return depthOf(artifact.kind === "stage" ? artifact.baseCommit : artifact.parents[0]!) + 1;
  }
  return 0;
}

interface Durable {
  readonly stages: readonly string[];
  /** Everything that becomes durable, in the order of §13.1. */
  readonly order: readonly string[];
}

/** What an artifact that lands or pins these stages makes durable, itself included (§13.1). */
function closure(store: Store, digest: string, sources: readonly string[]): Durable {
  const isDurable = (stage: string): boolean => store.durableAt.has(stage);
  const reached = new Set(sources.flatMap((source) => [source, ...store.lineageOf(source)]).filter((stage) => !isDurable(stage)));
  const bySeq = (digests: Iterable<string>): readonly string[] =>
    [...digests].map((member) => store.entry(member)).sort((a, b) => a.seq - b.seq).map((entry) => entry.digest);
  const stages = bySeq(reached);
  const approvals = bySeq(stages.flatMap((stage) => (store.decisions.get(stage) ?? []).map((decision) => decision.digest)));
  const held = new Set(
    stages.flatMap((stage) =>
      store.rows<{ record: string }>("SELECT record FROM $open_ephemerals WHERE stage = ?", stage).map(({ record }) => record),
    ),
  );
  const settled = [...held].filter((record) =>
    store
      .rows<{ stage: string }>("SELECT stage FROM $open_ephemerals WHERE record = ?", record)
      .every(({ stage }) => reached.has(stage)),
  );
  return { stages, order: [...stages, ...approvals, digest, ...bySeq(settled)] };
}

/** The stages a record targets, directly or through an approval of one. */
function stagesPinnedBy(store: Store, record: RecordArtifact): readonly string[] {
  return record.targetDigests.flatMap((target) => {
    const { artifact } = store.entry(target);
    const named = artifact.kind === "approval" ? artifact.targetDigest : target;
    return store.stages.has(named) ? [named] : [];
  });
}

/** The stages an ephemeral record waits for. */
function openTargets(store: Store, record: RecordArtifact): readonly string[] {
  return record.ephemeral ? record.targetDigests.filter((target) => !store.durableAt.has(target)) : [];
}

function durableFrom(store: Store, digest: string, artifact: Artifact): Durable {
  const alone = { stages: [], order: [digest] };
  const nothing = { stages: [], order: [] };
  switch (artifact.kind) {
    case "stage":
      return nothing;
    case "approval":
      return store.durableAt.has(artifact.targetDigest) ? alone : nothing;
    case "promote":
      return closure(store, digest, artifact.sourceStages);
    case "record":
      if (artifact.ephemeral) return openTargets(store, artifact).length === 0 ? alone : nothing;
      return closure(store, digest, stagesPinnedBy(store, artifact));
    default:
      return alone;
  }
}

/** The refs an artifact moves or declares (§12.1). */
function refChanges(store: Store | undefined, digest: string, artifact: Artifact): ReadonlyMap<string, RefState> {
  const changes = new Map<string, RefState>();
  if (artifact.kind === "inception") changes.set("main", { mode: "tree", head: digest });
  if (artifact.kind === "commit" || artifact.kind === "promote") {
    changes.set(artifact.ref, { mode: artifact.refMode, head: digest });
  }
  if (artifact.kind === "inception" || artifact.kind === "policy") {
    for (const [ref, mode] of Object.entries(artifact.policy.refModes ?? {})) {
      if (!changes.has(ref) && !store?.getRef(ref)) changes.set(ref, { mode });
    }
  }
  return changes;
}

interface Runs {
  durableCount: number;
  durable: string;
  governance: string;
  records: string;
}

/**
 * Works out what an artifact that core accepted changes (§7.10, §13.1, §14). It reads the store and writes nothing.
 * Nothing else may be appended between this call and `write`.
 */
export async function prepareTransition(
  store: Store,
  { digest, artifact }: DecodedArtifact,
  seq: number,
  ingestedAt: number,
): Promise<Transition> {
  const isFirst = artifact.kind === "inception";
  const durable = isFirst ? { stages: [], order: [digest] } : durableFrom(store, digest, artifact);
  const refs = refChanges(isFirst ? undefined : store, digest, artifact);

  const previous = isFirst ? undefined : store.fingerprints.at(-1)!.values;
  const held = store.row<{ governance_run: string; records_run: string }>("SELECT governance_run, records_run FROM $governance");
  const start: Runs = previous
    ? {
        durableCount: previous.durableCount,
        durable: previous.durableOrderDigest,
        governance: held!.governance_run,
        records: held!.records_run,
      }
    : {
        durableCount: 0,
        durable: await startRun("durable-order", store.repoId),
        governance: await startRun("governance", store.repoId),
        records: await startRun("records", store.repoId),
      };
  const runs = { ...start };
  const steps: { readonly idx: number; readonly digest: string; readonly run: string }[] = [];
  for (const member of durable.order) {
    runs.durable = await extendRunningDigest(runs.durable, member);
    runs.durableCount++;
    steps.push({ idx: runs.durableCount, digest: member, run: runs.durable });
    const { kind } = member === digest ? artifact : store.entry(member).artifact;
    if (kind === "record") runs.records = await extendRunningDigest(runs.records, member);
  }
  if (artifact.kind === "policy" || artifact.kind === "delegation" || artifact.kind === "revocation") {
    runs.governance = await extendRunningDigest(runs.governance, digest);
  }

  let fingerprint = previous;
  if (durable.order.length > 0) {
    let refsDigest = previous?.refsDigest;
    if (refs.size > 0 || refsDigest === undefined) {
      const after = new Map([...(isFirst ? [] : store.refs), ...refs]);
      const sorted = [...after].sort(([a], [b]) => compareCodeUnits(a, b));
      refsDigest = await prefixedDigest({
        type: "bedstone.refs",
        version: PROTOCOL_VERSION,
        repoId: store.repoId,
        refs: sorted.map(([ref, { mode, head }]) => ({ ref, mode, head })),
      });
    }
    const parts = {
      durableCount: runs.durableCount,
      durableOrderDigest: runs.durable,
      governanceDigest: runs.governance,
      recordsDigest: runs.records,
      refsDigest,
    };
    const stateFingerprint = await prefixedDigest({
      type: "bedstone.state",
      version: PROTOCOL_VERSION,
      repoId: store.repoId,
      ...parts,
    });
    fingerprint = { stateFingerprint, ...parts };
  }

  const signer = artifact.kind === "stage" ? await attribute(store, artifact) : undefined;
  const deciders =
    artifact.kind === "approval"
      ? await materialsOf(governingPolicy(store, artifact).keys[artifact.signers[0]!.keyId]!)
      : [];
  const depth = deltaDepth(store, artifact);

  const write = (): void => {
    store.run(
      `INSERT INTO $entries (seq, digest, kind, signed_at, ref, topic, series, delegation, delta_depth)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      seq,
      digest,
      artifact.kind,
      artifact.signedAt,
      timelineRef(artifact),
      artifact.kind === "record" ? artifact.topic : null,
      artifact.kind === "record" ? (artifact.series ?? null) : null,
      artifact.signers[0]!.delegation ?? null,
      depth,
    );
    for (const { keyId } of artifact.signers) store.run("INSERT INTO $authors VALUES (?, ?)", keyId, seq);
    for (const target of linksOf(artifact)) store.run("INSERT INTO $links VALUES (?, ?)", target, seq);
    if (isFirst) {
      store.run("INSERT INTO $governance VALUES (1, ?, ?, ?)", digest, start.governance, start.records);
      store.run("INSERT INTO $durable_order VALUES (0, '', ?)", start.durable);
    }
    const openTargetsOfRecord = artifact.kind === "record" ? openTargets(store, artifact) : [];

    writeKind(store, digest, artifact, seq, ingestedAt, signer, deciders);
    for (const [ref, { mode, head }] of refs) {
      store.run("INSERT OR REPLACE INTO $refs VALUES (?, ?, ?)", ref, mode, head ?? null);
    }
    writeBlobNames(store, artifact, seq, durable.order.includes(digest));
    for (const stage of openTargetsOfRecord) store.run("INSERT INTO $open_ephemerals VALUES (?, ?)", stage, digest);

    for (const step of steps) {
      store.run("INSERT INTO $durable_order VALUES (?, ?, ?)", step.idx, step.digest, step.run);
      store.run("UPDATE $entries SET durable_seq = ? WHERE digest = ?", seq, step.digest);
      if (step.digest !== digest) retainBlobsOf(store, store.entry(step.digest).seq);
    }
    for (const stage of durable.stages) {
      store.run("UPDATE $stages SET durable = 1 WHERE digest = ?", stage);
      store.run("DELETE FROM $open_ephemerals WHERE stage = ?", stage);
    }
    if (steps.length > 0) {
      store.run("UPDATE $governance SET governance_run = ?, records_run = ?", runs.governance, runs.records);
      const idx = (store.row<{ idx: number | null }>("SELECT MAX(idx) AS idx FROM $fingerprints")!.idx ?? -1) + 1;
      store.run("INSERT INTO $fingerprints VALUES (?, ?, ?)", idx, seq, JSON.stringify(fingerprint));
    }
    if (depth > 0 && depth % KEYFRAME_INTERVAL === 0 && artifact.kind !== "stage") {
      // Canonical, so that a rebuild writes the same bytes.
      const tree = canonicalizeJcs(store.getTree(digest));
      if (!tree.ok) throw new CorruptStoreError(tree.error.message);
      writeParts(store.sql, `${store.prefix}trees`, digest, utf8Encode(tree.value));
    }
  };
  return { changedRefs: [...refs.keys()].sort(compareCodeUnits), fingerprint: fingerprint!, write };
}

function writeKind(
  store: Store,
  digest: string,
  artifact: Artifact,
  seq: number,
  ingestedAt: number,
  signer: Attribution | undefined,
  deciders: readonly string[],
): void {
  switch (artifact.kind) {
    case "policy":
      return store.run("UPDATE $governance SET active_policy = ?", digest);
    case "stage":
      return writeStage(store, digest, artifact, seq, ingestedAt, signer!);
    case "approval":
      for (const material of deciders) {
        store.run("INSERT INTO $decisions VALUES (?, ?, ?, ?)", artifact.targetDigest, material, artifact.signedAt, digest);
      }
      return;
    case "promote":
      return markPromoted(store, digest, artifact);
    case "record":
      for (const target of artifact.externalTargets ?? []) {
        store.run("INSERT INTO $external_targets VALUES (?, ?, ?)", target.repoId, target.digest, seq);
      }
      if (artifact.series !== undefined) {
        store.run(
          `INSERT INTO $lanes VALUES (?, ?, ?, 1)
           ON CONFLICT (topic, series) DO UPDATE SET head = excluded.head, length = length + 1`,
          artifact.topic,
          artifact.series,
          digest,
        );
      }
      return;
    case "revocation": {
      const { keys } = governingPolicy(store, artifact);
      for (const material of (artifact.keyIds ?? []).flatMap((keyId) => publicKeysOf(keys[keyId]!))) {
        store.run("INSERT OR IGNORE INTO $revoked_materials VALUES (?, ?, ?)", material, digest, seq);
      }
      for (const delegation of artifact.delegations ?? []) {
        store.run("INSERT OR IGNORE INTO $revoked_delegations VALUES (?, ?, ?)", delegation, digest, seq);
      }
      return;
    }
    default:
      return;
  }
}

function writeStage(
  store: Store,
  digest: string,
  stage: StageArtifact,
  seq: number,
  ingestedAt: number,
  { signer, issuer }: Attribution,
): void {
  store.run(
    "INSERT INTO $stages (digest, seq, target_ref, signer, issuer, ingested_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
    digest,
    seq,
    stage.targetRef,
    signer,
    issuer ?? null,
    ingestedAt,
    stage.ttlMs === undefined ? null : stage.signedAt + stage.ttlMs,
  );
  const lineage = new Set((stage.sourceStages ?? []).flatMap((source) => [source, ...store.lineageOf(source)]));
  for (const ancestor of lineage) store.run("INSERT INTO $lineage VALUES (?, ?)", digest, ancestor);
}

/** A promotion marks its source stages, and what they integrated unless that was promoted or integrated before (§8.7). */
function markPromoted(store: Store, digest: string, { sourceStages }: PromoteArtifact): void {
  for (const source of sourceStages) store.run("UPDATE $stages SET promoted_by = ? WHERE digest = ?", digest, source);
  for (const source of sourceStages) {
    store.run(
      `UPDATE $stages SET integrated_by = ? WHERE promoted_by IS NULL AND integrated_by IS NULL
       AND digest IN (SELECT ancestor FROM $lineage WHERE stage = ?)`,
      digest,
      source,
    );
  }
}

/** Blob names go to SQLite as JSON arrays, so that a tree of 10,000 files is one statement and not 10,000. */
const NAMES_PER_STATEMENT = 10_000;

function writeBlobNames(store: Store, artifact: Artifact, seq: number, durable: boolean): void {
  const names = [...new Set(namedBlobs(artifact).map(({ sha256 }) => sha256))];
  for (let at = 0; at < names.length; at += NAMES_PER_STATEMENT) {
    const chunk = JSON.stringify(names.slice(at, at + NAMES_PER_STATEMENT));
    if (!durable) {
      store.run(
        `INSERT INTO $open_blobs SELECT value, ? FROM json_each(?)
         WHERE value NOT IN (SELECT sha256 FROM $retained_blobs)`,
        seq,
        chunk,
      );
    } else {
      if (artifact.kind !== "record") queueForSearch(store, "SELECT value AS name FROM json_each(?)", chunk);
      store.run("INSERT OR IGNORE INTO $retained_blobs SELECT value FROM json_each(?)", chunk);
    }
    if (store.prefix === LIVE) {
      store.sql.exec("UPDATE blobs SET orphan = 0 WHERE orphan = 1 AND sha256 IN (SELECT value FROM json_each(?))", chunk);
    }
  }
}

/** The blobs of an artifact that just became durable are kept for good (§13.2). */
function retainBlobsOf(store: Store, seq: number): void {
  const kind = store.row<{ kind: string }>("SELECT kind FROM $entries WHERE seq = ?", seq)!.kind;
  if (kind === "stage") queueForSearch(store, "SELECT sha256 AS name FROM $open_blobs WHERE seq = ?", seq);
  store.run("INSERT OR IGNORE INTO $retained_blobs SELECT sha256 FROM $open_blobs WHERE seq = ?", seq);
  store.run("DELETE FROM $open_blobs WHERE seq = ?", seq);
}

/** Queues files for the full-text index the first time a durable artifact names them. */
function queueForSearch(store: Store, names: string, binding: SqlStorageValue): void {
  if (store.prefix !== LIVE) return;
  store.run(
    `INSERT OR IGNORE INTO search_pending SELECT name FROM (${names})
     WHERE name NOT IN (SELECT sha256 FROM $retained_blobs)`,
    binding,
  );
}
