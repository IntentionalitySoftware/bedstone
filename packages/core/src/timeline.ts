import { defined, integer, object, oneOf } from "./checks.js";
import { err, invalid, ok, type Result } from "./errors.js";
import { digest, keyId, opaque, refName, repoId, symbol } from "./grammar.js";
import { attributionOf, authorKeyIds, type RepositoryState, type VerifiedEntry } from "./state.js";
import { ARTIFACT_KINDS, type Artifact, type ArtifactKind, type DelegationAttribution, type RecordArtifact, type RefMode } from "./types.js";

const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 1000;

export interface TimelineFilter {
  readonly ref?: string;
  readonly kind?: ArtifactKind;
  readonly topic?: string;
  readonly series?: string;
  readonly authorKeyId?: string;
  readonly targetDigest?: string;
  /** Records about an artifact of another repository, or about any of its artifacts. */
  readonly externalTarget?: { readonly repoId: string; readonly digest?: string };
  readonly sinceSeq?: number;
  readonly beforeSeq?: number;
  readonly order?: "asc" | "desc";
  readonly limit?: number;
}

export interface TimelineEntry {
  readonly seq: number;
  readonly digest: string;
  readonly kind: ArtifactKind;
  readonly signedAt: number;
  readonly durable: boolean;
  readonly authorKeyIds: readonly string[];
  readonly links: readonly string[];
  readonly delegation?: Omit<DelegationAttribution, "claims">;
  readonly ref?: string;
  readonly refMode?: RefMode;
  readonly topic?: string;
  readonly series?: string;
  readonly decision?: "approved" | "rejected";
  readonly scope?: string;
}

export interface Timeline {
  readonly repoId: string;
  readonly entries: readonly TimelineEntry[];
  /** On an ascending page that has a successor. */
  readonly nextSinceSeq?: number;
  /** On a descending page that has a successor. */
  readonly nextBeforeSeq?: number;
}

const filterShape = object(
  {},
  {
    ref: refName,
    kind: oneOf(ARTIFACT_KINDS),
    topic: symbol,
    series: opaque,
    authorKeyId: keyId,
    targetDigest: digest,
    externalTarget: object({ repoId }, { digest }),
    sinceSeq: integer(),
    beforeSeq: integer(),
    order: oneOf(["asc", "desc"]),
    limit: integer(1, MAX_LIMIT),
  },
);

/** The digests an artifact points at, without duplicates, in the order of §17.1. */
export function linksOf(artifact: Artifact): readonly string[] {
  const links: string[] = [];
  if ("parents" in artifact) links.push(...artifact.parents);
  if ("baseCommit" in artifact) links.push(artifact.baseCommit);
  if ("targetDigest" in artifact) links.push(artifact.targetDigest);
  if ("sourceStages" in artifact) links.push(...(artifact.sourceStages ?? []));
  if ("approvalDigests" in artifact) links.push(...(artifact.approvalDigests ?? []));
  if (artifact.kind === "record") {
    links.push(...artifact.targetDigests);
    if (artifact.prevRecordDigest !== undefined) links.push(artifact.prevRecordDigest);
  }
  if (artifact.kind === "revocation") links.push(...(artifact.delegations ?? []));
  return [...new Set(links)];
}

/** What a stage, commit, promote, record, or approval adds to its timeline entry. */
function detailsOf(artifact: Artifact): Partial<TimelineEntry> {
  switch (artifact.kind) {
    case "commit":
    case "promote":
      return { ref: artifact.ref, refMode: artifact.refMode };
    case "stage":
      return { ref: artifact.targetRef, refMode: artifact.refMode };
    case "record":
      return { topic: artifact.topic, ...(artifact.series !== undefined ? { series: artifact.series } : {}) };
    case "approval":
      return { decision: artifact.decision, ...(artifact.scope !== undefined ? { scope: artifact.scope } : {}) };
    default:
      return {};
  }
}

function describe(state: RepositoryState, { seq, digest: entryDigest, artifact }: VerifiedEntry): TimelineEntry {
  const attribution = attributionOf(state, artifact);
  const delegation = attribution && {
    delegationDigest: attribution.delegationDigest,
    issuerKeyId: attribution.issuerKeyId,
    delegateKeyId: attribution.delegateKeyId,
  };
  return {
    seq,
    digest: entryDigest,
    kind: artifact.kind,
    signedAt: artifact.signedAt,
    durable: state.durableAt.has(entryDigest),
    authorKeyIds: authorKeyIds(artifact),
    links: linksOf(artifact),
    ...(delegation ? { delegation } : {}),
    ...detailsOf(artifact),
  };
}

function namesExternal(artifact: Artifact, wanted: NonNullable<TimelineFilter["externalTarget"]>): boolean {
  return (
    artifact.kind === "record" &&
    (artifact.externalTargets ?? []).some(
      (target) => target.repoId === wanted.repoId && (wanted.digest === undefined || target.digest === wanted.digest),
    )
  );
}

/** One ordered, filterable view over every artifact in the log (§17). */
export function timeline(state: RepositoryState, filter: TimelineFilter = {}): Result<Timeline> {
  const malformed = filterShape(defined(filter), "filter");
  if (malformed) return err(invalid(malformed.message, malformed.path));
  const { ref, kind, topic, series, authorKeyId, targetDigest, externalTarget, limit = DEFAULT_LIMIT } = filter;
  const { sinceSeq = 0, beforeSeq = Number.POSITIVE_INFINITY, order = "asc" } = filter;
  const entries: TimelineEntry[] = [];
  for (const logged of order === "asc" ? state.log : state.log.toReversed()) {
    if (logged.seq <= sinceSeq || logged.seq >= beforeSeq) continue;
    if (kind !== undefined && logged.artifact.kind !== kind) continue;
    if (externalTarget && !namesExternal(logged.artifact, externalTarget)) continue;
    const entry = describe(state, logged);
    const matches =
      (ref === undefined || entry.ref === ref) &&
      (topic === undefined || entry.topic === topic) &&
      (series === undefined || entry.series === series) &&
      (authorKeyId === undefined || entry.authorKeyIds.includes(authorKeyId)) &&
      (targetDigest === undefined || entry.links.includes(targetDigest));
    if (!matches) continue;
    if (entries.length === limit) {
      const last = entries.at(-1)!.seq;
      return ok({ repoId: state.repoId, entries, ...(order === "asc" ? { nextSinceSeq: last } : { nextBeforeSeq: last }) });
    }
    entries.push(entry);
  }
  return ok({ repoId: state.repoId, entries });
}

/** Every record that targets a digest, in log order (§11.4). */
export function annotations(
  state: RepositoryState,
  target: string,
  topic?: string,
): readonly VerifiedEntry<RecordArtifact>[] {
  return state.log.filter(
    (entry): entry is VerifiedEntry<RecordArtifact> =>
      entry.artifact.kind === "record" &&
      entry.artifact.targetDigests.includes(target) &&
      (topic === undefined || entry.artifact.topic === topic),
  );
}
