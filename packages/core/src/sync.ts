import { decodeBundle, type BundledArtifact, type DecodeBundleOptions, type DecodedBundle } from "./bundle.js";
import { listRefs, verifyCheckpoint, type VerifiedCheckpoint } from "./checkpoint.js";
import { err, invalid, ok, type BedstoneError, type PlainError, type Result } from "./errors.js";
import {
  computeStateFingerprint,
  replay,
  stateAt,
  stateFingerprintAt,
  type RepositoryState,
  type StateBuilder,
  type VerifiedEntry,
} from "./state.js";
import type { BlobSource, CheckpointPin, StateFingerprint } from "./types.js";
import { appendVerified } from "./verifier.js";

/** A bundle as text or bytes, in one piece or in chunks, or one that was decoded before. */
export type BundleInput = string | Uint8Array | AsyncIterable<Uint8Array> | DecodedBundle;

interface EvidenceOptions extends DecodeBundleOptions {
  readonly requireCheckpoint?: boolean;
  /** A state fingerprint obtained from a trusted source (§16.7). */
  readonly expectedHeadFingerprint?: string;
}

export interface VerifyBundleOptions extends EvidenceOptions {
  readonly expectedId?: string;
  readonly verifyBlobs?: boolean;
  readonly pinnedCheckpoint?: CheckpointPin;
}

export interface BundleCheckpointResult extends VerifiedCheckpoint {
  readonly atSeq: number;
}

/** The result of §16.4. */
export interface BundleResult {
  readonly repoId: string;
  readonly logId: string;
  readonly toSeq: number;
  readonly artifactCount: number;
  readonly blobCount: number;
  readonly activePolicyDigest: string;
  readonly refs: ReturnType<typeof listRefs>;
  readonly fingerprint: StateFingerprint;
  readonly attestedThroughSeq: number;
  readonly checkpoint?: BundleCheckpointResult;
}

/** A verified bundle: its canonical result, the state it holds, and its decoded records. */
export interface VerifiedBundle {
  readonly result: BundleResult;
  readonly state: RepositoryState;
  readonly bundle: DecodedBundle;
}

const fail = (code: PlainError["code"], message: string): { readonly ok: false; readonly error: BedstoneError } =>
  err({ code, message });

async function decoded(
  input: BundleInput,
  mode: "full" | "delta",
  { maxRecordBytes }: DecodeBundleOptions,
): Promise<Result<DecodedBundle>> {
  const bundle =
    typeof input === "object" && "header" in input ? ok(input) : await decodeBundle(input, { maxRecordBytes });
  if (!bundle.ok) return bundle;
  return bundle.value.header.mode === mode ? bundle : err(invalid(`This is not a ${mode} bundle`, "mode"));
}

interface Evidence {
  readonly fingerprint: StateFingerprint;
  readonly attestedThroughSeq: number;
  readonly checkpoint?: BundleCheckpointResult;
}

/** What `verifyBundle` and `applyDelta` check once the artifacts are verified (§16.4, §16.5). */
async function checkEvidence(
  state: RepositoryState,
  { header, checkpoints }: DecodedBundle,
  { requireCheckpoint, expectedHeadFingerprint }: EvidenceOptions,
  pin: CheckpointPin | undefined,
): Promise<Result<Evidence>> {
  const fingerprint = computeStateFingerprint(state);
  if (fingerprint.stateFingerprint !== header.headStateFingerprint) {
    return fail("DigestMismatch", "The state does not match headStateFingerprint");
  }
  if (expectedHeadFingerprint !== undefined && fingerprint.stateFingerprint !== expectedHeadFingerprint) {
    return fail("DigestMismatch", "The state does not match the expected fingerprint");
  }
  const offered = checkpoints.at(-1);
  if (!offered) {
    if (requireCheckpoint) return fail("CheckpointRequired", "The bundle has no checkpoint");
    return ok({ fingerprint, attestedThroughSeq: expectedHeadFingerprint === undefined ? 0 : header.toSeq });
  }
  const { atSeq, checkpoint } = offered;
  const described = await stateAt(state, atSeq);
  if (!described) return fail("BindingMismatch", "The checkpoint describes a position before the log begins");
  const verified = await verifyCheckpoint(described, checkpoint, {
    intermediates: checkpoints.slice(0, -1).map((record) => record.checkpoint),
    ...(pin ? { pinnedCheckpoint: pin } : {}),
  });
  if (!verified.ok) return verified;
  return ok({
    fingerprint,
    attestedThroughSeq: expectedHeadFingerprint === undefined ? atSeq : header.toSeq,
    checkpoint: { atSeq, ...verified.value },
  });
}

/** Verifies a full bundle (§16.4). */
export async function verifyBundle(input: BundleInput, options: VerifyBundleOptions = {}): Promise<Result<VerifiedBundle>> {
  const bundle = await decoded(input, "full", options);
  if (!bundle.ok) return bundle;
  const { header, artifacts, blobs } = bundle.value;
  const verified = await appendVerified(undefined, artifacts, {
    ...(options.expectedId !== undefined ? { expectedId: options.expectedId } : {}),
    ...(options.verifyBlobs ? { blobs } : {}),
  });
  if (!verified.ok) return verified;
  const state = verified.value;
  if (!state) return err(invalid("A log begins with its inception artifact"));
  if (header.repoId !== state.repoId) return fail("BindingMismatch", "The header names another repository than the artifacts");
  const evidence = await checkEvidence(state, bundle.value, options, options.pinnedCheckpoint);
  if (!evidence.ok) return evidence;
  const { fingerprint, attestedThroughSeq, checkpoint } = evidence.value;
  return ok({
    state,
    bundle: bundle.value,
    result: {
      repoId: state.repoId,
      logId: header.logId,
      toSeq: header.toSeq,
      artifactCount: artifacts.length,
      blobCount: blobs.size,
      activePolicyDigest: state.activePolicyDigest,
      refs: listRefs(state),
      fingerprint,
      attestedThroughSeq,
      ...(checkpoint ? { checkpoint } : {}),
    },
  });
}

/** A verified log with its sync cursor and, when it keeps one, its pinned checkpoint (§16.5). */
export interface Replica {
  readonly state: RepositoryState;
  readonly cursor: { readonly logId: string; readonly seq: number };
  readonly pinnedCheckpoint?: CheckpointPin;
}

/** The result of §16.5. */
export interface DeltaResult {
  readonly repoId: string;
  readonly cursor: { readonly logId: string; readonly seq: number };
  /** The number of artifacts added to the replica's log, prerequisites it lacked included. */
  readonly appliedCount: number;
  readonly fingerprint: StateFingerprint;
  readonly attestedThroughSeq: number;
  readonly checkpoint?: BundleCheckpointResult;
}

export interface AppliedDelta {
  readonly result: DeltaResult;
  /** The replica to commit. The one passed in is unchanged. */
  readonly replica: Replica;
  /** The artifacts that were added, in log order. */
  readonly added: readonly VerifiedEntry[];
  readonly bundle: DecodedBundle;
}

export interface ApplyDeltaOptions extends EvidenceOptions {
  /**
   * The replica's own blobs, for those the bundle does not carry. When given, even if empty, every
   * blob that an added artifact names is checked.
   */
  readonly blobs?: BlobSource;
}

function withFallback(bundled: ReadonlyMap<string, Uint8Array>, held: BlobSource): BlobSource {
  return { get: (sha256) => bundled.get(sha256) ?? held.get(sha256) };
}

/**
 * The state of a replica's log with more artifacts in it, each at its `seq`. Those are verified. What
 * the replica holds already was, so it is applied again without repeating any check (§16.5 step 6).
 */
async function merge(
  held: RepositoryState,
  incoming: readonly BundledArtifact[],
  options: { readonly blobs?: BlobSource },
): Promise<Result<StateBuilder>> {
  const earliest = incoming[0]?.seq ?? Number.POSITIVE_INFINITY;
  let state = await replay(held.log.filter(({ seq }) => seq < earliest));
  const later = held.log.filter(({ seq }) => seq > earliest);
  let next = 0;
  for (const item of incoming) {
    for (; state && next < later.length && later[next]!.seq < item.seq; next++) {
      const { digest, artifact, seq } = later[next]!;
      await state.apply(digest, artifact, seq);
    }
    const verified = await appendVerified(state, [item], options);
    if (!verified.ok) return verified;
    state = verified.value;
  }
  for (const { digest, artifact, seq } of later.slice(next)) await state!.apply(digest, artifact, seq);
  return ok(state!);
}

/** Applies a delta bundle to a replica (§16.5). Nothing changes unless every step passes. */
export async function applyDelta(
  replica: Replica,
  input: BundleInput,
  options: ApplyDeltaOptions = {},
): Promise<Result<AppliedDelta>> {
  const bundle = await decoded(input, "delta", options);
  if (!bundle.ok) return bundle;
  const { header, artifacts, blobs } = bundle.value;
  const { state: held, cursor, pinnedCheckpoint } = replica;
  if (header.repoId !== held.repoId) return fail("BindingMismatch", "The delta is for another repository");
  if (header.logId !== cursor.logId) return fail("CursorStale", "The delta is from another numbering of the log");
  if (header.fromSeq !== cursor.seq) return fail("CursorStale", "The delta does not start at the cursor");
  if (header.baseStateFingerprint !== computeStateFingerprint(held).stateFingerprint) {
    return fail("CursorStale", "The delta does not continue from the replica's state");
  }

  const heldBySeq = new Map(held.log.map((entry) => [entry.seq, entry.digest]));
  const incoming: BundledArtifact[] = [];
  for (const item of artifacts) {
    const isHeld = item.seq <= header.fromSeq && held.getEntry(item.digest) !== undefined;
    const occupant = heldBySeq.get(item.seq);
    if (isHeld ? occupant !== item.digest : occupant !== undefined) {
      return fail("DigestMismatch", `The replica does not hold artifact ${item.digest} at seq ${item.seq}`);
    }
    if (!isHeld) incoming.push(item);
  }
  const merged = await merge(held, incoming, options.blobs ? { blobs: withFallback(blobs, options.blobs) } : {});
  if (!merged.ok) return merged;
  const state = merged.value;
  const base = stateFingerprintAt(state, header.fromSeq);
  if (!base.ok || base.value.stateFingerprint !== header.baseStateFingerprint) {
    return fail("DigestMismatch", "A prerequisite was durable before the cursor");
  }
  const evidence = await checkEvidence(state, bundle.value, options, pinnedCheckpoint);
  if (!evidence.ok) return evidence;
  const { fingerprint, attestedThroughSeq, checkpoint } = evidence.value;
  const next = { logId: header.logId, seq: header.toSeq };
  const pin = checkpoint?.nextPin ?? pinnedCheckpoint;
  return ok({
    replica: { state, cursor: next, ...(pin ? { pinnedCheckpoint: pin } : {}) },
    added: incoming.map(({ digest }) => state.getEntry(digest)!),
    bundle: bundle.value,
    result: {
      repoId: state.repoId,
      cursor: next,
      appliedCount: incoming.length,
      fingerprint,
      attestedThroughSeq,
      ...(checkpoint ? { checkpoint } : {}),
    },
  });
}
