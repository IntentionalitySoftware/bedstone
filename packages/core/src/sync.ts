import { decodeBundle, type DecodedBundle } from "./bundle.js";
import { listRefs, verifyCheckpoint, type VerifiedCheckpoint } from "./checkpoint.js";
import { err, invalid, ok, type BedstoneError, type PlainError, type Result } from "./errors.js";
import {
  computeStateFingerprint,
  replay,
  stateAt,
  stateFingerprintAt,
  type RepositoryState,
  type VerifiedEntry,
} from "./state.js";
import type { BlobSource, CheckpointPin, StateFingerprint } from "./types.js";
import { appendVerified } from "./verifier.js";

/** A bundle as text or bytes, in one piece or in chunks, or one that was decoded before. */
export type BundleInput = string | Uint8Array | AsyncIterable<Uint8Array> | DecodedBundle;

interface EvidenceOptions {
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

async function decoded(input: BundleInput, mode: "full" | "delta"): Promise<Result<DecodedBundle>> {
  const bundle =
    typeof input === "object" && "header" in input ? ok(input) : await decodeBundle(input);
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
  const bundle = await decoded(input, "full");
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
  /** The replica's own blobs. When given, every blob an incoming or re-verified artifact names is checked. */
  readonly blobs?: BlobSource;
}

function withFallback(bundled: ReadonlyMap<string, Uint8Array>, held: BlobSource): BlobSource {
  return { get: (sha256) => bundled.get(sha256) ?? held.get(sha256) };
}

/** Applies a delta bundle to a replica (§16.5). Nothing changes unless every step passes. */
export async function applyDelta(
  replica: Replica,
  input: BundleInput,
  options: ApplyDeltaOptions = {},
): Promise<Result<AppliedDelta>> {
  const bundle = await decoded(input, "delta");
  if (!bundle.ok) return bundle;
  const { header, artifacts, blobs } = bundle.value;
  const { state: held, cursor, pinnedCheckpoint } = replica;
  if (header.repoId !== held.repoId) return fail("BindingMismatch", "The delta is for another repository");
  if (header.logId !== cursor.logId) return fail("CursorStale", "The delta is from another numbering of the log");
  if (header.fromSeq !== cursor.seq) return fail("CursorStale", "The delta does not start at the cursor");
  if (header.baseStateFingerprint !== computeStateFingerprint(held).stateFingerprint) {
    return fail("CursorStale", "The delta does not continue from the replica's state");
  }

  const incoming = artifacts.filter(({ seq, digest }) => seq > header.fromSeq || !held.getEntry(digest));
  const earliest = incoming[0]?.seq ?? Number.POSITIVE_INFINITY;
  const merged = [...held.log, ...incoming].sort((a, b) => a.seq - b.seq);
  if (merged.some(({ seq }, i) => i > 0 && seq === merged[i - 1]!.seq)) {
    return fail("DigestMismatch", "Two artifacts have one seq");
  }
  const verified = await appendVerified(
    await replay(merged.filter(({ seq }) => seq < earliest)),
    merged.filter(({ seq }) => seq >= earliest),
    options.blobs ? { blobs: withFallback(blobs, options.blobs) } : {},
  );
  if (!verified.ok) return verified;
  const state = verified.value!;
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
