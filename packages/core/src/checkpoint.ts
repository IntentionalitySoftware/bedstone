import {
  checkPin,
  checkpointPinOf,
  decodeCheckpoint,
  type DecodedCheckpoint,
  type JsonInput,
} from "./artifacts.js";
import { isObject } from "./checks.js";
import { compareCodeUnits } from "./encoding.js";
import { err, invalid, ok, type BedstoneError, type PlainError, type Result } from "./errors.js";
import { verifySignatureEntry } from "./keys.js";
import { policyRefOf, type RepositoryState, type VerifiedEntry } from "./state.js";
import { PROTOCOL_VERSION, type Checkpoint, type CheckpointPin, type KeyEntry, type SignerRef, type Unsigned } from "./types.js";
import { checkKeyType, checkPolicySigner, checkSignatureShape } from "./verifier.js";

export interface VerifyCheckpointOptions {
  readonly pinnedCheckpoint?: CheckpointPin;
  /** Checkpoints between the pin and this one. Those outside that range are ignored. */
  readonly intermediates?: readonly JsonInput[];
  /** Requires a timestamp proof that this hook accepts (§15.2 step 10). */
  readonly requireTimestampProof?: (
    proof: NonNullable<Checkpoint["timestampProof"]>,
    checkpointDigest: string,
  ) => boolean | Promise<boolean>;
}

/** The result of §15.2. */
export interface VerifiedCheckpoint {
  readonly checkpointDigest: string;
  readonly checkpointVersion: number;
  readonly verifiedSigners: readonly string[];
  readonly nextPin: CheckpointPin;
}

function reject(code: PlainError["code"], message: string): { readonly ok: false; readonly error: BedstoneError } {
  return err({ code, message });
}

/** The head of every ref that has one, as a checkpoint lists them (§15.1). */
function refHeads(state: RepositoryState): Readonly<Record<string, string>> {
  return Object.fromEntries(
    [...state.refs].flatMap(([ref, { head }]) => (head === undefined ? [] : [[ref, head] as const])),
  );
}

/**
 * Verifies a checkpoint against `state`, which is the state at the position the checkpoint describes
 * (§15.2). For a bundle that is the state at the record's `atSeq`: see `stateAt`.
 */
export async function verifyCheckpoint(
  state: RepositoryState,
  input: JsonInput,
  options: VerifyCheckpointOptions = {},
): Promise<Result<VerifiedCheckpoint>> {
  const { pinnedCheckpoint: pin } = options;
  const badPin = pin && checkPin(pin);
  if (badPin) return err(badPin);

  const decoded = await decodeCheckpoint(input);
  if (!decoded.ok) return decoded;
  const { checkpoint, digest } = decoded.value;
  if (checkpoint.repoId !== state.repoId) return reject("BindingMismatch", "The checkpoint is for another repository");
  const { checkpointPolicy } = state.activePolicy;
  if (checkpoint.policyRef !== state.activePolicyDigest || !checkpointPolicy) {
    return reject("BindingMismatch", "The checkpoint does not name an active policy with a checkpointPolicy");
  }
  const heads = refHeads(state);
  const names = Object.keys(checkpoint.refs);
  if (names.length !== Object.keys(heads).length || names.some((ref) => checkpoint.refs[ref] !== state.getRef(ref)?.head)) {
    return reject("BindingMismatch", "The checkpoint refs are not the verified heads");
  }
  const { values } = state.fingerprints.at(-1)!;
  for (const name of Object.keys(values) as (keyof typeof values)[]) {
    if (checkpoint.fingerprint[name] !== values[name]) {
      return reject("DigestMismatch", `The checkpoint ${name} does not match the state`);
    }
  }
  if (checkpoint.signedAt < state.getEntry(state.activePolicyDigest)!.artifact.signedAt) {
    return reject("BindingMismatch", "The checkpoint is signed before the active policy");
  }
  const signed = await verifySigners(state, decoded.value, checkpointPolicy.keyIds);
  if (!signed.ok) return signed;
  const required = checkpointPolicy.k ?? 1;
  const achieved = checkpoint.signers.length;
  if (achieved < required) {
    return err({
      code: "QuorumNotMet",
      message: `The checkpoint needs ${required} signers and has ${achieved}`,
      reason: "insufficient_signatures",
      required,
      achieved,
    });
  }
  if (pin) {
    const broken = await checkExtendsPin(state, decoded.value, pin, options.intermediates ?? []);
    if (broken) return err(broken);
  }
  if (options.requireTimestampProof) {
    const { timestampProof } = checkpoint;
    if (!timestampProof || !(await options.requireTimestampProof(timestampProof, digest))) {
      return reject("BindingMismatch", "The checkpoint has no accepted timestamp proof");
    }
  }
  return ok({
    checkpointDigest: digest,
    checkpointVersion: checkpoint.checkpointVersion,
    verifiedSigners: checkpoint.signers.map(({ keyId }) => keyId),
    nextPin: checkpointPinOf(digest, checkpoint),
  });
}

/** Step 7 of §15.2. */
async function verifySigners(
  state: RepositoryState,
  { checkpoint, digest }: DecodedCheckpoint,
  checkpointKeyIds: readonly string[],
): Promise<Result<void>> {
  const policy = state.activePolicy;
  const keys: KeyEntry[] = [];
  for (const [i, { keyId }] of checkpoint.signers.entries()) {
    const key = checkPolicySigner(state, policy, keyId, checkpoint.signedAt);
    if (!key.ok) return key;
    if (!checkpointKeyIds.includes(keyId)) return reject("InsufficientRole", `Key ${keyId} is not a checkpoint key`);
    const unusable =
      checkKeyType(policy, "checkpoint", key.value) ?? checkSignatureShape(key.value, checkpoint.signatures[i]!);
    if (unusable) return err(unusable);
    keys.push(key.value);
  }
  const relyingParty = {
    rpId: state.rpId,
    allowedOrigins: policy.allowedOrigins ?? state.allowedOrigins,
    deviceBoundOnly: policy.deviceBoundOnly === true,
  };
  for (const [i, key] of keys.entries()) {
    const verified = await verifySignatureEntry(key, checkpoint.signatures[i]!, digest, relyingParty);
    if (!verified.ok) return verified;
  }
  return ok(undefined);
}

/** Step 9 of §15.2. */
async function checkExtendsPin(
  state: RepositoryState,
  decoded: DecodedCheckpoint,
  pin: CheckpointPin,
  intermediates: readonly JsonInput[],
): Promise<BedstoneError | undefined> {
  const fail = (code: PlainError["code"], message: string): BedstoneError => ({ code, message });
  if (pin.repoId !== state.repoId) return fail("BindingMismatch", "The pin is for another repository");
  if (decoded.checkpoint.checkpointVersion < pin.checkpointVersion) {
    return fail("HeadMismatch", "The checkpoint is older than the pin");
  }
  const chain = await checkVersionChain(state, decoded, pin, intermediates);
  if (chain) return chain;

  let policy: string | undefined = state.activePolicyDigest;
  while (policy !== undefined && policy !== pin.activePolicyDigest) {
    const entry: VerifiedEntry = state.entries.get(policy)!;
    policy = entry.artifact.kind === "inception" ? undefined : policyRefOf(entry);
  }
  if (policy === undefined) return fail("HeadMismatch", "The active policy does not descend from the pinned one");

  for (const [ref, pinned] of Object.entries(pin.refs)) {
    let at = state.getRef(ref)?.head;
    while (at !== undefined && at !== pinned) {
      const { artifact } = state.getEntry(at)!;
      at = "parents" in artifact ? artifact.parents[0] : undefined;
    }
    if (at === undefined) return fail("HeadMismatch", `${ref} does not descend from its pinned head`);
  }

  if (state.durableOrder.length < pin.durableCount) return fail("HeadMismatch", "The log has fewer durable artifacts than the pin");
  return state.durableRuns[pin.durableCount] === pin.durableOrderDigest
    ? undefined
    : fail("DigestMismatch", "The durable order does not extend the pinned one");
}

async function checkVersionChain(
  state: RepositoryState,
  { checkpoint, digest }: DecodedCheckpoint,
  pin: CheckpointPin,
  intermediates: readonly JsonInput[],
): Promise<BedstoneError | undefined> {
  const broken: BedstoneError = { code: "BindingMismatch", message: "The checkpoint chain does not lead back to the pin" };
  const gap = checkpoint.checkpointVersion - pin.checkpointVersion;
  if (gap === 0) return digest === pin.checkpointDigest ? undefined : broken;

  const between = new Map<number, JsonInput[]>();
  for (const candidate of intermediates) {
    const version = versionOf(candidate);
    if (version === undefined || version <= pin.checkpointVersion || version >= checkpoint.checkpointVersion) continue;
    between.set(version, [...(between.get(version) ?? []), candidate]);
  }
  const inOrder: DecodedCheckpoint[] = [];
  if (gap > 1) {
    if (between.size !== gap - 1 || [...between.values()].some((same) => same.length !== 1)) {
      return { code: "CheckpointRequired", message: "The checkpoints between the pin and this one are not all here" };
    }
    for (const [candidate] of [...between].sort(([a], [b]) => a - b).map(([, same]) => same)) {
      const decoded = await decodeCheckpoint(candidate!);
      if (!decoded.ok) return decoded.error;
      if (decoded.value.checkpoint.repoId !== state.repoId) {
        return { code: "BindingMismatch", message: "An intermediate checkpoint is for another repository" };
      }
      inOrder.push(decoded.value);
    }
  }
  let previous = pin.checkpointDigest;
  for (const link of [...inOrder, { checkpoint, digest }]) {
    if (link.checkpoint.prevCheckpointDigest !== previous) return broken;
    previous = link.digest;
  }
  return undefined;
}

/** The version a checkpoint claims, before it is validated. */
function versionOf(input: JsonInput): number | undefined {
  let value: unknown = input;
  if (typeof input === "string") {
    try {
      value = JSON.parse(input);
    } catch {
      return undefined;
    }
  }
  const version = isObject(value) ? value["checkpointVersion"] : undefined;
  return typeof version === "number" ? version : undefined;
}

/** The unsigned checkpoint that describes `state`. Sign it with `signManifest`. */
export function buildCheckpoint(
  state: RepositoryState,
  input: {
    readonly signedAt: number;
    readonly signers: readonly SignerRef[];
    /** The checkpoint before this one. Omit it for the first. */
    readonly previous?: { readonly checkpointVersion: number; readonly checkpointDigest: string };
    readonly timestampProof?: Checkpoint["timestampProof"];
  },
): Result<Unsigned<Checkpoint>> {
  if (!state.activePolicy.checkpointPolicy) return err(invalid("The active policy has no checkpointPolicy"));
  const { signedAt, signers, previous, timestampProof } = input;
  return ok({
    version: PROTOCOL_VERSION,
    type: "checkpoint",
    repoId: state.repoId,
    checkpointVersion: (previous?.checkpointVersion ?? 0) + 1,
    ...(previous ? { prevCheckpointDigest: previous.checkpointDigest } : {}),
    signedAt,
    policyRef: state.activePolicyDigest,
    refs: refHeads(state),
    fingerprint: state.fingerprints.at(-1)!.values,
    ...(timestampProof ? { timestampProof } : {}),
    signers,
  });
}

/** Every ref with an established mode, sorted by name, as bundle results list them (§16.4). */
export function listRefs(
  state: RepositoryState,
): readonly { readonly ref: string; readonly mode: "tree" | "log"; readonly head?: string }[] {
  return [...state.refs]
    .sort(([a], [b]) => compareCodeUnits(a, b))
    .map(([ref, { mode, head }]) => ({ ref, mode, ...(head !== undefined ? { head } : {}) }));
}
