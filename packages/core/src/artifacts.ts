import {
  all,
  ascending,
  integer,
  isObject,
  list,
  map,
  object,
  oneOf,
  problem,
  text,
  type Check,
  type Members,
  type Problem,
} from "./checks.js";
import { canonicalizeJcs, compareCodeUnits, digestJson, digestSigned, utf8Decode, utf8Encode, utf8LengthUpTo } from "./encoding.js";
import { err, invalid, ok, type PlainError, type Result } from "./errors.js";
import {
  LIMITS,
  digest,
  fingerprint,
  keyId,
  longText,
  opaque,
  pathPrefix,
  refName,
  repoId,
  stringMap,
  symbol,
  timestamp,
  treePath,
} from "./grammar.js";
import { decodeAssertion, decodeSignature } from "./keys.js";
import { checkOrigins, isRpId } from "./origins.js";
import { checkPolicy, credentialId, delegateKey } from "./policy.js";
import { parseStrictJson } from "./strict-json.js";
import { fileInsideFile } from "./trees.js";
import {
  ARTIFACT_KINDS,
  DELEGATABLE_KINDS,
  KEY_TYPES,
  PROTOCOL_VERSION,
  type Artifact,
  type ArtifactKind,
  type Checkpoint,
  type CheckpointPin,
  type DelegationArtifact,
  type ExternalTarget,
  type FileTree,
  type InceptionArtifact,
  type KeyType,
  type RecordArtifact,
  type RevocationArtifact,
  type SignatureEntry,
  type SignerRef,
  type TreeDelta,
} from "./types.js";

const MAX_PAYLOAD_BYTES = 65_536;
const MAX_PAYLOAD_DEPTH = 32;

const anyText: Check = text("a string", () => true);
const digests = (min: number, max: number): Check => list(digest, { min, max });

const signers: Check = list(
  object({ keyId }, { delegation: digest }),
  { min: 1, max: LIMITS.signers },
  (signer: SignerRef) => signer.keyId,
);

const signatureEntry: Check = all(
  object(
    { type: oneOf(KEY_TYPES), sig: anyText },
    {
      authenticatorData: anyText,
      clientDataJson: anyText,
      credentialId,
      companion: object({ type: oneOf(["ml-dsa-65"]), sig: anyText }),
    },
  ),
  (value, path) => {
    const entry = value as SignatureEntry;
    const isAssertion = entry.type === "webauthn-es256";
    if (isAssertion !== (entry.authenticatorData !== undefined) || isAssertion !== (entry.clientDataJson !== undefined)) {
      return problem(path, "authenticatorData and clientDataJson belong to webauthn-es256, and only to it");
    }
    if (!isAssertion && entry.credentialId !== undefined) {
      return problem(`${path}.credentialId`, "Only a webauthn-es256 signature has a credential ID");
    }
    if (entry.companion && entry.type === "ml-dsa-65") {
      return problem(`${path}.companion`, "Only a classical signature has a companion");
    }
    const parts: (readonly [string, KeyType, string])[] = [[`${path}.sig`, entry.type, entry.sig]];
    if (entry.companion) parts.push([`${path}.companion.sig`, "ml-dsa-65", entry.companion.sig]);
    for (const [at, type, sig] of parts) {
      const decoded = decodeSignature(type, sig);
      if (!decoded.ok) return problem(at, decoded.error.message);
    }
    if (isAssertion) {
      const assertion = decodeAssertion(entry.authenticatorData!, entry.clientDataJson!);
      if (!assertion.ok) return problem(path, assertion.error.message);
    }
    return undefined;
  },
);

const signatures: Check = list(signatureEntry, { min: 1, max: LIMITS.signers }, "repeatable");

function checkSignatureCount(value: Members, path: string): Problem | undefined {
  return (value["signers"] as unknown[]).length === (value["signatures"] as unknown[]).length
    ? undefined
    : problem(`${path}.signatures`, "There is not exactly one signature for each signer");
}

const fileEntry: Check = object({
  sha256: digest,
  size: integer(),
  mode: text("six octal digits", (value) => /^[0-7]{6}$/.test(value)),
});

const fileTree = (min: number): Check =>
  all(map(treePath, fileEntry, { min }), (value, path) => {
    const inside = fileInsideFile(value as FileTree);
    return inside === undefined ? undefined : problem(`${path}.${inside}`, "A parent of this path is a file in this tree");
  });
/** A complete tree (§5.3): every path a tree path, every entry a file entry, and no file inside a file. */
export const completeTree: Check = fileTree(0);
const tree = completeTree;

const treeDelta: Check = all(
  object({}, { set: fileTree(1), remove: all(list(treePath, { min: 1 }), ascending) }),
  (value, path) => {
    const { set, remove } = value as TreeDelta;
    if (!set && !remove) return problem(path, "A tree delta sets or removes at least one path");
    const both = remove?.find((name) => set && Object.hasOwn(set, name));
    return both === undefined ? undefined : problem(path, `${both} is both set and removed`);
  },
);

const logEntry: Check = object({ sha256: digest, size: integer() }, { type: opaque });
const entries: Check = list(logEntry, { min: 1, max: LIMITS.entries }, "repeatable");

function depthExceeds(value: unknown, limit: number): boolean {
  if (limit < 0) return true;
  if (typeof value !== "object" || value === null) return false;
  return Object.values(value).some((member) => depthExceeds(member, limit - 1));
}

const payload: Check = (value, path) => {
  if (!isObject(value)) return problem(path, "Expected an object");
  if (depthExceeds(value, MAX_PAYLOAD_DEPTH)) return problem(path, `Nesting is deeper than ${MAX_PAYLOAD_DEPTH}`);
  const canonical = canonicalizeJcs(value);
  if (!canonical.ok) return problem(path, canonical.error.message);
  return utf8Encode(canonical.value).length > MAX_PAYLOAD_BYTES
    ? problem(path, `The payload is larger than ${MAX_PAYLOAD_BYTES} bytes`)
    : undefined;
};

const rootMembers = {
  version: oneOf([PROTOCOL_VERSION]),
  kind: oneOf(ARTIFACT_KINDS),
  signedAt: timestamp,
  signers,
  signatures,
};
const commonMembers = { ...rootMembers, repoId, policyRef: digest };
const duration: Check = integer(1, LIMITS.durationMs);
const mode = (value: "tree" | "log"): Check => oneOf([value]);
const deferred: Check = () => undefined;

/** A tree-mode commit or stage. Its tree has exactly one of two forms (§5.3). */
const treeContent = (required: Readonly<Record<string, Check>>, optional: Readonly<Record<string, Check>>): Check =>
  all(
    object({ ...required, refMode: mode("tree"), treeDigest: digest }, { ...optional, tree, treeDelta }),
    (value, path) =>
      ((value as Members)["tree"] === undefined) === ((value as Members)["treeDelta"] === undefined)
        ? problem(path, "Exactly one of tree and treeDelta is present")
        : undefined,
  );
const entriesBody = { refMode: mode("log"), entries, entriesDigest: digest };

/** The closed shape of each kind (§5). Commit, stage, and promote have one for each ref mode (§12.2). */
const SHAPES: Readonly<Record<ArtifactKind, (artifact: Members) => Check>> = {
  inception: () =>
    object(
      {
        ...rootMembers,
        rpId: text("a relying party ID", isRpId),
        allowedOrigins: list(anyText, { min: 1 }),
        policy: deferred,
        tree,
        treeDigest: digest,
      },
      {
        metadata: stringMap,
        forkedFrom: object({ repoId, artifactDigest: digest }, { stateFingerprint: fingerprint }),
      },
    ),
  policy: () => object({ ...commonMembers, policy: deferred }, { reason: longText }),
  commit: ({ refMode }) => {
    const members = { ...commonMembers, ref: refName, message: longText };
    return refMode === "log"
      ? object({ ...members, ...entriesBody, parents: digests(0, 1), logLength: integer() }, { trailers: stringMap })
      : treeContent({ ...members, parents: digests(1, 8) }, { trailers: stringMap });
  },
  stage: ({ refMode }) => {
    const members = { ...commonMembers, targetRef: refName, baseCommit: digest, summary: longText };
    const optional = { stageId: opaque, ttlMs: duration };
    return refMode === "log"
      ? object({ ...members, ...entriesBody }, optional)
      : treeContent(members, { ...optional, sourceStages: digests(1, 64) });
  },
  approval: () =>
    object(
      { ...commonMembers, targetDigest: digest, decision: oneOf(["approved", "rejected"]) },
      { scope: symbol, comment: longText },
    ),
  promote: ({ refMode }) => {
    const members = { ...commonMembers, ref: refName };
    const optional = { approvalDigests: digests(1, 256), message: longText };
    return refMode === "log"
      ? object(
          {
            ...members,
            refMode: mode("log"),
            parents: digests(0, 1),
            sourceStages: digests(1, 64),
            entriesDigest: digest,
            logLength: integer(),
          },
          optional,
        )
      : object(
          {
            ...members,
            refMode: mode("tree"),
            parents: digests(1, 1),
            sourceStages: digests(1, 1),
            treeDigest: digest,
          },
          optional,
        );
  },
  delegation: () =>
    object(
      {
        ...commonMembers,
        issuerKeyId: keyId,
        delegateKeyId: keyId,
        delegateKey,
        allowedKinds: list(oneOf(DELEGATABLE_KINDS), { min: 1 }),
        notBefore: timestamp,
        expiresAt: timestamp,
      },
      {
        allowedRefs: list(refName, { min: 1, max: 256 }),
        targetDigests: digests(1, 256),
        allowedPathPrefixes: list(pathPrefix, { min: 1, max: 256 }),
        allowedTopics: list(symbol, { min: 1, max: 64 }),
        maxStageTtlMs: duration,
        claims: stringMap,
      },
    ),
  revocation: () =>
    object(commonMembers, { keyIds: list(keyId, { min: 1 }), delegations: list(digest, { min: 1 }), reason: longText }),
  record: () =>
    object(
      { ...commonMembers, topic: symbol, targetDigests: digests(0, 256), payload },
      {
        schema: opaque,
        series: opaque,
        prevRecordDigest: digest,
        ephemeral: (value, path) => (value === true ? undefined : problem(path, "Expected true, or no member")),
        externalTargets: list(
          object({ repoId, digest }),
          { min: 1, max: 256 },
          (target: ExternalTarget) => `${target.repoId}/${target.digest}`,
        ),
        attachments: list(
          object({ sha256: digest, size: integer() }, { name: opaque, type: opaque }),
          { min: 1, max: 256 },
          (attachment: { sha256: string }) => attachment.sha256,
        ),
      },
    ),
};

/** Static rules that relate members to each other. They run after the shape has passed. */
function checkRelations(artifact: Artifact, path: string): Problem | undefined {
  const { kind, signers: named } = artifact;
  const delegated = named.some((signer) => signer.delegation !== undefined);
  if (delegated && !((kind === "stage" || kind === "record") && named.length === 1)) {
    return problem(`${path}.signers`, "Only the one signer of a stage or a record may act through a delegation");
  }
  if ((kind === "approval" || kind === "delegation") && named.length !== 1) {
    return problem(`${path}.signers`, `${kind} has exactly one signer`);
  }
  switch (kind) {
    case "inception":
      return checkInception(artifact, path);
    case "policy":
      return checkPolicy(artifact.policy, `${path}.policy`, artifact.signedAt);
    case "delegation":
      return checkDelegation(artifact, path);
    case "revocation":
      return checkRevocation(artifact, path);
    case "record":
      return checkRecord(artifact, path);
    default:
      return undefined;
  }
}

function checkInception(artifact: InceptionArtifact, path: string): Problem | undefined {
  const { rpId, allowedOrigins, policy, signedAt } = artifact;
  return (
    checkOrigins(allowedOrigins, rpId, `${path}.allowedOrigins`) ??
    checkPolicy(policy, `${path}.policy`, signedAt) ??
    checkOrigins(policy.allowedOrigins, rpId, `${path}.policy.allowedOrigins`)
  );
}

function checkDelegation(artifact: DelegationArtifact, path: string): Problem | undefined {
  if (artifact.signers[0]!.keyId !== artifact.issuerKeyId) {
    return problem(`${path}.issuerKeyId`, "The signer of a delegation is its issuer");
  }
  const lifetime = artifact.expiresAt - artifact.notBefore;
  return lifetime < 1 || lifetime > LIMITS.durationMs
    ? problem(`${path}.expiresAt`, "The delegation lifetime is out of range")
    : undefined;
}

function checkRevocation(artifact: RevocationArtifact, path: string): Problem | undefined {
  const targets = (artifact.keyIds?.length ?? 0) + (artifact.delegations?.length ?? 0);
  return targets < 1 || targets > 64 ? problem(path, "A revocation has 1 to 64 targets") : undefined;
}

function checkRecord(artifact: RecordArtifact, path: string): Problem | undefined {
  const { prevRecordDigest, series, ephemeral, targetDigests } = artifact;
  if (prevRecordDigest !== undefined && series === undefined) {
    return problem(`${path}.prevRecordDigest`, "Only a record with a series has a predecessor");
  }
  if (!ephemeral) return undefined;
  if (series !== undefined) return problem(`${path}.series`, "An ephemeral record is in no lane");
  return targetDigests.length < 1 || targetDigests.length > LIMITS.ephemeralTargets
    ? problem(`${path}.targetDigests`, `An ephemeral record has 1 to ${LIMITS.ephemeralTargets} targets`)
    : undefined;
}

function rejected(found: Problem): PlainError {
  return invalid(found.message, found.path);
}

/** Every static rule of §7.3 step 3 except the size limit, which needs the canonical bytes. */
function checkArtifact(value: unknown): PlainError | undefined {
  if (!isObject(value)) return invalid("An artifact is a JSON object", "$");
  const kind = Object.hasOwn(value, "kind") ? value["kind"] : undefined;
  if (typeof kind !== "string" || !ARTIFACT_KINDS.includes(kind as ArtifactKind)) {
    return invalid("Unknown artifact kind", "$.kind");
  }
  const found =
    SHAPES[kind as ArtifactKind](value)(value, "$") ??
    checkSignatureCount(value, "$") ??
    checkRelations(value as unknown as Artifact, "$");
  return found && rejected(found);
}

const refHeads: Check = map(refName, digest, { max: LIMITS.establishedRefs });

const checkpointShape: Check = all(
  object(
    {
      version: oneOf([PROTOCOL_VERSION]),
      type: oneOf(["checkpoint"]),
      repoId,
      checkpointVersion: integer(1),
      signedAt: timestamp,
      policyRef: digest,
      refs: refHeads,
      fingerprint: object({
        stateFingerprint: fingerprint,
        durableCount: integer(),
        durableOrderDigest: fingerprint,
        governanceDigest: fingerprint,
        recordsDigest: fingerprint,
        refsDigest: fingerprint,
      }),
      signers,
      signatures,
    },
    {
      prevCheckpointDigest: digest,
      timestampProof: object({
        authority: text("a non-empty string", (value) => value !== ""),
        token: text("a non-empty string", (value) => value !== ""),
      }),
    },
  ),
  (value, path) => {
    const checkpoint = value as Checkpoint;
    if (checkpoint.checkpointVersion > 1 !== (checkpoint.prevCheckpointDigest !== undefined)) {
      return problem(`${path}.prevCheckpointDigest`, "Present exactly when checkpointVersion is above 1");
    }
    if (checkpoint.signers.some((signer) => signer.delegation !== undefined)) {
      return problem(`${path}.signers`, "A checkpoint is never signed through a delegation");
    }
    return checkSignatureCount(value as Members, path);
  },
);

const pinShape: Check = object({
  repoId,
  checkpointVersion: integer(1),
  checkpointDigest: digest,
  activePolicyDigest: digest,
  refs: refHeads,
  durableCount: integer(),
  durableOrderDigest: fingerprint,
  stateFingerprint: fingerprint,
});

export function checkPin(value: unknown): PlainError | undefined {
  const found = pinShape(value, "$");
  return found && rejected(found);
}

/** Raw JSON text, its UTF-8 bytes, or an already parsed value. */
export type JsonInput = string | Uint8Array | object;

/**
 * Steps 0 to 2 of §7.3. Text must already be canonical. A parsed value is copied through its
 * canonical form, so nothing the caller does to it later can change what was verified.
 */
export function decodeCanonical(
  input: JsonInput,
  maxBytes: number = LIMITS.manifestBytes,
): Result<{ value: unknown; bytes: number }> {
  const size = typeof input === "string" ? utf8LengthUpTo(input, maxBytes) : input instanceof Uint8Array ? input.length : 0;
  if (size > maxBytes) return err(tooLarge(maxBytes));
  let source: string;
  if (typeof input === "string") {
    source = input;
  } else if (input instanceof Uint8Array) {
    const decoded = utf8Decode(input);
    if (!decoded.ok) return decoded;
    source = decoded.value;
  } else {
    const canonical = canonicalizeJcs(input);
    if (!canonical.ok) return canonical;
    source = canonical.value;
    if (utf8LengthUpTo(source, maxBytes) > maxBytes) return err(tooLarge(maxBytes));
  }
  const parsed = parseStrictJson(source);
  if (!parsed.ok) return parsed;
  const canonical = canonicalizeJcs(parsed.value);
  if (!canonical.ok) return canonical;
  if (canonical.value !== source) {
    return err({ code: "DigestMismatch", message: "The text is not in canonical form" });
  }
  return ok({ value: parsed.value, bytes: utf8Encode(source).length });
}

function tooLarge(maxBytes: number): PlainError {
  return invalid(`A manifest or a checkpoint is at most ${maxBytes} bytes`);
}

export interface DecodedArtifact {
  readonly digest: string;
  readonly artifact: Artifact;
}

export interface DecodedCheckpoint {
  readonly digest: string;
  readonly checkpoint: Checkpoint;
}

function mismatch(message: string, expected: string, actual: string): PlainError {
  return { code: "DigestMismatch", message, expected, actual };
}

async function checkEmbeddedDigests(artifact: Artifact): Promise<Result<void>> {
  const pairs: (readonly [unknown, string])[] = [];
  if ("tree" in artifact && artifact.tree) pairs.push([artifact.tree, artifact.treeDigest]);
  if ("entries" in artifact) pairs.push([artifact.entries, artifact.entriesDigest]);
  for (const [body, claimed] of pairs) {
    const actual = await digestJson(body);
    if (!actual.ok) return actual;
    if (actual.value !== claimed) return err(mismatch("An embedded digest does not match", claimed, actual.value));
  }
  return ok(undefined);
}

/** Steps 3 to 5 of §7.3 on a value that is already known to be canonical. */
export async function decodeArtifactValue(
  value: unknown,
  bytes: number,
  expectedDigest?: string,
): Promise<Result<DecodedArtifact>> {
  if (bytes > LIMITS.manifestBytes) return err(tooLarge(LIMITS.manifestBytes));
  const problemFound = checkArtifact(value);
  if (problemFound) return err(problemFound);
  const artifact = value as Artifact;
  const embedded = await checkEmbeddedDigests(artifact);
  if (!embedded.ok) return embedded;
  const actual = await digestSigned(artifact);
  if (!actual.ok) return actual;
  return expectedDigest !== undefined && expectedDigest !== actual.value
    ? err(mismatch("The artifact digest does not match", expectedDigest, actual.value))
    : ok({ digest: actual.value, artifact });
}

/**
 * Whether a value that has a canonical form also has a member set to undefined, which that form
 * leaves out. Such a value is checked as it was given too, so that a member the protocol does not
 * define is refused and not dropped.
 */
function hasUndefinedMember(value: unknown): boolean {
  if (typeof value !== "object" || value === null || value instanceof Uint8Array) return false;
  return Object.values(value).some((member) => member === undefined || hasUndefinedMember(member));
}

/** Decodes an artifact and applies every check that needs the artifact alone (§7.3). */
export async function decodeArtifact(input: JsonInput, expectedDigest?: string): Promise<Result<DecodedArtifact>> {
  const decoded = decodeCanonical(input);
  if (!decoded.ok) return decoded;
  const excess = hasUndefinedMember(input) ? checkArtifact(input) : undefined;
  return excess ? err(excess) : decodeArtifactValue(decoded.value.value, decoded.value.bytes, expectedDigest);
}

/** The schema of a checkpoint and its digest, on a value that is already known to be canonical. */
export async function decodeCheckpointValue(
  value: unknown,
  bytes: number,
  expectedDigest?: string,
): Promise<Result<DecodedCheckpoint>> {
  if (bytes > LIMITS.manifestBytes) return err(tooLarge(LIMITS.manifestBytes));
  const found = checkpointShape(value, "$");
  if (found) return err(rejected(found));
  const checkpoint = value as Checkpoint;
  const actual = await digestSigned(checkpoint);
  if (!actual.ok) return actual;
  return expectedDigest !== undefined && expectedDigest !== actual.value
    ? err(mismatch("The checkpoint digest does not match", expectedDigest, actual.value))
    : ok({ digest: actual.value, checkpoint });
}

/** Decodes a checkpoint (§15.2 step 1) and computes its digest. */
export async function decodeCheckpoint(input: JsonInput, expectedDigest?: string): Promise<Result<DecodedCheckpoint>> {
  const decoded = decodeCanonical(input);
  if (!decoded.ok) return decoded;
  const excess = hasUndefinedMember(input) ? checkpointShape(input, "$") : undefined;
  return excess ? err(rejected(excess)) : decodeCheckpointValue(decoded.value.value, decoded.value.bytes, expectedDigest);
}

/** The blobs an artifact names (§7.9), each with its declared size. A blob can appear more than once. */
export function namedBlobs(artifact: Artifact): readonly { readonly sha256: string; readonly size: number }[] {
  const files = "treeDigest" in artifact && artifact.kind !== "promote" ? filesNamedBy(artifact) : undefined;
  if (files) return Object.keys(files).sort(compareCodeUnits).map((path) => files[path]!);
  if ("entries" in artifact) return artifact.entries;
  if (artifact.kind === "record") return artifact.attachments ?? [];
  return [];
}

/** A delta names only what it sets. Its base tree names the rest (§7.9). */
function filesNamedBy({ tree: full, treeDelta: delta }: { readonly tree?: FileTree; readonly treeDelta?: TreeDelta }): FileTree {
  return full ?? delta?.set ?? {};
}

export function checkpointPinOf(digestValue: string, checkpoint: Checkpoint): CheckpointPin {
  return {
    repoId: checkpoint.repoId,
    checkpointVersion: checkpoint.checkpointVersion,
    checkpointDigest: digestValue,
    activePolicyDigest: checkpoint.policyRef,
    refs: checkpoint.refs,
    durableCount: checkpoint.fingerprint.durableCount,
    durableOrderDigest: checkpoint.fingerprint.durableOrderDigest,
    stateFingerprint: checkpoint.fingerprint.stateFingerprint,
  };
}
