import { ERROR_CODES } from "../../../packages/core/src/errors";

const MEANINGS: Readonly<Record<string, string>> = {
  InvalidManifest: "Not valid JSON, or breaks a rule that the artifact alone decides: its schema, limits, encodings, or an unsatisfiable policy. Also a malformed request or filter.",
  DigestMismatch: "Not in canonical form, or a digest, blob, count, or fingerprint does not match what it claims. Also a wrong expectedId.",
  BindingMismatch: "Correctly signed, but does not fit this repository: wrong repository, wrong kind of reference, causal order, a used or expired stage, or a tree delta that does not fit its base.",
  SignatureInvalid: "A signature does not verify under the key its signer names. Never used when the runtime lacks the algorithm.",
  DuplicateArtifact: "The digest is already in the log. A retried submission may treat this as success.",
  PolicyRefStale: "policyRef is not the active policy. Read the policy again and sign again.",
  HeadMismatch: "A compare-and-set failed: the head of a ref, the base of a stage, the head of a lane, or a checkpoint older than the pin.",
  ClockSkew: "signedAt is more than five minutes ahead of the host clock.",
  RefModeMismatch: "A tree artifact was used on a log ref, or the other way round.",
  InsufficientRole: "A signer is not registered or lacks the role. Also a direct commit to a ref that takes none.",
  KeyExpired: "A signer is outside its validity window.",
  KeyRevoked: "The signer's key is revoked, or a promotion names a stage signed by a policy key that has been revoked since.",
  KeyTypeNotAllowed: "The policy does not allow this key type for this kind of artifact.",
  UserVerificationRequired: "A passkey assertion lacks user presence or user verification.",
  DeviceBoundKeyRequired: "The policy or a gate needs a device-bound passkey, and this one can be synced.",
  QuorumNotMet: "Too few distinct eligible keys, an unmet gate, an active rejection, or a change that would lock the repository. reason says which.",
  DelegationInvalid: "The delegation or its use is not permitted, for example because the issuer may no longer delegate.",
  DelegationExpired: "The artifact is outside the window of the delegation or of its issuer.",
  DelegationRevoked: "The delegation, its issuer key, or its delegate key is revoked.",
  DelegationScopeExceeded: "The artifact is outside what the delegation and the issuer's own roles allow.",
  ReferenceUnresolved: "A referenced artifact is not in the log. It may never have existed, or may have been collected.",
  BlobUnavailable: "A blob that is needed could not be obtained.",
  CheckpointRequired: "A checkpoint that the caller requires, or one in the chain from the pin, was not supplied.",
  NotFound: "No such digest, ref, path, repository, or route.",
  CursorStale: "A delta does not continue from the replica's log, position, or fingerprint.",
  BundleTruncated: "A bundle ended early.",
  CorruptProjection: "A host's derived tables disagree with the state replayed from its log. Also the answer, without details, when a host fails unexpectedly.",
  UnsupportedAlgorithm: "This runtime cannot execute the key type. It says nothing about the signature.",
  Unauthorized: "The access token is missing, malformed, expired, or for another repository.",
  Forbidden: "The access token is valid and does not cover the request.",
  StageCollected: "The host discarded this expired stage, or one that the artifact refers to.",
  RepositoryErased: "An administrator erased the repository from this host.",
  PayloadTooLarge: "The request exceeds a size budget of the host, or asks for a bound above one.",
  RateLimited: "A rate limit applies. Retry after retryAfterMs.",
  CapacityExceeded: "The host is at a storage or quota limit.",
};

const CLASS_TITLES = {
  protocol_rejection: "Protocol rejection",
  evidence_missing: "Evidence missing",
  sync_integrity: "Sync and integrity",
  environment: "Environment",
  host_refusal: "Host refusal",
} as const;

export const ERROR_ENTRIES = Object.entries(ERROR_CODES).map(([code, { class: errorClass, httpStatus }]) => {
  const meaning = MEANINGS[code];
  if (meaning === undefined) throw new Error(`Describe the error code ${code} in src/data/errorCodes.ts`);
  return { code, outcome: CLASS_TITLES[errorClass], httpStatus, meaning };
});
