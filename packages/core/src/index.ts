export {
  ERROR_CODES,
  err,
  errorClass,
  errorHttpStatus,
  ok,
  type BedstoneError,
  type BedstoneErrorCode,
  type BlobUnavailableError,
  type ErrorClass,
  type NextAction,
  type PlainError,
  type QuorumNotMetError,
  type QuorumReason,
  type RateLimitedError,
  type ReferenceUnresolvedError,
  type Result,
  type StageCollectedError,
  type UnmetGate,
  type UnsupportedAlgorithmError,
} from "./errors.js";

export * from "./types.js";

export {
  base64UrlToBytes,
  bytesToBase64Url,
  bytesToHex,
  canonicalizeJcs,
  compareCodeUnits,
  digestJson,
  digestSigned,
  hexToBytes,
  sha256Hex,
  utf8Decode,
  utf8Encode,
} from "./encoding.js";
export { MAX_JSON_DEPTH, parseStrictJson, type JsonValue } from "./strict-json.js";
export { applyTreeDeltas, changedPaths, treeDeltaBetween } from "./trees.js";
export { LIMITS, isDigest, isRefName, isTreePath, prefixCovers } from "./grammar.js";
export { isOriginForRpId, isRpId } from "./origins.js";

export {
  KEY_SIZES,
  createSigner,
  detectKeyTypeSupport,
  ecdsaDerToP1363,
  ecdsaP1363ToDer,
  generateKeyPair,
  isDeviceBound,
  keyFingerprint,
  keyProfile,
  setCryptoProvider,
  signMessage,
  signingInput,
  verifyAssertion,
  verifySignature,
  webauthnChallenge,
  type CryptoProvider,
  type GeneratedKeyPair,
  type RelyingParty,
  type Signer,
  type SoftwareKeyType,
  type VerifyAssertionInput,
  type VerifySignatureInput,
} from "./keys.js";
export { signManifest, type Signed } from "./sign.js";

export {
  decodeArtifact,
  decodeCheckpoint,
  namedBlobs,
  type DecodedArtifact,
  type DecodedCheckpoint,
  type JsonInput,
} from "./artifacts.js";
export {
  applicableGates,
  isInWindow,
  isProfileAllowed,
  isProtectedRef,
  kindRoles,
  pinRoles,
  recordRoles,
  type EffectiveGate,
} from "./policy.js";

export {
  appendArtifact,
  logLengthOf,
  verifyCandidate,
  verifyRepository,
  type CandidateOptions,
  type LogItem,
  type VerifyOptions,
} from "./verifier.js";
export {
  compareDecisions,
  computeStateFingerprint,
  extendRunningDigest,
  governingPolicy,
  isDelegationRevoked,
  isKeyRevoked,
  laneKey,
  pinsOf,
  resolveTree,
  restoreRepository,
  stateAt,
  stateFingerprintAt,
  treeOf,
  type ArtifactStore,
  type FingerprintAt,
  type LaneState,
  type RecordedEntry,
  type RefState,
  type RepositoryState,
  type RevokedAt,
  type StageState,
  type VerifiedEntry,
} from "./state.js";
export { evaluateStageGates, type GateReport, type StageGateEvaluation } from "./gates.js";

export {
  buildCheckpoint,
  verifyCheckpoint,
  type VerifiedCheckpoint,
  type VerifyCheckpointOptions,
} from "./checkpoint.js";
export {
  decodeBundle,
  encodeBundle,
  encodeBundleLines,
  type BundleHeader,
  type BundledArtifact,
  type BundledCheckpoint,
  type DecodeBundleOptions,
  type DecodedBundle,
  type EncodeBundleOptions,
  type PlacedCheckpoint,
} from "./bundle.js";
export {
  applyDelta,
  verifyBundle,
  type AppliedDelta,
  type ApplyDeltaOptions,
  type BundleCheckpointResult,
  type BundleInput,
  type BundleResult,
  type DeltaResult,
  type Replica,
  type VerifiedBundle,
  type VerifyBundleOptions,
} from "./sync.js";

export { annotations, timeline, type Timeline, type TimelineEntry, type TimelineFilter } from "./timeline.js";
export {
  blame,
  diff,
  diffTrees,
  logEntries,
  type AppendedEntry,
  type Blame,
  type LogBlame,
  type LogDiff,
  type PathEntry,
  type Provenance,
  type TreeBlame,
  type TreeChanges,
  type TreeDiff,
} from "./diff.js";
export {
  buildIntegrateInput,
  buildIntegratedStage,
  disjointPaths,
  type IntegrateInput,
  type IntegrateOutput,
  type IntegratedStageDraft,
  type IntegrationCandidate,
  type IntegrationConflict,
  type Integrator,
} from "./integrate.js";
export {
  EXPLAIN_SCHEMA_VERSION,
  explainArtifact,
  type DelegationDetails,
  type ExplainBasis,
  type ExplainCheckpoint,
  type ExplainDecision,
  type ExplainInput,
  type ExplainPromotion,
  type ExplainSource,
  type ExplainStatus,
  type ExplainSubject,
  type ExplainedEntry,
  type Explanation,
  type InactiveReason,
  type PolicyDetails,
  type RecordDetails,
  type RevocationDetails,
} from "./explain.js";
export {
  changes,
  DEFAULT_CHANGE_BOUNDS,
  type Change,
  type ChangeBounds,
  type EvidenceGap,
  type JsonDifference,
  type TreeContentChanges,
} from "./changes.js";
export { policyMatchesSource, type PolicySourceMatch } from "./policy-source.js";
