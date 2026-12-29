export { BedstoneDO } from "./bedstone-do.js";
export {
  createBedstoneWorker,
  type BedstoneWorkerHandler,
} from "./worker.js";

export {
  CAPABILITY_TOKEN_VERSION,
  extractBearerToken,
  issueCapabilityTokenEd25519,
  issueCapabilityTokenHs256,
  requiredScopeForArtifactKind,
  verifyCapabilityToken,
  type IssueCapabilityTokenInput,
  type VerifyCapabilityTokenRequirements,
} from "./tokens.js";

export {
  createDoBlobStorePort,
  fetchVerifiedBlob,
  formatR2BlobKey,
  hasInlineBlobSync,
  readInlineBlobSync,
  storeBlob,
  writeInlineBlobSync,
} from "./blobs.js";

export {
  buildArtifactSummary,
  buildClaimCheckEvent,
  createCallbackOutboxEmitter,
  createQueueOutboxEmitter,
  extractArtifactRef,
  outboxRowToClaimCheck,
  type OutboxRow,
} from "./events.js";

export {
  initializeSchema,
  SCHEMA_STATEMENTS,
  sqlBlobToUint8Array,
  toExactArrayBuffer,
} from "./schema.js";

export {
  applyRefTreeDiffAndFtsSync,
  applyVerifiedArtifactSync,
  buildExpectedFtsRows,
  buildFileFtsBody,
  decodeSearchableText,
  detectProjectionDivergenceSync,
  querySearchFtsSync,
  readDerivedProjectionSync,
  readRepoStateResponseSync,
  rebuildDerivedProjectionsSync,
  type ApplyVerifiedArtifactInput,
  type FtsRow,
  type SnapshotProjectionResult,
} from "./projection-sql.js";

export {
  bedstoneErrorToHttpStatus,
  CAPABILITY_SCOPES,
  INLINE_BLOB_MAX_BYTES,
  type AdminRequest,
  type ArtifactRowRecord,
  type AuthContext,
  type BedstoneEnv,
  type BedstoneOutboxEmitter,
  type BedstoneQueueBinding,
  type CapabilityScope,
  type CapabilityTokenAlgorithm,
  type CapabilityTokenPayload,
  type CapabilityTokenVerifierConfig,
  type ClaimCheckEvent,
  type DrainOutboxRequest,
  type DrainOutboxResult,
  type ExportBundleResponse,
  type GcStagesRequest,
  type GcStagesResult,
  type GetBlobRequest,
  type GetBlobResponse,
  type GetFileRequest,
  type GetFileResponse,
  type InceptionRequest,
  type PutBlobRequest,
  type PutBlobResponse,
  type ReadRequest,
  type RepoStateResponse,
  type SearchEntityKind,
  type SearchHit,
  type SearchRequest,
  type SearchResponse,
  type SubmitArtifactRequest,
  type SubmitArtifactResponse,
  type VerifyAndRebuildResult,
} from "./types.js";
