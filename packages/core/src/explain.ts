import { extractApprovalAssurance } from "./crypto.js";
import { diffTrees } from "./diff.js";
import { compareUtf16CodeUnits, sha256Hex, utf8Decode, utf8Encode } from "./jcs.js";
import { inspectJson } from "./json-inspect.js";
import { createWebCryptoPort, type BlobStorePort, type CryptoPort } from "./ports.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import type {
  ArtifactKind,
  ApprovalDecision,
  ExplainNextAction,
  FileEntry,
  FileTree,
  KeyAlgorithm,
  VerifiedArtifactEntry,
  VerifiedDelegationAttribution,
  VerifiedRepoState,
} from "./types.js";
import { evaluateStageGatesDetailed } from "./verifier.js";

export const EXPLAIN_SCHEMA_VERSION = 1 as const;
export const DEFAULT_EXPLAIN_MAX_CHANGES = 256 as const;
export const DEFAULT_EXPLAIN_MAX_JSON_BYTES = 65_536 as const;
export const DEFAULT_EXPLAIN_MAX_TEXT_PATCH_BYTES = 16_384 as const;
export const MAX_EXPLAIN_JSON_DEPTH = 32 as const;
const MAX_ARRAY_INDEX_DIFF_LENGTH = 64 as const;
const TEXT_DIFF_CONTEXT_LINES = 3 as const;
/** An absent side of a change counts as this mode, so only other modes on added or removed files are reported. */
const REGULAR_FILE_MODE = "100644" as const;

export type ExplainSource = "local" | "bundle" | "remote";
export type ExplainCheckpointStatus = "verified" | "absent" | "present_unverified";
export type ExplainFreshnessStatus = "pinned" | "unpinned" | "unknown";

export type ExplainEvaluationMode =
  | "open_stage"
  | "historical_promotion"
  | "historical_commit"
  | "decision"
  | "artifact";

export type ExplainStatus =
  | "awaiting_approval"
  | "ready_to_promote"
  | "rejected"
  | "head_advanced"
  | "expired"
  | "superseded"
  | "promoted"
  | "committed"
  | "approved"
  | "target_unavailable"
  | "active"
  | "historical"
  | "recorded"
  | "resolved";

export type ExplainOmittedReason = "binary" | "oversized" | "blob_unavailable";

export interface ExplainBounds {
  readonly maxChanges?: number;
  readonly maxJsonBytes?: number;
  readonly maxTextPatchBytes?: number;
}

export interface ExplainSubject {
  readonly kind: ArtifactKind;
  readonly digest: string;
  readonly seq: number;
  readonly signedAt: number;
  readonly requestedRef?: string;
  readonly targetRef?: string;
  readonly ref?: string;
  readonly stageId?: string;
  readonly stageDigest?: string;
  readonly targetDigest?: string;
  readonly authorIds: readonly string[];
  readonly delegation?: VerifiedDelegationAttribution;
}

export interface ExplainBasis {
  readonly source: ExplainSource;
  readonly evaluation: ExplainEvaluationMode;
  readonly asOfMs: number;
  readonly bedstoneId: string;
  readonly repositoryVerified: true;
  readonly expectedIdMatched: boolean | null;
  readonly checkpoint: ExplainCheckpointStatus;
  readonly checkpointDigest?: string;
  readonly checkpointVersion?: number;
  readonly freshness: ExplainFreshnessStatus;
  readonly baseCommit?: string;
  readonly headMatchesBase?: boolean;
  readonly stagePolicy?: string;
  readonly evaluatedPolicy: string;
  readonly policySignerIds: readonly string[];
  readonly head?: string;
}

export interface ExplainChange {
  readonly path: string;
  readonly pointer?: string;
  readonly before?: unknown;
  readonly after?: unknown;
  readonly beforeSha256?: string;
  readonly afterSha256?: string;
  readonly beforeMode?: string;
  readonly afterMode?: string;
  readonly patch?: string;
  readonly omittedReason?: ExplainOmittedReason;
}

export interface ExplainGate {
  readonly scope: string;
  readonly required: number;
  readonly achieved: number;
  readonly satisfied: boolean;
  readonly distinctFromAuthor: boolean;
  readonly requireWebAuthn: boolean;
  readonly deviceBoundOnly: boolean;
  readonly approvalDigests: readonly string[];
  readonly rejectionDigests: readonly string[];
}

export interface ExplainEvidenceGap {
  readonly code: "target_unavailable" | "blob_unavailable";
  readonly message: string;
  readonly subject?: string;
  readonly path?: string;
  readonly sha256?: string;
}

export interface ExplainPromotionDetail {
  readonly promoteDigest: string;
  readonly seq: number;
  readonly signedAt: number;
  readonly resultingRef: string;
  readonly stageDigest: string;
  readonly stageAuthorIds: readonly string[];
  readonly stageDelegation?: VerifiedDelegationAttribution;
  readonly executorIds: readonly string[];
  readonly governingPolicy: string;
  readonly approvalDigests: readonly string[];
  readonly message?: string;
}

export interface ExplainSurvivingFile {
  readonly path: string;
  readonly sha256: string;
  readonly size: number;
  readonly json?: unknown;
  readonly text?: string;
  readonly omittedReason?: ExplainOmittedReason;
}

export interface ExplainSurvivingRef {
  readonly ref: string;
  readonly head: string;
  readonly files: readonly ExplainSurvivingFile[];
}

export interface ExplainDecisionDetail {
  readonly verdict: ApprovalDecision;
  readonly scope?: string;
  readonly targetDigest: string;
  readonly targetPresent: boolean;
  readonly targetKind?: ArtifactKind;
  readonly targetStatus?: ExplainStatus;
  readonly comment?: string;
  readonly approverIds: readonly string[];
  readonly algorithm: KeyAlgorithm;
  readonly deviceBound: boolean;
  readonly survivingRef?: ExplainSurvivingRef;
}

export interface ExplainResult {
  readonly schemaVersion: typeof EXPLAIN_SCHEMA_VERSION;
  readonly subject: ExplainSubject;
  readonly basis: ExplainBasis;
  readonly changes: readonly ExplainChange[];
  readonly status: ExplainStatus;
  readonly gates: readonly ExplainGate[];
  readonly nextActions: readonly ExplainNextAction[];
  readonly evidenceGaps: readonly ExplainEvidenceGap[];
  readonly truncated: boolean;
  readonly extensions: Readonly<Record<string, unknown>>;
  readonly promotion?: ExplainPromotionDetail;
  readonly decision?: ExplainDecisionDetail;
  readonly details?: Readonly<Record<string, unknown>>;
}

export type ExplainBlobSource =
  | ReadonlyMap<string, Uint8Array>
  | Readonly<Record<string, Uint8Array>>
  | BlobStorePort;

export interface ExplainArtifactInput {
  readonly state: VerifiedRepoState;
  readonly subject: string;
  readonly asOfMs: number;
  readonly source: ExplainSource;
  readonly blobs?: ExplainBlobSource;
  readonly expectedId?: string;
  readonly checkpoint?: ExplainCheckpointStatus;
  readonly checkpointDigest?: string;
  readonly checkpointVersion?: number;
  readonly freshness?: ExplainFreshnessStatus;
  readonly metadataOnly?: boolean;
  readonly bounds?: ExplainBounds;
  readonly crypto?: CryptoPort;
}

function getOwn<T>(
  record: Readonly<Record<string, T>> | undefined,
  key: string,
): T | undefined {
  return record !== undefined && Object.hasOwn(record, key)
    ? record[key]
    : undefined;
}

function isBlobStorePort(source: ExplainBlobSource | undefined): source is BlobStorePort {
  return (
    source !== undefined &&
    !(source instanceof Map) &&
    typeof (source as BlobStorePort).get === "function" &&
    typeof (source as BlobStorePort).has === "function"
  );
}

function isReadonlyBlobMap(
  source: ExplainBlobSource,
): source is ReadonlyMap<string, Uint8Array> {
  return source instanceof Map;
}

async function readRawBlob(
  source: ExplainBlobSource | undefined,
  sha256: string,
): Promise<Uint8Array | null> {
  if (source === undefined) {
    return null;
  }
  if (isReadonlyBlobMap(source)) {
    return source.get(sha256) ?? null;
  }
  if (isBlobStorePort(source)) {
    return source.get(sha256);
  }
  return getOwn(source, sha256) ?? null;
}

async function loadVerifiedBlob(
  path: string,
  entry: FileEntry,
  source: ExplainBlobSource | undefined,
  metadataOnly: boolean,
  cryptoPort: CryptoPort,
): Promise<Result<Uint8Array | null, BedstoneError>> {
  if (metadataOnly || source === undefined) {
    return ok(null);
  }
  const bytes = await readRawBlob(source, entry.sha256);
  if (bytes === null) {
    return ok(null);
  }
  if (bytes.byteLength !== entry.size) {
    return err({
      code: "DigestMismatch",
      message: `Blob size mismatch for "${path}": expected ${entry.size}, got ${bytes.byteLength}`,
      expected: String(entry.size),
      actual: String(bytes.byteLength),
      target: `blob:${path}`,
    });
  }
  const actualSha = await sha256Hex(bytes, cryptoPort);
  if (actualSha !== entry.sha256) {
    return err({
      code: "DigestMismatch",
      message: `Blob SHA-256 digest mismatch for "${path}"`,
      expected: entry.sha256,
      actual: actualSha,
      target: `blob:${path}`,
    });
  }
  return ok(bytes);
}

function resolveTreeAtArtifact(
  state: VerifiedRepoState,
  targetDigest: string,
): FileTree {
  const treeMap = new Map<string, FileTree>();
  for (const item of state.artifacts) {
    const a = item.artifact;
    let tree: FileTree;
    if (a.kind === "inception") {
      tree = a.initial_tree ?? {};
    } else if (a.kind === "commit" || a.kind === "stage") {
      tree = a.tree;
    } else if (a.kind === "promote") {
      if (a.tree !== undefined) {
        tree = a.tree;
      } else {
        const st = getOwn(state.stages, a.stage_digest);
        tree = st ? st.tree : (treeMap.get(a.parents[0]!) ?? {});
      }
    } else {
      tree = treeMap.get(a.parents[0]!) ?? {};
    }
    treeMap.set(item.digest, tree);
    if (item.digest === targetDigest) {
      return tree;
    }
  }
  return {};
}

function resolveSubject(
  state: VerifiedRepoState,
  subject: string,
): Result<
  { readonly entry: VerifiedArtifactEntry; readonly requestedRef?: string },
  BedstoneError
> {
  if (typeof subject !== "string" || subject.trim().length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Explain subject must be a non-empty artifact digest or ref name",
      path: "subject",
    });
  }
  const exactEntry = getOwn(state.artifactByDigest, subject);
  if (exactEntry !== undefined) {
    return ok({ entry: exactEntry });
  }
  const prefixMatches = /^[0-9a-f]{4,63}$/.test(subject)
    ? state.artifacts.filter((item) => item.digest.startsWith(subject))
    : [];
  // A full-length digest never names a ref, so a ref cannot stand in for an absent artifact.
  const refHead = /^[0-9a-f]{64}$/.test(subject) ? undefined : getOwn(state.refs, subject);
  if (refHead !== undefined) {
    if (prefixMatches.some((item) => item.digest !== refHead)) {
      return err({
        code: "InvalidManifest",
        message: `Ambiguous subject "${subject}" is both a ref name and a prefix of another artifact digest; pass a full 64-hex digest`,
        path: "subject",
      });
    }
    const headEntry = getOwn(state.artifactByDigest, refHead);
    if (headEntry === undefined) {
      return err({
        code: "CorruptProjection",
        message: `Ref "${subject}" points to missing artifact "${refHead}"`,
        field: "refs",
        actual: refHead,
      });
    }
    return ok({ entry: headEntry, requestedRef: subject });
  }
  if (prefixMatches.length === 1) {
    return ok({ entry: prefixMatches[0]! });
  }
  if (prefixMatches.length > 1) {
    return err({
      code: "InvalidManifest",
      message: `Ambiguous digest prefix "${subject}" matches ${prefixMatches.length} artifacts`,
      path: "subject",
    });
  }
  return err({
    code: "BindingMismatch",
    message: `Subject "${subject}" does not match any verified artifact digest or ref in repository "${state.bedstoneId}"`,
    field: "subject",
    actual: subject,
  });
}

function containsNulByte(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] === 0) return true;
  }
  return false;
}

function decodeUtf8TextIfNotBinary(bytes: Uint8Array): string | null {
  if (containsNulByte(bytes)) {
    return null;
  }
  const decoded = utf8Decode(bytes);
  if (!decoded.ok) {
    return null;
  }
  return decoded.value;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function jsonDeepEqual(a: unknown, b: unknown): boolean {
  if (a === b) {
    return true;
  }
  if (typeof a !== typeof b || a === null || b === null) {
    return false;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) {
      return false;
    }
    for (let i = 0; i < a.length; i++) {
      if (!jsonDeepEqual(a[i], b[i])) return false;
    }
    return true;
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) {
      return false;
    }
    for (const k of keysA) {
      if (!Object.hasOwn(b, k) || !jsonDeepEqual(a[k], b[k])) {
        return false;
      }
    }
    return true;
  }
  return false;
}

function escapeJsonPointerToken(token: string): string {
  return token.replace(/~/g, "~0").replace(/\//g, "~1");
}

type ChangeSideFields = Pick<
  ExplainChange,
  "beforeSha256" | "afterSha256" | "beforeMode" | "afterMode"
>;

function describeChangeSides(
  before: FileEntry | undefined,
  after: FileEntry | undefined,
): ChangeSideFields {
  const modeChanged =
    (before?.mode ?? REGULAR_FILE_MODE) !== (after?.mode ?? REGULAR_FILE_MODE);
  return {
    ...(before !== undefined ? { beforeSha256: before.sha256 } : {}),
    ...(after !== undefined ? { afterSha256: after.sha256 } : {}),
    ...(modeChanged && before !== undefined ? { beforeMode: before.mode } : {}),
    ...(modeChanged && after !== undefined ? { afterMode: after.mode } : {}),
  };
}

function collectJsonPointerDiffs(
  path: string,
  pointer: string,
  before: unknown,
  after: unknown,
  sideFields: ChangeSideFields,
  depth: number,
  maxChanges: number,
  out: ExplainChange[],
): { readonly truncated: boolean } {
  if (jsonDeepEqual(before, after)) {
    return { truncated: false };
  }

  if (
    depth < MAX_EXPLAIN_JSON_DEPTH &&
    isPlainObject(before) &&
    isPlainObject(after)
  ) {
    const keySet = new Set<string>([...Object.keys(before), ...Object.keys(after)]);
    const sortedKeys = Array.from(keySet).sort(compareUtf16CodeUnits);
    for (const k of sortedKeys) {
      const hasBefore = Object.hasOwn(before, k);
      const hasAfter = Object.hasOwn(after, k);
      const childPointer = `${pointer}/${escapeJsonPointerToken(k)}`;
      if (hasBefore && !hasAfter) {
        if (out.length >= maxChanges) {
          return { truncated: true };
        }
        out.push({
          path,
          pointer: childPointer,
          before: before[k],
          ...sideFields,
        });
      } else if (!hasBefore && hasAfter) {
        if (out.length >= maxChanges) {
          return { truncated: true };
        }
        out.push({
          path,
          pointer: childPointer,
          after: after[k],
          ...sideFields,
        });
      } else if (hasBefore && hasAfter) {
        const sub = collectJsonPointerDiffs(
          path,
          childPointer,
          before[k],
          after[k],
          sideFields,
          depth + 1,
          maxChanges,
          out,
        );
        if (sub.truncated) {
          return { truncated: true };
        }
      }
    }
    return { truncated: false };
  }

  if (
    depth < MAX_EXPLAIN_JSON_DEPTH &&
    Array.isArray(before) &&
    Array.isArray(after) &&
    Math.max(before.length, after.length) <= MAX_ARRAY_INDEX_DIFF_LENGTH
  ) {
    const maxLen = Math.max(before.length, after.length);
    for (let i = 0; i < maxLen; i++) {
      const childPointer = `${pointer}/${i}`;
      if (i >= after.length) {
        if (out.length >= maxChanges) {
          return { truncated: true };
        }
        out.push({
          path,
          pointer: childPointer,
          before: before[i],
          ...sideFields,
        });
      } else if (i >= before.length) {
        if (out.length >= maxChanges) {
          return { truncated: true };
        }
        out.push({
          path,
          pointer: childPointer,
          after: after[i],
          ...sideFields,
        });
      } else {
        const sub = collectJsonPointerDiffs(
          path,
          childPointer,
          before[i],
          after[i],
          sideFields,
          depth + 1,
          maxChanges,
          out,
        );
        if (sub.truncated) {
          return { truncated: true };
        }
      }
    }
    return { truncated: false };
  }

  if (out.length >= maxChanges) {
    return { truncated: true };
  }
  out.push({
    path,
    pointer,
    before,
    after,
    ...sideFields,
  });
  return { truncated: false };
}

function splitLinesDeterministic(text: string): string[] {
  if (text.length === 0) return [];
  const normalized = text.endsWith("\n") ? text.slice(0, -1) : text;
  return normalized.split("\n");
}

function buildBoundedTextPatch(
  beforeText: string | null,
  afterText: string | null,
  maxBytes: number,
): string | null {
  const beforeLines = beforeText !== null ? splitLinesDeterministic(beforeText) : [];
  const afterLines = afterText !== null ? splitLinesDeterministic(afterText) : [];

  let prefix = 0;
  const minLen = Math.min(beforeLines.length, afterLines.length);
  while (prefix < minLen && beforeLines[prefix] === afterLines[prefix]) {
    prefix++;
  }

  let suffix = 0;
  while (
    suffix < beforeLines.length - prefix &&
    suffix < afterLines.length - prefix &&
    beforeLines[beforeLines.length - 1 - suffix] ===
      afterLines[afterLines.length - 1 - suffix]
  ) {
    suffix++;
  }

  const beforeChangedEnd = beforeLines.length - suffix;
  const afterChangedEnd = afterLines.length - suffix;

  const ctxStart = Math.max(0, prefix - TEXT_DIFF_CONTEXT_LINES);
  const beforeCtxEnd = Math.min(
    beforeLines.length,
    beforeChangedEnd + TEXT_DIFF_CONTEXT_LINES,
  );
  const afterCtxEnd = Math.min(
    afterLines.length,
    afterChangedEnd + TEXT_DIFF_CONTEXT_LINES,
  );

  const beforeCount = beforeCtxEnd - ctxStart;
  const afterCount = afterCtxEnd - ctxStart;
  const header = `@@ -${ctxStart + 1},${beforeCount} +${ctxStart + 1},${afterCount} @@`;
  const patchLines: string[] = [header];

  for (let i = ctxStart; i < prefix; i++) {
    patchLines.push(` ${beforeLines[i]!}`);
  }
  for (let i = prefix; i < beforeChangedEnd; i++) {
    patchLines.push(`-${beforeLines[i]!}`);
  }
  for (let i = prefix; i < afterChangedEnd; i++) {
    patchLines.push(`+${afterLines[i]!}`);
  }
  for (let i = beforeChangedEnd; i < beforeCtxEnd; i++) {
    patchLines.push(` ${beforeLines[i]!}`);
  }

  const patch = patchLines.join("\n");
  if (utf8Encode(patch).byteLength > maxBytes) {
    return null;
  }
  return patch;
}

function tryParseBoundedJson(
  text: string,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly oversized?: boolean } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false };
  }
  const { depth, lossless } = inspectJson(text);
  if (depth > MAX_EXPLAIN_JSON_DEPTH) {
    return { ok: false, oversized: true };
  }
  if (!lossless) {
    return { ok: false };
  }
  return { ok: true, value: parsed };
}

interface ComputedChanges {
  readonly changes: readonly ExplainChange[];
  readonly evidenceGaps: readonly ExplainEvidenceGap[];
  readonly truncated: boolean;
}

async function computeBoundedChanges(
  beforeTree: FileTree,
  afterTree: FileTree,
  blobs: ExplainBlobSource | undefined,
  metadataOnly: boolean,
  bounds: {
    readonly maxChanges: number;
    readonly maxJsonBytes: number;
    readonly maxTextPatchBytes: number;
  },
  cryptoPort: CryptoPort,
): Promise<Result<ComputedChanges, BedstoneError>> {
  const diff = diffTrees(beforeTree, afterTree);
  const changes: ExplainChange[] = [];
  const evidenceGaps: ExplainEvidenceGap[] = [];
  let truncated = false;

  for (const entry of diff.entries) {
    if (changes.length >= bounds.maxChanges) {
      truncated = true;
      break;
    }

    const sideFields = describeChangeSides(entry.before, entry.after);
    if (
      entry.before !== undefined &&
      entry.after !== undefined &&
      entry.before.sha256 === entry.after.sha256 &&
      entry.before.size === entry.after.size
    ) {
      changes.push({ path: entry.path, ...sideFields });
      continue;
    }

    const beforeBlobRes = entry.before
      ? await loadVerifiedBlob(entry.path, entry.before, blobs, metadataOnly, cryptoPort)
      : ok(null);
    if (!beforeBlobRes.ok) return beforeBlobRes;

    const afterBlobRes = entry.after
      ? await loadVerifiedBlob(entry.path, entry.after, blobs, metadataOnly, cryptoPort)
      : ok(null);
    if (!afterBlobRes.ok) return afterBlobRes;

    const beforeBytes = beforeBlobRes.value;
    const afterBytes = afterBlobRes.value;

    const beforeMissing = entry.before !== undefined && beforeBytes === null;
    const afterMissing = entry.after !== undefined && afterBytes === null;

    if (beforeMissing || afterMissing) {
      changes.push({
        path: entry.path,
        ...sideFields,
        omittedReason: "blob_unavailable",
      });
      const missingSha = afterMissing ? entry.after?.sha256 : entry.before?.sha256;
      evidenceGaps.push({
        code: "blob_unavailable",
        path: entry.path,
        ...(missingSha !== undefined ? { sha256: missingSha } : {}),
        message: metadataOnly
          ? `Blob content for "${entry.path}" was omitted in metadata-only view; only file hashes are reported.`
          : `Blob content for "${entry.path}" is unavailable; only file hashes are reported.`,
      });
      continue;
    }

    const beforeText = beforeBytes !== null ? decodeUtf8TextIfNotBinary(beforeBytes) : null;
    const afterText = afterBytes !== null ? decodeUtf8TextIfNotBinary(afterBytes) : null;

    const isBinary =
      (beforeBytes !== null && beforeText === null) ||
      (afterBytes !== null && afterText === null);
    if (isBinary) {
      changes.push({
        path: entry.path,
        ...sideFields,
        omittedReason: "binary",
      });
      continue;
    }

    const isJsonPath = entry.path.toLowerCase().endsWith(".json");
    if (isJsonPath) {
      const jsonTooLarge =
        (beforeBytes !== null && beforeBytes.byteLength > bounds.maxJsonBytes) ||
        (afterBytes !== null && afterBytes.byteLength > bounds.maxJsonBytes);
      if (jsonTooLarge) {
        changes.push({
          path: entry.path,
          ...sideFields,
          omittedReason: "oversized",
        });
        truncated = true;
        continue;
      }

      const parsedBefore = beforeText !== null ? tryParseBoundedJson(beforeText) : null;
      const parsedAfter = afterText !== null ? tryParseBoundedJson(afterText) : null;

      if (
        (parsedBefore !== null && !parsedBefore.ok && parsedBefore.oversized) ||
        (parsedAfter !== null && !parsedAfter.ok && parsedAfter.oversized)
      ) {
        changes.push({
          path: entry.path,
          ...sideFields,
          omittedReason: "oversized",
        });
        truncated = true;
        continue;
      }

      if (
        (parsedBefore === null || parsedBefore.ok) &&
        (parsedAfter === null || parsedAfter.ok)
      ) {
        if (parsedBefore !== null && parsedAfter !== null && parsedBefore.ok && parsedAfter.ok) {
          if (jsonDeepEqual(parsedBefore.value, parsedAfter.value)) {
            if (beforeText !== afterText) {
              const patch = buildBoundedTextPatch(
                beforeText,
                afterText,
                bounds.maxTextPatchBytes,
              );
              if (patch === null) {
                changes.push({
                  path: entry.path,
                  ...sideFields,
                  omittedReason: "oversized",
                });
                truncated = true;
              } else {
                changes.push({
                  path: entry.path,
                  ...sideFields,
                  patch,
                });
              }
            } else {
              changes.push({
                path: entry.path,
                pointer: "",
                before: parsedBefore.value,
                after: parsedAfter.value,
                ...sideFields,
              });
            }
          } else {
            const sub = collectJsonPointerDiffs(
              entry.path,
              "",
              parsedBefore.value,
              parsedAfter.value,
              sideFields,
              0,
              bounds.maxChanges,
              changes,
            );
            if (sub.truncated) {
              truncated = true;
              break;
            }
          }
          continue;
        }
        if (parsedBefore === null && parsedAfter !== null && parsedAfter.ok) {
          changes.push({
            path: entry.path,
            pointer: "",
            after: parsedAfter.value,
            ...sideFields,
          });
          continue;
        }
        if (parsedBefore !== null && parsedBefore.ok && parsedAfter === null) {
          changes.push({
            path: entry.path,
            pointer: "",
            before: parsedBefore.value,
            ...sideFields,
          });
          continue;
        }
      }
      // JSON that does not parse, or that parsing would alter, falls through to a bounded text patch
    }

    const textTooLarge =
      (beforeBytes !== null && beforeBytes.byteLength > bounds.maxTextPatchBytes) ||
      (afterBytes !== null && afterBytes.byteLength > bounds.maxTextPatchBytes);
    if (textTooLarge) {
      changes.push({
        path: entry.path,
        ...sideFields,
        omittedReason: "oversized",
      });
      truncated = true;
      continue;
    }

    const patch = buildBoundedTextPatch(
      beforeText,
      afterText,
      bounds.maxTextPatchBytes,
    );
    if (patch === null) {
      changes.push({
        path: entry.path,
        ...sideFields,
        omittedReason: "oversized",
      });
      truncated = true;
    } else {
      changes.push({
        path: entry.path,
        ...sideFields,
        patch,
      });
    }
  }

  return ok({ changes, evidenceGaps, truncated });
}

async function inspectSurvivingRef(
  state: VerifiedRepoState,
  preferredRef: string,
  blobs: ExplainBlobSource | undefined,
  metadataOnly: boolean,
  bounds: {
    readonly maxChanges: number;
    readonly maxJsonBytes: number;
    readonly maxTextPatchBytes: number;
  },
  cryptoPort: CryptoPort,
): Promise<
  Result<
    {
      readonly survivingRef?: ExplainSurvivingRef;
      readonly evidenceGaps: readonly ExplainEvidenceGap[];
      readonly truncated: boolean;
    },
    BedstoneError
  >
> {
  const refName =
    getOwn(state.refs, preferredRef) !== undefined
      ? preferredRef
      : getOwn(state.refs, "main") !== undefined
        ? "main"
        : undefined;
  if (refName === undefined) {
    return ok({ evidenceGaps: [], truncated: false });
  }
  const head = state.refs[refName]!;
  const tree = getOwn(state.trees, refName) ?? {};
  const sortedPaths = Object.keys(tree).sort(compareUtf16CodeUnits);

  const files: ExplainSurvivingFile[] = [];
  const evidenceGaps: ExplainEvidenceGap[] = [];
  let truncated = false;

  for (const path of sortedPaths) {
    if (files.length >= bounds.maxChanges) {
      truncated = true;
      break;
    }
    const entry = tree[path]!;
    const bytesRes = await loadVerifiedBlob(path, entry, blobs, metadataOnly, cryptoPort);
    if (!bytesRes.ok) return bytesRes;
    const bytes = bytesRes.value;
    if (bytes === null) {
      files.push({
        path,
        sha256: entry.sha256,
        size: entry.size,
        omittedReason: "blob_unavailable",
      });
      evidenceGaps.push({
        code: "blob_unavailable",
        path,
        sha256: entry.sha256,
        message: metadataOnly
          ? `Surviving file "${path}" on ref "${refName}" was omitted in metadata-only view; only its hash is reported.`
          : `Surviving file "${path}" on ref "${refName}" is unavailable; only its hash is reported.`,
      });
      continue;
    }
    const text = decodeUtf8TextIfNotBinary(bytes);
    if (text === null) {
      files.push({
        path,
        sha256: entry.sha256,
        size: entry.size,
        omittedReason: "binary",
      });
      continue;
    }
    if (path.toLowerCase().endsWith(".json")) {
      if (bytes.byteLength > bounds.maxJsonBytes) {
        files.push({
          path,
          sha256: entry.sha256,
          size: entry.size,
          omittedReason: "oversized",
        });
        truncated = true;
        continue;
      }
      const parsed = tryParseBoundedJson(text);
      if (parsed.ok) {
        files.push({
          path,
          sha256: entry.sha256,
          size: entry.size,
          json: parsed.value,
        });
        continue;
      }
      if (parsed.oversized) {
        files.push({
          path,
          sha256: entry.sha256,
          size: entry.size,
          omittedReason: "oversized",
        });
        truncated = true;
        continue;
      }
    }
    if (bytes.byteLength > bounds.maxTextPatchBytes) {
      files.push({
        path,
        sha256: entry.sha256,
        size: entry.size,
        omittedReason: "oversized",
      });
      truncated = true;
      continue;
    }
    files.push({
      path,
      sha256: entry.sha256,
      size: entry.size,
      text,
    });
  }

  return ok({
    survivingRef: { ref: refName, head, files },
    evidenceGaps,
    truncated,
  });
}

function getPolicySignerIds(
  state: VerifiedRepoState,
  policyDigest: string,
): readonly string[] {
  const entry = getOwn(state.artifactByDigest, policyDigest);
  return entry ? [...entry.verifiedSigners] : [];
}

function toExplainGates(
  gates: readonly {
    readonly scope: string;
    readonly required: number;
    readonly achieved: number;
    readonly satisfied: boolean;
    readonly distinctFromAuthor: boolean;
    readonly requireWebAuthn: boolean;
    readonly deviceBoundOnly: boolean;
    readonly approvalDigests: readonly string[];
    readonly rejectionDigests: readonly string[];
  }[],
): readonly ExplainGate[] {
  return gates.map((g) => ({
    scope: g.scope,
    required: g.required,
    achieved: g.achieved,
    satisfied: g.satisfied,
    distinctFromAuthor: g.distinctFromAuthor,
    requireWebAuthn: g.requireWebAuthn,
    deviceBoundOnly: g.deviceBoundOnly,
    approvalDigests: [...g.approvalDigests],
    rejectionDigests: [...g.rejectionDigests],
  }));
}

function validatePositiveBound(
  value: number | undefined,
  fallback: number,
  name: string,
): Result<number, BedstoneError> {
  if (value === undefined) return ok(fallback);
  if (!Number.isSafeInteger(value) || value < 1) {
    return err({
      code: "InvalidManifest",
      message: `bounds.${name} must be a positive safe integer`,
      path: `bounds.${name}`,
    });
  }
  return ok(value);
}

/**
 * Pure, read-only, deterministic explanation of a verified Bedstone artifact or mutable ref.
 * Independent implementations given the same verified repository state, blobs, trust anchors,
 * bounds, and explicit `asOfMs` produce identical factual conclusions.
 */
export async function explainArtifact(
  input: ExplainArtifactInput,
): Promise<Result<ExplainResult, BedstoneError>> {
  const { state, asOfMs, source } = input;
  if (!Number.isSafeInteger(asOfMs) || asOfMs < 0) {
    return err({
      code: "InvalidManifest",
      message: "asOfMs must be a non-negative safe integer",
      path: "asOfMs",
    });
  }

  const maxChangesRes = validatePositiveBound(
    input.bounds?.maxChanges,
    DEFAULT_EXPLAIN_MAX_CHANGES,
    "maxChanges",
  );
  if (!maxChangesRes.ok) return maxChangesRes;
  const maxJsonBytesRes = validatePositiveBound(
    input.bounds?.maxJsonBytes,
    DEFAULT_EXPLAIN_MAX_JSON_BYTES,
    "maxJsonBytes",
  );
  if (!maxJsonBytesRes.ok) return maxJsonBytesRes;
  const maxTextPatchBytesRes = validatePositiveBound(
    input.bounds?.maxTextPatchBytes,
    DEFAULT_EXPLAIN_MAX_TEXT_PATCH_BYTES,
    "maxTextPatchBytes",
  );
  if (!maxTextPatchBytesRes.ok) return maxTextPatchBytesRes;

  const bounds = {
    maxChanges: maxChangesRes.value,
    maxJsonBytes: maxJsonBytesRes.value,
    maxTextPatchBytes: maxTextPatchBytesRes.value,
  };

  let expectedIdMatched: boolean | null = null;
  if (input.expectedId !== undefined) {
    if (input.expectedId !== state.bedstoneId) {
      return err({
        code: "DigestMismatch",
        message: `Expected repository ID "${input.expectedId}", got "${state.bedstoneId}"`,
        expected: input.expectedId,
        actual: state.bedstoneId,
        target: "inception",
      });
    }
    expectedIdMatched = true;
  }

  const resolvedRes = resolveSubject(state, input.subject);
  if (!resolvedRes.ok) {
    return resolvedRes;
  }
  const { entry, requestedRef } = resolvedRes.value;
  const { artifact, digest, seq, verifiedSigners, delegation } = entry;
  const cryptoPort = input.crypto ?? createWebCryptoPort();
  const metadataOnly = input.metadataOnly === true;
  const checkpoint: ExplainCheckpointStatus = input.checkpoint ?? "absent";
  const freshness: ExplainFreshnessStatus = input.freshness ?? "unknown";

  const makeBasis = (
    evaluation: ExplainEvaluationMode,
    extra: Omit<
      ExplainBasis,
      | "source"
      | "evaluation"
      | "asOfMs"
      | "bedstoneId"
      | "repositoryVerified"
      | "expectedIdMatched"
      | "checkpoint"
      | "checkpointDigest"
      | "checkpointVersion"
      | "freshness"
    >,
  ): ExplainBasis => ({
    source,
    evaluation,
    asOfMs,
    bedstoneId: state.bedstoneId,
    repositoryVerified: true as const,
    expectedIdMatched,
    checkpoint,
    ...(input.checkpointDigest !== undefined
      ? { checkpointDigest: input.checkpointDigest }
      : {}),
    ...(input.checkpointVersion !== undefined
      ? { checkpointVersion: input.checkpointVersion }
      : {}),
    freshness,
    ...extra,
  });

  const evaluateHistoricalPromotion = async (
    promoteEntry: VerifiedArtifactEntry,
    subjectOverride?: ExplainSubject,
  ): Promise<Result<ExplainResult, BedstoneError>> => {
    const promoteArt = promoteEntry.artifact;
    if (promoteArt.kind !== "promote") {
      return err({
        code: "CorruptProjection",
        message: `Expected promote artifact at "${promoteEntry.digest}", got "${promoteArt.kind}"`,
        field: "promotedByDigest",
      });
    }
    const parentDigest = promoteArt.parents[0]!;
    const governingPolicyDigest =
      getOwn(state.policyDigestAtArtifact, promoteEntry.digest) ??
      promoteArt.policy_ref ??
      state.inceptionDigest;
    const stageProj = getOwn(state.stages, promoteArt.stage_digest);
    const beforeTree = resolveTreeAtArtifact(state, parentDigest);
    const afterTree = resolveTreeAtArtifact(state, promoteEntry.digest);

    const changesRes = await computeBoundedChanges(
      beforeTree,
      afterTree,
      input.blobs,
      metadataOnly,
      bounds,
      cryptoPort,
    );
    if (!changesRes.ok) return changesRes;

    let gates: readonly ExplainGate[] = [];
    if (stageProj !== undefined) {
      const gateRes = evaluateStageGatesDetailed(state, {
        stageDigest: promoteArt.stage_digest,
        targetRef: promoteArt.ref,
        asOfMs: promoteArt.signed_at,
        policyDigest: governingPolicyDigest,
        maxSeq: promoteEntry.seq,
        explicitApprovalDigests: promoteArt.approval_digests ?? [],
      });
      if (!gateRes.ok) return gateRes;
      gates = toExplainGates(gateRes.value.gates);
    }

    const subject: ExplainSubject = subjectOverride ?? {
      kind: "promote",
      digest: promoteEntry.digest,
      seq: promoteEntry.seq,
      signedAt: promoteArt.signed_at,
      ...(requestedRef !== undefined ? { requestedRef } : {}),
      ref: promoteArt.ref,
      stageDigest: promoteArt.stage_digest,
      authorIds: [...promoteEntry.verifiedSigners],
      ...(promoteEntry.delegation !== undefined
        ? { delegation: promoteEntry.delegation }
        : {}),
    };

    const promotion: ExplainPromotionDetail = {
      promoteDigest: promoteEntry.digest,
      seq: promoteEntry.seq,
      signedAt: promoteArt.signed_at,
      resultingRef: promoteArt.ref,
      stageDigest: promoteArt.stage_digest,
      stageAuthorIds: stageProj ? [...stageProj.authorIds] : [],
      ...(stageProj?.delegation !== undefined
        ? { stageDelegation: stageProj.delegation }
        : {}),
      executorIds: [...promoteEntry.verifiedSigners],
      governingPolicy: governingPolicyDigest,
      approvalDigests: [...(promoteArt.approval_digests ?? [])],
      ...(promoteArt.message !== undefined ? { message: promoteArt.message } : {}),
    };

    return ok({
      schemaVersion: EXPLAIN_SCHEMA_VERSION,
      subject,
      basis: makeBasis("historical_promotion", {
        baseCommit: parentDigest,
        ...(stageProj !== undefined ? { stagePolicy: stageProj.policyRef } : {}),
        evaluatedPolicy: governingPolicyDigest,
        policySignerIds: getPolicySignerIds(state, governingPolicyDigest),
        head: promoteEntry.digest,
      }),
      changes: changesRes.value.changes,
      status: "promoted",
      gates,
      nextActions: [],
      evidenceGaps: changesRes.value.evidenceGaps,
      truncated: changesRes.value.truncated,
      extensions: {},
      promotion,
    });
  };

  switch (artifact.kind) {
    case "stage": {
      const stageProj = getOwn(state.stages, digest);
      if (!stageProj) {
        return err({
          code: "CorruptProjection",
          message: `Stage projection missing for verified stage "${digest}"`,
          field: "stages",
        });
      }
      const targetRef = stageProj.targetRef ?? "main";
      const stageSubject: ExplainSubject = {
        kind: "stage",
        digest,
        seq,
        signedAt: artifact.signed_at,
        ...(requestedRef !== undefined ? { requestedRef } : {}),
        targetRef,
        stageId: stageProj.stageId,
        authorIds: [...verifiedSigners],
        ...(delegation !== undefined ? { delegation } : {}),
      };

      // Promoted stages are explained via their immutable historical promotion record
      if (stageProj.status === "promoted" && stageProj.promotedByDigest !== undefined) {
        const promoteEntry = getOwn(state.artifactByDigest, stageProj.promotedByDigest);
        if (promoteEntry !== undefined) {
          return evaluateHistoricalPromotion(promoteEntry, stageSubject);
        }
      }

      const head = getOwn(state.refs, targetRef);
      const headMatchesBase = head !== undefined && head === stageProj.baseCommit;
      const evaluatedPolicy = state.activePolicyDigest;
      const gateRes = evaluateStageGatesDetailed(state, {
        stageDigest: digest,
        targetRef,
        asOfMs,
      });
      if (!gateRes.ok) return gateRes;

      const beforeTree = resolveTreeAtArtifact(state, stageProj.baseCommit);
      const changesRes = await computeBoundedChanges(
        beforeTree,
        stageProj.tree,
        input.blobs,
        metadataOnly,
        bounds,
        cryptoPort,
      );
      if (!changesRes.ok) return changesRes;

      const isExpired =
        stageProj.ttlMs !== undefined &&
        stageProj.signedAt + stageProj.ttlMs <= asOfMs;

      let status: ExplainStatus;
      let nextActions: ExplainNextAction[];
      if (stageProj.status === "superseded") {
        status = "superseded";
        nextActions =
          head !== undefined ? [{ kind: "restage", ref: targetRef, head }] : [];
      } else if (isExpired) {
        status = "expired";
        nextActions =
          head !== undefined ? [{ kind: "restage", ref: targetRef, head }] : [];
      } else if (head !== undefined && !headMatchesBase) {
        status = "head_advanced";
        nextActions = [{ kind: "restage", ref: targetRef, head }];
      } else if (
        gateRes.value.hasActiveGateRejection ||
        gateRes.value.hasActiveUngatedRejection
      ) {
        status = "rejected";
        nextActions = [];
      } else if (!gateRes.value.ready) {
        status = "awaiting_approval";
        nextActions = gateRes.value.missingScopes.map((scope) => ({
          kind: "request_approval" as const,
          scope,
        }));
      } else {
        status = "ready_to_promote";
        nextActions = [{ kind: "promote", stageDigest: digest }];
      }

      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: stageSubject,
        basis: makeBasis("open_stage", {
          baseCommit: stageProj.baseCommit,
          headMatchesBase,
          stagePolicy: stageProj.policyRef,
          evaluatedPolicy,
          policySignerIds: getPolicySignerIds(state, evaluatedPolicy),
          ...(head !== undefined ? { head } : {}),
        }),
        changes: changesRes.value.changes,
        status,
        gates: toExplainGates(gateRes.value.gates),
        nextActions,
        evidenceGaps: changesRes.value.evidenceGaps,
        truncated: changesRes.value.truncated,
        extensions: {},
      });
    }

    case "promote": {
      return evaluateHistoricalPromotion(entry);
    }

    case "commit": {
      const parentDigest = artifact.parents[0]!;
      const governingPolicy =
        getOwn(state.policyDigestAtArtifact, digest) ??
        artifact.policy_ref ??
        state.inceptionDigest;
      const beforeTree = resolveTreeAtArtifact(state, parentDigest);
      const changesRes = await computeBoundedChanges(
        beforeTree,
        artifact.tree,
        input.blobs,
        metadataOnly,
        bounds,
        cryptoPort,
      );
      if (!changesRes.ok) return changesRes;

      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: {
          kind: "commit",
          digest,
          seq,
          signedAt: artifact.signed_at,
          ...(requestedRef !== undefined ? { requestedRef } : {}),
          ref: artifact.ref,
          authorIds: [...verifiedSigners],
          ...(delegation !== undefined ? { delegation } : {}),
        },
        basis: makeBasis("historical_commit", {
          baseCommit: parentDigest,
          evaluatedPolicy: governingPolicy,
          policySignerIds: getPolicySignerIds(state, governingPolicy),
          head: digest,
        }),
        changes: changesRes.value.changes,
        status: "committed",
        gates: [],
        nextActions: [],
        evidenceGaps: changesRes.value.evidenceGaps,
        truncated: changesRes.value.truncated,
        extensions: {},
        details: {
          message: artifact.message,
          parents: [...artifact.parents],
          treeDigest: artifact.tree_digest,
          ...(artifact.trailers !== undefined ? { trailers: artifact.trailers } : {}),
        },
      });
    }

    case "approval": {
      const assurance = extractApprovalAssurance(artifact);
      const targetEntry = getOwn(state.artifactByDigest, artifact.target_digest);
      const targetStage = getOwn(state.stages, artifact.target_digest);
      const preferredRef = targetStage?.targetRef ?? "main";
      const survivingRes = await inspectSurvivingRef(
        state,
        preferredRef,
        input.blobs,
        metadataOnly,
        bounds,
        cryptoPort,
      );
      if (!survivingRes.ok) return survivingRes;

      const evidenceGaps: ExplainEvidenceGap[] = [];
      let truncated = survivingRes.value.truncated;

      if (targetEntry === undefined) {
        evidenceGaps.push({
          code: "target_unavailable",
          subject: artifact.target_digest,
          message: `Target artifact ${artifact.target_digest} is not present in the verified repository history; proposed changes are unknown and the reason for its absence cannot be established from this evidence alone.`,
        });
        evidenceGaps.push(...survivingRes.value.evidenceGaps);

        const head = survivingRes.value.survivingRef?.head;
        return ok({
          schemaVersion: EXPLAIN_SCHEMA_VERSION,
          subject: {
            kind: "approval",
            digest,
            seq,
            signedAt: artifact.signed_at,
            ...(requestedRef !== undefined ? { requestedRef } : {}),
            targetDigest: artifact.target_digest,
            authorIds: [...verifiedSigners],
          },
          basis: makeBasis("decision", {
            evaluatedPolicy: artifact.policy_ref,
            policySignerIds: getPolicySignerIds(state, artifact.policy_ref),
            ...(head !== undefined ? { head } : {}),
          }),
          changes: [],
          status: "target_unavailable",
          gates: [],
          nextActions: [],
          evidenceGaps,
          truncated,
          extensions: {},
          decision: {
            verdict: artifact.decision,
            ...(artifact.scope !== undefined ? { scope: artifact.scope } : {}),
            targetDigest: artifact.target_digest,
            targetPresent: false,
            ...(artifact.comment !== undefined ? { comment: artifact.comment } : {}),
            approverIds: [...verifiedSigners],
            algorithm: assurance.algorithm,
            deviceBound: assurance.deviceBound,
            ...(survivingRes.value.survivingRef !== undefined
              ? { survivingRef: survivingRes.value.survivingRef }
              : {}),
          },
        });
      }

      // Target artifact is present
      let changes: readonly ExplainChange[] = [];
      let gates: readonly ExplainGate[] = [];
      let nextActions: readonly ExplainNextAction[] = [];
      let targetStatus: ExplainStatus | undefined;
      let baseCommit: string | undefined;
      let headMatchesBase: boolean | undefined;
      let stagePolicy: string | undefined;
      let evaluatedPolicy = artifact.policy_ref;
      let head = survivingRes.value.survivingRef?.head;

      if (targetEntry.artifact.kind === "stage" && targetStage !== undefined) {
        const subExplain = await explainArtifact({
          ...input,
          subject: targetEntry.digest,
          expectedId: undefined,
        });
        if (!subExplain.ok) return subExplain;
        changes = subExplain.value.changes;
        gates = subExplain.value.gates;
        nextActions = subExplain.value.nextActions;
        targetStatus = subExplain.value.status;
        baseCommit = subExplain.value.basis.baseCommit;
        headMatchesBase = subExplain.value.basis.headMatchesBase;
        stagePolicy = subExplain.value.basis.stagePolicy;
        evaluatedPolicy = subExplain.value.basis.evaluatedPolicy;
        head = subExplain.value.basis.head;
        evidenceGaps.push(...subExplain.value.evidenceGaps);
        truncated = truncated || subExplain.value.truncated;
      }

      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: {
          kind: "approval",
          digest,
          seq,
          signedAt: artifact.signed_at,
          ...(requestedRef !== undefined ? { requestedRef } : {}),
          ...(targetStage !== undefined ? { targetRef: targetStage.targetRef ?? "main" } : {}),
          targetDigest: artifact.target_digest,
          authorIds: [...verifiedSigners],
        },
        basis: makeBasis("decision", {
          ...(baseCommit !== undefined ? { baseCommit } : {}),
          ...(headMatchesBase !== undefined ? { headMatchesBase } : {}),
          ...(stagePolicy !== undefined ? { stagePolicy } : {}),
          evaluatedPolicy,
          policySignerIds: getPolicySignerIds(state, evaluatedPolicy),
          ...(head !== undefined ? { head } : {}),
        }),
        changes,
        status: artifact.decision,
        gates,
        nextActions,
        evidenceGaps,
        truncated,
        extensions: {},
        decision: {
          verdict: artifact.decision,
          ...(artifact.scope !== undefined ? { scope: artifact.scope } : {}),
          targetDigest: artifact.target_digest,
          targetPresent: true,
          targetKind: targetEntry.artifact.kind,
          ...(targetStatus !== undefined ? { targetStatus } : {}),
          ...(artifact.comment !== undefined ? { comment: artifact.comment } : {}),
          approverIds: [...verifiedSigners],
          algorithm: assurance.algorithm,
          deviceBound: assurance.deviceBound,
          ...(survivingRes.value.survivingRef !== undefined
            ? { survivingRef: survivingRes.value.survivingRef }
            : {}),
        },
      });
    }

    case "inception": {
      const changesRes = await computeBoundedChanges(
        {},
        artifact.initial_tree ?? {},
        input.blobs,
        metadataOnly,
        bounds,
        cryptoPort,
      );
      if (!changesRes.ok) return changesRes;
      const signerIds = Object.keys(artifact.policy.signers).sort(compareUtf16CodeUnits);

      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: {
          kind: "inception",
          digest,
          seq,
          signedAt: artifact.signed_at,
          ...(requestedRef !== undefined ? { requestedRef } : {}),
          ref: "main",
          authorIds: [...verifiedSigners],
        },
        basis: makeBasis("artifact", {
          evaluatedPolicy: digest,
          policySignerIds: [...verifiedSigners],
          head: digest,
        }),
        changes: changesRes.value.changes,
        status: "committed",
        gates: [],
        nextActions: [],
        evidenceGaps: changesRes.value.evidenceGaps,
        truncated: changesRes.value.truncated,
        extensions: {},
        details: {
          rpId: artifact.rp_id,
          allowedOrigins: [...artifact.allowed_origins],
          signerIds,
          promotionQuorum: artifact.policy.promotionQuorum,
          approvalGates: artifact.policy.approvalGates ?? [],
          ...(artifact.metadata !== undefined ? { metadata: artifact.metadata } : {}),
        },
      });
    }

    case "policy": {
      const parentDigest = artifact.parents[0]!;
      const authorizingPolicy =
        artifact.policy_ref ??
        getOwn(state.policyDigestAtArtifact, parentDigest) ??
        state.inceptionDigest;
      const signerIds = Object.keys(artifact.policy.signers).sort(compareUtf16CodeUnits);
      const revokedSignerIds = signerIds.filter((id) => {
        const s = artifact.policy.signers[id]!;
        return s.revoked === true || s.revokedAt !== undefined;
      });
      const isCurrentActive = state.activePolicyDigest === digest;

      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: {
          kind: "policy",
          digest,
          seq,
          signedAt: artifact.signed_at,
          ...(requestedRef !== undefined ? { requestedRef } : {}),
          ref: artifact.ref,
          authorIds: [...verifiedSigners],
        },
        basis: makeBasis("artifact", {
          baseCommit: parentDigest,
          evaluatedPolicy: authorizingPolicy,
          policySignerIds: getPolicySignerIds(state, authorizingPolicy),
          head: digest,
        }),
        changes: [],
        status: isCurrentActive ? "active" : "historical",
        gates: [],
        nextActions: [],
        evidenceGaps: [],
        truncated: false,
        extensions: {},
        details: {
          policyDigest: digest,
          ref: artifact.ref,
          ...(artifact.reason !== undefined ? { reason: artifact.reason } : {}),
          signerIds,
          revokedSignerIds,
          promotionQuorum: artifact.policy.promotionQuorum,
          approvalGates: artifact.policy.approvalGates ?? [],
          ...(artifact.policy.approvalGateExecutorRoles !== undefined
            ? { approvalGateExecutorRoles: artifact.policy.approvalGateExecutorRoles }
            : {}),
          ...(artifact.policy.checkpointPolicy !== undefined
            ? { checkpointPolicy: artifact.policy.checkpointPolicy }
            : {}),
        },
      });
    }

    case "ticket_delta": {
      const ticket = getOwn(state.tickets, artifact.ticket_id);
      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: {
          kind: "ticket_delta",
          digest,
          seq,
          signedAt: artifact.signed_at,
          ...(requestedRef !== undefined ? { requestedRef } : {}),
          authorIds: [...verifiedSigners],
          ...(delegation !== undefined ? { delegation } : {}),
        },
        basis: makeBasis("artifact", {
          evaluatedPolicy: artifact.policy_ref,
          policySignerIds: getPolicySignerIds(state, artifact.policy_ref),
        }),
        changes: [],
        status: "recorded",
        gates: [],
        nextActions: [],
        evidenceGaps: [],
        truncated: false,
        extensions: {},
        details: {
          ticketId: artifact.ticket_id,
          ...(artifact.prev_ticket_delta !== undefined
            ? { prevTicketDelta: artifact.prev_ticket_delta }
            : {}),
          ...(artifact.title !== undefined ? { title: artifact.title } : {}),
          ...(artifact.status !== undefined ? { deltaStatus: artifact.status } : {}),
          ...(artifact.fields !== undefined ? { fields: artifact.fields } : {}),
          ...(artifact.linked_digests !== undefined
            ? { linkedDigests: [...artifact.linked_digests] }
            : {}),
          ...(artifact.comment !== undefined ? { comment: artifact.comment } : {}),
          ...(ticket !== undefined ? { currentTicketStatus: ticket.status } : {}),
        },
      });
    }

    case "note": {
      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: {
          kind: "note",
          digest,
          seq,
          signedAt: artifact.signed_at,
          ...(requestedRef !== undefined ? { requestedRef } : {}),
          authorIds: [...verifiedSigners],
          ...(delegation !== undefined ? { delegation } : {}),
        },
        basis: makeBasis("artifact", {
          evaluatedPolicy: artifact.policy_ref,
          policySignerIds: getPolicySignerIds(state, artifact.policy_ref),
        }),
        changes: [],
        status: "recorded",
        gates: [],
        nextActions: [],
        evidenceGaps: [],
        truncated: false,
        extensions: {},
        details: {
          ...(artifact.title !== undefined ? { title: artifact.title } : {}),
          body: artifact.body,
          targetDigests: [...(artifact.target_digests ?? [])],
          tags: [...(artifact.tags ?? [])],
        },
      });
    }

    case "alert": {
      const alertProj = getOwn(state.alerts, digest);
      const resolved = alertProj?.resolved === true;
      return ok({
        schemaVersion: EXPLAIN_SCHEMA_VERSION,
        subject: {
          kind: "alert",
          digest,
          seq,
          signedAt: artifact.signed_at,
          ...(requestedRef !== undefined ? { requestedRef } : {}),
          authorIds: [...verifiedSigners],
          ...(delegation !== undefined ? { delegation } : {}),
        },
        basis: makeBasis("artifact", {
          evaluatedPolicy: artifact.policy_ref,
          policySignerIds: getPolicySignerIds(state, artifact.policy_ref),
        }),
        changes: [],
        status: resolved ? "resolved" : "active",
        gates: [],
        nextActions: [],
        evidenceGaps: [],
        truncated: false,
        extensions: {},
        details: {
          severity: artifact.severity,
          code: artifact.code,
          message: artifact.message,
          targetDigests: [...artifact.target_digests],
          ...(artifact.evidence_ref !== undefined
            ? { evidenceRef: artifact.evidence_ref }
            : {}),
          ...(artifact.resolves_alert !== undefined
            ? { resolvesAlert: artifact.resolves_alert }
            : {}),
          resolved,
          ...(alertProj?.resolvedByDigest !== undefined
            ? { resolvedByDigest: alertProj.resolvedByDigest }
            : {}),
        },
      });
    }
  }
}
