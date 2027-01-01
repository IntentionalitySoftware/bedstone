import { all, integer, map, matching, text, textUpTo, type Check } from "./checks.js";

const DIGEST = /^[0-9a-f]{64}$/;
const KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/;
const REF_NAME = /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/;
const SYMBOL = /^[a-z0-9][a-z0-9._:+-]{0,63}$/;
// eslint-disable-next-line no-control-regex
const OPAQUE = /^[^\u0000-\u001f\u007f]{1,256}$/;
const MAX_PATH_PREFIX = 4096;

/** The limits of §2.6 that more than one module uses. */
export const LIMITS = {
  manifestBytes: 4_194_304,
  signers: 64,
  entries: 4096,
  establishedRefs: 1024,
  sourceStages: 64,
  lineage: 256,
  pins: 32,
  ephemeralTargets: 32,
  deltaTreeFiles: 10_000,
  deltaTreePathMetadataBytes: 2_097_152,
  durationMs: 31_536_000_000,
} as const;

export function isDigest(value: unknown): value is string {
  return typeof value === "string" && DIGEST.test(value);
}

export function isRefName(value: unknown): value is string {
  return typeof value === "string" && REF_NAME.test(value) && value !== "policy";
}

/** A path in a file tree, and also a path prefix (§2.5, §4.6). */
export function isTreePath(value: unknown): value is string {
  return (
    typeof value === "string" &&
    // eslint-disable-next-line no-control-regex
    !/[\\\u0000-\u001f]/.test(value) &&
    value.split("/").every((segment) => !["", ".", "..", "__proto__"].includes(segment))
  );
}

/** A prefix covers the path equal to it and every path under it, by whole segments (§4.6). */
export function prefixCovers(prefix: string, path: string): boolean {
  return path === prefix || path.startsWith(`${prefix}/`);
}

export const digest: Check = matching("a 64-character lowercase hex digest", DIGEST);
export const fingerprint: Check = matching("a sha256: fingerprint", /^sha256:[0-9a-f]{64}$/);
export const repoId: Check = matching("a repository ID", /^bedstone:[0-9a-f]{64}$/);
export const logId: Check = matching("a log ID", /^[a-f0-9]{32}$/);
export const keyId: Check = matching("a key ID", KEY_ID);
export const refName: Check = text("a ref name", isRefName);
export const symbol: Check = matching("a symbol", SYMBOL);
export const opaque: Check = matching("1 to 256 code units without control characters", OPAQUE);
export const treePath: Check = text("a tree path", isTreePath);
export const pathPrefix: Check = all(textUpTo(MAX_PATH_PREFIX), treePath);
export const timestamp: Check = integer();
export const longText: Check = textUpTo(16_384);
export const stringMap: Check = map(keyId, textUpTo(1024), { max: 64 });
