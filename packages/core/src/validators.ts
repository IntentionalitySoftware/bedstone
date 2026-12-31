import { base64UrlToBytes, bytesToHex, canonicalizeJcs } from "./jcs.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import {
  ALERT_SEVERITIES,
  APPROVAL_DECISIONS,
  APPROVAL_SCOPE_RE,
  ARTIFACT_KINDS,
  DELEGATABLE_ARTIFACT_KINDS,
  KIND_ROLES_ARTIFACT_KINDS,
  FORMAT_VERSION,
  KEY_ALGORITHMS,
  parseBedstoneId,
  ROLES,
  TICKET_STATUSES,
  type AlertSeverity,
  type ApprovalDecision,
  type ApprovalGate,
  type ArtifactKind,
  type ArtifactSignature,
  type CheckpointPolicy,
  type CheckpointTimestampProof,
  type CheckpointUnsigned,
  type DelegatableArtifactKind,
  type KindRolesArtifactKind,
  type DelegationAuthority,
  type DelegationCertificate,
  type DelegationCertificateUnsigned,
  type DirectArtifactSignature,
  type EcdsaP256PublicKeyJwk,
  type Ed25519PublicKeyJwk,
  type EmergencyRevocationRule,
  type FileEntry,
  type FileTree,
  type KeyAlgorithm,
  type PathRule,
  type PinnedCheckpoint,
  type Policy,
  type PolicySource,
  type QuorumRule,
  type Role,
  type SignedArtifact,
  type SignedCheckpoint,
  type SignerEntry,
  type SignerPublicKey,
  type TicketFieldValue,
  type TicketStatus,
  type UnsignedArtifact,
} from "./types.js";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const FILE_MODE_RE = /^[0-7]{6}$/;
const REF_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/;
const RP_ID_RE = /^[a-zA-Z0-9.-]{1,253}$/;
const IPV4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const ROLE_SET = new Set<string>(ROLES);
const KIND_SET = new Set<string>(ARTIFACT_KINDS);
const KIND_ROLES_KIND_SET = new Set<string>(KIND_ROLES_ARTIFACT_KINDS);
const DELEGATABLE_KIND_SET = new Set<string>(DELEGATABLE_ARTIFACT_KINDS);
const ALG_SET = new Set<string>(KEY_ALGORITHMS);
const TICKET_STATUS_SET = new Set<string>(TICKET_STATUSES);
const ALERT_SEVERITY_SET = new Set<string>(ALERT_SEVERITIES);
const APPROVAL_DECISION_SET = new Set<string>(APPROVAL_DECISIONS);
const RESERVED_PROTO_KEYS = new Set<string>([
  "__proto__",
  "constructor",
  "prototype",
]);

/** Maximum allowed stage TTL (1 year in milliseconds). */
export const MAX_STAGE_TTL_MS = 365 * 24 * 60 * 60 * 1000;
/** Maximum character length for long body/comment fields (512 KiB). */
export const MAX_BODY_LENGTH = 512 * 1024;
/** Maximum character length for messages, summaries, titles, reasons, and field values (16 KiB). */
export const MAX_SHORT_TEXT_LENGTH = 16 * 1024;
/** Maximum character length for identifiers, tags, codes, and record keys. */
export const MAX_IDENTIFIER_LENGTH = 512;
/** Maximum number of tags allowed on a note artifact. */
export const MAX_TAGS_COUNT = 256;
/** Maximum number of opaque claims entries allowed on a delegation certificate. */
export const MAX_DELEGATION_CLAIMS_COUNT = 64;
/** Maximum number of allowed path prefixes on a delegation authority or certificate. */
export const MAX_DELEGATION_PREFIXES_COUNT = 256;
/** Maximum number of allowed target refs on a delegation authority or certificate. */
export const MAX_DELEGATION_REFS_COUNT = 256;
/** Maximum character length of a normalized repo-relative path prefix. */
export const MAX_PATH_PREFIX_LENGTH = 4096;
/** Maximum number of approval scope symbols on a signer entry. */
export const MAX_APPROVAL_SCOPES_COUNT = 256;
/** Maximum number of approval gates configured on a policy. */
export const MAX_APPROVAL_GATES_COUNT = 128;
/** Maximum number of explicit approval_digests on a promote manifest. */
export const MAX_APPROVAL_DIGESTS_COUNT = 256;
/** Maximum number of checkpoint signer IDs configured in checkpointPolicy. */
export const MAX_CHECKPOINT_SIGNERS_COUNT = 256;

const INTRINSIC_PROTECTED_REFS = new Set(["main", "policy"]);

export function isProtectedRef(ref: string, policy: Policy): boolean {
  if (INTRINSIC_PROTECTED_REFS.has(ref)) {
    return true;
  }
  if (policy.protectedRefs !== undefined) {
    return policy.protectedRefs.includes(ref);
  }
  return false;
}

// Ed25519 twisted Edwards curve constants over F_p (RFC 8032 §5.1)
const ED25519_P = (1n << 255n) - 19n;
const ED25519_D =
  37095705934669439343138083508754565189542113879843219016388785533085940283555n;
const ED25519_SQRT_M1 =
  19681161376707505956807079304988542015446066515923890162744021073123829784752n;
const ED25519_P_MINUS_5_DIV_8 = (ED25519_P - 5n) >> 3n;

/** All 8 canonical Ed25519 small-order torsion point encodings (orders 1, 2, 4, 8). */
const ED25519_LOW_ORDER_POINTS_HEX = new Set<string>([
  "0100000000000000000000000000000000000000000000000000000000000000", // order 1 (identity)
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // order 2
  "0000000000000000000000000000000000000000000000000000000000000000", // order 4 (+sqrt(-1), 0)
  "0000000000000000000000000000000000000000000000000000000000000080", // order 4 (-sqrt(-1), 0)
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", // order 8
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa", // order 8
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", // order 8
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85", // order 8
]);

function modP(n: bigint): bigint {
  const r = n % ED25519_P;
  return r >= 0n ? r : r + ED25519_P;
}

function modPowP(base: bigint, exp: bigint): bigint {
  let result = 1n;
  let b = modP(base);
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) {
      result = (result * b) % ED25519_P;
    }
    b = (b * b) % ED25519_P;
    e >>= 1n;
  }
  return result;
}

function doubleEd25519Point(
  x: bigint,
  y: bigint,
  z: bigint,
): [bigint, bigint, bigint] {
  const a = (x * x) % ED25519_P;
  const b = (y * y) % ED25519_P;
  const c = (2n * ((z * z) % ED25519_P)) % ED25519_P;
  const h = (a + b) % ED25519_P;
  const xySum = (x + y) % ED25519_P;
  const e = modP(h - ((xySum * xySum) % ED25519_P));
  const g = modP(a - b);
  const f = (c + g) % ED25519_P;
  const x3 = (e * f) % ED25519_P;
  const y3 = (g * h) % ED25519_P;
  const z3 = (f * g) % ED25519_P;
  return [x3, y3, z3];
}

/**
 * Validates that a 32-byte Ed25519 compressed public key is canonical (y < p,
 * canonical sign bit when x === 0), lies on the twisted Edwards curve
 * -x^2 + y^2 ≡ 1 + d*x^2*y^2 (mod p), and is NOT a small-order torsion point
 * (explicit check of all 8 low-order encodings + [8]P !== identity).
 */
export function validateEd25519PublicKeyBytes(
  bytes: Uint8Array,
  path: string,
): Result<void, BedstoneError> {
  if (bytes.byteLength !== 32) {
    return invalid("Ed25519 public key must be exactly 32 bytes", path);
  }
  if (ED25519_LOW_ORDER_POINTS_HEX.has(bytesToHex(bytes))) {
    return invalid(
      "Ed25519 public key must not be a small-order torsion point",
      path,
    );
  }

  const signBit = (bytes[31]! >> 7) & 1;
  let y = 0n;
  for (let i = 31; i >= 0; i--) {
    const byte = i === 31 ? bytes[i]! & 0x7f : bytes[i]!;
    y = (y << 8n) | BigInt(byte);
  }
  if (y >= ED25519_P) {
    return invalid(
      "Ed25519 public key has non-canonical y coordinate (y >= p)",
      path,
    );
  }

  const y2 = (y * y) % ED25519_P;
  const u = modP(y2 - 1n);
  const v = (ED25519_D * y2 + 1n) % ED25519_P;
  const v2 = (v * v) % ED25519_P;
  const v3 = (v2 * v) % ED25519_P;
  const v7 = (((v3 * v3) % ED25519_P) * v) % ED25519_P;
  const uv7 = (u * v7) % ED25519_P;
  let x = (((u * v3) % ED25519_P) * modPowP(uv7, ED25519_P_MINUS_5_DIV_8)) % ED25519_P;

  const vx2 = (v * ((x * x) % ED25519_P)) % ED25519_P;
  if (vx2 !== u) {
    if (vx2 === modP(-u)) {
      x = (x * ED25519_SQRT_M1) % ED25519_P;
    } else {
      return invalid(
        "Ed25519 public key does not decode to a valid point on the curve",
        path,
      );
    }
  }

  if (x === 0n && signBit === 1) {
    return invalid(
      "Ed25519 public key has non-canonical sign bit for x = 0",
      path,
    );
  }
  if (x !== 0n && Number(x & 1n) !== signBit) {
    x = ED25519_P - x;
  }

  // Verify [8]P !== identity (rejects all torsion points of order 1, 2, 4, or 8)
  let [px, py, pz] = doubleEd25519Point(x, y, 1n);
  [px, py, pz] = doubleEd25519Point(px, py, pz);
  [px, py, pz] = doubleEd25519Point(px, py, pz);
  if (px === 0n && py === pz) {
    return invalid(
      "Ed25519 public key must not be a small-order torsion point",
      path,
    );
  }

  return ok(undefined);
}

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const P256_SPKI_PREFIX = new Uint8Array([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]);

function hasBytePrefix(bytes: Uint8Array, prefix: Uint8Array): boolean {
  if (bytes.byteLength < prefix.byteLength) return false;
  for (let i = 0; i < prefix.byteLength; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

function setOwn<T>(target: Record<string, T>, key: string, value: T): void {
  Object.defineProperty(target, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function invalid(message: string, path: string): Result<never, BedstoneError> {
  return err({ code: "InvalidManifest", message, path });
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function checkAllowedKeys(
  obj: Record<string, unknown>,
  allowed: ReadonlySet<string>,
  path: string,
): Result<void, BedstoneError> {
  for (const key of Object.keys(obj)) {
    if (!allowed.has(key)) {
      return invalid(`Unexpected field "${key}"`, `${path}.${key}`);
    }
  }
  return ok(undefined);
}

function requireNonEmptyString(
  val: unknown,
  path: string,
  maxLength?: number,
): Result<string, BedstoneError> {
  if (typeof val !== "string" || val.length === 0) {
    return invalid("Must be a non-empty string", path);
  }
  if (maxLength !== undefined && val.length > maxLength) {
    return invalid(
      `String exceeds maximum length of ${maxLength} characters`,
      path,
    );
  }
  return ok(val);
}

function requireString(
  val: unknown,
  path: string,
  maxLength?: number,
): Result<string, BedstoneError> {
  if (typeof val !== "string") {
    return invalid("Must be a string", path);
  }
  if (maxLength !== undefined && val.length > maxLength) {
    return invalid(
      `String exceeds maximum length of ${maxLength} characters`,
      path,
    );
  }
  return ok(val);
}

function requireNonNegInt(
  val: unknown,
  path: string,
): Result<number, BedstoneError> {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 0) {
    return invalid("Must be a non-negative safe integer", path);
  }
  return ok(val);
}

function requirePosInt(
  val: unknown,
  path: string,
): Result<number, BedstoneError> {
  if (typeof val !== "number" || !Number.isSafeInteger(val) || val < 1) {
    return invalid("Must be a positive safe integer", path);
  }
  return ok(val);
}

export function isValidSha256Hex(val: unknown): val is string {
  return typeof val === "string" && SHA256_HEX_RE.test(val);
}

export function isValidApprovalScope(val: unknown): val is string {
  return typeof val === "string" && APPROVAL_SCOPE_RE.test(val);
}

function requireApprovalScope(
  val: unknown,
  path: string,
): Result<string, BedstoneError> {
  if (!isValidApprovalScope(val)) {
    return invalid(
      "Approval scope must match /^[a-z0-9][a-z0-9._:+-]{0,63}$/",
      path,
    );
  }
  return ok(val);
}

function requireApprovalScopeArray(
  val: unknown,
  path: string,
): Result<readonly string[], BedstoneError> {
  if (!Array.isArray(val) || val.length === 0) {
    return invalid(
      "Must be a non-empty array of canonical approval scope symbols",
      path,
    );
  }
  if (val.length > MAX_APPROVAL_SCOPES_COUNT) {
    return invalid(
      `Must contain at most ${MAX_APPROVAL_SCOPES_COUNT} approval scopes`,
      path,
    );
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < val.length; i++) {
    const sRes = requireApprovalScope(val[i], `${path}[${i}]`);
    if (!sRes.ok) return sRes;
    if (seen.has(sRes.value)) {
      return invalid(`Duplicate approval scope "${sRes.value}"`, `${path}[${i}]`);
    }
    seen.add(sRes.value);
    out.push(sRes.value);
  }
  return ok(out);
}

export function isValidRpId(val: unknown): val is string {
  if (typeof val !== "string" || !RP_ID_RE.test(val)) {
    return false;
  }
  if (val.startsWith(".") || val.endsWith(".") || val.includes("..")) {
    return false;
  }
  return true;
}

export function isValidOriginForRpId(
  origin: unknown,
  rpId: string,
): origin is string {
  if (
    typeof origin !== "string" ||
    origin.length === 0 ||
    /\s/.test(origin) ||
    !isValidRpId(rpId)
  ) {
    return false;
  }
  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (url.origin !== origin) {
    return false;
  }
  const host = url.hostname.toLowerCase();
  const rp = rpId.toLowerCase();
  if (url.protocol === "https:") {
    // secure origin
  } else if (url.protocol === "http:") {
    if (host !== "localhost" && host !== "127.0.0.1" && host !== "[::1]") {
      return false;
    }
  } else {
    return false;
  }
  if (host === rp) {
    return true;
  }
  if (IPV4_RE.test(host) || host.startsWith("[")) {
    return false;
  }
  return host.endsWith("." + rp);
}

function requireSha256Hex(
  val: unknown,
  path: string,
): Result<string, BedstoneError> {
  if (!isValidSha256Hex(val)) {
    return invalid("Must be a 64-character lowercase hex SHA-256 digest", path);
  }
  return ok(val);
}

function requireDigestArray(
  val: unknown,
  path: string,
  minLen: number,
  maxLen?: number,
): Result<readonly string[], BedstoneError> {
  if (!Array.isArray(val)) {
    return invalid("Must be an array of SHA-256 digests", path);
  }
  if (val.length < minLen) {
    return invalid(`Must contain at least ${minLen} digest(s)`, path);
  }
  if (maxLen !== undefined && val.length > maxLen) {
    return invalid(`Must contain at most ${maxLen} digest(s)`, path);
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < val.length; i++) {
    const d = requireSha256Hex(val[i], `${path}[${i}]`);
    if (!d.ok) return d;
    if (seen.has(d.value)) {
      return invalid("Duplicate digest in array", `${path}[${i}]`);
    }
    seen.add(d.value);
    out.push(d.value);
  }
  return ok(out);
}

function requireRefName(
  val: unknown,
  path: string,
): Result<string, BedstoneError> {
  if (
    typeof val !== "string" ||
    !REF_NAME_RE.test(val) ||
    val.includes("..") ||
    val.includes("//") ||
    val.endsWith("/") ||
    RESERVED_PROTO_KEYS.has(val)
  ) {
    return invalid("Invalid ref name", path);
  }
  return ok(val);
}

function requireBedstoneId(
  val: unknown,
  path: string,
): Result<string, BedstoneError> {
  if (typeof val !== "string" || parseBedstoneId(val) === null) {
    return invalid('Must be a valid "bedstone:<64-hex>" repository ID', path);
  }
  return ok(val);
}

function requireRoleArray(
  val: unknown,
  path: string,
  allowEmpty = false,
): Result<readonly Role[], BedstoneError> {
  if (!Array.isArray(val)) {
    return invalid("Must be an array of roles", path);
  }
  if (!allowEmpty && val.length === 0) {
    return invalid("Must contain at least one role", path);
  }
  const seen = new Set<string>();
  const out: Role[] = [];
  for (let i = 0; i < val.length; i++) {
    const item = val[i];
    if (typeof item !== "string" || !ROLE_SET.has(item)) {
      return invalid(`Unknown role "${String(item)}"`, `${path}[${i}]`);
    }
    if (seen.has(item)) {
      return invalid(`Duplicate role "${item}"`, `${path}[${i}]`);
    }
    seen.add(item);
    out.push(item as Role);
  }
  return ok(out);
}

function isValidTreePath(filePath: string): boolean {
  if (filePath.length === 0 || filePath.startsWith("/") || filePath.endsWith("/")) {
    return false;
  }
  if (filePath.includes("\\") || filePath.includes("\0")) {
    return false;
  }
  for (let i = 0; i < filePath.length; i++) {
    if (filePath.charCodeAt(i) < 0x20) {
      return false;
    }
  }
  const segments = filePath.split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === ".." || seg === "__proto__") {
      return false;
    }
  }
  return true;
}

/**
 * Strips a single optional trailing slash from a validated repo-relative path prefix.
 */
export function normalizePathPrefix(prefix: string): string {
  return prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
}

/**
 * Segment-safe path prefix matcher: prefix "src" or "src/" matches "src" and "src/foo.ts"
 * but never matches sibling prefixes such as "src2/foo.ts".
 */
export function matchesPathPrefix(filePath: string, prefix: string): boolean {
  const norm = normalizePathPrefix(prefix);
  if (norm.length === 0) {
    return false;
  }
  return filePath === norm || filePath.startsWith(norm + "/");
}

/**
 * Returns true iff child prefix is equal to or strictly narrower than parent prefix
 * along path segment boundaries (normalizing trailing slashes).
 */
export function isPathPrefixWithin(child: string, parent: string): boolean {
  const normChild = normalizePathPrefix(child);
  const normParent = normalizePathPrefix(parent);
  if (normChild.length === 0 || normParent.length === 0) {
    return false;
  }
  return normChild === normParent || normChild.startsWith(normParent + "/");
}

function isValidNormalizedPathPrefix(prefix: string): boolean {
  if (
    prefix.length === 0 ||
    prefix.length > MAX_PATH_PREFIX_LENGTH ||
    prefix.startsWith("/") ||
    prefix.includes("\\") ||
    prefix.includes("\0") ||
    prefix.includes("//")
  ) {
    return false;
  }
  for (let i = 0; i < prefix.length; i++) {
    if (prefix.charCodeAt(i) < 0x20) {
      return false;
    }
  }
  const norm = normalizePathPrefix(prefix);
  if (norm.length === 0) {
    return false;
  }
  const segments = norm.split("/");
  for (const seg of segments) {
    if (
      seg.length === 0 ||
      seg === "." ||
      seg === ".." ||
      RESERVED_PROTO_KEYS.has(seg)
    ) {
      return false;
    }
  }
  return true;
}

function requireDelegatableKindArray(
  val: unknown,
  path: string,
): Result<readonly DelegatableArtifactKind[], BedstoneError> {
  if (!Array.isArray(val) || val.length === 0) {
    return invalid("Must be a non-empty array of delegatable artifact kinds", path);
  }
  const seen = new Set<string>();
  const out: DelegatableArtifactKind[] = [];
  for (let i = 0; i < val.length; i++) {
    const item = val[i];
    if (typeof item !== "string" || !DELEGATABLE_KIND_SET.has(item)) {
      return invalid(
        `Artifact kind "${String(item)}" is not delegatable (allowed: ${DELEGATABLE_ARTIFACT_KINDS.join(", ")})`,
        `${path}[${i}]`,
      );
    }
    if (seen.has(item)) {
      return invalid(`Duplicate delegatable artifact kind "${item}"`, `${path}[${i}]`);
    }
    seen.add(item);
    out.push(item as DelegatableArtifactKind);
  }
  return ok(out);
}

function requirePathPrefixArray(
  val: unknown,
  path: string,
): Result<readonly string[], BedstoneError> {
  if (!Array.isArray(val) || val.length === 0) {
    return invalid("Must be a non-empty array of normalized repo-relative path prefixes", path);
  }
  if (val.length > MAX_DELEGATION_PREFIXES_COUNT) {
    return invalid(
      `Must contain at most ${MAX_DELEGATION_PREFIXES_COUNT} path prefixes`,
      path,
    );
  }
  const seenNorm = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < val.length; i++) {
    const item = val[i];
    if (typeof item !== "string" || !isValidNormalizedPathPrefix(item)) {
      return invalid(
        `Invalid normalized repo-relative path prefix "${String(item)}"`,
        `${path}[${i}]`,
      );
    }
    const norm = normalizePathPrefix(item);
    if (seenNorm.has(norm)) {
      return invalid(`Duplicate path prefix "${item}"`, `${path}[${i}]`);
    }
    seenNorm.add(norm);
    out.push(item);
  }
  return ok(out);
}

function requireTargetRefArray(
  val: unknown,
  path: string,
): Result<readonly string[], BedstoneError> {
  if (!Array.isArray(val) || val.length === 0) {
    return invalid("Must be a non-empty array of valid ref names", path);
  }
  if (val.length > MAX_DELEGATION_REFS_COUNT) {
    return invalid(
      `Must contain at most ${MAX_DELEGATION_REFS_COUNT} target refs`,
      path,
    );
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < val.length; i++) {
    const rRes = requireRefName(val[i], `${path}[${i}]`);
    if (!rRes.ok) return rRes;
    if (seen.has(rRes.value)) {
      return invalid(`Duplicate target ref "${rRes.value}"`, `${path}[${i}]`);
    }
    seen.add(rRes.value);
    out.push(rRes.value);
  }
  return ok(out);
}

const FILE_ENTRY_KEYS = new Set(["sha256", "size", "mode"]);

export function validateFileTree(
  val: unknown,
  path = "$.tree",
): Result<FileTree, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("File tree must be a plain object", path);
  }
  const out: Record<string, FileEntry> = {};
  for (const [filePath, entryVal] of Object.entries(val)) {
    if (!isValidTreePath(filePath)) {
      return invalid(`Invalid normalized relative file path "${filePath}"`, `${path}["${filePath}"]`);
    }
    const entryPath = `${path}["${filePath}"]`;
    if (!isPlainObject(entryVal)) {
      return invalid("File entry must be a plain object", entryPath);
    }
    const keyCheck = checkAllowedKeys(entryVal, FILE_ENTRY_KEYS, entryPath);
    if (!keyCheck.ok) return keyCheck;

    const shaRes = requireSha256Hex(entryVal["sha256"], `${entryPath}.sha256`);
    if (!shaRes.ok) return shaRes;
    const sizeRes = requireNonNegInt(entryVal["size"], `${entryPath}.size`);
    if (!sizeRes.ok) return sizeRes;
    if (typeof entryVal["mode"] !== "string" || !FILE_MODE_RE.test(entryVal["mode"])) {
      return invalid("File mode must be a 6-digit octal string (e.g. 100644)", `${entryPath}.mode`);
    }
    setOwn(out, filePath, {
      sha256: shaRes.value,
      size: sizeRes.value,
      mode: entryVal["mode"],
    });
  }
  return ok(out);
}

const ED25519_JWK_KEYS = new Set(["kty", "crv", "x"]);
const ECDSA_P256_JWK_KEYS = new Set(["kty", "crv", "x", "y"]);

export function validateSignerPublicKey(
  algorithm: KeyAlgorithm,
  val: unknown,
  path: string,
): Result<SignerPublicKey, BedstoneError> {
  if (typeof val === "string") {
    if (val.length === 0) {
      return invalid("public_key must be a non-empty string or JWK object", path);
    }
    const pubKeyBytesRes = base64UrlToBytes(val);
    if (!pubKeyBytesRes.ok) {
      return invalid("Invalid base64url public_key", path);
    }
    const bytes = pubKeyBytesRes.value;
    if (algorithm === "ed25519") {
      const isRawEd25519 = bytes.byteLength === 32;
      const isCanonicalSpkiEd25519 =
        bytes.byteLength === 44 && hasBytePrefix(bytes, ED25519_SPKI_PREFIX);
      if (!isRawEd25519 && !isCanonicalSpkiEd25519) {
        return invalid(
          "Ed25519 public_key must be 32-byte raw, canonical 44-byte SPKI DER, or JWK { kty: \"OKP\", crv: \"Ed25519\", x }",
          path,
        );
      }
      const rawPoint = isRawEd25519 ? bytes : bytes.subarray(12, 44);
      const ptRes = validateEd25519PublicKeyBytes(rawPoint, path);
      if (!ptRes.ok) return ptRes;
      return ok(val);
    }
    const isRawP256 = bytes.byteLength === 65 && bytes[0] === 0x04;
    const isCanonicalSpkiP256 =
      bytes.byteLength === 91 &&
      hasBytePrefix(bytes, P256_SPKI_PREFIX) &&
      bytes[26] === 0x04;
    if (!isRawP256 && !isCanonicalSpkiP256) {
      return invalid(
        "ECDSA P-256 public_key must be JWK { kty: \"EC\", crv: \"P-256\", x, y }, 65-byte uncompressed raw (0x04...), or canonical 91-byte SPKI DER",
        path,
      );
    }
    return ok(val);
  }

  if (isPlainObject(val)) {
    if (algorithm === "ed25519") {
      const kc = checkAllowedKeys(val, ED25519_JWK_KEYS, path);
      if (!kc.ok) return kc;
      if (val["kty"] !== "OKP") {
        return invalid('Ed25519 JWK kty must be "OKP"', `${path}.kty`);
      }
      if (val["crv"] !== "Ed25519") {
        return invalid('Ed25519 JWK crv must be "Ed25519"', `${path}.crv`);
      }
      const xRes = requireNonEmptyString(val["x"], `${path}.x`);
      if (!xRes.ok) return xRes;
      const xBytes = base64UrlToBytes(xRes.value);
      if (!xBytes.ok || xBytes.value.byteLength !== 32) {
        return invalid("Ed25519 JWK x must decode to exactly 32 bytes", `${path}.x`);
      }
      const ptRes = validateEd25519PublicKeyBytes(xBytes.value, `${path}.x`);
      if (!ptRes.ok) return ptRes;
      const jwk: Ed25519PublicKeyJwk = {
        kty: "OKP",
        crv: "Ed25519",
        x: xRes.value,
      };
      return ok(jwk);
    }

    const kc = checkAllowedKeys(val, ECDSA_P256_JWK_KEYS, path);
    if (!kc.ok) return kc;
    if (val["kty"] !== "EC") {
      return invalid('ECDSA P-256 JWK kty must be "EC"', `${path}.kty`);
    }
    if (val["crv"] !== "P-256") {
      return invalid('ECDSA P-256 JWK crv must be "P-256"', `${path}.crv`);
    }
    const xRes = requireNonEmptyString(val["x"], `${path}.x`);
    if (!xRes.ok) return xRes;
    const xBytes = base64UrlToBytes(xRes.value);
    if (!xBytes.ok || xBytes.value.byteLength !== 32) {
      return invalid("ECDSA P-256 JWK x must decode to exactly 32 bytes", `${path}.x`);
    }
    const yRes = requireNonEmptyString(val["y"], `${path}.y`);
    if (!yRes.ok) return yRes;
    const yBytes = base64UrlToBytes(yRes.value);
    if (!yBytes.ok || yBytes.value.byteLength !== 32) {
      return invalid("ECDSA P-256 JWK y must decode to exactly 32 bytes", `${path}.y`);
    }
    const jwk: EcdsaP256PublicKeyJwk = {
      kty: "EC",
      crv: "P-256",
      x: xRes.value,
      y: yRes.value,
    };
    return ok(jwk);
  }

  return invalid("public_key must be a base64url string or JWK object", path);
}

/**
 * Computes a deterministic canonical fingerprint of a signer's raw public key material,
 * unifying raw base64url, JWK, and ASN.1 SPKI DER encodings of the same underlying key.
 */
export function canonicalPublicKeyFingerprint(
  algorithm: KeyAlgorithm,
  publicKey: SignerPublicKey,
  path = "public_key",
): Result<string, BedstoneError> {
  if (algorithm === "ed25519") {
    if (typeof publicKey === "string") {
      const bytesRes = base64UrlToBytes(publicKey);
      if (!bytesRes.ok) {
        return invalid("Invalid base64url Ed25519 public_key", path);
      }
      const bytes = bytesRes.value;
      if (bytes.byteLength === 32) {
        const ptRes = validateEd25519PublicKeyBytes(bytes, path);
        if (!ptRes.ok) return ptRes;
        return ok(`ed25519:${bytesToHex(bytes)}`);
      }
      if (
        bytes.byteLength === 44 &&
        hasBytePrefix(bytes, ED25519_SPKI_PREFIX)
      ) {
        const rawPoint = bytes.subarray(12, 44);
        const ptRes = validateEd25519PublicKeyBytes(rawPoint, path);
        if (!ptRes.ok) return ptRes;
        return ok(`ed25519:${bytesToHex(rawPoint)}`);
      }
      return invalid("Invalid Ed25519 public_key format", path);
    }
    const xRes = base64UrlToBytes(publicKey.x);
    if (!xRes.ok || xRes.value.byteLength !== 32) {
      return invalid("Invalid Ed25519 JWK x coordinate", `${path}.x`);
    }
    const ptRes = validateEd25519PublicKeyBytes(xRes.value, `${path}.x`);
    if (!ptRes.ok) return ptRes;
    return ok(`ed25519:${bytesToHex(xRes.value)}`);
  }

  if (typeof publicKey === "string") {
    const bytesRes = base64UrlToBytes(publicKey);
    if (!bytesRes.ok) {
      return invalid("Invalid base64url ECDSA P-256 public_key", path);
    }
    const bytes = bytesRes.value;
    if (bytes.byteLength === 65 && bytes[0] === 0x04) {
      return ok(`webauthn-es256:${bytesToHex(bytes)}`);
    }
    if (
      bytes.byteLength === 91 &&
      hasBytePrefix(bytes, P256_SPKI_PREFIX) &&
      bytes[26] === 0x04
    ) {
      return ok(`webauthn-es256:${bytesToHex(bytes.subarray(26, 91))}`);
    }
    return invalid("Invalid ECDSA P-256 public_key format", path);
  }

  const xRes = base64UrlToBytes(publicKey.x);
  if (!xRes.ok || xRes.value.byteLength !== 32) {
    return invalid("Invalid ECDSA P-256 JWK x coordinate", `${path}.x`);
  }
  const yRes = base64UrlToBytes((publicKey as EcdsaP256PublicKeyJwk).y);
  if (!yRes.ok || yRes.value.byteLength !== 32) {
    return invalid("Invalid ECDSA P-256 JWK y coordinate", `${path}.y`);
  }
  const raw65 = new Uint8Array(65);
  raw65[0] = 0x04;
  raw65.set(xRes.value, 1);
  raw65.set(yRes.value, 33);
  return ok(`webauthn-es256:${bytesToHex(raw65)}`);
}

const DELEGATION_AUTHORITY_KEYS = new Set([
  "allowedKinds",
  "maxTtlMs",
  "allowedPathPrefixes",
  "allowedTargetRefs",
  "allowedBaseCommits",
  "maxStageTtlMs",
]);

function requireBaseCommitArray(
  val: unknown,
  path: string,
): Result<readonly string[], BedstoneError> {
  if (!Array.isArray(val) || val.length === 0) {
    return invalid("Must be a non-empty array of SHA-256 base commit digests", path);
  }
  if (val.length > MAX_DELEGATION_REFS_COUNT) {
    return invalid(
      `Must contain at most ${MAX_DELEGATION_REFS_COUNT} base commit digests`,
      path,
    );
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (let i = 0; i < val.length; i++) {
    const dRes = requireSha256Hex(val[i], `${path}[${i}]`);
    if (!dRes.ok) return dRes;
    if (seen.has(dRes.value)) {
      return invalid(`Duplicate base commit digest "${dRes.value}"`, `${path}[${i}]`);
    }
    seen.add(dRes.value);
    out.push(dRes.value);
  }
  return ok(out);
}

export function validateDelegationAuthority(
  val: unknown,
  path: string,
): Result<DelegationAuthority, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Delegation authority must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, DELEGATION_AUTHORITY_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  const kindsRes = requireDelegatableKindArray(
    val["allowedKinds"],
    `${path}.allowedKinds`,
  );
  if (!kindsRes.ok) return kindsRes;

  const maxTtlRes = requirePosInt(val["maxTtlMs"], `${path}.maxTtlMs`);
  if (!maxTtlRes.ok) return maxTtlRes;
  if (maxTtlRes.value > MAX_STAGE_TTL_MS) {
    return invalid(
      `maxTtlMs must be <= ${MAX_STAGE_TTL_MS} (1 year)`,
      `${path}.maxTtlMs`,
    );
  }

  let allowedPathPrefixes: readonly string[] | undefined;
  if (val["allowedPathPrefixes"] !== undefined) {
    const pRes = requirePathPrefixArray(
      val["allowedPathPrefixes"],
      `${path}.allowedPathPrefixes`,
    );
    if (!pRes.ok) return pRes;
    allowedPathPrefixes = pRes.value;
  }

  let allowedTargetRefs: readonly string[] | undefined;
  if (val["allowedTargetRefs"] !== undefined) {
    const rRes = requireTargetRefArray(
      val["allowedTargetRefs"],
      `${path}.allowedTargetRefs`,
    );
    if (!rRes.ok) return rRes;
    allowedTargetRefs = rRes.value;
  }

  let allowedBaseCommits: readonly string[] | undefined;
  if (val["allowedBaseCommits"] !== undefined) {
    const bRes = requireBaseCommitArray(
      val["allowedBaseCommits"],
      `${path}.allowedBaseCommits`,
    );
    if (!bRes.ok) return bRes;
    allowedBaseCommits = bRes.value;
  }

  let maxStageTtlMs: number | undefined;
  if (val["maxStageTtlMs"] !== undefined) {
    const stRes = requirePosInt(val["maxStageTtlMs"], `${path}.maxStageTtlMs`);
    if (!stRes.ok) return stRes;
    if (stRes.value > MAX_STAGE_TTL_MS) {
      return invalid(
        `maxStageTtlMs must be <= ${MAX_STAGE_TTL_MS} (1 year)`,
        `${path}.maxStageTtlMs`,
      );
    }
    maxStageTtlMs = stRes.value;
  }

  return ok({
    allowedKinds: kindsRes.value,
    maxTtlMs: maxTtlRes.value,
    ...(allowedPathPrefixes !== undefined ? { allowedPathPrefixes } : {}),
    ...(allowedTargetRefs !== undefined ? { allowedTargetRefs } : {}),
    ...(allowedBaseCommits !== undefined ? { allowedBaseCommits } : {}),
    ...(maxStageTtlMs !== undefined ? { maxStageTtlMs } : {}),
  });
}

const SIGNER_KEYS = new Set([
  "id",
  "algorithm",
  "public_key",
  "credential_id",
  "roles",
  "notBefore",
  "notAfter",
  "revoked",
  "revokedAt",
  "delegation",
  "approvalScopes",
]);

function validateSignerEntry(
  expectedId: string,
  val: unknown,
  path: string,
): Result<SignerEntry, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Signer entry must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, SIGNER_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  const idRes = requireNonEmptyString(val["id"], `${path}.id`);
  if (!idRes.ok) return idRes;
  if (idRes.value !== expectedId) {
    return invalid(`Signer entry id "${idRes.value}" must match registry key "${expectedId}"`, `${path}.id`);
  }

  if (typeof val["algorithm"] !== "string" || !ALG_SET.has(val["algorithm"])) {
    return invalid('Signer algorithm must be "ed25519" or "webauthn-es256"', `${path}.algorithm`);
  }
  const algorithm = val["algorithm"] as KeyAlgorithm;

  const pubKeyRes = validateSignerPublicKey(
    algorithm,
    val["public_key"],
    `${path}.public_key`,
  );
  if (!pubKeyRes.ok) return pubKeyRes;

  let credentialId: string | undefined;
  if (val["credential_id"] !== undefined) {
    const credRes = requireNonEmptyString(val["credential_id"], `${path}.credential_id`);
    if (!credRes.ok) return credRes;
    credentialId = credRes.value;
  }

  const rolesRes = requireRoleArray(val["roles"], `${path}.roles`, false);
  if (!rolesRes.ok) return rolesRes;

  let notBefore: number | undefined;
  if (val["notBefore"] !== undefined) {
    const nbRes = requireNonNegInt(val["notBefore"], `${path}.notBefore`);
    if (!nbRes.ok) return nbRes;
    notBefore = nbRes.value;
  }

  let notAfter: number | undefined;
  if (val["notAfter"] !== undefined) {
    const naRes = requireNonNegInt(val["notAfter"], `${path}.notAfter`);
    if (!naRes.ok) return naRes;
    notAfter = naRes.value;
  }

  if (notBefore !== undefined && notAfter !== undefined && notBefore > notAfter) {
    return invalid("notBefore must be <= notAfter", path);
  }

  let revoked: boolean | undefined;
  if (val["revoked"] !== undefined) {
    if (typeof val["revoked"] !== "boolean") {
      return invalid("revoked must be a boolean", `${path}.revoked`);
    }
    revoked = val["revoked"];
  }

  let revokedAt: number | undefined;
  if (val["revokedAt"] !== undefined) {
    const raRes = requireNonNegInt(val["revokedAt"], `${path}.revokedAt`);
    if (!raRes.ok) return raRes;
    revokedAt = raRes.value;
  }

  let delegation: DelegationAuthority | undefined;
  if (val["delegation"] !== undefined) {
    const delRes = validateDelegationAuthority(
      val["delegation"],
      `${path}.delegation`,
    );
    if (!delRes.ok) return delRes;
    delegation = delRes.value;
  }

  let approvalScopes: readonly string[] | undefined;
  if (val["approvalScopes"] !== undefined) {
    const scopesRes = requireApprovalScopeArray(
      val["approvalScopes"],
      `${path}.approvalScopes`,
    );
    if (!scopesRes.ok) return scopesRes;
    approvalScopes = scopesRes.value;
  }

  return ok({
    id: idRes.value,
    algorithm,
    public_key: pubKeyRes.value,
    ...(credentialId !== undefined ? { credential_id: credentialId } : {}),
    roles: rolesRes.value,
    ...(notBefore !== undefined ? { notBefore } : {}),
    ...(notAfter !== undefined ? { notAfter } : {}),
    ...(revoked !== undefined ? { revoked } : {}),
    ...(revokedAt !== undefined ? { revokedAt } : {}),
    ...(delegation !== undefined ? { delegation } : {}),
    ...(approvalScopes !== undefined ? { approvalScopes } : {}),
  });
}

const QUORUM_KEYS = new Set(["k", "roles", "distinctFromAuthor"]);

function validateQuorumRule(
  val: unknown,
  path: string,
): Result<QuorumRule, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Quorum rule must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, QUORUM_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  const kRes = requirePosInt(val["k"], `${path}.k`);
  if (!kRes.ok) return kRes;

  let roles: readonly Role[] | undefined;
  if (val["roles"] !== undefined) {
    const rRes = requireRoleArray(val["roles"], `${path}.roles`, false);
    if (!rRes.ok) return rRes;
    roles = rRes.value;
  }

  let distinctFromAuthor: boolean | undefined;
  if (val["distinctFromAuthor"] !== undefined) {
    if (typeof val["distinctFromAuthor"] !== "boolean") {
      return invalid("distinctFromAuthor must be a boolean", `${path}.distinctFromAuthor`);
    }
    distinctFromAuthor = val["distinctFromAuthor"];
  }

  return ok({
    k: kRes.value,
    ...(roles !== undefined ? { roles } : {}),
    ...(distinctFromAuthor !== undefined ? { distinctFromAuthor } : {}),
  });
}

const PATH_RULE_KEYS = new Set(["prefix", "allowedRoles"]);

function validatePathRule(
  val: unknown,
  path: string,
): Result<PathRule, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Path rule must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, PATH_RULE_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  const prefixRes = requireNonEmptyString(val["prefix"], `${path}.prefix`);
  if (!prefixRes.ok) return prefixRes;
  const rolesRes = requireRoleArray(val["allowedRoles"], `${path}.allowedRoles`, true);
  if (!rolesRes.ok) return rolesRes;

  return ok({
    prefix: prefixRes.value,
    allowedRoles: rolesRes.value,
  });
}

const EMERGENCY_REVOCATION_KEYS = new Set(["k", "roles"]);

function validateEmergencyRevocationRule(
  val: unknown,
  path: string,
): Result<EmergencyRevocationRule, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("emergencyRevocation must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, EMERGENCY_REVOCATION_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  const kRes = requirePosInt(val["k"], `${path}.k`);
  if (!kRes.ok) return kRes;

  const rolesRes = requireRoleArray(val["roles"], `${path}.roles`, false);
  if (!rolesRes.ok) return rolesRes;

  return ok({
    k: kRes.value,
    roles: rolesRes.value,
  });
}

const APPROVAL_GATE_KEYS = new Set([
  "scope",
  "k",
  "roles",
  "refs",
  "requireWebAuthn",
  "deviceBoundOnly",
  "distinctFromAuthor",
]);

export function validateApprovalGate(
  val: unknown,
  path: string,
): Result<ApprovalGate, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Approval gate must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, APPROVAL_GATE_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  const scopeRes = requireApprovalScope(val["scope"], `${path}.scope`);
  if (!scopeRes.ok) return scopeRes;

  const kRes = requirePosInt(val["k"], `${path}.k`);
  if (!kRes.ok) return kRes;

  let roles: readonly Role[] | undefined;
  if (val["roles"] !== undefined) {
    const rRes = requireRoleArray(val["roles"], `${path}.roles`, false);
    if (!rRes.ok) return rRes;
    roles = rRes.value;
  }

  let refs: readonly string[] | undefined;
  if (val["refs"] !== undefined) {
    const refsRes = requireTargetRefArray(val["refs"], `${path}.refs`);
    if (!refsRes.ok) return refsRes;
    refs = refsRes.value;
  }

  let requireWebAuthn: boolean | undefined;
  if (val["requireWebAuthn"] !== undefined) {
    if (typeof val["requireWebAuthn"] !== "boolean") {
      return invalid("requireWebAuthn must be a boolean", `${path}.requireWebAuthn`);
    }
    requireWebAuthn = val["requireWebAuthn"];
  }

  let deviceBoundOnly: boolean | undefined;
  if (val["deviceBoundOnly"] !== undefined) {
    if (typeof val["deviceBoundOnly"] !== "boolean") {
      return invalid("deviceBoundOnly must be a boolean", `${path}.deviceBoundOnly`);
    }
    deviceBoundOnly = val["deviceBoundOnly"];
  }

  let distinctFromAuthor: boolean | undefined;
  if (val["distinctFromAuthor"] !== undefined) {
    if (typeof val["distinctFromAuthor"] !== "boolean") {
      return invalid("distinctFromAuthor must be a boolean", `${path}.distinctFromAuthor`);
    }
    distinctFromAuthor = val["distinctFromAuthor"];
  }

  return ok({
    scope: scopeRes.value,
    k: kRes.value,
    ...(roles !== undefined ? { roles } : {}),
    ...(refs !== undefined ? { refs } : {}),
    ...(requireWebAuthn !== undefined ? { requireWebAuthn } : {}),
    ...(deviceBoundOnly !== undefined ? { deviceBoundOnly } : {}),
    ...(distinctFromAuthor !== undefined ? { distinctFromAuthor } : {}),
  });
}

const POLICY_SOURCE_KEYS = new Set([
  "bedstoneId",
  "artifactDigest",
  "profile",
]);

export function validatePolicySource(
  val: unknown,
  path: string,
): Result<PolicySource, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("policySource must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, POLICY_SOURCE_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  const bedstoneIdRes = requireBedstoneId(val["bedstoneId"], `${path}.bedstoneId`);
  if (!bedstoneIdRes.ok) return bedstoneIdRes;

  const artifactDigestRes = requireSha256Hex(val["artifactDigest"], `${path}.artifactDigest`);
  if (!artifactDigestRes.ok) return artifactDigestRes;

  let profile: string | undefined;
  if (val["profile"] !== undefined) {
    const pRes = requireNonEmptyString(
      val["profile"],
      `${path}.profile`,
      MAX_IDENTIFIER_LENGTH,
    );
    if (!pRes.ok) return pRes;
    profile = pRes.value;
  }

  return ok({
    bedstoneId: bedstoneIdRes.value,
    artifactDigest: artifactDigestRes.value,
    ...(profile !== undefined ? { profile } : {}),
  });
}

function approvalGatesOverlap(
  a: ApprovalGate,
  b: ApprovalGate,
  policy: Policy,
): boolean {
  if (a.refs === undefined && b.refs === undefined) {
    return true;
  }
  if (a.refs === undefined && b.refs !== undefined) {
    return b.refs.some((r) => isProtectedRef(r, policy));
  }
  if (a.refs !== undefined && b.refs === undefined) {
    return a.refs.some((r) => isProtectedRef(r, policy));
  }
  return a.refs!.some((r) => b.refs!.includes(r));
}

const POLICY_KEYS = new Set([
  "signers",
  "promotionQuorum",
  "policyQuorum",
  "emergencyRevocation",
  "protectedRefs",
  "commitRolesByRef",
  "pathRules",
  "kindRoles",
  "deviceBoundOnly",
  "approvalGates",
  "approvalGateExecutorRoles",
  "policySource",
  "checkpointPolicy",
]);

const CHECKPOINT_POLICY_KEYS = new Set(["signerIds", "k"]);

export function validateCheckpointPolicy(
  val: unknown,
  path = "$.policy.checkpointPolicy",
): Result<CheckpointPolicy, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("checkpointPolicy must be a plain object", path);
  }
  const kc = checkAllowedKeys(val, CHECKPOINT_POLICY_KEYS, path);
  if (!kc.ok) return kc;

  const rawSignerIds = val["signerIds"];
  if (!Array.isArray(rawSignerIds) || rawSignerIds.length === 0) {
    return invalid(
      "checkpointPolicy.signerIds must be a non-empty array of signer IDs",
      `${path}.signerIds`,
    );
  }
  if (rawSignerIds.length > MAX_CHECKPOINT_SIGNERS_COUNT) {
    return invalid(
      `checkpointPolicy.signerIds must contain at most ${MAX_CHECKPOINT_SIGNERS_COUNT} entries`,
      `${path}.signerIds`,
    );
  }
  const seen = new Set<string>();
  const signerIds: string[] = [];
  for (let i = 0; i < rawSignerIds.length; i++) {
    const idRes = requireNonEmptyString(
      rawSignerIds[i],
      `${path}.signerIds[${i}]`,
      MAX_IDENTIFIER_LENGTH,
    );
    if (!idRes.ok) return idRes;
    if (RESERVED_PROTO_KEYS.has(idRes.value)) {
      return invalid(
        `Invalid signer ID "${idRes.value}"`,
        `${path}.signerIds[${i}]`,
      );
    }
    if (seen.has(idRes.value)) {
      return invalid(
        `Duplicate signer ID "${idRes.value}" in checkpointPolicy.signerIds`,
        `${path}.signerIds[${i}]`,
      );
    }
    seen.add(idRes.value);
    signerIds.push(idRes.value);
  }

  let k: number | undefined;
  if (val["k"] !== undefined) {
    const kRes = requirePosInt(val["k"], `${path}.k`);
    if (!kRes.ok) return kRes;
    if (kRes.value > signerIds.length) {
      return invalid(
        `checkpointPolicy.k (${kRes.value}) cannot exceed checkpointPolicy.signerIds.length (${signerIds.length})`,
        `${path}.k`,
      );
    }
    k = kRes.value;
  }

  return ok({
    signerIds,
    ...(k !== undefined ? { k } : {}),
  });
}

/**
 * Shared canonical helper returning distinct canonical public-key fingerprints of
 * runtime-capable signers for an ApprovalGate under a policy (and optional timestamp).
 * Used across validatePolicy, verifyArtifactCore, isMonotonicEmergencyRevocation,
 * and evaluateSingleApprovalGate so validation, revocation, and runtime cannot drift.
 * Without a scope, no signer needs approvalScopes.
 */
export function getEligibleGateSignerFingerprints(
  policy: Policy,
  gate: Omit<ApprovalGate, "scope" | "k"> & { readonly scope?: string },
  atTimestamp?: number,
): Set<string> {
  const gateRoles = gate.roles ?? ["approver", "promoter"];
  const approvalKindRoles = policy.kindRoles?.approval ?? ["approver", "promoter"];
  const needWebAuthn =
    gate.requireWebAuthn === true ||
    gate.deviceBoundOnly === true ||
    policy.deviceBoundOnly === true;
  const eligibleFps = new Set<string>();
  for (const s of Object.values(policy.signers)) {
    if (s.revoked === true) continue;
    if (atTimestamp !== undefined) {
      if (s.revokedAt !== undefined && atTimestamp >= s.revokedAt) continue;
      if (s.notBefore !== undefined && atTimestamp < s.notBefore) continue;
      if (s.notAfter !== undefined && atTimestamp > s.notAfter) continue;
    } else if (
      s.revokedAt === 0 ||
      (s.revokedAt !== undefined &&
        s.notBefore !== undefined &&
        s.revokedAt <= s.notBefore)
    ) {
      continue;
    }
    if (!s.roles.some((r) => gateRoles.includes(r))) continue;
    if (!s.roles.some((r) => approvalKindRoles.includes(r))) continue;
    if (gate.scope !== undefined && !s.approvalScopes?.includes(gate.scope)) {
      continue;
    }
    if (needWebAuthn && s.algorithm !== "webauthn-es256") continue;
    const fpRes = canonicalPublicKeyFingerprint(s.algorithm, s.public_key);
    if (fpRes.ok) {
      eligibleFps.add(fpRes.value);
    }
  }
  return eligibleFps;
}

/**
 * Shared canonical helper returning distinct canonical public-key fingerprints of
 * active checkpointPolicy signers under a policy (and optional timestamp).
 */
export function getEligibleCheckpointSignerFingerprints(
  policy: Policy,
  atTimestamp?: number,
): Set<string> {
  const activeCpFps = new Set<string>();
  const cpPolicy = policy.checkpointPolicy;
  if (!cpPolicy) return activeCpFps;
  for (const sid of cpPolicy.signerIds) {
    if (!Object.hasOwn(policy.signers, sid)) continue;
    const s = policy.signers[sid]!;
    if (s.revoked === true) continue;
    if (atTimestamp !== undefined) {
      if (s.revokedAt !== undefined && atTimestamp >= s.revokedAt) continue;
      if (s.notBefore !== undefined && atTimestamp < s.notBefore) continue;
      if (s.notAfter !== undefined && atTimestamp > s.notAfter) continue;
    } else if (
      s.revokedAt === 0 ||
      (s.revokedAt !== undefined &&
        s.notBefore !== undefined &&
        s.revokedAt <= s.notBefore)
    ) {
      continue;
    }
    const fpRes = canonicalPublicKeyFingerprint(s.algorithm, s.public_key);
    if (fpRes.ok) {
      activeCpFps.add(fpRes.value);
    }
  }
  return activeCpFps;
}

export function validatePolicy(
  val: unknown,
  path = "$.policy",
  atTimestamp?: number,
): Result<Policy, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Policy must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, POLICY_KEYS, path);
  if (!keyCheck.ok) return keyCheck;

  if (!isPlainObject(val["signers"])) {
    return invalid("policy.signers must be a plain object", `${path}.signers`);
  }
  const signerEntries = Object.entries(val["signers"]);
  if (signerEntries.length === 0) {
    return invalid("policy.signers must contain at least one signer", `${path}.signers`);
  }
  const signers: Record<string, SignerEntry> = {};
  const activeKeyFingerprints = new Map<string, string>();
  for (const [id, entry] of signerEntries) {
    if (id.length === 0 || RESERVED_PROTO_KEYS.has(id)) {
      return invalid(`Invalid signer ID "${id}"`, `${path}.signers`);
    }
    const sRes = validateSignerEntry(id, entry, `${path}.signers["${id}"]`);
    if (!sRes.ok) return sRes;
    const fpRes = canonicalPublicKeyFingerprint(
      sRes.value.algorithm,
      sRes.value.public_key,
      `${path}.signers["${id}"].public_key`,
    );
    if (!fpRes.ok) return fpRes;
    if (sRes.value.revoked !== true) {
      const existingSignerId = activeKeyFingerprints.get(fpRes.value);
      if (existingSignerId !== undefined) {
        return invalid(
          `Duplicate active public key registered under distinct signer IDs "${existingSignerId}" and "${id}"`,
          `${path}.signers["${id}"].public_key`,
        );
      }
      activeKeyFingerprints.set(fpRes.value, id);
    }
    setOwn(signers, id, sRes.value);
  }

  const promoQuorumRes = validateQuorumRule(
    val["promotionQuorum"],
    `${path}.promotionQuorum`,
  );
  if (!promoQuorumRes.ok) return promoQuorumRes;

  let policyQuorum: QuorumRule | undefined;
  if (val["policyQuorum"] !== undefined) {
    const pqRes = validateQuorumRule(val["policyQuorum"], `${path}.policyQuorum`);
    if (!pqRes.ok) return pqRes;
    policyQuorum = pqRes.value;
  }

  let emergencyRevocation: EmergencyRevocationRule | undefined;
  if (val["emergencyRevocation"] !== undefined) {
    const erRes = validateEmergencyRevocationRule(
      val["emergencyRevocation"],
      `${path}.emergencyRevocation`,
    );
    if (!erRes.ok) return erRes;
    emergencyRevocation = erRes.value;
  }

  let protectedRefs: readonly string[] | undefined;
  if (val["protectedRefs"] !== undefined) {
    if (!Array.isArray(val["protectedRefs"])) {
      return invalid("protectedRefs must be an array", `${path}.protectedRefs`);
    }
    const refs: string[] = [];
    for (let i = 0; i < val["protectedRefs"].length; i++) {
      const rRes = requireRefName(val["protectedRefs"][i], `${path}.protectedRefs[${i}]`);
      if (!rRes.ok) return rRes;
      refs.push(rRes.value);
    }
    if (!refs.includes("main") || !refs.includes("policy")) {
      return invalid(
        'protectedRefs must always include intrinsic protected refs "main" and "policy"',
        `${path}.protectedRefs`,
      );
    }
    protectedRefs = refs;
  }

  let commitRolesByRef: Readonly<Record<string, readonly Role[]>> | undefined;
  if (val["commitRolesByRef"] !== undefined) {
    if (!isPlainObject(val["commitRolesByRef"])) {
      return invalid("commitRolesByRef must be a plain object", `${path}.commitRolesByRef`);
    }
    const map: Record<string, readonly Role[]> = {};
    for (const [ref, rolesVal] of Object.entries(val["commitRolesByRef"])) {
      const refCheck = requireRefName(ref, `${path}.commitRolesByRef["${ref}"]`);
      if (!refCheck.ok) return refCheck;
      const rolesRes = requireRoleArray(rolesVal, `${path}.commitRolesByRef["${ref}"]`, true);
      if (!rolesRes.ok) return rolesRes;
      setOwn(map, ref, rolesRes.value);
    }
    commitRolesByRef = map;
  }

  let pathRules: readonly PathRule[] | undefined;
  if (val["pathRules"] !== undefined) {
    if (!Array.isArray(val["pathRules"])) {
      return invalid("pathRules must be an array", `${path}.pathRules`);
    }
    const rules: PathRule[] = [];
    for (let i = 0; i < val["pathRules"].length; i++) {
      const prRes = validatePathRule(val["pathRules"][i], `${path}.pathRules[${i}]`);
      if (!prRes.ok) return prRes;
      rules.push(prRes.value);
    }
    pathRules = rules;
  }

  let kindRoles: Policy["kindRoles"];
  if (val["kindRoles"] !== undefined) {
    if (!isPlainObject(val["kindRoles"])) {
      return invalid("kindRoles must be a plain object", `${path}.kindRoles`);
    }
    const kr: Partial<Record<KindRolesArtifactKind, readonly Role[]>> = {};
    for (const [kind, rolesVal] of Object.entries(val["kindRoles"])) {
      if (!KIND_ROLES_KIND_SET.has(kind)) {
        return invalid(
          `kindRoles cannot set roles for "${kind}" (allowed: ${KIND_ROLES_ARTIFACT_KINDS.join(", ")})`,
          `${path}.kindRoles["${kind}"]`,
        );
      }
      const rolesRes = requireRoleArray(rolesVal, `${path}.kindRoles["${kind}"]`, false);
      if (!rolesRes.ok) return rolesRes;
      kr[kind as KindRolesArtifactKind] = rolesRes.value;
    }
    kindRoles = kr;
  }

  let deviceBoundOnly: boolean | undefined;
  if (val["deviceBoundOnly"] !== undefined) {
    if (typeof val["deviceBoundOnly"] !== "boolean") {
      return invalid("deviceBoundOnly must be a boolean", `${path}.deviceBoundOnly`);
    }
    deviceBoundOnly = val["deviceBoundOnly"];
  }

  let approvalGates: readonly ApprovalGate[] | undefined;
  if (val["approvalGates"] !== undefined) {
    if (!Array.isArray(val["approvalGates"])) {
      return invalid("approvalGates must be an array", `${path}.approvalGates`);
    }
    if (val["approvalGates"].length > MAX_APPROVAL_GATES_COUNT) {
      return invalid(
        `approvalGates must contain at most ${MAX_APPROVAL_GATES_COUNT} entries`,
        `${path}.approvalGates`,
      );
    }
    const gates: ApprovalGate[] = [];
    for (let i = 0; i < val["approvalGates"].length; i++) {
      const gRes = validateApprovalGate(
        val["approvalGates"][i],
        `${path}.approvalGates[${i}]`,
      );
      if (!gRes.ok) return gRes;
      gates.push(gRes.value);
    }
    approvalGates = gates;
  }

  let approvalGateExecutorRoles: readonly Role[] | undefined;
  if (val["approvalGateExecutorRoles"] !== undefined) {
    const execRolesRes = requireRoleArray(
      val["approvalGateExecutorRoles"],
      `${path}.approvalGateExecutorRoles`,
      false,
    );
    if (!execRolesRes.ok) return execRolesRes;
    approvalGateExecutorRoles = execRolesRes.value;
  }

  let policySource: PolicySource | undefined;
  if (val["policySource"] !== undefined) {
    const psRes = validatePolicySource(
      val["policySource"],
      `${path}.policySource`,
    );
    if (!psRes.ok) return psRes;
    policySource = psRes.value;
  }

  let checkpointPolicy: CheckpointPolicy | undefined;
  if (val["checkpointPolicy"] !== undefined) {
    const cpRes = validateCheckpointPolicy(
      val["checkpointPolicy"],
      `${path}.checkpointPolicy`,
    );
    if (!cpRes.ok) return cpRes;
    checkpointPolicy = cpRes.value;
  }

  const candidatePolicy: Policy = {
    signers,
    promotionQuorum: promoQuorumRes.value,
    ...(policyQuorum !== undefined ? { policyQuorum } : {}),
    ...(emergencyRevocation !== undefined ? { emergencyRevocation } : {}),
    ...(protectedRefs !== undefined ? { protectedRefs } : {}),
    ...(commitRolesByRef !== undefined ? { commitRolesByRef } : {}),
    ...(pathRules !== undefined ? { pathRules } : {}),
    ...(kindRoles !== undefined ? { kindRoles } : {}),
    ...(deviceBoundOnly !== undefined ? { deviceBoundOnly } : {}),
    ...(approvalGates !== undefined ? { approvalGates } : {}),
    ...(approvalGateExecutorRoles !== undefined
      ? { approvalGateExecutorRoles }
      : {}),
    ...(policySource !== undefined ? { policySource } : {}),
    ...(checkpointPolicy !== undefined ? { checkpointPolicy } : {}),
  };

  if (approvalGates !== undefined && approvalGates.length > 0) {
    for (let i = 0; i < approvalGates.length; i++) {
      const gi = approvalGates[i]!;
      for (let j = i + 1; j < approvalGates.length; j++) {
        const gj = approvalGates[j]!;
        if (
          gi.scope === gj.scope &&
          approvalGatesOverlap(gi, gj, candidatePolicy)
        ) {
          return invalid(
            `Duplicate approval gate scope "${gi.scope}" targets overlapping refs`,
            `${path}.approvalGates[${j}].scope`,
          );
        }
      }
    }

    for (let i = 0; i < approvalGates.length; i++) {
      const gate = approvalGates[i]!;
      const eligibleFps = getEligibleGateSignerFingerprints(
        candidatePolicy,
        gate,
        atTimestamp,
      );
      if (eligibleFps.size < gate.k) {
        return invalid(
          `Approval gate "${gate.scope}" requires k=${gate.k} distinct eligible active signer(s), but policy only provides ${eligibleFps.size}`,
          `${path}.approvalGates[${i}]`,
        );
      }
    }
  }

  if (checkpointPolicy !== undefined) {
    const requiredK = checkpointPolicy.k ?? 1;
    for (let i = 0; i < checkpointPolicy.signerIds.length; i++) {
      const sid = checkpointPolicy.signerIds[i]!;
      if (!Object.hasOwn(signers, sid)) {
        return invalid(
          `checkpointPolicy.signerIds[${i}] references unknown signer "${sid}"`,
          `${path}.checkpointPolicy.signerIds[${i}]`,
        );
      }
    }
    const activeCpFps = getEligibleCheckpointSignerFingerprints(
      candidatePolicy,
      atTimestamp,
    );
    if (activeCpFps.size < requiredK) {
      return invalid(
        `checkpointPolicy requires k=${requiredK} distinct active signer(s), but policy only provides ${activeCpFps.size}`,
        `${path}.checkpointPolicy`,
      );
    }
  }

  return ok(candidatePolicy);
}

const ED25519_SIG_KEYS = new Set(["algorithm", "signer_id", "signature"]);
const WEBAUTHN_SIG_KEYS = new Set([
  "algorithm",
  "signer_id",
  "credential_id",
  "authenticator_data",
  "client_data_json",
  "signature",
]);
const DELEGATED_ED25519_SIG_KEYS = new Set([
  "algorithm",
  "signer_id",
  "delegation",
  "signature",
]);
const DELEGATION_CERT_UNSIGNED_KEYS = new Set([
  "format",
  "type",
  "bedstone_id",
  "issuer_id",
  "policy_ref",
  "delegate_id",
  "delegate_algorithm",
  "delegate_public_key",
  "allowed_kinds",
  "allowed_path_prefixes",
  "allowed_target_refs",
  "allowed_base_commits",
  "max_stage_ttl_ms",
  "issued_at",
  "not_before",
  "not_after",
  "claims",
]);
const DELEGATION_CERT_SIGNED_KEYS = new Set([
  ...DELEGATION_CERT_UNSIGNED_KEYS,
  "issuer_signature",
]);

function validateStringRecord(
  val: unknown,
  path: string,
  maxEntries?: number,
): Result<Readonly<Record<string, string>>, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Must be a plain object mapping strings to strings", path);
  }
  const entries = Object.entries(val);
  if (maxEntries !== undefined && entries.length > maxEntries) {
    return invalid(
      `Record exceeds maximum of ${maxEntries} entries`,
      path,
    );
  }
  const out: Record<string, string> = {};
  for (const [k, v] of entries) {
    if (
      k.length === 0 ||
      k.length > MAX_IDENTIFIER_LENGTH ||
      RESERVED_PROTO_KEYS.has(k) ||
      typeof v !== "string"
    ) {
      return invalid("Entries must have valid non-empty string keys and string values", `${path}["${k}"]`);
    }
    if (v.length > MAX_SHORT_TEXT_LENGTH) {
      return invalid(
        `String value exceeds maximum length of ${MAX_SHORT_TEXT_LENGTH} characters`,
        `${path}["${k}"]`,
      );
    }
    setOwn(out, k, v);
  }
  return ok(out);
}

function validateDirectSignature(
  val: unknown,
  path: string,
): Result<DirectArtifactSignature, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Signature must be a plain object", path);
  }
  const alg = val["algorithm"];
  if (alg === "ed25519") {
    const keyCheck = checkAllowedKeys(val, ED25519_SIG_KEYS, path);
    if (!keyCheck.ok) return keyCheck;
    const signerId = requireNonEmptyString(val["signer_id"], `${path}.signer_id`);
    if (!signerId.ok) return signerId;
    const sigStr = requireNonEmptyString(val["signature"], `${path}.signature`);
    if (!sigStr.ok) return sigStr;
    const sigBytes = base64UrlToBytes(sigStr.value);
    if (!sigBytes.ok) {
      return invalid("Invalid base64url signature", `${path}.signature`);
    }
    return ok({
      algorithm: "ed25519",
      signer_id: signerId.value,
      signature: sigStr.value,
    });
  }
  if (alg === "webauthn-es256") {
    const keyCheck = checkAllowedKeys(val, WEBAUTHN_SIG_KEYS, path);
    if (!keyCheck.ok) return keyCheck;
    const signerId = requireNonEmptyString(val["signer_id"], `${path}.signer_id`);
    if (!signerId.ok) return signerId;
    let credId: string | undefined;
    if (val["credential_id"] !== undefined) {
      const cRes = requireNonEmptyString(val["credential_id"], `${path}.credential_id`);
      if (!cRes.ok) return cRes;
      credId = cRes.value;
    }
    const authData = requireNonEmptyString(
      val["authenticator_data"],
      `${path}.authenticator_data`,
    );
    if (!authData.ok) return authData;
    if (!base64UrlToBytes(authData.value).ok) {
      return invalid("Invalid base64url authenticator_data", `${path}.authenticator_data`);
    }
    const clientData = requireNonEmptyString(
      val["client_data_json"],
      `${path}.client_data_json`,
    );
    if (!clientData.ok) return clientData;
    if (!base64UrlToBytes(clientData.value).ok) {
      return invalid("Invalid base64url client_data_json", `${path}.client_data_json`);
    }
    const sigStr = requireNonEmptyString(val["signature"], `${path}.signature`);
    if (!sigStr.ok) return sigStr;
    if (!base64UrlToBytes(sigStr.value).ok) {
      return invalid("Invalid base64url signature", `${path}.signature`);
    }
    return ok({
      algorithm: "webauthn-es256",
      signer_id: signerId.value,
      ...(credId !== undefined ? { credential_id: credId } : {}),
      authenticator_data: authData.value,
      client_data_json: clientData.value,
      signature: sigStr.value,
    });
  }
  return invalid(
    'Direct signature algorithm must be "ed25519" or "webauthn-es256" (nested delegation is not permitted)',
    `${path}.algorithm`,
  );
}

function validateDelegationCertFields(
  val: Record<string, unknown>,
  path: string,
): Result<DelegationCertificateUnsigned, BedstoneError> {
  if (val["format"] !== FORMAT_VERSION) {
    return invalid(`Delegation certificate format must be ${FORMAT_VERSION}`, `${path}.format`);
  }
  if (val["type"] !== "delegation_cert") {
    return invalid('Delegation certificate type must be "delegation_cert"', `${path}.type`);
  }
  const bedstoneIdRes = requireBedstoneId(val["bedstone_id"], `${path}.bedstone_id`);
  if (!bedstoneIdRes.ok) return bedstoneIdRes;

  const issuerIdRes = requireNonEmptyString(
    val["issuer_id"],
    `${path}.issuer_id`,
    MAX_IDENTIFIER_LENGTH,
  );
  if (!issuerIdRes.ok) return issuerIdRes;
  if (RESERVED_PROTO_KEYS.has(issuerIdRes.value)) {
    return invalid(`Invalid issuer_id "${issuerIdRes.value}"`, `${path}.issuer_id`);
  }

  const policyRefRes = requireSha256Hex(val["policy_ref"], `${path}.policy_ref`);
  if (!policyRefRes.ok) return policyRefRes;

  const delegateIdRes = requireNonEmptyString(
    val["delegate_id"],
    `${path}.delegate_id`,
    MAX_IDENTIFIER_LENGTH,
  );
  if (!delegateIdRes.ok) return delegateIdRes;
  if (RESERVED_PROTO_KEYS.has(delegateIdRes.value)) {
    return invalid(`Invalid delegate_id "${delegateIdRes.value}"`, `${path}.delegate_id`);
  }

  if (val["delegate_algorithm"] !== "ed25519") {
    return invalid(
      'Delegation certificate delegate_algorithm must be "ed25519"',
      `${path}.delegate_algorithm`,
    );
  }

  const pubKeyRes = validateSignerPublicKey(
    "ed25519",
    val["delegate_public_key"],
    `${path}.delegate_public_key`,
  );
  if (!pubKeyRes.ok) return pubKeyRes;

  const kindsRes = requireDelegatableKindArray(
    val["allowed_kinds"],
    `${path}.allowed_kinds`,
  );
  if (!kindsRes.ok) return kindsRes;

  let allowedPathPrefixes: readonly string[] | undefined;
  if (val["allowed_path_prefixes"] !== undefined) {
    const pRes = requirePathPrefixArray(
      val["allowed_path_prefixes"],
      `${path}.allowed_path_prefixes`,
    );
    if (!pRes.ok) return pRes;
    allowedPathPrefixes = pRes.value;
  }

  let allowedTargetRefs: readonly string[] | undefined;
  if (val["allowed_target_refs"] !== undefined) {
    const rRes = requireTargetRefArray(
      val["allowed_target_refs"],
      `${path}.allowed_target_refs`,
    );
    if (!rRes.ok) return rRes;
    allowedTargetRefs = rRes.value;
  }

  let allowedBaseCommits: readonly string[] | undefined;
  if (val["allowed_base_commits"] !== undefined) {
    const bRes = requireBaseCommitArray(
      val["allowed_base_commits"],
      `${path}.allowed_base_commits`,
    );
    if (!bRes.ok) return bRes;
    allowedBaseCommits = bRes.value;
  }

  let maxStageTtlMs: number | undefined;
  if (val["max_stage_ttl_ms"] !== undefined) {
    const stRes = requirePosInt(
      val["max_stage_ttl_ms"],
      `${path}.max_stage_ttl_ms`,
    );
    if (!stRes.ok) return stRes;
    if (stRes.value > MAX_STAGE_TTL_MS) {
      return invalid(
        `max_stage_ttl_ms must be <= ${MAX_STAGE_TTL_MS} (1 year)`,
        `${path}.max_stage_ttl_ms`,
      );
    }
    maxStageTtlMs = stRes.value;
  }

  const issuedAtRes = requireNonNegInt(val["issued_at"], `${path}.issued_at`);
  if (!issuedAtRes.ok) return issuedAtRes;
  const notBeforeRes = requireNonNegInt(val["not_before"], `${path}.not_before`);
  if (!notBeforeRes.ok) return notBeforeRes;
  const notAfterRes = requireNonNegInt(val["not_after"], `${path}.not_after`);
  if (!notAfterRes.ok) return notAfterRes;

  if (notBeforeRes.value > notAfterRes.value) {
    return invalid("Delegation certificate not_before must be <= not_after", path);
  }
  if (issuedAtRes.value > notAfterRes.value) {
    return invalid("Delegation certificate issued_at must be <= not_after", path);
  }

  let claims: Readonly<Record<string, string>> | undefined;
  if (val["claims"] !== undefined) {
    const cRes = validateStringRecord(
      val["claims"],
      `${path}.claims`,
      MAX_DELEGATION_CLAIMS_COUNT,
    );
    if (!cRes.ok) return cRes;
    claims = cRes.value;
  }

  return ok({
    format: FORMAT_VERSION,
    type: "delegation_cert",
    bedstone_id: bedstoneIdRes.value,
    issuer_id: issuerIdRes.value,
    policy_ref: policyRefRes.value,
    delegate_id: delegateIdRes.value,
    delegate_algorithm: "ed25519",
    delegate_public_key: pubKeyRes.value as string | Ed25519PublicKeyJwk,
    allowed_kinds: kindsRes.value,
    ...(allowedPathPrefixes !== undefined
      ? { allowed_path_prefixes: allowedPathPrefixes }
      : {}),
    ...(allowedTargetRefs !== undefined
      ? { allowed_target_refs: allowedTargetRefs }
      : {}),
    ...(allowedBaseCommits !== undefined
      ? { allowed_base_commits: allowedBaseCommits }
      : {}),
    ...(maxStageTtlMs !== undefined
      ? { max_stage_ttl_ms: maxStageTtlMs }
      : {}),
    issued_at: issuedAtRes.value,
    not_before: notBeforeRes.value,
    not_after: notAfterRes.value,
    ...(claims !== undefined ? { claims } : {}),
  });
}

export function validateDelegationCertificateUnsigned(
  val: unknown,
  path = "$",
): Result<DelegationCertificateUnsigned, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Delegation certificate must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, DELEGATION_CERT_UNSIGNED_KEYS, path);
  if (!keyCheck.ok) return keyCheck;
  return validateDelegationCertFields(val, path);
}

export function validateDelegationCertificate(
  val: unknown,
  path = "$",
): Result<DelegationCertificate, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Delegation certificate must be a plain object", path);
  }
  const keyCheck = checkAllowedKeys(val, DELEGATION_CERT_SIGNED_KEYS, path);
  if (!keyCheck.ok) return keyCheck;
  const fieldsRes = validateDelegationCertFields(val, path);
  if (!fieldsRes.ok) return fieldsRes;

  const issuerSigRes = validateDirectSignature(
    val["issuer_signature"],
    `${path}.issuer_signature`,
  );
  if (!issuerSigRes.ok) return issuerSigRes;

  return ok({
    ...fieldsRes.value,
    issuer_signature: issuerSigRes.value,
  });
}

export function validateSignature(
  val: unknown,
  path: string,
): Result<ArtifactSignature, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Signature must be a plain object", path);
  }
  const alg = val["algorithm"];
  if (alg === "ed25519" || alg === "webauthn-es256") {
    return validateDirectSignature(val, path);
  }
  if (alg === "delegated-ed25519") {
    const keyCheck = checkAllowedKeys(val, DELEGATED_ED25519_SIG_KEYS, path);
    if (!keyCheck.ok) return keyCheck;
    const signerId = requireNonEmptyString(
      val["signer_id"],
      `${path}.signer_id`,
      MAX_IDENTIFIER_LENGTH,
    );
    if (!signerId.ok) return signerId;
    if (RESERVED_PROTO_KEYS.has(signerId.value)) {
      return invalid(`Invalid signer_id "${signerId.value}"`, `${path}.signer_id`);
    }
    const certRes = validateDelegationCertificate(
      val["delegation"],
      `${path}.delegation`,
    );
    if (!certRes.ok) return certRes;
    const sigStr = requireNonEmptyString(val["signature"], `${path}.signature`);
    if (!sigStr.ok) return sigStr;
    const sigBytes = base64UrlToBytes(sigStr.value);
    if (!sigBytes.ok) {
      return invalid("Invalid base64url signature", `${path}.signature`);
    }
    return ok({
      algorithm: "delegated-ed25519",
      signer_id: signerId.value,
      delegation: certRes.value,
      signature: sigStr.value,
    });
  }
  return invalid(
    'Signature algorithm must be "ed25519", "webauthn-es256", or "delegated-ed25519"',
    `${path}.algorithm`,
  );
}

function validateTicketFields(
  val: unknown,
  path: string,
): Result<Readonly<Record<string, TicketFieldValue>>, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("fields must be a plain object", path);
  }
  const out: Record<string, TicketFieldValue> = {};
  for (const [k, v] of Object.entries(val)) {
    if (
      k.length === 0 ||
      k.length > MAX_IDENTIFIER_LENGTH ||
      RESERVED_PROTO_KEYS.has(k)
    ) {
      return invalid(`Invalid field key "${k}"`, path);
    }
    if (
      v !== null &&
      typeof v !== "string" &&
      typeof v !== "boolean" &&
      !(typeof v === "number" && Number.isFinite(v))
    ) {
      return invalid(
        "Field values must be string, finite number, boolean, or null",
        `${path}["${k}"]`,
      );
    }
    if (typeof v === "string" && v.length > MAX_SHORT_TEXT_LENGTH) {
      return invalid(
        `Field value exceeds maximum length of ${MAX_SHORT_TEXT_LENGTH} characters`,
        `${path}["${k}"]`,
      );
    }
    setOwn(out, k, v);
  }
  return ok(out);
}

const INCEPTION_KEYS = new Set([
  "format",
  "kind",
  "signed_at",
  "rp_id",
  "allowed_origins",
  "policy",
  "initial_tree",
  "tree_digest",
  "metadata",
  "signatures",
]);

const POLICY_ARTIFACT_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "ref",
  "parents",
  "policy_ref",
  "signed_at",
  "policy",
  "reason",
  "signatures",
]);

const COMMIT_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "ref",
  "parents",
  "policy_ref",
  "signed_at",
  "tree",
  "tree_digest",
  "message",
  "trailers",
  "signatures",
]);

const STAGE_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "policy_ref",
  "stage_id",
  "base_commit",
  "parents",
  "signed_at",
  "tree",
  "tree_digest",
  "summary",
  "ttl_ms",
  "target_ref",
  "signatures",
]);

const PROMOTE_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "ref",
  "parents",
  "policy_ref",
  "signed_at",
  "stage_digest",
  "approval_digests",
  "tree",
  "tree_digest",
  "message",
  "signatures",
]);

const TICKET_DELTA_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "policy_ref",
  "parents",
  "signed_at",
  "ticket_id",
  "prev_ticket_delta",
  "title",
  "status",
  "fields",
  "linked_digests",
  "comment",
  "signatures",
]);

const NOTE_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "policy_ref",
  "parents",
  "signed_at",
  "title",
  "body",
  "target_digests",
  "tags",
  "signatures",
]);

const ALERT_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "policy_ref",
  "parents",
  "signed_at",
  "severity",
  "code",
  "message",
  "target_digests",
  "evidence_ref",
  "resolves_alert",
  "signatures",
]);

const APPROVAL_KEYS = new Set([
  "format",
  "kind",
  "bedstone_id",
  "policy_ref",
  "parents",
  "signed_at",
  "target_digest",
  "decision",
  "scope",
  "comment",
  "signatures",
]);

function validateManifestBody(
  val: unknown,
  requireSignatures: boolean,
): Result<{ unsigned: UnsignedArtifact; signatures?: readonly ArtifactSignature[] }, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Manifest must be a plain JSON object", "$");
  }

  if (val["format"] !== FORMAT_VERSION) {
    return invalid(`Manifest format must be ${FORMAT_VERSION}`, "$.format");
  }

  const kindVal = val["kind"];
  if (typeof kindVal !== "string" || !KIND_SET.has(kindVal)) {
    return invalid(`Unknown artifact kind "${String(kindVal)}"`, "$.kind");
  }
  const kind = kindVal as ArtifactKind;

  const signedAtRes = requireNonNegInt(val["signed_at"], "$.signed_at");
  if (!signedAtRes.ok) return signedAtRes;

  let signatures: readonly ArtifactSignature[] | undefined;
  if (requireSignatures || val["signatures"] !== undefined) {
    if (!Array.isArray(val["signatures"]) || val["signatures"].length === 0) {
      return invalid("signatures must be a non-empty array", "$.signatures");
    }
    const sigs: ArtifactSignature[] = [];
    for (let i = 0; i < val["signatures"].length; i++) {
      const sRes = validateSignature(val["signatures"][i], `$.signatures[${i}]`);
      if (!sRes.ok) return sRes;
      sigs.push(sRes.value);
    }
    signatures = sigs;
  }

  switch (kind) {
    case "inception": {
      if ("bedstone_id" in val) {
        return invalid(
          "inception manifest must omit bedstone_id (its own digest defines bedstone_id)",
          "$.bedstone_id",
        );
      }
      if ("parents" in val) {
        return invalid(
          "inception manifest must omit parents",
          "$.parents",
        );
      }
      const kc = checkAllowedKeys(val, INCEPTION_KEYS, "$");
      if (!kc.ok) return kc;
      const rpIdRes = requireNonEmptyString(val["rp_id"], "$.rp_id");
      if (!rpIdRes.ok) return rpIdRes;
      if (!isValidRpId(rpIdRes.value)) {
        return invalid("rp_id must be a valid WebAuthn effective domain", "$.rp_id");
      }
      const rawOrigins = val["allowed_origins"];
      if (!Array.isArray(rawOrigins) || rawOrigins.length === 0) {
        return invalid(
          "allowed_origins must be a non-empty array of valid origin strings",
          "$.allowed_origins",
        );
      }
      const seenOrigins = new Set<string>();
      const allowedOrigins: string[] = [];
      for (let i = 0; i < rawOrigins.length; i++) {
        const originVal = rawOrigins[i];
        if (!isValidOriginForRpId(originVal, rpIdRes.value)) {
          return invalid(
            `Invalid allowed origin "${String(originVal)}" for rp_id "${rpIdRes.value}"`,
            `$.allowed_origins[${i}]`,
          );
        }
        if (seenOrigins.has(originVal)) {
          return invalid(
            `Duplicate allowed origin "${originVal}"`,
            `$.allowed_origins[${i}]`,
          );
        }
        seenOrigins.add(originVal);
        allowedOrigins.push(originVal);
      }
      const policyRes = validatePolicy(val["policy"], "$.policy", signedAtRes.value);
      if (!policyRes.ok) return policyRes;

      let initialTree: FileTree | undefined;
      if (val["initial_tree"] !== undefined) {
        const tRes = validateFileTree(val["initial_tree"], "$.initial_tree");
        if (!tRes.ok) return tRes;
        initialTree = tRes.value;
      }
      let treeDigest: string | undefined;
      if (val["tree_digest"] !== undefined) {
        const tdRes = requireSha256Hex(val["tree_digest"], "$.tree_digest");
        if (!tdRes.ok) return tdRes;
        treeDigest = tdRes.value;
      }
      let metadata: Readonly<Record<string, string>> | undefined;
      if (val["metadata"] !== undefined) {
        const mRes = validateStringRecord(val["metadata"], "$.metadata");
        if (!mRes.ok) return mRes;
        metadata = mRes.value;
      }

      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: signedAtRes.value,
          rp_id: rpIdRes.value,
          allowed_origins: allowedOrigins,
          policy: policyRes.value,
          ...(initialTree !== undefined ? { initial_tree: initialTree } : {}),
          ...(treeDigest !== undefined ? { tree_digest: treeDigest } : {}),
          ...(metadata !== undefined ? { metadata } : {}),
        },
        signatures,
      });
    }

    case "policy": {
      const kc = checkAllowedKeys(val, POLICY_ARTIFACT_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const refRes = requireRefName(val["ref"], "$.ref");
      if (!refRes.ok) return refRes;
      if (refRes.value !== "main" && refRes.value !== "policy") {
        return invalid(
          'Policy artifacts may only target ref "main" or "policy"',
          "$.ref",
        );
      }
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      let policyRef: string | undefined;
      if (val["policy_ref"] !== undefined) {
        const prRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
        if (!prRes.ok) return prRes;
        policyRef = prRes.value;
      }
      const policyRes = validatePolicy(val["policy"], "$.policy", signedAtRes.value);
      if (!policyRes.ok) return policyRes;
      let reason: string | undefined;
      if (val["reason"] !== undefined) {
        const rRes = requireString(val["reason"], "$.reason", MAX_SHORT_TEXT_LENGTH);
        if (!rRes.ok) return rRes;
        reason = rRes.value;
      }
      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "policy",
          bedstone_id: bedstoneId.value,
          ref: refRes.value,
          parents: parentsRes.value,
          ...(policyRef !== undefined ? { policy_ref: policyRef } : {}),
          signed_at: signedAtRes.value,
          policy: policyRes.value,
          ...(reason !== undefined ? { reason } : {}),
        },
        signatures,
      });
    }

    case "commit": {
      const kc = checkAllowedKeys(val, COMMIT_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const refRes = requireRefName(val["ref"], "$.ref");
      if (!refRes.ok) return refRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      let policyRef: string | undefined;
      if (val["policy_ref"] !== undefined) {
        const prRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
        if (!prRes.ok) return prRes;
        policyRef = prRes.value;
      }
      const treeRes = validateFileTree(val["tree"], "$.tree");
      if (!treeRes.ok) return treeRes;
      const tdRes = requireSha256Hex(val["tree_digest"], "$.tree_digest");
      if (!tdRes.ok) return tdRes;
      const msgRes = requireString(val["message"], "$.message", MAX_SHORT_TEXT_LENGTH);
      if (!msgRes.ok) return msgRes;
      let trailers: Readonly<Record<string, string>> | undefined;
      if (val["trailers"] !== undefined) {
        const trRes = validateStringRecord(val["trailers"], "$.trailers");
        if (!trRes.ok) return trRes;
        trailers = trRes.value;
      }
      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "commit",
          bedstone_id: bedstoneId.value,
          ref: refRes.value,
          parents: parentsRes.value,
          ...(policyRef !== undefined ? { policy_ref: policyRef } : {}),
          signed_at: signedAtRes.value,
          tree: treeRes.value,
          tree_digest: tdRes.value,
          message: msgRes.value,
          ...(trailers !== undefined ? { trailers } : {}),
        },
        signatures,
      });
    }

    case "stage": {
      const kc = checkAllowedKeys(val, STAGE_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const policyRefRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
      if (!policyRefRes.ok) return policyRefRes;
      const stageIdRes = requireNonEmptyString(val["stage_id"], "$.stage_id", MAX_IDENTIFIER_LENGTH);
      if (!stageIdRes.ok) return stageIdRes;
      const baseCommitRes = requireSha256Hex(val["base_commit"], "$.base_commit");
      if (!baseCommitRes.ok) return baseCommitRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      const treeRes = validateFileTree(val["tree"], "$.tree");
      if (!treeRes.ok) return treeRes;
      const tdRes = requireSha256Hex(val["tree_digest"], "$.tree_digest");
      if (!tdRes.ok) return tdRes;
      const summaryRes = requireString(val["summary"], "$.summary", MAX_SHORT_TEXT_LENGTH);
      if (!summaryRes.ok) return summaryRes;
      let ttlMs: number | undefined;
      if (val["ttl_ms"] !== undefined) {
        const ttlRes = requirePosInt(val["ttl_ms"], "$.ttl_ms");
        if (!ttlRes.ok) return ttlRes;
        if (ttlRes.value > MAX_STAGE_TTL_MS) {
          return invalid(
            `ttl_ms must be <= ${MAX_STAGE_TTL_MS} (1 year)`,
            "$.ttl_ms",
          );
        }
        ttlMs = ttlRes.value;
      }
      let targetRef: string | undefined;
      if (val["target_ref"] !== undefined) {
        const trRes = requireRefName(val["target_ref"], "$.target_ref");
        if (!trRes.ok) return trRes;
        targetRef = trRes.value;
      }
      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "stage",
          bedstone_id: bedstoneId.value,
          policy_ref: policyRefRes.value,
          stage_id: stageIdRes.value,
          base_commit: baseCommitRes.value,
          parents: parentsRes.value,
          signed_at: signedAtRes.value,
          tree: treeRes.value,
          tree_digest: tdRes.value,
          summary: summaryRes.value,
          ...(ttlMs !== undefined ? { ttl_ms: ttlMs } : {}),
          ...(targetRef !== undefined ? { target_ref: targetRef } : {}),
        },
        signatures,
      });
    }

    case "promote": {
      const kc = checkAllowedKeys(val, PROMOTE_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const refRes = requireRefName(val["ref"], "$.ref");
      if (!refRes.ok) return refRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      let policyRef: string | undefined;
      if (val["policy_ref"] !== undefined) {
        const prRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
        if (!prRes.ok) return prRes;
        policyRef = prRes.value;
      }
      const stageDigestRes = requireSha256Hex(val["stage_digest"], "$.stage_digest");
      if (!stageDigestRes.ok) return stageDigestRes;
      let approvalDigests: readonly string[] | undefined;
      if (val["approval_digests"] !== undefined) {
        const adRes = requireDigestArray(
          val["approval_digests"],
          "$.approval_digests",
          1,
          MAX_APPROVAL_DIGESTS_COUNT,
        );
        if (!adRes.ok) return adRes;
        approvalDigests = adRes.value;
      }
      let tree: FileTree | undefined;
      if (val["tree"] !== undefined) {
        const tRes = validateFileTree(val["tree"], "$.tree");
        if (!tRes.ok) return tRes;
        tree = tRes.value;
      }
      const tdRes = requireSha256Hex(val["tree_digest"], "$.tree_digest");
      if (!tdRes.ok) return tdRes;
      let message: string | undefined;
      if (val["message"] !== undefined) {
        const mRes = requireString(val["message"], "$.message", MAX_SHORT_TEXT_LENGTH);
        if (!mRes.ok) return mRes;
        message = mRes.value;
      }
      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId.value,
          ref: refRes.value,
          parents: parentsRes.value,
          ...(policyRef !== undefined ? { policy_ref: policyRef } : {}),
          signed_at: signedAtRes.value,
          stage_digest: stageDigestRes.value,
          ...(approvalDigests !== undefined ? { approval_digests: approvalDigests } : {}),
          ...(tree !== undefined ? { tree } : {}),
          tree_digest: tdRes.value,
          ...(message !== undefined ? { message } : {}),
        },
        signatures,
      });
    }

    case "ticket_delta": {
      const kc = checkAllowedKeys(val, TICKET_DELTA_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const policyRefRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
      if (!policyRefRes.ok) return policyRefRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      const ticketIdRes = requireNonEmptyString(val["ticket_id"], "$.ticket_id", MAX_IDENTIFIER_LENGTH);
      if (!ticketIdRes.ok) return ticketIdRes;
      if (RESERVED_PROTO_KEYS.has(ticketIdRes.value)) {
        return invalid(`Invalid ticket_id "${ticketIdRes.value}"`, "$.ticket_id");
      }

      let prevTicketDelta: string | undefined;
      if (val["prev_ticket_delta"] !== undefined) {
        const ptdRes = requireSha256Hex(val["prev_ticket_delta"], "$.prev_ticket_delta");
        if (!ptdRes.ok) return ptdRes;
        prevTicketDelta = ptdRes.value;
      }

      let title: string | undefined;
      if (val["title"] !== undefined) {
        const tRes = requireNonEmptyString(val["title"], "$.title", MAX_SHORT_TEXT_LENGTH);
        if (!tRes.ok) return tRes;
        title = tRes.value;
      }
      let status: TicketStatus | undefined;
      if (val["status"] !== undefined) {
        if (typeof val["status"] !== "string" || !TICKET_STATUS_SET.has(val["status"])) {
          return invalid("Invalid ticket status", "$.status");
        }
        status = val["status"] as TicketStatus;
      }
      let fields: Readonly<Record<string, TicketFieldValue>> | undefined;
      if (val["fields"] !== undefined) {
        const fRes = validateTicketFields(val["fields"], "$.fields");
        if (!fRes.ok) return fRes;
        fields = fRes.value;
      }
      let linkedDigests: readonly string[] | undefined;
      if (val["linked_digests"] !== undefined) {
        const ldRes = requireDigestArray(val["linked_digests"], "$.linked_digests", 0);
        if (!ldRes.ok) return ldRes;
        linkedDigests = ldRes.value;
      }
      let comment: string | undefined;
      if (val["comment"] !== undefined) {
        const cRes = requireString(val["comment"], "$.comment", MAX_BODY_LENGTH);
        if (!cRes.ok) return cRes;
        comment = cRes.value;
      }
      if (
        title === undefined &&
        status === undefined &&
        fields === undefined &&
        linkedDigests === undefined &&
        comment === undefined
      ) {
        return invalid(
          "ticket_delta must include at least one of title, status, fields, linked_digests, or comment",
          "$",
        );
      }

      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "ticket_delta",
          bedstone_id: bedstoneId.value,
          policy_ref: policyRefRes.value,
          parents: parentsRes.value,
          signed_at: signedAtRes.value,
          ticket_id: ticketIdRes.value,
          ...(prevTicketDelta !== undefined ? { prev_ticket_delta: prevTicketDelta } : {}),
          ...(title !== undefined ? { title } : {}),
          ...(status !== undefined ? { status } : {}),
          ...(fields !== undefined ? { fields } : {}),
          ...(linkedDigests !== undefined ? { linked_digests: linkedDigests } : {}),
          ...(comment !== undefined ? { comment } : {}),
        },
        signatures,
      });
    }

    case "note": {
      const kc = checkAllowedKeys(val, NOTE_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const policyRefRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
      if (!policyRefRes.ok) return policyRefRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      let title: string | undefined;
      if (val["title"] !== undefined) {
        const tRes = requireString(val["title"], "$.title", MAX_SHORT_TEXT_LENGTH);
        if (!tRes.ok) return tRes;
        title = tRes.value;
      }
      const bodyRes = requireNonEmptyString(val["body"], "$.body", MAX_BODY_LENGTH);
      if (!bodyRes.ok) return bodyRes;
      let targetDigests: readonly string[] | undefined;
      if (val["target_digests"] !== undefined) {
        const tdRes = requireDigestArray(val["target_digests"], "$.target_digests", 0);
        if (!tdRes.ok) return tdRes;
        targetDigests = tdRes.value;
      }
      let tags: readonly string[] | undefined;
      if (val["tags"] !== undefined) {
        if (!Array.isArray(val["tags"])) {
          return invalid("tags must be an array of non-empty strings", "$.tags");
        }
        if (val["tags"].length > MAX_TAGS_COUNT) {
          return invalid(`tags must contain at most ${MAX_TAGS_COUNT} entries`, "$.tags");
        }
        const tagList: string[] = [];
        for (let i = 0; i < val["tags"].length; i++) {
          const tr = requireNonEmptyString(val["tags"][i], `$.tags[${i}]`, MAX_IDENTIFIER_LENGTH);
          if (!tr.ok) return tr;
          tagList.push(tr.value);
        }
        tags = tagList;
      }
      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "note",
          bedstone_id: bedstoneId.value,
          policy_ref: policyRefRes.value,
          parents: parentsRes.value,
          signed_at: signedAtRes.value,
          ...(title !== undefined ? { title } : {}),
          body: bodyRes.value,
          ...(targetDigests !== undefined ? { target_digests: targetDigests } : {}),
          ...(tags !== undefined ? { tags } : {}),
        },
        signatures,
      });
    }

    case "alert": {
      const kc = checkAllowedKeys(val, ALERT_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const policyRefRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
      if (!policyRefRes.ok) return policyRefRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      if (typeof val["severity"] !== "string" || !ALERT_SEVERITY_SET.has(val["severity"])) {
        return invalid("Invalid alert severity", "$.severity");
      }
      const codeRes = requireNonEmptyString(val["code"], "$.code", MAX_IDENTIFIER_LENGTH);
      if (!codeRes.ok) return codeRes;
      const msgRes = requireNonEmptyString(val["message"], "$.message", MAX_SHORT_TEXT_LENGTH);
      if (!msgRes.ok) return msgRes;
      const targetsRes = requireDigestArray(val["target_digests"], "$.target_digests", 1);
      if (!targetsRes.ok) return targetsRes;
      let evidenceRef: string | undefined;
      if (val["evidence_ref"] !== undefined) {
        const er = requireNonEmptyString(val["evidence_ref"], "$.evidence_ref", MAX_SHORT_TEXT_LENGTH);
        if (!er.ok) return er;
        evidenceRef = er.value;
      }
      let resolvesAlert: string | undefined;
      if (val["resolves_alert"] !== undefined) {
        const ra = requireSha256Hex(val["resolves_alert"], "$.resolves_alert");
        if (!ra.ok) return ra;
        resolvesAlert = ra.value;
      }
      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "alert",
          bedstone_id: bedstoneId.value,
          policy_ref: policyRefRes.value,
          parents: parentsRes.value,
          signed_at: signedAtRes.value,
          severity: val["severity"] as AlertSeverity,
          code: codeRes.value,
          message: msgRes.value,
          target_digests: targetsRes.value,
          ...(evidenceRef !== undefined ? { evidence_ref: evidenceRef } : {}),
          ...(resolvesAlert !== undefined ? { resolves_alert: resolvesAlert } : {}),
        },
        signatures,
      });
    }

    case "approval": {
      const kc = checkAllowedKeys(val, APPROVAL_KEYS, "$");
      if (!kc.ok) return kc;
      const bedstoneId = requireBedstoneId(val["bedstone_id"], "$.bedstone_id");
      if (!bedstoneId.ok) return bedstoneId;
      const policyRefRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
      if (!policyRefRes.ok) return policyRefRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      const targetRes = requireSha256Hex(val["target_digest"], "$.target_digest");
      if (!targetRes.ok) return targetRes;
      if (
        typeof val["decision"] !== "string" ||
        !APPROVAL_DECISION_SET.has(val["decision"])
      ) {
        return invalid('decision must be "approved" or "rejected"', "$.decision");
      }
      let scope: string | undefined;
      if (val["scope"] !== undefined) {
        const sr = requireApprovalScope(val["scope"], "$.scope");
        if (!sr.ok) return sr;
        scope = sr.value;
      }
      let comment: string | undefined;
      if (val["comment"] !== undefined) {
        const cr = requireString(val["comment"], "$.comment", MAX_BODY_LENGTH);
        if (!cr.ok) return cr;
        comment = cr.value;
      }
      return ok({
        unsigned: {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId.value,
          policy_ref: policyRefRes.value,
          parents: parentsRes.value,
          signed_at: signedAtRes.value,
          target_digest: targetRes.value,
          decision: val["decision"] as ApprovalDecision,
          ...(scope !== undefined ? { scope } : {}),
          ...(comment !== undefined ? { comment } : {}),
        },
        signatures,
      });
    }
  }
}

export function validateUnsignedArtifact(
  val: unknown,
): Result<UnsignedArtifact, BedstoneError> {
  if (isPlainObject(val) && "signatures" in val) {
    return invalid("Unsigned manifest must not include signatures", "$.signatures");
  }
  const res = validateManifestBody(val, false);
  if (!res.ok) return res;
  return ok(res.value.unsigned);
}

export function validateSignedArtifact(
  val: unknown,
): Result<SignedArtifact, BedstoneError> {
  const res = validateManifestBody(val, true);
  if (!res.ok) return res;
  return ok({
    ...res.value.unsigned,
    signatures: res.value.signatures!,
  } as SignedArtifact);
}

/**
 * Parses a raw JSON string and verifies that its exact serialization matches
 * RFC 8785 Canonical JSON (no tampered key order or extra whitespace).
 * Returns DigestMismatch if the raw string is not byte-identical to canonical JCS.
 */
const CHECKPOINT_TIMESTAMP_PROOF_KEYS = new Set(["authority", "token"]);
const CHECKPOINT_UNSIGNED_KEYS = new Set([
  "format",
  "type",
  "bedstone_id",
  "checkpoint_version",
  "prev_checkpoint_digest",
  "signed_at",
  "policy_ref",
  "active_policy_digest",
  "refs",
  "permanent_non_branch_digest",
  "permanent_non_branch_count",
  "open_stages_digest",
  "timestamp_proof",
]);
const CHECKPOINT_SIGNED_KEYS = new Set([
  ...CHECKPOINT_UNSIGNED_KEYS,
  "signatures",
]);
const PINNED_CHECKPOINT_KEYS = new Set([
  "bedstoneId",
  "checkpointVersion",
  "checkpointDigest",
  "activePolicyDigest",
  "refs",
  "permanentNonBranchCount",
  "permanentNonBranchDigest",
]);

function validateCheckpointFields(
  val: Record<string, unknown>,
  path: string,
): Result<CheckpointUnsigned, BedstoneError> {
  if (val["format"] !== FORMAT_VERSION) {
    return invalid(`Checkpoint format must be ${FORMAT_VERSION}`, `${path}.format`);
  }
  if (val["type"] !== "checkpoint") {
    return invalid('Checkpoint type must be "checkpoint"', `${path}.type`);
  }
  const bedstoneIdRes = requireBedstoneId(val["bedstone_id"], `${path}.bedstone_id`);
  if (!bedstoneIdRes.ok) return bedstoneIdRes;

  const versionRes = requirePosInt(
    val["checkpoint_version"],
    `${path}.checkpoint_version`,
  );
  if (!versionRes.ok) return versionRes;

  let prevCheckpointDigest: string | undefined;
  if (versionRes.value === 1) {
    if (val["prev_checkpoint_digest"] !== undefined) {
      return invalid(
        "prev_checkpoint_digest must be omitted when checkpoint_version === 1",
        `${path}.prev_checkpoint_digest`,
      );
    }
  } else {
    const prevRes = requireSha256Hex(
      val["prev_checkpoint_digest"],
      `${path}.prev_checkpoint_digest`,
    );
    if (!prevRes.ok) return prevRes;
    prevCheckpointDigest = prevRes.value;
  }

  const signedAtRes = requireNonNegInt(val["signed_at"], `${path}.signed_at`);
  if (!signedAtRes.ok) return signedAtRes;

  const policyRefRes = requireSha256Hex(val["policy_ref"], `${path}.policy_ref`);
  if (!policyRefRes.ok) return policyRefRes;

  const activePolicyDigestRes = requireSha256Hex(
    val["active_policy_digest"],
    `${path}.active_policy_digest`,
  );
  if (!activePolicyDigestRes.ok) return activePolicyDigestRes;

  const rawRefs = val["refs"];
  if (!isPlainObject(rawRefs)) {
    return invalid("Checkpoint refs must be a plain object", `${path}.refs`);
  }
  const refs: Record<string, string> = {};
  for (const [refName, refDigest] of Object.entries(rawRefs)) {
    if (RESERVED_PROTO_KEYS.has(refName)) {
      return invalid(`Invalid ref name "${refName}"`, `${path}.refs`);
    }
    const rRes = requireRefName(refName, `${path}.refs["${refName}"]`);
    if (!rRes.ok) return rRes;
    const dRes = requireSha256Hex(refDigest, `${path}.refs["${refName}"]`);
    if (!dRes.ok) return dRes;
    setOwn(refs, rRes.value, dRes.value);
  }

  const permDigestRes = requireSha256Hex(
    val["permanent_non_branch_digest"],
    `${path}.permanent_non_branch_digest`,
  );
  if (!permDigestRes.ok) return permDigestRes;

  const permCountRes = requireNonNegInt(
    val["permanent_non_branch_count"],
    `${path}.permanent_non_branch_count`,
  );
  if (!permCountRes.ok) return permCountRes;

  let openStagesDigest: string | undefined;
  if (val["open_stages_digest"] !== undefined) {
    const osdRes = requireSha256Hex(
      val["open_stages_digest"],
      `${path}.open_stages_digest`,
    );
    if (!osdRes.ok) return osdRes;
    openStagesDigest = osdRes.value;
  }

  let timestampProof: CheckpointTimestampProof | undefined;
  if (val["timestamp_proof"] !== undefined) {
    const rawTp = val["timestamp_proof"];
    if (!isPlainObject(rawTp)) {
      return invalid(
        "timestamp_proof must be a plain object",
        `${path}.timestamp_proof`,
      );
    }
    const tpKc = checkAllowedKeys(
      rawTp,
      CHECKPOINT_TIMESTAMP_PROOF_KEYS,
      `${path}.timestamp_proof`,
    );
    if (!tpKc.ok) return tpKc;
    const authRes = requireNonEmptyString(
      rawTp["authority"],
      `${path}.timestamp_proof.authority`,
      MAX_IDENTIFIER_LENGTH,
    );
    if (!authRes.ok) return authRes;
    const tokRes = requireNonEmptyString(
      rawTp["token"],
      `${path}.timestamp_proof.token`,
      MAX_SHORT_TEXT_LENGTH,
    );
    if (!tokRes.ok) return tokRes;
    timestampProof = {
      authority: authRes.value,
      token: tokRes.value,
    };
  }

  return ok({
    format: FORMAT_VERSION,
    type: "checkpoint",
    bedstone_id: bedstoneIdRes.value,
    checkpoint_version: versionRes.value,
    ...(prevCheckpointDigest !== undefined
      ? { prev_checkpoint_digest: prevCheckpointDigest }
      : {}),
    signed_at: signedAtRes.value,
    policy_ref: policyRefRes.value,
    active_policy_digest: activePolicyDigestRes.value,
    refs,
    permanent_non_branch_digest: permDigestRes.value,
    permanent_non_branch_count: permCountRes.value,
    ...(openStagesDigest !== undefined
      ? { open_stages_digest: openStagesDigest }
      : {}),
    ...(timestampProof !== undefined ? { timestamp_proof: timestampProof } : {}),
  });
}

export function validateCheckpointUnsigned(
  val: unknown,
  path = "$",
): Result<CheckpointUnsigned, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Checkpoint must be a plain object", path);
  }
  const kc = checkAllowedKeys(val, CHECKPOINT_UNSIGNED_KEYS, path);
  if (!kc.ok) return kc;
  return validateCheckpointFields(val, path);
}

export function validateSignedCheckpoint(
  val: unknown,
  path = "$",
): Result<SignedCheckpoint, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Signed checkpoint must be a plain object", path);
  }
  const kc = checkAllowedKeys(val, CHECKPOINT_SIGNED_KEYS, path);
  if (!kc.ok) return kc;
  const fieldsRes = validateCheckpointFields(val, path);
  if (!fieldsRes.ok) return fieldsRes;

  const rawSigs = val["signatures"];
  if (!Array.isArray(rawSigs) || rawSigs.length === 0) {
    return invalid(
      "Signed checkpoint must contain at least one direct signature",
      `${path}.signatures`,
    );
  }
  const signatures: DirectArtifactSignature[] = [];
  for (let i = 0; i < rawSigs.length; i++) {
    const sRes = validateDirectSignature(rawSigs[i], `${path}.signatures[${i}]`);
    if (!sRes.ok) return sRes;
    signatures.push(sRes.value);
  }

  return ok({
    ...fieldsRes.value,
    signatures,
  });
}

export function validatePinnedCheckpoint(
  val: unknown,
  path = "$",
): Result<PinnedCheckpoint, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Pinned checkpoint must be a plain object", path);
  }
  const kc = checkAllowedKeys(val, PINNED_CHECKPOINT_KEYS, path);
  if (!kc.ok) return kc;
  const idRes = requireBedstoneId(val["bedstoneId"], `${path}.bedstoneId`);
  if (!idRes.ok) return idRes;
  const verRes = requirePosInt(
    val["checkpointVersion"],
    `${path}.checkpointVersion`,
  );
  if (!verRes.ok) return verRes;
  const digRes = requireSha256Hex(
    val["checkpointDigest"],
    `${path}.checkpointDigest`,
  );
  if (!digRes.ok) return digRes;
  const policyDigRes = requireSha256Hex(
    val["activePolicyDigest"],
    `${path}.activePolicyDigest`,
  );
  if (!policyDigRes.ok) return policyDigRes;

  const rawRefs = val["refs"];
  if (!isPlainObject(rawRefs)) {
    return invalid("Pinned checkpoint refs must be a plain object", `${path}.refs`);
  }
  const refs: Record<string, string> = {};
  for (const [refName, refDigest] of Object.entries(rawRefs)) {
    if (RESERVED_PROTO_KEYS.has(refName)) {
      return invalid(`Invalid ref name "${refName}"`, `${path}.refs`);
    }
    const rRes = requireRefName(refName, `${path}.refs["${refName}"]`);
    if (!rRes.ok) return rRes;
    const dRes = requireSha256Hex(refDigest, `${path}.refs["${refName}"]`);
    if (!dRes.ok) return dRes;
    setOwn(refs, rRes.value, dRes.value);
  }

  const permCountRes = requireNonNegInt(
    val["permanentNonBranchCount"],
    `${path}.permanentNonBranchCount`,
  );
  if (!permCountRes.ok) return permCountRes;
  const permDigRes = requireSha256Hex(
    val["permanentNonBranchDigest"],
    `${path}.permanentNonBranchDigest`,
  );
  if (!permDigRes.ok) return permDigRes;

  return ok({
    bedstoneId: idRes.value,
    checkpointVersion: verRes.value,
    checkpointDigest: digRes.value,
    activePolicyDigest: policyDigRes.value,
    refs,
    permanentNonBranchCount: permCountRes.value,
    permanentNonBranchDigest: permDigRes.value,
  });
}

export function parseStrictCanonicalJson(
  rawJson: string,
): Result<unknown, BedstoneError> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Raw artifact JSON is not valid JSON",
    });
  }
  const canonicalRes = canonicalizeJcs(parsed);
  if (!canonicalRes.ok) {
    return canonicalRes;
  }
  if (rawJson !== canonicalRes.value) {
    return err({
      code: "DigestMismatch",
      message: "Raw JSON does not match canonical RFC 8785 JCS (key order or whitespace mismatch)",
      expected: canonicalRes.value,
      actual: rawJson,
      target: "jcs",
    });
  }
  return ok(parsed);
}
