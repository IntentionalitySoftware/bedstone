import { base64UrlToBytes, bytesToHex, canonicalizeJcs } from "./jcs.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import {
  ALERT_SEVERITIES,
  APPROVAL_DECISIONS,
  ARTIFACT_KINDS,
  FORMAT_VERSION,
  KEY_ALGORITHMS,
  parseBedstoneId,
  ROLES,
  TICKET_STATUSES,
  type AlertSeverity,
  type ApprovalDecision,
  type ArtifactKind,
  type ArtifactSignature,
  type EcdsaP256PublicKeyJwk,
  type Ed25519PublicKeyJwk,
  type FileEntry,
  type FileTree,
  type KeyAlgorithm,
  type PathRule,
  type Policy,
  type QuorumRule,
  type Role,
  type SignedArtifact,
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
): Result<string, BedstoneError> {
  if (typeof val !== "string" || val.length === 0) {
    return invalid("Must be a non-empty string", path);
  }
  return ok(val);
}

function requireString(
  val: unknown,
  path: string,
): Result<string, BedstoneError> {
  if (typeof val !== "string") {
    return invalid("Must be a string", path);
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
        return ok(`ed25519:${bytesToHex(bytes)}`);
      }
      if (
        bytes.byteLength === 44 &&
        hasBytePrefix(bytes, ED25519_SPKI_PREFIX)
      ) {
        return ok(`ed25519:${bytesToHex(bytes.subarray(12, 44))}`);
      }
      return invalid("Invalid Ed25519 public_key format", path);
    }
    const xRes = base64UrlToBytes(publicKey.x);
    if (!xRes.ok || xRes.value.byteLength !== 32) {
      return invalid("Invalid Ed25519 JWK x coordinate", `${path}.x`);
    }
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

const POLICY_KEYS = new Set([
  "signers",
  "promotionQuorum",
  "policyQuorum",
  "protectedRefs",
  "commitRolesByRef",
  "pathRules",
  "kindRoles",
  "deviceBoundOnly",
]);

export function validatePolicy(
  val: unknown,
  path = "$.policy",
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

  let kindRoles: Readonly<Partial<Record<ArtifactKind, readonly Role[]>>> | undefined;
  if (val["kindRoles"] !== undefined) {
    if (!isPlainObject(val["kindRoles"])) {
      return invalid("kindRoles must be a plain object", `${path}.kindRoles`);
    }
    const kr: Partial<Record<ArtifactKind, readonly Role[]>> = {};
    for (const [kind, rolesVal] of Object.entries(val["kindRoles"])) {
      if (!KIND_SET.has(kind)) {
        return invalid(`Unknown artifact kind "${kind}"`, `${path}.kindRoles["${kind}"]`);
      }
      const rolesRes = requireRoleArray(rolesVal, `${path}.kindRoles["${kind}"]`, false);
      if (!rolesRes.ok) return rolesRes;
      kr[kind as ArtifactKind] = rolesRes.value;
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

  return ok({
    signers,
    promotionQuorum: promoQuorumRes.value,
    ...(policyQuorum !== undefined ? { policyQuorum } : {}),
    ...(protectedRefs !== undefined ? { protectedRefs } : {}),
    ...(commitRolesByRef !== undefined ? { commitRolesByRef } : {}),
    ...(pathRules !== undefined ? { pathRules } : {}),
    ...(kindRoles !== undefined ? { kindRoles } : {}),
    ...(deviceBoundOnly !== undefined ? { deviceBoundOnly } : {}),
  });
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

export function validateSignature(
  val: unknown,
  path: string,
): Result<ArtifactSignature, BedstoneError> {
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
  return invalid('Signature algorithm must be "ed25519" or "webauthn-es256"', `${path}.algorithm`);
}

function validateStringRecord(
  val: unknown,
  path: string,
): Result<Readonly<Record<string, string>>, BedstoneError> {
  if (!isPlainObject(val)) {
    return invalid("Must be a plain object mapping strings to strings", path);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(val)) {
    if (k.length === 0 || RESERVED_PROTO_KEYS.has(k) || typeof v !== "string") {
      return invalid("Entries must have valid non-empty string keys and string values", `${path}["${k}"]`);
    }
    setOwn(out, k, v);
  }
  return ok(out);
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
    if (k.length === 0 || RESERVED_PROTO_KEYS.has(k)) {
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
      const policyRes = validatePolicy(val["policy"], "$.policy");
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
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      let policyRef: string | undefined;
      if (val["policy_ref"] !== undefined) {
        const prRes = requireSha256Hex(val["policy_ref"], "$.policy_ref");
        if (!prRes.ok) return prRes;
        policyRef = prRes.value;
      }
      const policyRes = validatePolicy(val["policy"], "$.policy");
      if (!policyRes.ok) return policyRes;
      let reason: string | undefined;
      if (val["reason"] !== undefined) {
        const rRes = requireString(val["reason"], "$.reason");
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
      const msgRes = requireString(val["message"], "$.message");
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
      const stageIdRes = requireNonEmptyString(val["stage_id"], "$.stage_id");
      if (!stageIdRes.ok) return stageIdRes;
      const baseCommitRes = requireSha256Hex(val["base_commit"], "$.base_commit");
      if (!baseCommitRes.ok) return baseCommitRes;
      const parentsRes = requireDigestArray(val["parents"], "$.parents", 1);
      if (!parentsRes.ok) return parentsRes;
      const treeRes = validateFileTree(val["tree"], "$.tree");
      if (!treeRes.ok) return treeRes;
      const tdRes = requireSha256Hex(val["tree_digest"], "$.tree_digest");
      if (!tdRes.ok) return tdRes;
      const summaryRes = requireString(val["summary"], "$.summary");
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
        const mRes = requireString(val["message"], "$.message");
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
      const ticketIdRes = requireNonEmptyString(val["ticket_id"], "$.ticket_id");
      if (!ticketIdRes.ok) return ticketIdRes;
      if (RESERVED_PROTO_KEYS.has(ticketIdRes.value)) {
        return invalid(`Invalid ticket_id "${ticketIdRes.value}"`, "$.ticket_id");
      }

      let title: string | undefined;
      if (val["title"] !== undefined) {
        const tRes = requireNonEmptyString(val["title"], "$.title");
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
        const cRes = requireString(val["comment"], "$.comment");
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
        const tRes = requireString(val["title"], "$.title");
        if (!tRes.ok) return tRes;
        title = tRes.value;
      }
      const bodyRes = requireNonEmptyString(val["body"], "$.body");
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
        const tagList: string[] = [];
        for (let i = 0; i < val["tags"].length; i++) {
          const tr = requireNonEmptyString(val["tags"][i], `$.tags[${i}]`);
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
      const codeRes = requireNonEmptyString(val["code"], "$.code");
      if (!codeRes.ok) return codeRes;
      const msgRes = requireNonEmptyString(val["message"], "$.message");
      if (!msgRes.ok) return msgRes;
      const targetsRes = requireDigestArray(val["target_digests"], "$.target_digests", 1);
      if (!targetsRes.ok) return targetsRes;
      let evidenceRef: string | undefined;
      if (val["evidence_ref"] !== undefined) {
        const er = requireNonEmptyString(val["evidence_ref"], "$.evidence_ref");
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
        const sr = requireNonEmptyString(val["scope"], "$.scope");
        if (!sr.ok) return sr;
        scope = sr.value;
      }
      let comment: string | undefined;
      if (val["comment"] !== undefined) {
        const cr = requireString(val["comment"], "$.comment");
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
