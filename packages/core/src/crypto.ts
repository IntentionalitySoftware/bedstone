import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  constantTimeEqualBytes,
  constantTimeEqualString,
  digestManifest,
  hexToBytes,
  sha256Hex,
  utf8Decode,
  utf8Encode,
} from "./jcs.js";
import { createWebCryptoPort, type CryptoPort } from "./ports.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import type {
  ApprovalArtifact,
  DelegatedEd25519Signature,
  DelegationCertificate,
  DelegationCertificateUnsigned,
  EcdsaP256PublicKeyJwk,
  Ed25519PublicKeyJwk,
  Ed25519Signature,
  KeyAlgorithm,
  UnsignedArtifact,
  WebAuthnEs256Signature,
} from "./types.js";
import {
  isValidOriginForRpId,
  isValidRpId,
  validateDelegationCertificate,
  validateDelegationCertificateUnsigned,
  validateSignerPublicKey,
} from "./validators.js";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export interface GeneratedEd25519KeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicKeyBase64Url: string;
  readonly publicKeyJwk: Ed25519PublicKeyJwk;
}

export async function generateEd25519KeyPair(): Promise<GeneratedEd25519KeyPair> {
  const pair = (await globalThis.crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const rawPub = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("raw", pair.publicKey),
  );
  const publicKeyBase64Url = bytesToBase64Url(rawPub);
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyBase64Url,
    publicKeyJwk: {
      kty: "OKP",
      crv: "Ed25519",
      x: publicKeyBase64Url,
    },
  };
}

export async function exportEd25519PublicKeyBase64Url(
  publicKey: CryptoKey,
): Promise<string> {
  const raw = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("raw", publicKey),
  );
  return bytesToBase64Url(raw);
}

export async function exportEd25519PublicKeyJwk(
  publicKey: CryptoKey,
): Promise<Ed25519PublicKeyJwk> {
  const x = await exportEd25519PublicKeyBase64Url(publicKey);
  return { kty: "OKP", crv: "Ed25519", x };
}

export async function exportEcdsaP256PublicKeyJwk(
  publicKey: CryptoKey,
): Promise<EcdsaP256PublicKeyJwk> {
  const jwk = await globalThis.crypto.subtle.exportKey("jwk", publicKey);
  if (
    jwk.kty !== "EC" ||
    jwk.crv !== "P-256" ||
    typeof jwk.x !== "string" ||
    typeof jwk.y !== "string"
  ) {
    throw new Error("Key is not an exportable ECDSA P-256 public key");
  }
  return {
    kty: "EC",
    crv: "P-256",
    x: jwk.x,
    y: jwk.y,
  };
}

export async function importEd25519PublicKeyBase64Url(
  publicKeyBase64Url: string,
  cryptoPort?: CryptoPort,
): Promise<Result<CryptoKey, BedstoneError>> {
  const validRes = validateSignerPublicKey(
    "ed25519",
    publicKeyBase64Url,
    "public_key",
  );
  if (!validRes.ok) {
    return validRes;
  }
  const bytesRes = base64UrlToBytes(publicKeyBase64Url);
  if (!bytesRes.ok) {
    return bytesRes;
  }
  const port = cryptoPort ?? createWebCryptoPort();
  try {
    const key = await port.importEd25519PublicKey(bytesRes.value);
    return ok(key);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Invalid Ed25519 public key bytes",
    });
  }
}

export async function importEd25519PublicKey(
  publicKey: string | Ed25519PublicKeyJwk,
  cryptoPort?: CryptoPort,
): Promise<Result<CryptoKey, BedstoneError>> {
  if (typeof publicKey === "string") {
    return importEd25519PublicKeyBase64Url(publicKey, cryptoPort);
  }
  const validRes = validateSignerPublicKey("ed25519", publicKey, "public_key");
  if (!validRes.ok) {
    return validRes;
  }
  const port = cryptoPort ?? createWebCryptoPort();
  try {
    const key = await port.importEd25519PublicKey(
      validRes.value as Ed25519PublicKeyJwk,
    );
    return ok(key);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Invalid Ed25519 JWK public key",
    });
  }
}

export async function importEcdsaP256PublicKeyBase64Url(
  publicKeyBase64Url: string,
  cryptoPort?: CryptoPort,
): Promise<Result<CryptoKey, BedstoneError>> {
  const validRes = validateSignerPublicKey(
    "webauthn-es256",
    publicKeyBase64Url,
    "public_key",
  );
  if (!validRes.ok) {
    return validRes;
  }
  const bytesRes = base64UrlToBytes(publicKeyBase64Url);
  if (!bytesRes.ok) {
    return bytesRes;
  }
  const port = cryptoPort ?? createWebCryptoPort();
  try {
    const key = await port.importEcdsaP256PublicKey(bytesRes.value);
    return ok(key);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Invalid ECDSA P-256 public key bytes",
    });
  }
}

export async function importEcdsaP256PublicKey(
  publicKey: string | EcdsaP256PublicKeyJwk,
  cryptoPort?: CryptoPort,
): Promise<Result<CryptoKey, BedstoneError>> {
  if (typeof publicKey === "string") {
    return importEcdsaP256PublicKeyBase64Url(publicKey, cryptoPort);
  }
  const validRes = validateSignerPublicKey(
    "webauthn-es256",
    publicKey,
    "public_key",
  );
  if (!validRes.ok) {
    return validRes;
  }
  const port = cryptoPort ?? createWebCryptoPort();
  try {
    const key = await port.importEcdsaP256PublicKey(
      validRes.value as EcdsaP256PublicKeyJwk,
    );
    return ok(key);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Invalid ECDSA P-256 JWK public key",
    });
  }
}

/**
 * Sign a UTF-8 string (such as an artifact_digest) or raw bytes using Ed25519 WebCrypto.
 * Returns a base64url-encoded 64-byte signature.
 */
export async function signEd25519(
  privateKey: CryptoKey,
  data: string | Uint8Array,
  cryptoPort?: CryptoPort,
): Promise<Result<string, BedstoneError>> {
  const port = cryptoPort ?? createWebCryptoPort();
  const payload = typeof data === "string" ? utf8Encode(data) : data;
  try {
    const sigBytes = await port.signEd25519(privateKey, payload);
    return ok(bytesToBase64Url(sigBytes));
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Ed25519 signing failed",
    });
  }
}

function isCryptoKey(val: unknown): val is CryptoKey {
  return (
    typeof val === "object" &&
    val !== null &&
    "type" in val &&
    "algorithm" in val &&
    "extractable" in val &&
    "usages" in val
  );
}

export async function verifyEd25519(
  publicKey: CryptoKey | string | Ed25519PublicKeyJwk,
  data: string | Uint8Array,
  signatureBase64Url: string,
  cryptoPort?: CryptoPort,
): Promise<Result<boolean, BedstoneError>> {
  const port = cryptoPort ?? createWebCryptoPort();
  let key: CryptoKey;
  if (isCryptoKey(publicKey)) {
    key = publicKey;
  } else {
    const imported = await importEd25519PublicKey(publicKey, port);
    if (!imported.ok) {
      return imported;
    }
    key = imported.value;
  }
  const sigRes = base64UrlToBytes(signatureBase64Url);
  if (!sigRes.ok) {
    return sigRes;
  }
  if (sigRes.value.byteLength !== 64) {
    return ok(false);
  }
  const payload = typeof data === "string" ? utf8Encode(data) : data;
  try {
    const valid = await port.verifyEd25519(key, sigRes.value, payload);
    return ok(valid);
  } catch {
    return ok(false);
  }
}

export async function signArtifactEd25519(
  privateKey: CryptoKey,
  signerId: string,
  manifest: UnsignedArtifact | Record<string, unknown>,
  cryptoPort?: CryptoPort,
): Promise<Result<Ed25519Signature, BedstoneError>> {
  const digestRes = await digestManifest(
    manifest as Record<string, unknown>,
    cryptoPort,
  );
  if (!digestRes.ok) {
    return digestRes;
  }
  const sigRes = await signEd25519(privateKey, digestRes.value, cryptoPort);
  if (!sigRes.ok) {
    return sigRes;
  }
  return ok({
    algorithm: "ed25519",
    signer_id: signerId,
    signature: sigRes.value,
  });
}

/**
 * Computes canonical cert_digest = sha256(utf8(jcs(unsigned_delegation_cert))).
 * Automatically strips a top-level `issuer_signature` property if present.
 */
export async function computeDelegationCertDigest(
  cert: DelegationCertificateUnsigned | DelegationCertificate | Record<string, unknown>,
  cryptoPort?: CryptoPort,
): Promise<Result<string, BedstoneError>> {
  if (cert === null || typeof cert !== "object" || Array.isArray(cert)) {
    return err({
      code: "InvalidManifest",
      message: "Delegation certificate must be a plain JSON object",
    });
  }
  const record = cert as Record<string, unknown>;
  let target: Record<string, unknown> = record;
  if (Object.hasOwn(record, "issuer_signature")) {
    const copy: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(record)) {
      if (key !== "issuer_signature") {
        Object.defineProperty(copy, key, {
          value: val,
          writable: true,
          enumerable: true,
          configurable: true,
        });
      }
    }
    target = copy;
  }
  const jcsRes = canonicalizeJcs(target);
  if (!jcsRes.ok) {
    return jcsRes;
  }
  const digest = await sha256Hex(jcsRes.value, cryptoPort);
  return ok(digest);
}

/**
 * Validates and signs an unsigned delegation certificate using an issuer's Ed25519 private key.
 */
export async function signDelegationCertificate(
  issuerPrivateKey: CryptoKey,
  unsignedCert: DelegationCertificateUnsigned,
  cryptoPort?: CryptoPort,
): Promise<Result<DelegationCertificate, BedstoneError>> {
  const validRes = validateDelegationCertificateUnsigned(unsignedCert, "$");
  if (!validRes.ok) {
    return validRes;
  }
  const certDigestRes = await computeDelegationCertDigest(
    validRes.value,
    cryptoPort,
  );
  if (!certDigestRes.ok) {
    return certDigestRes;
  }
  const sigRes = await signEd25519(
    issuerPrivateKey,
    certDigestRes.value,
    cryptoPort,
  );
  if (!sigRes.ok) {
    return sigRes;
  }
  return ok({
    ...validRes.value,
    issuer_signature: {
      algorithm: "ed25519",
      signer_id: validRes.value.issuer_id,
      signature: sigRes.value,
    },
  });
}

/**
 * Signs an unsigned artifact manifest using a delegate's Ed25519 private key and
 * a signed DelegationCertificate, producing a DelegatedEd25519Signature.
 */
export async function signArtifactWithDelegation(
  delegatePrivateKey: CryptoKey,
  delegation: DelegationCertificate,
  manifest: UnsignedArtifact | Record<string, unknown>,
  cryptoPort?: CryptoPort,
): Promise<Result<DelegatedEd25519Signature, BedstoneError>> {
  const certValidRes = validateDelegationCertificate(delegation, "$.delegation");
  if (!certValidRes.ok) {
    return certValidRes;
  }
  const digestRes = await digestManifest(
    manifest as Record<string, unknown>,
    cryptoPort,
  );
  if (!digestRes.ok) {
    return digestRes;
  }
  const sigRes = await signEd25519(
    delegatePrivateKey,
    digestRes.value,
    cryptoPort,
  );
  if (!sigRes.ok) {
    return sigRes;
  }
  return ok({
    algorithm: "delegated-ed25519",
    signer_id: certValidRes.value.delegate_id,
    delegation: certValidRes.value,
    signature: sigRes.value,
  });
}

export interface WebAuthnChallenge {
  readonly artifactDigest: string;
  /** Raw 32-byte SHA-256 digest bytes suitable for navigator.credentials.get({ publicKey: { challenge } }). */
  readonly bytes: Uint8Array;
  /** Base64url encoding of the 32-byte digest matching clientDataJSON.challenge (V5). */
  readonly base64url: string;
}

/**
 * Builds the canonical WebAuthn challenge for an artifact digest per §4 V5:
 * clientDataJSON.challenge === base64url(artifact_digest_bytes).
 */
export function buildWebAuthnChallenge(
  artifactDigest: string,
): Result<WebAuthnChallenge, BedstoneError> {
  if (!SHA256_HEX_RE.test(artifactDigest)) {
    return err({
      code: "InvalidManifest",
      message: "artifactDigest must be a 64-character lowercase hex SHA-256 digest",
    });
  }
  const bytesRes = hexToBytes(artifactDigest);
  if (!bytesRes.ok) {
    return bytesRes;
  }
  return ok({
    artifactDigest,
    bytes: bytesRes.value,
    base64url: bytesToBase64Url(bytesRes.value),
  });
}

function encodeDerInteger(unsigned32: Uint8Array): Uint8Array {
  let start = 0;
  while (start < unsigned32.length - 1 && unsigned32[start] === 0) {
    start++;
  }
  const trimmed = unsigned32.subarray(start);
  const needsLeadingZero = (trimmed[0]! & 0x80) !== 0;
  const out = new Uint8Array(2 + trimmed.length + (needsLeadingZero ? 1 : 0));
  out[0] = 0x02;
  out[1] = trimmed.length + (needsLeadingZero ? 1 : 0);
  if (needsLeadingZero) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

/**
 * Converts a 64-byte IEEE P1363 ECDSA P-256 signature (r || s) to canonical ASN.1 DER.
 */
export function p1363ToDerSignature(
  p1363: Uint8Array,
): Result<Uint8Array, BedstoneError> {
  if (p1363.byteLength !== 64) {
    return err({
      code: "InvalidManifest",
      message: "IEEE P1363 P-256 signature must be exactly 64 bytes",
    });
  }
  const rDer = encodeDerInteger(p1363.subarray(0, 32));
  const sDer = encodeDerInteger(p1363.subarray(32, 64));
  const seqLen = rDer.length + sDer.length;
  const out = new Uint8Array(2 + seqLen);
  out[0] = 0x30;
  out[1] = seqLen;
  out.set(rDer, 2);
  out.set(sDer, 2 + rDer.length);
  return ok(out);
}

const P256_ORDER_BYTES = new Uint8Array([
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
  0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
]);

function isLessThanP256Order(bytes32: Uint8Array): boolean {
  for (let i = 0; i < 32; i++) {
    const a = bytes32[i]!;
    const b = P256_ORDER_BYTES[i]!;
    if (a < b) return true;
    if (a > b) return false;
  }
  return false;
}

function readDerInt32(
  der: Uint8Array,
  offset: number,
): Result<{ readonly value: Uint8Array; readonly nextOffset: number }, BedstoneError> {
  if (offset + 2 > der.length || der[offset] !== 0x02) {
    return err({
      code: "InvalidManifest",
      message: "Invalid ASN.1 DER INTEGER tag",
    });
  }
  const len = der[offset + 1]!;
  if (len === 0 || (len & 0x80) !== 0 || offset + 2 + len > der.length) {
    return err({
      code: "InvalidManifest",
      message: "Invalid ASN.1 DER INTEGER length",
    });
  }
  const raw = der.subarray(offset + 2, offset + 2 + len);
  // DER integers are signed two's complement; ECDSA r and s must be positive.
  if ((raw[0]! & 0x80) !== 0) {
    return err({
      code: "InvalidManifest",
      message: "Negative ASN.1 DER INTEGER in ECDSA signature",
    });
  }
  // Check minimal DER encoding: leading 0x00 is only valid if followed by byte >= 0x80.
  if (raw.length > 1 && raw[0] === 0x00 && (raw[1]! & 0x80) === 0) {
    return err({
      code: "InvalidManifest",
      message: "Non-minimal ASN.1 DER INTEGER padding",
    });
  }
  const stripped = raw[0] === 0x00 ? raw.subarray(1) : raw;
  if (stripped.length === 0 || stripped.length > 32) {
    return err({
      code: "InvalidManifest",
      message: "ASN.1 DER INTEGER out of P-256 range",
    });
  }
  let allZero = true;
  for (let i = 0; i < stripped.length; i++) {
    if (stripped[i] !== 0) {
      allZero = false;
      break;
    }
  }
  if (allZero) {
    return err({
      code: "InvalidManifest",
      message: "Zero component in ECDSA signature",
    });
  }
  const padded = new Uint8Array(32);
  padded.set(stripped, 32 - stripped.length);
  if (!isLessThanP256Order(padded)) {
    return err({
      code: "InvalidManifest",
      message: "ASN.1 DER INTEGER exceeds NIST P-256 curve order",
    });
  }
  return ok({ value: padded, nextOffset: offset + 2 + len });
}

/**
 * Strictly parses an ASN.1 DER ECDSA P-256 signature into 64-byte IEEE P1363 format.
 */
export function derToP1363Signature(
  der: Uint8Array,
): Result<Uint8Array, BedstoneError> {
  if (der.length < 8 || der[0] !== 0x30) {
    return err({
      code: "InvalidManifest",
      message: "Invalid ASN.1 DER SEQUENCE header",
    });
  }
  const seqLen = der[1]!;
  if ((seqLen & 0x80) !== 0 || 2 + seqLen !== der.length) {
    return err({
      code: "InvalidManifest",
      message: "Invalid ASN.1 DER SEQUENCE length",
    });
  }
  const rRes = readDerInt32(der, 2);
  if (!rRes.ok) {
    return rRes;
  }
  const sRes = readDerInt32(der, rRes.value.nextOffset);
  if (!sRes.ok) {
    return sRes;
  }
  if (sRes.value.nextOffset !== der.length) {
    return err({
      code: "InvalidManifest",
      message: "Trailing bytes in ASN.1 DER ECDSA signature",
    });
  }
  const p1363 = new Uint8Array(64);
  p1363.set(rRes.value.value, 0);
  p1363.set(sRes.value.value, 32);
  return ok(p1363);
}

export interface VerifyWebAuthnAssertionInput {
  readonly artifactDigest: string;
  readonly rpId: string;
  /** Repository's allowed WebAuthn origins from inception manifest (V5). */
  readonly allowedOrigins?: readonly string[];
  readonly publicKey: CryptoKey | string | EcdsaP256PublicKeyJwk;
  readonly authenticatorData: Uint8Array | string;
  readonly clientDataJSON: Uint8Array | string;
  readonly signature: Uint8Array | string;
  readonly deviceBoundOnly?: boolean;
  /** Optional single expected origin (must also be in allowedOrigins when both are provided). */
  readonly expectedOrigin?: string;
  readonly signerId?: string;
}

export interface VerifiedWebAuthnAssertion {
  readonly rpId: string;
  readonly signCount: number;
  readonly flags: {
    readonly up: boolean;
    readonly uv: boolean;
    readonly be: boolean;
    readonly bs: boolean;
  };
  readonly origin?: string;
}

function resolveBytes(
  input: Uint8Array | string,
  field: string,
): Result<Uint8Array, BedstoneError> {
  if (input instanceof Uint8Array) {
    return ok(input);
  }
  const decoded = base64UrlToBytes(input);
  if (!decoded.ok) {
    return err({
      code: "InvalidManifest",
      message: `Invalid base64url encoding for ${field}`,
      path: field,
    });
  }
  return decoded;
}

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;

export interface WebAuthnAuthenticatorFlags {
  readonly up: boolean;
  readonly uv: boolean;
  readonly be: boolean;
  readonly bs: boolean;
  /** True iff BE === 0 (hardware/device-bound passkey, not backup-eligible). */
  readonly deviceBound: boolean;
}

/**
 * Parses WebAuthn authenticatorData flags (UP, UV, BE, BS) and derives deviceBound (BE === 0).
 */
export function extractWebAuthnAuthenticatorFlags(
  authenticatorData: Uint8Array | string,
): Result<WebAuthnAuthenticatorFlags, BedstoneError> {
  const authDataRes = resolveBytes(authenticatorData, "authenticator_data");
  if (!authDataRes.ok) {
    return authDataRes;
  }
  const authData = authDataRes.value;
  if (authData.byteLength < 37) {
    return err({
      code: "InvalidManifest",
      message: "WebAuthn authenticatorData must be at least 37 bytes",
      path: "authenticator_data",
    });
  }
  const flagsByte = authData[32]!;
  const up = (flagsByte & FLAG_UP) !== 0;
  const uv = (flagsByte & FLAG_UV) !== 0;
  const be = (flagsByte & FLAG_BE) !== 0;
  const bs = (flagsByte & FLAG_BS) !== 0;
  return ok({
    up,
    uv,
    be,
    bs,
    deviceBound: !be,
  });
}

/**
 * Extracts whether a verified WebAuthn ES256 signature was produced by a device-bound key (BE === 0).
 */
export function isWebAuthnSignatureDeviceBound(
  signature: WebAuthnEs256Signature,
): Result<boolean, BedstoneError> {
  const flagsRes = extractWebAuthnAuthenticatorFlags(
    signature.authenticator_data,
  );
  if (!flagsRes.ok) {
    return flagsRes;
  }
  return ok(flagsRes.value.deviceBound);
}

/**
 * Derives projection-level assurance metadata (algorithm and deviceBound) from an approval artifact's signatures.
 */
export function extractApprovalAssurance(
  artifact: ApprovalArtifact,
): { readonly algorithm: KeyAlgorithm; readonly deviceBound: boolean } {
  if (artifact.signatures.length === 0) {
    return { algorithm: "ed25519", deviceBound: false };
  }
  let allWebAuthn = true;
  let allDeviceBound = true;
  for (const sig of artifact.signatures) {
    if (sig.algorithm !== "webauthn-es256") {
      allWebAuthn = false;
      allDeviceBound = false;
      break;
    }
    const dbRes = isWebAuthnSignatureDeviceBound(sig);
    if (!dbRes.ok || !dbRes.value) {
      allDeviceBound = false;
    }
  }
  return {
    algorithm: allWebAuthn ? "webauthn-es256" : "ed25519",
    deviceBound: allWebAuthn && allDeviceBound,
  };
}

/**
 * Verifies a WebAuthn ECDSA P-256 assertion per §4 V5:
 * - clientDataJSON.type === "webauthn.get"
 * - clientDataJSON.challenge === base64url(artifact_digest)
 * - rpIdHash === sha256(rp_id)
 * - authenticatorData flags UP = 1 and UV = 1 (UserVerificationRequired)
 * - BE === 0 when deviceBoundOnly: true (DeviceBoundKeyRequired)
 * - ECDSA P-256 signature (ASN.1 DER or IEEE P1363) over authenticatorData || sha256(clientDataJSON)
 */
export async function verifyWebAuthnAssertion(
  input: VerifyWebAuthnAssertionInput,
  cryptoPort?: CryptoPort,
): Promise<Result<VerifiedWebAuthnAssertion, BedstoneError>> {
  const port = cryptoPort ?? createWebCryptoPort();

  const challengeRes = buildWebAuthnChallenge(input.artifactDigest);
  if (!challengeRes.ok) {
    return challengeRes;
  }

  if (!isValidRpId(input.rpId)) {
    return err({
      code: "InvalidManifest",
      message: "rpId must be a valid WebAuthn effective domain",
    });
  }

  const authDataRes = resolveBytes(input.authenticatorData, "authenticator_data");
  if (!authDataRes.ok) {
    return authDataRes;
  }
  const authData = authDataRes.value;
  if (authData.byteLength < 37) {
    return err({
      code: "InvalidManifest",
      message: "WebAuthn authenticatorData must be at least 37 bytes",
      artifactDigest: input.artifactDigest,
    });
  }

  const clientDataRes = resolveBytes(input.clientDataJSON, "client_data_json");
  if (!clientDataRes.ok) {
    return clientDataRes;
  }
  const clientDataBytes = clientDataRes.value;

  const sigRes = resolveBytes(input.signature, "signature");
  if (!sigRes.ok) {
    return sigRes;
  }
  const rawSig = sigRes.value;

  // 1. Parse and check clientDataJSON
  const clientDataStrRes = utf8Decode(clientDataBytes);
  if (!clientDataStrRes.ok) {
    return clientDataStrRes;
  }
  let parsedClientData: unknown;
  try {
    parsedClientData = JSON.parse(clientDataStrRes.value);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "WebAuthn clientDataJSON is not valid JSON",
      artifactDigest: input.artifactDigest,
    });
  }
  if (
    parsedClientData === null ||
    typeof parsedClientData !== "object" ||
    Array.isArray(parsedClientData)
  ) {
    return err({
      code: "InvalidManifest",
      message: "WebAuthn clientDataJSON must be a JSON object",
      artifactDigest: input.artifactDigest,
    });
  }
  const clientData = parsedClientData as Record<string, unknown>;

  if (clientData["type"] !== "webauthn.get") {
    return err({
      code: "BindingMismatch",
      message: 'WebAuthn clientDataJSON.type must be "webauthn.get"',
      artifactDigest: input.artifactDigest,
      field: "clientDataJSON.type",
      expected: "webauthn.get",
      actual: String(clientData["type"]),
    });
  }

  if (
    typeof clientData["challenge"] !== "string" ||
    !constantTimeEqualString(clientData["challenge"], challengeRes.value.base64url)
  ) {
    return err({
      code: "BindingMismatch",
      message: "WebAuthn clientDataJSON.challenge does not match artifact_digest",
      artifactDigest: input.artifactDigest,
      field: "clientDataJSON.challenge",
      expected: challengeRes.value.base64url,
      actual: typeof clientData["challenge"] === "string" ? clientData["challenge"] : undefined,
    });
  }

  const originVal = clientData["origin"];
  if (typeof originVal !== "string" || !isValidOriginForRpId(originVal, input.rpId)) {
    return err({
      code: "BindingMismatch",
      message: `WebAuthn clientDataJSON.origin "${String(originVal)}" is invalid or inconsistent with rp_id "${input.rpId}"`,
      artifactDigest: input.artifactDigest,
      field: "clientDataJSON.origin",
      expected: input.allowedOrigins?.join(",") ?? input.expectedOrigin ?? `https://${input.rpId}`,
      actual: typeof originVal === "string" ? originVal : undefined,
    });
  }

  if (input.allowedOrigins !== undefined) {
    if (
      input.allowedOrigins.length === 0 ||
      !input.allowedOrigins.includes(originVal)
    ) {
      return err({
        code: "BindingMismatch",
        message: `WebAuthn clientDataJSON.origin "${originVal}" is not in repository allowed_origins`,
        artifactDigest: input.artifactDigest,
        field: "clientDataJSON.origin",
        expected: input.allowedOrigins.join(","),
        actual: originVal,
      });
    }
  }

  if (
    input.expectedOrigin !== undefined &&
    originVal !== input.expectedOrigin
  ) {
    return err({
      code: "BindingMismatch",
      message: "WebAuthn clientDataJSON.origin does not match expected origin",
      artifactDigest: input.artifactDigest,
      field: "clientDataJSON.origin",
      expected: input.expectedOrigin,
      actual: originVal,
    });
  }

  // 2. Verify rpIdHash === sha256(rp_id)
  const expectedRpIdHash = await port.sha256(utf8Encode(input.rpId));
  const actualRpIdHash = authData.subarray(0, 32);
  if (!constantTimeEqualBytes(actualRpIdHash, expectedRpIdHash)) {
    return err({
      code: "BindingMismatch",
      message: "WebAuthn authenticatorData rpIdHash does not match repository rp_id",
      artifactDigest: input.artifactDigest,
      field: "authenticatorData.rpIdHash",
    });
  }

  // 3. Check authenticatorData flags: UP=1, UV=1, and optional BE=0
  const flagsByte = authData[32]!;
  const up = (flagsByte & FLAG_UP) !== 0;
  const uv = (flagsByte & FLAG_UV) !== 0;
  const be = (flagsByte & FLAG_BE) !== 0;
  const bs = (flagsByte & FLAG_BS) !== 0;

  if (!up || !uv) {
    return err({
      code: "UserVerificationRequired",
      message: !uv
        ? "WebAuthn assertion requires User Verification (UV = 1)"
        : "WebAuthn assertion requires User Presence (UP = 1)",
      artifactDigest: input.artifactDigest,
      signerId: input.signerId,
    });
  }

  if (input.deviceBoundOnly === true && be) {
    return err({
      code: "DeviceBoundKeyRequired",
      message:
        "Policy requires device-bound passkeys (BE = 0), but assertion indicates backup-eligible key (BE = 1)",
      artifactDigest: input.artifactDigest,
      signerId: input.signerId,
    });
  }

  // 4. Import public key (WebCrypto JWK or raw/SPKI base64url)
  let pubKey: CryptoKey;
  if (isCryptoKey(input.publicKey)) {
    pubKey = input.publicKey;
  } else {
    const imported = await importEcdsaP256PublicKey(input.publicKey, port);
    if (!imported.ok) {
      return imported;
    }
    pubKey = imported.value;
  }

  // 5. Strictly convert ASN.1 DER signature -> 64-byte IEEE P1363 (r || s)
  const derConverted = derToP1363Signature(rawSig);
  if (!derConverted.ok) {
    return err({
      code: "InvalidManifest",
      message: `Malformed ASN.1 DER WebAuthn signature: ${derConverted.error.message}`,
      artifactDigest: input.artifactDigest,
      path: "signature",
    });
  }

  // 6. Compute signed payload: authenticatorData || sha256(clientDataJSON) and verify ECDSA P-256
  const clientDataHash = await port.sha256(clientDataBytes);
  const signedPayload = new Uint8Array(authData.byteLength + clientDataHash.byteLength);
  signedPayload.set(authData, 0);
  signedPayload.set(clientDataHash, authData.byteLength);

  let verified = false;
  try {
    verified = await port.verifyEcdsaP256(pubKey, derConverted.value, signedPayload);
  } catch {
    verified = false;
  }

  if (!verified) {
    return err({
      code: "BindingMismatch",
      message: "WebAuthn ECDSA P-256 signature verification failed",
      artifactDigest: input.artifactDigest,
      field: "signature",
    });
  }

  const view = new DataView(authData.buffer, authData.byteOffset, authData.byteLength);
  const signCount = view.getUint32(33, false);

  return ok({
    rpId: input.rpId,
    signCount,
    flags: { up, uv, be, bs },
    origin: typeof clientData["origin"] === "string" ? clientData["origin"] : undefined,
  });
}
