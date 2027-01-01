import {
  P256,
  P384,
  derToFixed,
  fixedToDer,
  isEd25519PublicKey,
  isReducedEd25519Scalar,
  isScalarPairInRange,
  isSmallOrderEncoding,
  isUncompressedPoint,
} from "./curves.js";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  equalBytes,
  hexToBytes,
  sha256,
  sha256Hex,
  utf8Decode,
  utf8Encode,
} from "./encoding.js";
import { err, invalid, ok, type PlainError, type Result, type UnsupportedAlgorithmError } from "./errors.js";
import { KAT_MESSAGE, KNOWN_ANSWERS } from "./known-answers.js";
import { isOriginForRpId } from "./origins.js";
import { parseStrictJson } from "./strict-json.js";
import { KEY_TYPES, type KeyMaterial, type KeyProfile, type KeyType, type SignatureEntry } from "./types.js";

/** Exact decoded sizes (§3.1). A WebAuthn signature is DER and has a range instead. */
export const KEY_SIZES = {
  "ml-dsa-65": { publicKey: 1952, signature: 3309 },
  "ecdsa-p384": { publicKey: 97, signature: 96 },
  "ecdsa-p256": { publicKey: 65, signature: 64 },
  ed25519: { publicKey: 32, signature: 64 },
  "webauthn-es256": { publicKey: 65, signature: undefined },
} as const satisfies Record<KeyType, { publicKey: number; signature: number | undefined }>;

const MIN_DER_SIGNATURE = 8;
const MAX_DER_SIGNATURE = 72;
const MAX_CLIENT_DATA_DEPTH = 32;

interface Algorithm {
  readonly format: string;
  readonly importParams: AlgorithmIdentifier | EcKeyImportParams;
  readonly signParams: AlgorithmIdentifier | EcdsaParams;
}

const ECDSA_P256: Algorithm = {
  format: "raw",
  importParams: { name: "ECDSA", namedCurve: "P-256" },
  signParams: { name: "ECDSA", hash: "SHA-256" },
};

const ALGORITHMS: Readonly<Record<KeyType, Algorithm>> = {
  "ml-dsa-65": { format: "raw-public", importParams: { name: "ML-DSA-65" }, signParams: { name: "ML-DSA-65" } },
  "ecdsa-p384": {
    format: "raw",
    importParams: { name: "ECDSA", namedCurve: "P-384" },
    signParams: { name: "ECDSA", hash: "SHA-384" },
  },
  "ecdsa-p256": ECDSA_P256,
  ed25519: { format: "raw", importParams: { name: "Ed25519" }, signParams: { name: "Ed25519" } },
  "webauthn-es256": ECDSA_P256,
};

export function keyProfile(key: KeyMaterial): KeyProfile {
  return (key.companion ? `${key.type}+${key.companion.type}` : key.type) as KeyProfile;
}

/**
 * Identity of a key's public bytes. Base64url is canonical, so equal strings are equal bytes, and
 * these compare exactly as the SHA-256 values of §3.2 do without hashing anything.
 */
export function keyMaterials(key: KeyMaterial): readonly string[] {
  return key.companion ? [key.publicKey, key.companion.publicKey] : [key.publicKey];
}

export function sameKey(a: KeyMaterial, b: KeyMaterial): boolean {
  return (
    a.type === b.type && a.publicKey === b.publicKey && a.companion?.publicKey === b.companion?.publicKey
  );
}

/** Whether two key entries share a material, whatever profile each has (§3.2). */
export function sharesMaterial(a: KeyMaterial, b: KeyMaterial): boolean {
  const materials = keyMaterials(b);
  return keyMaterials(a).some((material) => materials.includes(material));
}

/** The key fingerprint of §3.2: `<profile>:<sha256 of the public key bytes>`. */
export async function keyFingerprint(key: KeyMaterial): Promise<Result<string>> {
  const parts: Uint8Array[] = [];
  for (const material of keyMaterials(key)) {
    const bytes = base64UrlToBytes(material);
    if (!bytes.ok) return bytes;
    parts.push(bytes.value);
  }
  return ok(`${keyProfile(key)}:${await sha256Hex(concat(...parts))}`);
}

function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

/** Decodes a public key and applies every check of §3.1. */
export function decodePublicKey(type: KeyType, publicKey: string): Result<Uint8Array> {
  const bytes = base64UrlToBytes(publicKey);
  if (!bytes.ok) return bytes;
  const size = KEY_SIZES[type].publicKey;
  if (bytes.value.length !== size) {
    return err(invalid(`A ${type} public key is ${size} bytes, not ${bytes.value.length}`));
  }
  const valid =
    type === "ml-dsa-65" ||
    (type === "ed25519"
      ? isEd25519PublicKey(bytes.value)
      : isUncompressedPoint(type === "ecdsa-p384" ? P384 : P256, bytes.value));
  return valid ? bytes : err(invalid(`The ${type} public key is not a valid point encoding`));
}

/** Decodes a signature and applies the static checks of §3.1 and §3.6 step 4. */
export function decodeSignature(type: KeyType, sig: string): Result<Uint8Array> {
  const bytes = base64UrlToBytes(sig);
  if (!bytes.ok) return bytes;
  const { length } = bytes.value;
  if (type !== "webauthn-es256") {
    const size = KEY_SIZES[type].signature;
    return length === size ? bytes : err(invalid(`A ${type} signature is ${size} bytes, not ${length}`));
  }
  if (length < MIN_DER_SIGNATURE || length > MAX_DER_SIGNATURE || !derToFixed(P256, bytes.value)) {
    return err(invalid("The WebAuthn signature is not strict DER"));
  }
  return bytes;
}

/** The bytes every key type except `webauthn-es256` signs (§3.4). */
export function signingInput(digest: string): Uint8Array {
  return utf8Encode(`bedstone:0.3:${digest}`);
}

/** The WebAuthn challenge for a digest: its 32 raw bytes, and the base64url string in client data (§3.4). */
export function webauthnChallenge(digest: string): Result<{ bytes: Uint8Array; base64url: string }> {
  const bytes = hexToBytes(digest);
  if (!bytes.ok) return bytes;
  if (bytes.value.length !== 32) return err(invalid("A digest is 32 bytes"));
  return ok({ bytes: bytes.value, base64url: bytesToBase64Url(bytes.value) });
}

/** Verifies signatures for the key types that WebCrypto lacks in some runtime. */
export interface CryptoProvider {
  /**
   * Whether `signature` verifies over `message`, exactly as §3.5 defines it, or undefined when the
   * provider does not implement `keyType`. The bytes have passed every static check of §3.1: an ECDSA
   * signature is `r || s`. A WebAuthn assertion arrives as `ecdsa-p256` over the bytes that the
   * authenticator signed.
   */
  verify(
    keyType: Exclude<KeyType, "webauthn-es256">,
    publicKey: Uint8Array,
    signature: Uint8Array,
    message: Uint8Array,
  ): boolean | undefined | Promise<boolean | undefined>;
}

let fallback: CryptoProvider | undefined;

/**
 * Sets the provider to ask when WebCrypto cannot verify a key type, or removes it. WebCrypto always
 * comes first, and core ships no provider. The setting holds for the whole module, so an application
 * sets it once, at start. Returns the provider that was set before.
 */
export function setCryptoProvider(provider: CryptoProvider | undefined): CryptoProvider | undefined {
  const previous = fallback;
  fallback = provider;
  return previous;
}

/**
 * Runs a WebCrypto operation on input that passed every static check. A runtime that lacks the
 * algorithm has no `crypto.subtle`, throws `NotSupportedError`, or throws `TypeError` because it does
 * not know the key format. Any other exception is an internal fault and propagates (§3.8).
 */
async function runCrypto<T>(
  keyType: KeyType,
  operation: UnsupportedAlgorithmError["operation"],
  run: (subtle: SubtleCrypto) => Promise<T>,
): Promise<Result<T, UnsupportedAlgorithmError>> {
  const unsupported = (reason: string): { readonly ok: false; readonly error: UnsupportedAlgorithmError } =>
    err({
      code: "UnsupportedAlgorithm",
      message: `This runtime cannot run ${operation} for ${keyType}: ${reason}`,
      keyType,
      operation,
    });
  const subtle = globalThis.crypto?.subtle as SubtleCrypto | undefined;
  if (!subtle) return unsupported("crypto.subtle is missing");
  try {
    return ok(await run(subtle));
  } catch (cause) {
    const { name, message } = (cause ?? {}) as { readonly name?: unknown; readonly message?: unknown };
    if (name !== "NotSupportedError" && name !== "TypeError" && !(cause instanceof TypeError)) throw cause;
    return unsupported(String(message));
  }
}

async function verifyChecked(
  type: KeyType,
  publicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
): Promise<Result<boolean, UnsupportedAlgorithmError>> {
  if (type === "ed25519" && (isSmallOrderEncoding(signature.subarray(0, 32)) || !isReducedEd25519Scalar(signature))) {
    return ok(false);
  }
  if (type === "ecdsa-p256" || type === "ecdsa-p384") {
    if (!isScalarPairInRange(type === "ecdsa-p256" ? P256 : P384, signature)) return ok(false);
  }
  const { format, importParams, signParams } = ALGORITHMS[type];
  const native = await runCrypto(type, "verify", async (subtle) => {
    const key = await subtle.importKey(format as "raw", publicKey as BufferSource, importParams, false, ["verify"]);
    return subtle.verify(signParams, key, signature as BufferSource, message as BufferSource);
  });
  if (native.ok || !fallback) return native;
  const provided = await fallback.verify(type === "webauthn-es256" ? "ecdsa-p256" : type, publicKey, signature, message);
  return provided === undefined ? native : ok(provided === true);
}

export interface VerifySignatureInput {
  readonly keyType: Exclude<KeyType, "webauthn-es256">;
  readonly publicKey: string;
  readonly signature: string;
  /** The exact signed bytes. For an artifact or checkpoint digest, pass `signingInput(digest)`. */
  readonly message: Uint8Array;
}

/**
 * Verifies one signature component (§3.5). `ok(false)` means that it does not verify. An error is
 * `InvalidManifest` for a key or signature that fails a static check, or `UnsupportedAlgorithm`.
 */
export async function verifySignature(input: VerifySignatureInput): Promise<Result<boolean>> {
  const publicKey = decodePublicKey(input.keyType, input.publicKey);
  if (!publicKey.ok) return publicKey;
  const signature = decodeSignature(input.keyType, input.signature);
  if (!signature.ok) return signature;
  return verifyChecked(input.keyType, publicKey.value, signature.value, input.message);
}

interface ClientData {
  readonly type: string;
  readonly challenge: string;
  readonly origin: string;
  readonly crossOrigin?: boolean;
}

interface DecodedAssertion {
  readonly authenticatorData: Uint8Array;
  readonly clientDataBytes: Uint8Array;
  readonly clientData: ClientData;
  readonly userPresent: boolean;
  readonly userVerified: boolean;
  readonly backupEligible: boolean;
}

/** The static checks of §3.6, except those on `sig`. */
export function decodeAssertion(authenticatorData: string, clientDataJson: string): Result<DecodedAssertion> {
  const authenticator = base64UrlToBytes(authenticatorData);
  if (!authenticator.ok) return authenticator;
  if (authenticator.value.length < 37 || authenticator.value.length > 1024) {
    return err(invalid("authenticatorData is not 37 to 1,024 bytes"));
  }
  const client = base64UrlToBytes(clientDataJson);
  if (!client.ok) return client;
  if (client.value.length < 1 || client.value.length > 4096) {
    return err(invalid("clientDataJson is not 1 to 4,096 bytes"));
  }
  const text = utf8Decode(client.value);
  if (!text.ok) return text;
  const parsed = parseStrictJson(text.value.replace(/^\ufeff/, ""), MAX_CLIENT_DATA_DEPTH);
  if (!parsed.ok) return parsed;
  if (parsed.value === null || typeof parsed.value !== "object" || Array.isArray(parsed.value)) {
    return err(invalid("clientDataJson is not a JSON object"));
  }
  const members = parsed.value as Readonly<Record<string, unknown>>;
  const member = (name: string): unknown => (Object.hasOwn(members, name) ? members[name] : undefined);
  const type = member("type");
  const challenge = member("challenge");
  const origin = member("origin");
  const crossOrigin = member("crossOrigin");
  if (typeof type !== "string" || typeof challenge !== "string" || typeof origin !== "string") {
    return err(invalid("clientDataJson lacks a string type, challenge, or origin"));
  }
  if (crossOrigin !== undefined && typeof crossOrigin !== "boolean") {
    return err(invalid("clientDataJson has a crossOrigin that is not a boolean"));
  }
  const flags = authenticator.value[32]!;
  if ((flags & 0x08) === 0 && (flags & 0x10) !== 0) {
    return err(invalid("authenticatorData sets BS without BE"));
  }
  return ok({
    authenticatorData: authenticator.value,
    clientDataBytes: client.value,
    clientData: { type, challenge, origin, ...(crossOrigin !== undefined ? { crossOrigin } : {}) },
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    backupEligible: (flags & 0x08) !== 0,
  });
}

/** What a WebAuthn assertion is checked against: the repository, and its governing policy. */
export interface RelyingParty {
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly deviceBoundOnly?: boolean;
}

export interface VerifyAssertionInput extends RelyingParty {
  readonly publicKey: string;
  readonly signature: string;
  readonly authenticatorData: string;
  readonly clientDataJson: string;
  readonly digest: string;
}

function signatureInvalid(message: string): PlainError {
  return { code: "SignatureInvalid", message };
}

/** Verifies a WebAuthn assertion over an artifact or checkpoint digest (§3.6). */
export async function verifyAssertion(input: VerifyAssertionInput): Promise<Result<{ deviceBound: boolean }>> {
  const publicKey = decodePublicKey("webauthn-es256", input.publicKey);
  if (!publicKey.ok) return publicKey;
  const signature = decodeSignature("webauthn-es256", input.signature);
  if (!signature.ok) return signature;
  const assertion = decodeAssertion(input.authenticatorData, input.clientDataJson);
  if (!assertion.ok) return assertion;
  const challenge = webauthnChallenge(input.digest);
  if (!challenge.ok) return challenge;

  const { clientData, authenticatorData, clientDataBytes, userPresent, userVerified, backupEligible } = assertion.value;
  if (clientData.type !== "webauthn.get") return err(signatureInvalid("The assertion is not a webauthn.get"));
  if (clientData.challenge !== challenge.value.base64url) {
    return err(signatureInvalid("The assertion challenge is not this digest"));
  }
  if (!isOriginForRpId(clientData.origin, input.rpId) || !input.allowedOrigins.includes(clientData.origin)) {
    return err(signatureInvalid("The assertion origin is not allowed"));
  }
  if (clientData.crossOrigin === true) return err(signatureInvalid("The assertion is cross-origin"));
  if (!equalBytes(authenticatorData.subarray(0, 32), await sha256(utf8Encode(input.rpId)))) {
    return err(signatureInvalid("The assertion is for another relying party"));
  }
  if (!userPresent || !userVerified) {
    return err({ code: "UserVerificationRequired", message: "The assertion lacks user presence or verification" });
  }
  if (input.deviceBoundOnly === true && backupEligible) {
    return err({ code: "DeviceBoundKeyRequired", message: "The policy requires a device-bound key" });
  }
  const valid = await verifyChecked(
    "webauthn-es256",
    publicKey.value,
    derToFixed(P256, signature.value)!,
    concat(authenticatorData, await sha256(clientDataBytes)),
  );
  if (!valid.ok) return valid;
  return valid.value ? ok({ deviceBound: !backupEligible }) : err(signatureInvalid("The assertion does not verify"));
}

/** Verifies every component of a signature entry whose shape already matches `key` (§7.5 pass 2). */
export async function verifySignatureEntry(
  key: KeyMaterial,
  entry: SignatureEntry,
  digest: string,
  relyingParty: RelyingParty,
): Promise<Result<void>> {
  if (key.type === "webauthn-es256") {
    const assertion = await verifyAssertion({
      ...relyingParty,
      publicKey: key.publicKey,
      signature: entry.sig,
      authenticatorData: entry.authenticatorData ?? "",
      clientDataJson: entry.clientDataJson ?? "",
      digest,
    });
    if (!assertion.ok) return assertion;
  } else {
    const primary = await verifyComponent(key.type, key.publicKey, entry.sig, digest);
    if (!primary.ok) return primary;
  }
  return key.companion
    ? verifyComponent("ml-dsa-65", key.companion.publicKey, entry.companion?.sig ?? "", digest)
    : ok(undefined);
}

async function verifyComponent(
  keyType: Exclude<KeyType, "webauthn-es256">,
  publicKey: string,
  signature: string,
  digest: string,
): Promise<Result<void>> {
  const valid = await verifySignature({ keyType, publicKey, signature, message: signingInput(digest) });
  if (!valid.ok) return valid;
  return valid.value ? ok(undefined) : err(signatureInvalid(`The ${keyType} signature does not verify`));
}

/** A verified `webauthn-es256` signature with `BE` clear (§3.6). */
export function isDeviceBound(entry: SignatureEntry): boolean {
  if (entry.type !== "webauthn-es256" || entry.authenticatorData === undefined) return false;
  const bytes = base64UrlToBytes(entry.authenticatorData);
  return bytes.ok && bytes.value.length > 32 && (bytes.value[32]! & 0x08) === 0;
}

/** Converts a strict DER ECDSA signature to the fixed-length wire form (§3.10). It does not change `s`. */
export function ecdsaDerToP1363(der: Uint8Array, keyType: "ecdsa-p256" | "ecdsa-p384"): Result<Uint8Array> {
  const fixed = derToFixed(keyType === "ecdsa-p256" ? P256 : P384, der);
  return fixed ? ok(fixed) : err(invalid(`Not a strict DER ${keyType} signature`));
}

/** Converts a 64-byte or 96-byte `r || s` signature to DER (§3.10). */
export function ecdsaP1363ToDer(signature: Uint8Array): Result<Uint8Array> {
  const curve = signature.length === 64 ? P256 : signature.length === 96 ? P384 : undefined;
  if (!curve || !isScalarPairInRange(curve, signature)) return err(invalid("Not an r || s ECDSA signature"));
  return ok(fixedToDer(signature));
}

/**
 * Runs one known-answer verification per key type with a real import and verify, and reports which
 * types this runtime supports, with the help of `setCryptoProvider` if one is set. It never consults
 * `SubtleCrypto.supports` or a version string (§3.8).
 */
export async function detectKeyTypeSupport(): Promise<Readonly<Record<KeyType, boolean>>> {
  const support: Partial<Record<KeyType, boolean>> = {};
  for (const keyType of KEY_TYPES) {
    // A WebAuthn assertion is ECDSA P-256 over other bytes, so the P-256 answer decides both.
    const primitive = keyType === "webauthn-es256" ? "ecdsa-p256" : keyType;
    const { publicKey, signature } = KNOWN_ANSWERS[primitive];
    const result = await verifySignature({ keyType: primitive, publicKey, signature, message: utf8Encode(KAT_MESSAGE) });
    support[keyType] = result.ok && result.value;
  }
  return support as Record<KeyType, boolean>;
}

/** The key types a runtime can generate and sign with. A passkey signs in its authenticator instead. */
export type SoftwareKeyType = Exclude<KeyType, "webauthn-es256">;

export interface GeneratedKeyPair {
  readonly type: SoftwareKeyType;
  /** The wire form of the public key (§3.1). */
  readonly publicKey: string;
  readonly privateKey: CryptoKey;
}

export async function generateKeyPair(type: SoftwareKeyType): Promise<Result<GeneratedKeyPair>> {
  const { format, importParams } = ALGORITHMS[type];
  return runCrypto(type, "generateKey", async (subtle) => {
    const pair = (await subtle.generateKey(importParams, true, ["sign", "verify"])) as CryptoKeyPair;
    const publicKey = await subtle.exportKey(format as "raw", pair.publicKey);
    return { type, publicKey: bytesToBase64Url(new Uint8Array(publicKey)), privateKey: pair.privateKey };
  });
}

/** Signs bytes as they are and returns the base64url signature. Artifacts sign `signingInput(digest)`. */
export async function signMessage(
  type: SoftwareKeyType,
  privateKey: CryptoKey,
  message: Uint8Array,
): Promise<Result<string>> {
  const signature = await runCrypto(type, "sign", (subtle) =>
    subtle.sign(ALGORITHMS[type].signParams, privateKey, message as BufferSource),
  );
  return signature.ok ? ok(bytesToBase64Url(new Uint8Array(signature.value))) : signature;
}

/** Produces the signature entry of one signer over an artifact or checkpoint digest. */
export type Signer = (digest: string) => Promise<Result<SignatureEntry>>;

/** A signer for keys held as WebCrypto private keys, standalone or hybrid. */
export function createSigner(
  primary: { readonly type: SoftwareKeyType; readonly privateKey: CryptoKey },
  companion?: { readonly privateKey: CryptoKey },
): Signer {
  return async (digest) => {
    const message = signingInput(digest);
    const sig = await signMessage(primary.type, primary.privateKey, message);
    if (!sig.ok) return sig;
    if (!companion) return ok({ type: primary.type, sig: sig.value });
    const second = await signMessage("ml-dsa-65", companion.privateKey, message);
    if (!second.ok) return second;
    return ok({ type: primary.type, sig: sig.value, companion: { type: "ml-dsa-65", sig: second.value } });
  };
}
