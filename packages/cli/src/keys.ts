import { unlink } from "node:fs/promises";
import { join, resolve } from "node:path";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  createSigner,
  err,
  generateKeyPair,
  ok,
  type KeyMaterial,
  type Signer,
  type SoftwareKeyType,
} from "@bedstone/core";
import type { CliIo, Context } from "./context.js";
import { parseJsonObject, readInput, readRegularFile, writeFileAtomic } from "./files.js";
import { fail, type CliResult } from "./result.js";

export const SOFTWARE_KEY_TYPES = ["ml-dsa-65", "ecdsa-p384", "ecdsa-p256", "ed25519"] as const satisfies readonly SoftwareKeyType[];
export const DEFAULT_KEY_TYPE: SoftwareKeyType = "ml-dsa-65";

interface StoredKey<T extends SoftwareKeyType> {
  readonly type: T;
  readonly publicKey: string;
  /** PKCS #8 in base64url. */
  readonly privateKey: string;
}

/** A signing key on disk. It never leaves the machine: no bundle, artifact, or request holds one. */
export interface KeyFile extends StoredKey<SoftwareKeyType> {
  readonly version: "0.3";
  readonly id: string;
  readonly companion?: StoredKey<"ml-dsa-65">;
}

export interface SigningKey {
  readonly id: string;
  readonly material: KeyMaterial;
  readonly sign: Signer;
}

const KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/;

export function isKeyId(id: string): boolean {
  return KEY_ID.test(id);
}

/** No two IDs share a name. A key ID has no percent sign, so the encoding is its own. */
export function keyFileName(id: string): string {
  return `${id.replace(/[^A-Za-z0-9._-]/g, encodeURIComponent)}.json`;
}

/** The name that releases up to 0.3.0 gave the file. IDs could share one, so what is in the file decides. */
function formerKeyFileName(id: string): string {
  return `${id.replace(/[^A-Za-z0-9._-]/g, "_")}.json`;
}

export function isSoftwareKeyType(type: string): type is SoftwareKeyType {
  return (SOFTWARE_KEY_TYPES as readonly string[]).includes(type);
}

/** What to generate: a standalone key, or a classical key with an ML-DSA-65 companion. */
export interface KeyChoice {
  readonly type: SoftwareKeyType;
  readonly hybrid: boolean;
}

/**
 * Reads `--type`, `--hybrid-with <classical type>`, and `--companion ml-dsa-65`. The last two say
 * the same thing from either side of the pair.
 */
export function chooseKey(type?: string, hybridWith?: string, companion?: string): CliResult<KeyChoice> {
  for (const named of [type, hybridWith, companion]) {
    if (named === "webauthn-es256") {
      return fail("A webauthn-es256 key is created in its authenticator. Register its public key with `bedstone policy admit --public-key`.");
    }
    if (named !== undefined && !isSoftwareKeyType(named)) {
      return fail(`Unknown key type "${named}" (use one of ${SOFTWARE_KEY_TYPES.join(", ")})`);
    }
  }
  if (hybridWith !== undefined) {
    if (hybridWith === "ml-dsa-65" || (type ?? "ml-dsa-65") !== "ml-dsa-65" || companion !== undefined) {
      return fail("--hybrid-with names the classical half of a pair whose other half is ml-dsa-65");
    }
    return ok({ type: hybridWith as SoftwareKeyType, hybrid: true });
  }
  if (companion !== undefined) {
    if (companion !== "ml-dsa-65" || type === undefined || type === "ml-dsa-65") {
      return fail("--companion ml-dsa-65 needs a classical --type");
    }
    return ok({ type: type as SoftwareKeyType, hybrid: true });
  }
  return ok({ type: (type as SoftwareKeyType | undefined) ?? DEFAULT_KEY_TYPE, hybrid: false });
}

async function generateStoredKey<T extends SoftwareKeyType>(type: T): Promise<CliResult<StoredKey<T>>> {
  const pair = await generateKeyPair(type);
  if (!pair.ok) return pair;
  const pkcs8 = await globalThis.crypto.subtle.exportKey("pkcs8", pair.value.privateKey);
  return ok({ type, publicKey: pair.value.publicKey, privateKey: bytesToBase64Url(new Uint8Array(pkcs8)) });
}

export async function generateKeyFile(id: string, { type, hybrid }: KeyChoice): Promise<CliResult<KeyFile>> {
  if (!isKeyId(id)) return fail(`"${id}" is not a key ID`);
  const primary = await generateStoredKey(type);
  if (!primary.ok) return primary;
  const companion = hybrid ? await generateStoredKey("ml-dsa-65") : undefined;
  if (companion && !companion.ok) return companion;
  return ok({ version: "0.3", id, ...primary.value, ...(companion ? { companion: companion.value } : {}) });
}

export function materialOf({ type, publicKey, companion }: KeyFile): KeyMaterial {
  return { type, publicKey, ...(companion ? { companion: { type: companion.type, publicKey: companion.publicKey } } : {}) };
}

/** Saves a key. Only a file with the same key ID is ever replaced, because a private key cannot be had again. */
export async function saveKeyFile(path: string, file: KeyFile, overwrite: boolean): Promise<CliResult<string>> {
  const label = `key file "${path}"`;
  const existing = await readRegularFile(path, "key file");
  const held = existing.ok && existing.value ? parseKeyFile(existing.value.bytes, label) : undefined;
  if (held?.ok && held.value.id !== file.id) {
    return fail(`The ${label} already holds the key "${held.value.id}". Save "${file.id}" under another name.`);
  }
  return writeFileAtomic(path, `${JSON.stringify(file, null, 2)}\n`, { label: "key file", mode: 0o600, overwrite });
}

/**
 * Saves a generated key before the artifact that names it is written, so that no log ever names a
 * key whose private half is lost, and removes it again when the artifact is refused. It stays when a
 * host may have accepted the artifact.
 */
export async function withSavedKey<T>(path: string, file: KeyFile, run: () => Promise<CliResult<T>>): Promise<CliResult<T>> {
  const saved = await saveKeyFile(path, file, false);
  if (!saved.ok) return saved;
  const result = await run();
  const accepted = result.ok || (result.error.code === "CliError" && result.error.outcome === "unknown");
  if (!accepted) await unlink(saved.value).catch(() => undefined);
  return result;
}

const IMPORT_PARAMS: Readonly<Record<SoftwareKeyType, AlgorithmIdentifier | EcKeyImportParams>> = {
  "ml-dsa-65": { name: "ML-DSA-65" },
  "ecdsa-p384": { name: "ECDSA", namedCurve: "P-384" },
  "ecdsa-p256": { name: "ECDSA", namedCurve: "P-256" },
  ed25519: { name: "Ed25519" },
};

async function importPrivateKey({ type, privateKey }: StoredKey<SoftwareKeyType>, label: string): Promise<CliResult<CryptoKey>> {
  const pkcs8 = base64UrlToBytes(privateKey);
  if (!pkcs8.ok) return fail(`The private key of ${label} is not base64url`);
  try {
    return ok(
      await globalThis.crypto.subtle.importKey("pkcs8", pkcs8.value as BufferSource, IMPORT_PARAMS[type], false, ["sign"]),
    );
  } catch (cause) {
    if ((cause as { name?: unknown } | null)?.name === "NotSupportedError") {
      return err({ code: "UnsupportedAlgorithm", message: `This runtime cannot sign with ${type}`, keyType: type, operation: "sign" });
    }
    return fail(`The private key of ${label} is not a valid ${type} key`);
  }
}

function isStoredKey(value: unknown): value is StoredKey<SoftwareKeyType> {
  const key = value as Partial<StoredKey<SoftwareKeyType>> | null;
  return (
    typeof key === "object" &&
    key !== null &&
    typeof key.type === "string" &&
    isSoftwareKeyType(key.type) &&
    typeof key.publicKey === "string" &&
    typeof key.privateKey === "string"
  );
}

function parseKeyFile(bytes: Uint8Array, label: string): CliResult<KeyFile> {
  const parsed = parseJsonObject(bytes, label);
  if (!parsed.ok) return parsed;
  const file = parsed.value as unknown as KeyFile;
  const valid =
    file.version === "0.3" &&
    typeof file.id === "string" &&
    isStoredKey(file) &&
    (file.companion === undefined || (isStoredKey(file.companion) && file.companion.type === "ml-dsa-65"));
  return valid ? ok(file) : fail(`The ${label} is not a Bedstone v0.3 key file`);
}

/** Whether anyone besides its owner can open a file. Windows does not say so in the mode. */
function isShared(mode: number): boolean {
  return process.platform !== "win32" && (mode & 0o077) !== 0;
}

/** Finds a key by its ID in the store's key directory, or by the path of its file. */
export async function readKeyFile(spec: string, keysDir: string, { io: { cwd }, warn }: Context): Promise<CliResult<KeyFile>> {
  const isPath = spec.includes("/") || spec.endsWith(".json");
  const names = [...new Set([keyFileName(spec), formerKeyFileName(spec)])];
  const candidates = isPath ? [resolve(cwd, spec)] : [keysDir, resolve(cwd)].flatMap((directory) => names.map((name) => join(directory, name)));
  for (const path of candidates) {
    const label = `key file "${path}"`;
    const file = await readRegularFile(path, "key file");
    if (!file.ok) return file;
    if (!file.value) continue;
    const key = parseKeyFile(file.value.bytes, label);
    const isFormerName = !isPath && !path.endsWith(keyFileName(spec));
    if (key.ok && isFormerName && key.value.id !== spec) continue;
    if (key.ok && isShared(file.value.mode)) {
      warn(`Warning: others on this machine can open the ${label}. Run \`chmod 600\` on it, and replace the key if someone may have read it.`);
    }
    if (key.ok && !isPath && key.value.id !== spec) return fail(`The ${label} holds the key "${key.value.id}", not "${spec}"`);
    return key;
  }
  return fail(`There is no signing key "${spec}" (looked at ${candidates.join(", ")})`);
}

export async function loadSigningKey(file: KeyFile): Promise<CliResult<SigningKey>> {
  const primary = await importPrivateKey(file, `"${file.id}"`);
  if (!primary.ok) return primary;
  const companion = file.companion ? await importPrivateKey(file.companion, `the companion of "${file.id}"`) : undefined;
  if (companion && !companion.ok) return companion;
  const sign = createSigner({ type: file.type, privateKey: primary.value }, companion && { privateKey: companion.value });
  return ok({ id: file.id, material: materialOf(file), sign });
}

export interface PublicKeyInput extends KeyMaterial {
  readonly credentialId?: string;
}

/** Reads `{ type, publicKey, companion?, credentialId? }` from inline JSON or a file. A key file is one too. */
export async function readPublicKey(io: CliIo, input: string): Promise<CliResult<PublicKeyInput>> {
  const label = "public key";
  const bytes = input.trimStart().startsWith("{") ? ok(new TextEncoder().encode(input)) : await readInput(io, input, label);
  if (!bytes.ok) return bytes;
  const parsed = parseJsonObject(bytes.value, label);
  if (!parsed.ok) return parsed;
  const { type, publicKey, companion, credentialId } = parsed.value as unknown as PublicKeyInput;
  if (typeof type !== "string" || typeof publicKey !== "string") return fail("A public key is { type, publicKey, companion?, credentialId? }");
  return ok({
    type,
    publicKey,
    ...(companion ? { companion: { type: companion.type, publicKey: companion.publicKey } } : {}),
    ...(credentialId !== undefined ? { credentialId } : {}),
  });
}
