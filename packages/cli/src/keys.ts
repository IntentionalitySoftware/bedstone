import { constants as fsConstants } from "node:fs";
import { lstat, mkdir, open, readFile, rename, unlink } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  err,
  generateEd25519KeyPair,
  ok,
  validateDelegationCertificate,
  validateSignature,
  validateSignerPublicKey,
  type ArtifactSignature,
  type BedstoneError,
  type DelegationCertificate,
  type Ed25519PublicKeyJwk,
  type KeyAlgorithm,
  type Result,
  type SignerPublicKey,
} from "@bedstone/core";

export interface LocalEd25519KeyFile {
  readonly format: 1;
  readonly id: string;
  readonly algorithm: "ed25519";
  readonly public_key: string;
  readonly public_key_jwk?: Ed25519PublicKeyJwk;
  readonly private_key_pkcs8: string;
}

export interface LoadedEd25519Key {
  readonly id: string;
  readonly publicKeyBase64Url: string;
  readonly publicKeyJwk: Ed25519PublicKeyJwk;
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly path?: string;
}

const KEY_ID_SAFE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$/;

export function isValidKeyId(keyId: string): boolean {
  return KEY_ID_SAFE_RE.test(keyId) && !keyId.includes("..");
}

export function sanitizeKeyFileName(keyId: string): string {
  return keyId.replace(/[^a-zA-Z0-9._-]/g, "_") + ".json";
}

export async function createLocalEd25519Key(
  keyId: string,
): Promise<Result<{ key: LoadedEd25519Key; file: LocalEd25519KeyFile }, BedstoneError>> {
  if (!isValidKeyId(keyId)) {
    return err({
      code: "InvalidManifest",
      message: `Invalid key ID "${keyId}" (must start with alphanumeric and contain only [a-zA-Z0-9._:@-])`,
    });
  }
  const pair = await generateEd25519KeyPair();
  const pkcs8 = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("pkcs8", pair.privateKey),
  );
  const file: LocalEd25519KeyFile = {
    format: 1,
    id: keyId,
    algorithm: "ed25519",
    public_key: pair.publicKeyBase64Url,
    public_key_jwk: pair.publicKeyJwk,
    private_key_pkcs8: bytesToBase64Url(pkcs8),
  };
  return ok({
    key: {
      id: keyId,
      publicKeyBase64Url: pair.publicKeyBase64Url,
      publicKeyJwk: pair.publicKeyJwk,
      publicKey: pair.publicKey,
      privateKey: pair.privateKey,
    },
    file,
  });
}

export async function saveLocalEd25519Key(
  keyPath: string,
  file: LocalEd25519KeyFile,
  options?: { readonly force?: boolean },
): Promise<Result<string, BedstoneError>> {
  const abs = resolve(keyPath);
  try {
    const existing = await lstat(abs);
    if (existing.isSymbolicLink()) {
      return err({
        code: "InvalidManifest",
        message: `Refusing to write key file to symlink "${abs}"`,
      });
    }
    if (existing.isDirectory()) {
      return err({
        code: "InvalidManifest",
        message: `Refusing to write key file to directory "${abs}"`,
      });
    }
    if (!options?.force) {
      return err({
        code: "InvalidManifest",
        message: `Key file already exists at "${abs}" (pass --force to overwrite)`,
      });
    }
  } catch (e) {
    const code = (e as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      return err({
        code: "InvalidManifest",
        message: `Unable to inspect key output path "${abs}": ${e instanceof Error ? e.message : String(e)}`,
      });
    }
  }
  await mkdir(dirname(abs), { recursive: true, mode: 0o700 });
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    (options?.force ? fsConstants.O_TRUNC : fsConstants.O_EXCL) |
    noFollow;
  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(abs, flags, 0o600);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException | null)?.code;
    if (code === "ELOOP") {
      return err({
        code: "InvalidManifest",
        message: `Refusing to write key file to symlink "${abs}"`,
      });
    }
    if (code === "EEXIST") {
      return err({
        code: "InvalidManifest",
        message: `Key file already exists at "${abs}" (pass --force to overwrite)`,
      });
    }
    if (code === "EISDIR") {
      return err({
        code: "InvalidManifest",
        message: `Refusing to write key file to directory "${abs}"`,
      });
    }
    return err({
      code: "InvalidManifest",
      message: `Unable to open key file "${abs}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }
  try {
    await handle.writeFile(JSON.stringify(file, null, 2) + "\n", "utf8");
    try {
      await handle.chmod(0o600);
    } catch {
      // best-effort on platforms without POSIX chmod
    }
  } finally {
    await handle.close();
  }
  return ok(abs);
}

async function parseKeyFileBytes(
  raw: string,
  filePath: string,
): Promise<Result<LoadedEd25519Key, BedstoneError>> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Invalid JSON in key file "${filePath}"`,
    });
  }
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed)
  ) {
    return err({
      code: "InvalidManifest",
      message: `Key file "${filePath}" must contain a JSON object`,
    });
  }
  const obj = parsed as Record<string, unknown>;
  if (
    obj["format"] !== 1 ||
    obj["algorithm"] !== "ed25519" ||
    typeof obj["id"] !== "string" ||
    obj["id"].length === 0 ||
    typeof obj["public_key"] !== "string" ||
    typeof obj["private_key_pkcs8"] !== "string"
  ) {
    return err({
      code: "InvalidManifest",
      message: `Invalid Ed25519 key file schema in "${filePath}"`,
    });
  }
  const pubBytesRes = base64UrlToBytes(obj["public_key"]);
  if (!pubBytesRes.ok) {
    return pubBytesRes;
  }
  const privBytesRes = base64UrlToBytes(obj["private_key_pkcs8"]);
  if (!privBytesRes.ok) {
    return privBytesRes;
  }
  try {
    const publicKey = await globalThis.crypto.subtle.importKey(
      "raw",
      pubBytesRes.value.buffer.slice(
        pubBytesRes.value.byteOffset,
        pubBytesRes.value.byteOffset + pubBytesRes.value.byteLength,
      ) as ArrayBuffer,
      "Ed25519",
      true,
      ["verify"],
    );
    const privateKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      privBytesRes.value.buffer.slice(
        privBytesRes.value.byteOffset,
        privBytesRes.value.byteOffset + privBytesRes.value.byteLength,
      ) as ArrayBuffer,
      "Ed25519",
      true,
      ["sign"],
    );
    return ok({
      id: obj["id"],
      publicKeyBase64Url: obj["public_key"],
      publicKeyJwk: { kty: "OKP", crv: "Ed25519", x: obj["public_key"] },
      publicKey,
      privateKey,
      path: filePath,
    });
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Failed to import Ed25519 key material from "${filePath}"`,
    });
  }
}

export async function loadLocalEd25519Key(
  spec: string,
  keysDir: string | null,
  cwd: string,
): Promise<Result<LoadedEd25519Key, BedstoneError>> {
  const candidates: string[] = [];
  if (isAbsolute(spec)) {
    candidates.push(spec);
  } else {
    if (spec.includes("/") || spec.endsWith(".json")) {
      candidates.push(resolve(cwd, spec));
    }
    if (keysDir !== null) {
      candidates.push(join(keysDir, sanitizeKeyFileName(spec)));
      if (!spec.endsWith(".json")) {
        candidates.push(join(keysDir, `${spec}.json`));
      } else {
        candidates.push(join(keysDir, spec));
      }
    }
    if (!spec.includes("/") && !spec.endsWith(".json")) {
      candidates.push(resolve(cwd, `${spec}.json`));
    }
  }

  for (const candidate of candidates) {
    try {
      const raw = await readFile(candidate, "utf8");
      return await parseKeyFileBytes(raw, candidate);
    } catch {
      // try next candidate
    }
  }

  return err({
    code: "InvalidManifest",
    message: `Ed25519 signing key "${spec}" not found`,
  });
}

export async function parsePublicKeyInput(
  raw: string,
  algorithm: KeyAlgorithm,
  cwd: string,
): Promise<Result<SignerPublicKey, BedstoneError>> {
  const trimmed = raw.trim();
  if (trimmed.startsWith("{")) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return err({
        code: "InvalidManifest",
        message: "Invalid JSON in --public-key JWK",
      });
    }
    return validateSignerPublicKey(algorithm, parsed, "public_key");
  }
  if (trimmed.endsWith(".json") || trimmed.includes("/")) {
    try {
      const content = await readFile(resolve(cwd, trimmed), "utf8");
      const parsed = JSON.parse(content) as unknown;
      if (
        parsed !== null &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        "public_key" in (parsed as Record<string, unknown>)
      ) {
        return validateSignerPublicKey(
          algorithm,
          (parsed as Record<string, unknown>)["public_key"],
          "public_key",
        );
      }
      return validateSignerPublicKey(algorithm, parsed, "public_key");
    } catch {
      // fall through to base64url validation
    }
  }
  return validateSignerPublicKey(algorithm, trimmed, "public_key");
}

export async function loadSignatureFiles(
  paths: readonly string[],
  cwd: string,
): Promise<Result<ArtifactSignature[], BedstoneError>> {
  const signatures: ArtifactSignature[] = [];
  for (const rawPath of paths) {
    const abs = resolve(cwd, rawPath);
    let content: string;
    try {
      content = await readFile(abs, "utf8");
    } catch {
      return err({
        code: "InvalidManifest",
        message: `Unable to read signature file "${abs}"`,
      });
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(content);
    } catch {
      return err({
        code: "InvalidManifest",
        message: `Invalid JSON in signature file "${abs}"`,
      });
    }
    const items = Array.isArray(parsed) ? parsed : [parsed];
    for (let i = 0; i < items.length; i++) {
      const val = validateSignature(items[i], `signatures[${i}]`);
      if (!val.ok) {
        return val;
      }
      signatures.push(val.value);
    }
  }
  return ok(signatures);
}

export async function loadDelegationCertFile(
  certPath: string,
  cwd: string,
): Promise<Result<DelegationCertificate, BedstoneError>> {
  const abs = resolve(cwd, certPath);
  let content: string;
  try {
    content = await readFile(abs, "utf8");
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Unable to read delegation certificate file "${abs}"`,
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Invalid JSON in delegation certificate file "${abs}"`,
    });
  }
  return validateDelegationCertificate(parsed, "delegation");
}

export async function writeFileAtomicNoFollow(
  outPath: string,
  content: string,
  options?: { readonly mode?: number; readonly label?: string },
): Promise<Result<string, BedstoneError>> {
  const abs = resolve(outPath);
  const label = options?.label ?? "file";
  const mode = options?.mode ?? 0o644;
  try {
    const existing = await lstat(abs);
    if (existing.isSymbolicLink()) {
      return err({
        code: "InvalidManifest",
        message: `Refusing to write ${label} to symlink "${abs}"`,
      });
    }
    if (existing.isDirectory()) {
      return err({
        code: "InvalidManifest",
        message: `Refusing to write ${label} to directory "${abs}"`,
      });
    }
  } catch (e) {
    const code = (e as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      return err({
        code: "InvalidManifest",
        message: `Unable to inspect ${label} output path "${abs}": ${e instanceof Error ? e.message : String(e)}`,
      });
    }
  }

  const parentDir = dirname(abs);
  await mkdir(parentDir, { recursive: true });
  const randBytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(randBytes);
  const suffix = bytesToBase64Url(randBytes);
  const tmpPath = join(parentDir, `.bedstone-tmp-${process.pid}-${suffix}`);
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;

  let handle: Awaited<ReturnType<typeof open>>;
  try {
    handle = await open(
      tmpPath,
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | noFollow,
      mode,
    );
  } catch (e) {
    return err({
      code: "InvalidManifest",
      message: `Unable to create temporary ${label} "${tmpPath}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }

  try {
    await handle.writeFile(content, "utf8");
    try {
      await handle.chmod(mode);
    } catch {
      // best-effort on platforms without POSIX chmod
    }
  } catch (e) {
    await handle.close().catch(() => {});
    await unlink(tmpPath).catch(() => {});
    return err({
      code: "InvalidManifest",
      message: `Failed writing ${label} "${abs}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }
  await handle.close();

  // Re-verify target is not a symlink or directory immediately before atomic rename
  try {
    const latest = await lstat(abs);
    if (latest.isSymbolicLink() || latest.isDirectory()) {
      await unlink(tmpPath).catch(() => {});
      return err({
        code: "InvalidManifest",
        message: `Refusing to overwrite ${latest.isSymbolicLink() ? "symlink" : "directory"} "${abs}"`,
      });
    }
  } catch (e) {
    const code = (e as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      await unlink(tmpPath).catch(() => {});
      return err({
        code: "InvalidManifest",
        message: `Unable to verify ${label} output path "${abs}": ${e instanceof Error ? e.message : String(e)}`,
      });
    }
  }

  try {
    await rename(tmpPath, abs);
  } catch (e) {
    await unlink(tmpPath).catch(() => {});
    return err({
      code: "InvalidManifest",
      message: `Failed to finalize ${label} "${abs}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }

  return ok(abs);
}
