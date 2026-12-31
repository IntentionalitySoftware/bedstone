import { base64UrlToBytes, err, ok, type Result } from "@bedstone/core";
import type { BedstoneHostError } from "./resources.js";

const ED25519_PKCS8_SEED_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function isCryptoKeyObject(val: unknown): val is CryptoKey {
  return (
    typeof val === "object" &&
    val !== null &&
    "type" in val &&
    "algorithm" in val &&
    "usages" in val
  );
}

export async function importCheckpointEd25519PrivateKey(
  raw: CryptoKey | string,
): Promise<Result<CryptoKey, BedstoneHostError>> {
  if (isCryptoKeyObject(raw)) {
    return ok(raw);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "Checkpoint Ed25519 private key must be non-empty",
    });
  }
  if (trimmed.startsWith("{")) {
    try {
      const jwk = JSON.parse(trimmed) as JsonWebKey;
      const key = await crypto.subtle.importKey(
        "jwk",
        jwk,
        "Ed25519",
        false,
        ["sign"],
      );
      return ok(key);
    } catch {
      return err({
        code: "InvalidManifest",
        message: "Invalid JWK for checkpoint Ed25519 private key",
      });
    }
  }
  const stripped = trimmed
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
  const b64u = stripped.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  const bytesRes = base64UrlToBytes(b64u);
  if (!bytesRes.ok) {
    return err({
      code: "InvalidManifest",
      message: "Invalid base64/base64url encoding for checkpoint Ed25519 private key",
    });
  }
  let pkcs8Bytes = bytesRes.value;
  if (pkcs8Bytes.byteLength === 32) {
    const wrapped = new Uint8Array(
      ED25519_PKCS8_SEED_PREFIX.byteLength + 32,
    );
    wrapped.set(ED25519_PKCS8_SEED_PREFIX, 0);
    wrapped.set(pkcs8Bytes, ED25519_PKCS8_SEED_PREFIX.byteLength);
    pkcs8Bytes = wrapped;
  }
  try {
    const key = await crypto.subtle.importKey(
      "pkcs8",
      new Uint8Array(pkcs8Bytes),
      "Ed25519",
      false,
      ["sign"],
    );
    return ok(key);
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Failed to import checkpoint Ed25519 private key",
    });
  }
}
