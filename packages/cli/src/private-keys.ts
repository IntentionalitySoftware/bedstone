import { sep } from "node:path";
import { utf8Decode } from "@bedstone/core";
import { fail, type Failure } from "./result.js";
import { STORE_DIR } from "./store.js";

/** Writes content that holds a private key anyway. */
export const ALLOW_PRIVATE_KEYS = { "allow-private-keys": "flag" } as const;

const PEM = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----/;
/** A Bedstone key file has less than 20 KB. */
const MAX_KEY_FILE_BYTES = 1_048_576;

/**
 * Whether a JSON value is a Bedstone key file, or holds one. A key file has `type`, `publicKey`, and `privateKey`.
 * The key that a host signs checkpoints with has `keyId`, `type`, and `privateKey`.
 */
function holdsStoredKey(value: unknown): boolean {
  if (typeof value !== "object" || value === null) return false;
  const { type, publicKey, keyId, privateKey } = value as Readonly<Record<string, unknown>>;
  if (typeof privateKey === "string" && typeof type === "string" && (typeof publicKey === "string" || typeof keyId === "string")) return true;
  return Object.values(value).some(holdsStoredKey);
}

function describePrivateKey(file: string, bytes: Uint8Array): string | undefined {
  const parts = file.split(sep);
  if (parts.some((part, index) => part === STORE_DIR && parts[index + 1] === "keys")) return "is in the key directory of a store";
  const buffer = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.length);
  if (buffer.includes("PRIVATE KEY") && PEM.test(buffer.toString("latin1"))) return "holds a private key in PEM form";
  if (bytes.length > MAX_KEY_FILE_BYTES || !buffer.includes('"privateKey"')) return undefined;
  const text = utf8Decode(bytes);
  try {
    return text.ok && holdsStoredKey(JSON.parse(text.value)) ? "holds a Bedstone private key" : undefined;
  } catch {
    return undefined;
  }
}

/** Refuses a file with a private key in it. What a repository holds is published with it, and cannot be taken back. */
export function refusePrivateKey(file: string, bytes: Uint8Array, allowed: boolean): { readonly ok: false; readonly error: Failure } | undefined {
  const found = allowed ? undefined : describePrivateKey(file, bytes);
  return found === undefined
    ? undefined
    : fail(`Refusing to add "${file}", because it ${found}. Everyone who can read the repository could sign with it. Pass --allow-private-keys to add it anyway.`);
}
