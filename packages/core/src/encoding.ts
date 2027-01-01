import { err, invalid, ok, type Result } from "./errors.js";
import { sha256InJs } from "./sha256.js";
import { MAX_JSON_DEPTH, setMember } from "./strict-json.js";

const ENCODER = new TextEncoder();
const DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function utf8Encode(text: string): Uint8Array {
  return ENCODER.encode(text);
}

/** The UTF-8 length of `text`. Text with more code units than `limit` is not encoded to find out how much longer it is. */
export function utf8LengthUpTo(text: string, limit: number): number {
  return text.length > limit ? text.length : utf8Encode(text).length;
}

/** Decodes strict UTF-8. A byte-order mark is kept as U+FEFF. */
export function utf8Decode(bytes: Uint8Array): Result<string> {
  try {
    return ok(DECODER.decode(bytes));
  } catch {
    return err(invalid("Text is not valid UTF-8"));
  }
}

/** RFC 8785 member order: ascending UTF-16 code units. JavaScript compares strings the same way. */
export function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

const LONE_SURROGATE = /\p{Surrogate}/u;

function canonicalize(value: unknown, path: string, depth: number, open: Set<object>): Result<string> {
  if (depth > MAX_JSON_DEPTH) return err(invalid(`Nesting is deeper than ${MAX_JSON_DEPTH}`, path));
  if (value === null) return ok("null");
  switch (typeof value) {
    case "boolean":
      return ok(value ? "true" : "false");
    case "number":
      // ECMAScript number serialization is the RFC 8785 form, and it writes -0 as 0.
      return Number.isFinite(value) ? ok(String(value)) : err(invalid("Number is not finite", path));
    case "string":
      // JSON.stringify applies exactly the minimal escaping of RFC 8785 to well-formed strings.
      return LONE_SURROGATE.test(value) ? err(invalid("Unpaired surrogate", path)) : ok(JSON.stringify(value));
    case "object":
      break;
    default:
      return err(invalid(`A value of type ${typeof value} has no JSON form`, path));
  }
  if (open.has(value)) return err(invalid("Value contains itself", path));
  open.add(value);
  const parts: string[] = [];
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const item = canonicalize(value[i], `${path}[${i}]`, depth + 1, open);
      if (!item.ok) return item;
      parts.push(item.value);
    }
    open.delete(value);
    return ok(`[${parts.join(",")}]`);
  }
  const prototype: unknown = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) {
    return err(invalid("Value is not a plain object", path));
  }
  const members = value as Readonly<Record<string, unknown>>;
  for (const name of Object.keys(members).sort(compareCodeUnits)) {
    if (members[name] === undefined) continue;
    if (LONE_SURROGATE.test(name)) return err(invalid("Unpaired surrogate in a member name", path));
    const member = canonicalize(members[name], `${path}.${name}`, depth + 1, open);
    if (!member.ok) return member;
    parts.push(`${JSON.stringify(name)}:${member.value}`);
  }
  open.delete(value);
  return ok(`{${parts.join(",")}}`);
}

/** The RFC 8785 (JCS) canonical form (§2.2). Object members whose value is undefined are absent. */
export function canonicalizeJcs(value: unknown): Result<string> {
  return canonicalize(value, "$", 0, new Set());
}

const HEX = Array.from({ length: 256 }, (_, byte) => byte.toString(16).padStart(2, "0"));

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (const byte of bytes) out += HEX[byte];
  return out;
}

export function hexToBytes(hex: string): Result<Uint8Array> {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) return err(invalid("Not lowercase hexadecimal"));
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return ok(out);
}

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const SEXTETS = new Int8Array(128).fill(-1);
for (let i = 0; i < ALPHABET.length; i++) SEXTETS[ALPHABET.charCodeAt(i)] = i;

/** Canonical unpadded base64url (§2.4). */
export function bytesToBase64Url(bytes: Uint8Array): string {
  const chunks: string[] = [];
  let out = "";
  for (let i = 0; i < bytes.length; i += 3) {
    const left = bytes.length - i;
    const bits = (bytes[i]! << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
    out += ALPHABET[bits >>> 18]! + ALPHABET[(bits >>> 12) & 63]!;
    if (left > 1) out += ALPHABET[(bits >>> 6) & 63]!;
    if (left > 2) out += ALPHABET[bits & 63]!;
    if (out.length >= 8192) {
      chunks.push(out);
      out = "";
    }
  }
  chunks.push(out);
  return chunks.join("");
}

/** Decodes canonical unpadded base64url. Padding, other characters, and non-zero spare bits are errors. */
export function base64UrlToBytes(text: string): Result<Uint8Array> {
  const remainder = text.length % 4;
  if (remainder === 1) return err(invalid("base64url text has an impossible length"));
  const out = new Uint8Array(Math.floor((text.length * 3) / 4));
  let written = 0;
  let bits = 0;
  let pending = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const sextet = code < 128 ? SEXTETS[code]! : -1;
    if (sextet < 0) return err(invalid("base64url text has a character outside the alphabet"));
    bits = ((bits << 6) | sextet) & 0xffffff;
    pending += 6;
    if (pending >= 8) {
      pending -= 8;
      out[written++] = (bits >>> pending) & 0xff;
    }
  }
  if ((bits & ((1 << pending) - 1)) !== 0) return err(invalid("base64url text has non-zero spare bits"));
  return ok(out);
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/** SHA-256 by WebCrypto, or in JavaScript where there is no WebCrypto, as in a page that is not a secure context. */
export async function sha256(data: Uint8Array): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle as SubtleCrypto | undefined;
  return subtle ? new Uint8Array(await subtle.digest("SHA-256", data as BufferSource)) : sha256InJs(data);
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  return bytesToHex(await sha256(typeof data === "string" ? utf8Encode(data) : data));
}

/** SHA-256 of the canonical form, in hex. Used for tree and entries digests (§2.3). */
export async function digestJson(value: unknown): Promise<Result<string>> {
  const text = canonicalizeJcs(value);
  return text.ok ? ok(await sha256Hex(text.value)) : text;
}

/** The digest of an artifact or a checkpoint: everything except its `signatures` member (§2.3). */
export async function digestSigned(manifest: object): Promise<Result<string>> {
  const body: object = {};
  for (const [name, value] of Object.entries(manifest)) {
    if (name !== "signatures") setMember(body, name, value);
  }
  return digestJson(body);
}
