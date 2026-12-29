import { createWebCryptoPort, type CryptoPort } from "./ports.js";
import { err, ok, type BedstoneError, type Result } from "./result.js";
import type { FileTree } from "./types.js";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

export function utf8Encode(value: string): Uint8Array {
  return TEXT_ENCODER.encode(value);
}

export function utf8Decode(bytes: Uint8Array): Result<string, BedstoneError> {
  try {
    return ok(TEXT_DECODER.decode(bytes));
  } catch {
    return err({
      code: "InvalidManifest",
      message: "Invalid UTF-8 byte sequence",
    });
  }
}

/**
 * RFC 8785 §3.2.3 UTF-16 code unit ordering comparator.
 */
export function compareUtf16CodeUnits(a: string, b: string): number {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const diff = a.charCodeAt(i) - b.charCodeAt(i);
    if (diff !== 0) {
      return diff;
    }
  }
  return a.length - b.length;
}

const JCS_STRING_NEEDS_SCAN = /[\u0000-\u001f"\\\ud800-\udfff]/;

function serializeJcsString(
  str: string,
  path: string,
): Result<string, BedstoneError> {
  if (!JCS_STRING_NEEDS_SCAN.test(str)) {
    return ok('"' + str + '"');
  }
  let out = '"';
  for (let i = 0; i < str.length; i++) {
    const code = str.charCodeAt(i);
    // Reject lone surrogates (I-JSON / RFC 8785 UTF-8 validity)
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 >= str.length) {
        return err({
          code: "InvalidManifest",
          message: "Lone high surrogate is not permitted in JCS",
          path,
        });
      }
      const next = str.charCodeAt(i + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        return err({
          code: "InvalidManifest",
          message: "Lone high surrogate is not permitted in JCS",
          path,
        });
      }
      out += str[i]! + str[i + 1]!;
      i++;
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      return err({
        code: "InvalidManifest",
        message: "Lone low surrogate is not permitted in JCS",
        path,
      });
    }

    switch (code) {
      case 0x08:
        out += "\\b";
        break;
      case 0x09:
        out += "\\t";
        break;
      case 0x0a:
        out += "\\n";
        break;
      case 0x0c:
        out += "\\f";
        break;
      case 0x0d:
        out += "\\r";
        break;
      case 0x22:
        out += '\\"';
        break;
      case 0x5c:
        out += "\\\\";
        break;
      default:
        if (code < 0x20) {
          out += "\\u" + code.toString(16).padStart(4, "0");
        } else {
          out += str[i]!;
        }
        break;
    }
  }
  out += '"';
  return ok(out);
}

/** Maximum permitted nesting depth for RFC 8785 JCS serialization to guarantee fail-closed, cross-runtime parity. */
export const MAX_JCS_DEPTH = 128 as const;

function serializeJcsValue(
  value: unknown,
  path: string,
  seen: Set<object>,
  depth: number,
): Result<string, BedstoneError> {
  if (depth > MAX_JCS_DEPTH) {
    return err({
      code: "InvalidManifest",
      message: `Maximum JCS nesting depth (${MAX_JCS_DEPTH}) exceeded`,
      path,
    });
  }
  if (value === null) {
    return ok("null");
  }

  switch (typeof value) {
    case "boolean":
      return ok(value ? "true" : "false");

    case "number": {
      if (!Number.isFinite(value)) {
        return err({
          code: "InvalidManifest",
          message: `Non-finite number (${String(value)}) is not permitted in RFC 8785 JCS`,
          path,
        });
      }
      // RFC 8785 §3.2.2.3: -0 serializes as "0"; ES6 Number::toString matches JCS.
      return ok(Object.is(value, -0) ? "0" : JSON.stringify(value));
    }

    case "string":
      return serializeJcsString(value, path);

    case "undefined":
    case "bigint":
    case "function":
    case "symbol":
      return err({
        code: "InvalidManifest",
        message: `Unsupported value of type "${typeof value}" in RFC 8785 JCS`,
        path,
      });

    case "object": {
      if (seen.has(value)) {
        return err({
          code: "InvalidManifest",
          message: "Circular reference is not permitted in RFC 8785 JCS",
          path,
        });
      }
      seen.add(value);
      try {
        if (Array.isArray(value)) {
          const parts: string[] = [];
          for (let i = 0; i < value.length; i++) {
            const elemRes = serializeJcsValue(value[i], `${path}[${i}]`, seen, depth + 1);
            if (!elemRes.ok) {
              return elemRes;
            }
            parts.push(elemRes.value);
          }
          return ok(`[${parts.join(",")}]`);
        }

        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) {
          return err({
            code: "InvalidManifest",
            message: "Non-plain object instance is not permitted in RFC 8785 JCS",
            path,
          });
        }

        const record = value as Record<string, unknown>;
        const keys = Object.keys(record).sort(compareUtf16CodeUnits);
        const parts: string[] = [];
        for (const key of keys) {
          const propVal = record[key];
          if (propVal === undefined) {
            continue;
          }
          const keyPath = path === "$" ? `$.${key}` : `${path}.${key}`;
          const keyRes = serializeJcsString(key, keyPath);
          if (!keyRes.ok) {
            return keyRes;
          }
          const valRes = serializeJcsValue(propVal, keyPath, seen, depth + 1);
          if (!valRes.ok) {
            return valRes;
          }
          parts.push(`${keyRes.value}:${valRes.value}`);
        }
        return ok(`{${parts.join(",")}}`);
      } finally {
        seen.delete(value);
      }
    }

    default:
      return err({
        code: "InvalidManifest",
        message: "Unsupported value type in RFC 8785 JCS",
        path,
      });
  }
}

/**
 * Full RFC 8785 JSON Canonicalization Scheme (JCS).
 * Rejects NaN, Infinity, -Infinity, lone surrogates, non-plain objects,
 * circular references, and top-level / array undefined values.
 */
export function canonicalizeJcs(value: unknown): Result<string, BedstoneError> {
  return serializeJcsValue(value, "$", new Set<object>(), 0);
}

const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, "0"),
);

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += HEX_TABLE[bytes[i]!]!;
  }
  return hex;
}

export function hexToBytes(hex: string): Result<Uint8Array, BedstoneError> {
  if (hex.length === 0 || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    return err({
      code: "InvalidManifest",
      message: "Invalid lowercase hexadecimal string",
    });
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return ok(out);
}

const BASE64URL_ALPHABET =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

const BASE64URL_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64URL_ALPHABET.length; i++) {
  BASE64URL_LOOKUP[BASE64URL_ALPHABET.charCodeAt(i)] = i;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";
  if (typeof btoa === "function") {
    const CHUNK = 32_766; // exact multiple of 3 for padding-free chunk concatenation
    const SUB = 4_096;
    const encodeSlice = (slice: Uint8Array): string => {
      let bin = "";
      for (let i = 0; i < slice.length; i += SUB) {
        const subEnd = Math.min(i + SUB, slice.length);
        bin += String.fromCharCode.apply(
          null,
          slice.subarray(i, subEnd) as unknown as number[],
        );
      }
      return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    };
    if (bytes.length <= CHUNK) {
      return encodeSlice(bytes);
    }
    const parts: string[] = [];
    for (let offset = 0; offset < bytes.length; offset += CHUNK) {
      const end = Math.min(offset + CHUNK, bytes.length);
      parts.push(encodeSlice(bytes.subarray(offset, end)));
    }
    return parts.join("");
  }
  let out = "";
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]! +
      BASE64URL_ALPHABET[n & 63]!;
  }
  const rem = bytes.length - i;
  if (rem === 1) {
    const n = bytes[i]! << 16;
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]!;
  } else if (rem === 2) {
    const n = (bytes[i]! << 16) | (bytes[i + 1]! << 8);
    out +=
      BASE64URL_ALPHABET[(n >>> 18) & 63]! +
      BASE64URL_ALPHABET[(n >>> 12) & 63]! +
      BASE64URL_ALPHABET[(n >>> 6) & 63]!;
  }
  return out;
}

export function base64UrlToBytes(
  input: string,
): Result<Uint8Array, BedstoneError> {
  if (input.length === 0) {
    return ok(new Uint8Array(0));
  }
  if (input.length % 4 === 1) {
    return err({
      code: "InvalidManifest",
      message: "Invalid base64url length",
    });
  }
  const outLen = Math.floor((input.length * 3) / 4);
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  let i = 0;

  const decodeChar = (idx: number): number => {
    const code = input.charCodeAt(idx);
    if (code >= 128) return -1;
    return BASE64URL_LOOKUP[code]!;
  };

  for (; i + 3 < input.length; i += 4) {
    const c0 = decodeChar(i);
    const c1 = decodeChar(i + 1);
    const c2 = decodeChar(i + 2);
    const c3 = decodeChar(i + 3);
    if ((c0 | c1 | c2 | c3) < 0) {
      return err({
        code: "InvalidManifest",
        message: "Invalid base64url character",
      });
    }
    const n = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    out[outIdx++] = (n >>> 16) & 0xff;
    out[outIdx++] = (n >>> 8) & 0xff;
    out[outIdx++] = n & 0xff;
  }

  const rem = input.length - i;
  if (rem === 2) {
    const c0 = decodeChar(i);
    const c1 = decodeChar(i + 1);
    if ((c0 | c1) < 0 || (c1 & 0x0f) !== 0) {
      return err({
        code: "InvalidManifest",
        message: "Invalid base64url trailing bits",
      });
    }
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
  } else if (rem === 3) {
    const c0 = decodeChar(i);
    const c1 = decodeChar(i + 1);
    const c2 = decodeChar(i + 2);
    if ((c0 | c1 | c2) < 0 || (c2 & 0x03) !== 0) {
      return err({
        code: "InvalidManifest",
        message: "Invalid base64url trailing bits",
      });
    }
    out[outIdx++] = (c0 << 2) | (c1 >>> 4);
    out[outIdx++] = ((c1 & 0x0f) << 4) | (c2 >>> 2);
  }

  return ok(out);
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function constantTimeEqualString(a: string, b: string): boolean {
  return constantTimeEqualBytes(utf8Encode(a), utf8Encode(b));
}

export async function sha256Hex(
  data: Uint8Array | string,
  cryptoPort?: CryptoPort,
): Promise<string> {
  const port = cryptoPort ?? createWebCryptoPort();
  const bytes = typeof data === "string" ? utf8Encode(data) : data;
  const digest = await port.sha256(bytes);
  return bytesToHex(digest);
}

/**
 * Computes artifact_digest = sha256(utf8(jcs(manifest_without_signatures))).
 * Automatically strips a top-level `signatures` property if present.
 */
export async function digestManifest(
  manifest: Record<string, unknown>,
  cryptoPort?: CryptoPort,
): Promise<Result<string, BedstoneError>> {
  if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
    return err({
      code: "InvalidManifest",
      message: "Manifest must be a plain JSON object",
    });
  }
  let target: Record<string, unknown> = manifest;
  if (Object.hasOwn(manifest, "signatures")) {
    const copy: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(manifest)) {
      if (key !== "signatures") {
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

export async function computeTreeDigest(
  tree: FileTree,
  cryptoPort?: CryptoPort,
): Promise<Result<string, BedstoneError>> {
  const jcsRes = canonicalizeJcs(tree);
  if (!jcsRes.ok) {
    return jcsRes;
  }
  const digest = await sha256Hex(jcsRes.value, cryptoPort);
  return ok(digest);
}
