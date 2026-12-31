import { err, ok, type BedstoneError, type Result } from "@bedstone/core";

const REF_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._/-]{0,127}$/;
const RESERVED_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export function isValidRefName(ref: string): boolean {
  return (
    REF_NAME_RE.test(ref) &&
    !ref.includes("..") &&
    !ref.includes("//") &&
    !ref.endsWith("/") &&
    !RESERVED_PROTO_KEYS.has(ref)
  );
}

export function isValidNormalizedPath(filePath: string): boolean {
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
  for (const seg of filePath.split("/")) {
    if (seg.length === 0 || seg === "." || seg === ".." || RESERVED_PROTO_KEYS.has(seg)) {
      return false;
    }
  }
  return true;
}

export function validatePathPrefix(prefix: string): Result<string, BedstoneError> {
  if (prefix.length === 0) {
    return ok("");
  }
  if (prefix.startsWith("/") || prefix.includes("\\") || prefix.includes("\0") || prefix.includes("//")) {
    return err({
      code: "InvalidManifest",
      message: `Invalid file path prefix "${prefix}"`,
      path: "prefix",
    });
  }
  for (let i = 0; i < prefix.length; i++) {
    if (prefix.charCodeAt(i) < 0x20) {
      return err({
        code: "InvalidManifest",
        message: `Invalid control character in file path prefix "${prefix}"`,
        path: "prefix",
      });
    }
  }
  const trimmed = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  if (trimmed.length === 0) {
    return err({
      code: "InvalidManifest",
      message: `Invalid file path prefix "${prefix}"`,
      path: "prefix",
    });
  }
  for (const seg of trimmed.split("/")) {
    if (seg.length === 0 || seg === "." || seg === ".." || RESERVED_PROTO_KEYS.has(seg)) {
      return err({
        code: "InvalidManifest",
        message: `Invalid path segment "${seg}" in prefix "${prefix}"`,
        path: "prefix",
      });
    }
  }
  return ok(prefix);
}

/**
 * Computes the smallest string strictly greater than every string starting with `prefix`
 * in SQLite BINARY (UTF-8 byte / Unicode scalar value) collation order.
 */
export function computePrefixUpperBound(prefix: string): string | null {
  const cps = Array.from(prefix, (ch) => ch.codePointAt(0)!);
  for (let i = cps.length - 1; i >= 0; i--) {
    const cp = cps[i]!;
    if (cp < 0x10ffff) {
      const next = cp === 0xd7ff ? 0xe000 : cp + 1;
      return String.fromCodePoint(...cps.slice(0, i)) + String.fromCodePoint(next);
    }
  }
  return null;
}
