import { err, isValidSha256Hex, ok, type BedstoneError, type Result } from "@bedstone/core";
import {
  isHostCapacityError,
  payloadTooLargeError,
  type BedstoneHostError,
  type CapacityBand,
  type CapacityWarning,
} from "./resources.js";
import { bedstoneErrorToHttpStatus } from "./types.js";

const STRICT_POS_INT_RE = /^[1-9]\d*$/;
const STRICT_NON_NEG_INT_RE = /^(?:0|[1-9]\d*)$/;

export function parseStrictPosIntParam(
  raw: string | null,
  paramName: string,
): Result<number | undefined, BedstoneError> {
  if (raw === null) return ok(undefined);
  if (!STRICT_POS_INT_RE.test(raw)) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a positive integer`,
      path: paramName,
    });
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a positive safe integer`,
      path: paramName,
    });
  }
  return ok(n);
}

export function parseStrictNonNegIntParam(
  raw: string | null,
  paramName: string,
): Result<number | undefined, BedstoneError> {
  if (raw === null) return ok(undefined);
  if (!STRICT_NON_NEG_INT_RE.test(raw)) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a non-negative integer`,
      path: paramName,
    });
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 0) {
    return err({
      code: "InvalidManifest",
      message: `Query parameter "${paramName}" must be a non-negative safe integer`,
      path: paramName,
    });
  }
  return ok(n);
}

export function parseStrictBoolParam(
  raw: string | null,
  paramName: string,
  defaultValue: boolean,
): Result<boolean, BedstoneError> {
  if (raw === null) return ok(defaultValue);
  if (raw === "true") return ok(true);
  if (raw === "false") return ok(false);
  return err({
    code: "InvalidManifest",
    message: `Query parameter "${paramName}" must be "true" or "false"`,
    path: paramName,
  });
}

export function parseEtagOpaque(raw: string): string | null {
  const trimmed = raw.trim();
  const body = trimmed.startsWith("W/") ? trimmed.slice(2) : trimmed;
  if (body.length >= 2 && body.startsWith('"') && body.endsWith('"')) {
    return body.slice(1, -1);
  }
  return null;
}

export function ifNoneMatchMatches(request: Request, strongEtag: string): boolean {
  const header = request.headers.get("if-none-match");
  if (!header) return false;
  const target = parseEtagOpaque(strongEtag);
  if (target === null) return false;
  for (const part of header.split(",")) {
    const trimmed = part.trim();
    if (trimmed === "*") return true;
    const candidate = parseEtagOpaque(trimmed);
    if (candidate !== null && candidate === target) {
      return true;
    }
  }
  return false;
}

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

export function resultToHttpResponse<T>(
  result: Result<T, BedstoneHostError>,
  okStatus = 200,
  extraHeaders?: Record<string, string>,
): Response {
  if (!result.ok) {
    const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
    if (isHostCapacityError(result.error)) {
      if (
        "retryAfterMs" in result.error &&
        result.error.retryAfterMs !== undefined
      ) {
        headers["retry-after"] = String(
          Math.max(1, Math.ceil(result.error.retryAfterMs / 1000)),
        );
      }
      if (result.error.capacityBand !== undefined) {
        headers["x-bedstone-capacity-band"] = result.error.capacityBand;
      }
    }
    return jsonResponse(
      result,
      bedstoneErrorToHttpStatus(result.error),
      Object.keys(headers).length > 0 ? headers : undefined,
    );
  }
  const headers: Record<string, string> = { ...(extraHeaders ?? {}) };
  if (
    result.value !== null &&
    typeof result.value === "object" &&
    "capacityWarning" in (result.value as Record<string, unknown>)
  ) {
    const warning = (
      result.value as { readonly capacityWarning?: CapacityWarning }
    ).capacityWarning;
    if (warning !== undefined) {
      headers["x-bedstone-capacity-band"] = warning.band;
      headers["x-bedstone-capacity-warning"] = warning.message;
    }
  }
  return jsonResponse(
    result,
    okStatus,
    Object.keys(headers).length > 0 ? headers : undefined,
  );
}

export function isPlainJsonObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

export function decodeBase64UrlBlobMap(
  raw: unknown,
  maxTotalBytes: number,
  maxEntries: number,
  capacityBand?: CapacityBand,
): Result<Record<string, Uint8Array> | undefined, BedstoneHostError> {
  if (raw === undefined) return ok(undefined);
  if (!isPlainJsonObject(raw)) {
    return err({
      code: "InvalidManifest",
      message: "blobs must be a plain object mapping sha256 digests to base64url strings",
      path: "blobs",
    });
  }
  const entries = Object.entries(raw);
  if (entries.length > maxEntries) {
    return err(
      payloadTooLargeError({
        resource: "blob_map_entries",
        limitBytes: maxTotalBytes,
        limitCount: maxEntries,
        capacityBand,
        message: `blobs map contains ${entries.length} entries, exceeding maximum of ${maxEntries} entries`,
        nextAction: "Upload blobs individually via PUT /blobs and submit a manifest-only POST /artifacts request",
      }),
    );
  }
  const out: Record<string, Uint8Array> = {};
  let totalDecodedBytes = 0;
  for (const [sha, b64u] of entries) {
    if (!isValidSha256Hex(sha) || typeof b64u !== "string") {
      return err({
        code: "InvalidManifest",
        message: `Invalid blob entry for "${sha}"`,
        path: `blobs.${sha}`,
      });
    }
    const approxBytes = Math.ceil((b64u.length * 3) / 4);
    if (totalDecodedBytes + approxBytes > maxTotalBytes) {
      return err(
        payloadTooLargeError({
          resource: "json_body",
          limitBytes: maxTotalBytes,
          actualBytes: totalDecodedBytes + approxBytes,
          capacityBand,
          message: `Decoded blobs payload exceeds maximum allowed size of ${maxTotalBytes} bytes`,
          nextAction: "Upload blobs individually via PUT /blobs and submit a manifest-only POST /artifacts request",
        }),
      );
    }
    const normalized = b64u.replace(/-/g, "+").replace(/_/g, "/");
    const pad =
      normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
    try {
      const bin = atob(normalized + pad);
      totalDecodedBytes += bin.length;
      if (totalDecodedBytes > maxTotalBytes) {
        return err(
          payloadTooLargeError({
            resource: "json_body",
            limitBytes: maxTotalBytes,
            actualBytes: totalDecodedBytes,
            capacityBand,
            message: `Decoded blobs payload exceeds maximum allowed size of ${maxTotalBytes} bytes`,
            nextAction: "Upload blobs individually via PUT /blobs and submit a manifest-only POST /artifacts request",
          }),
        );
      }
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        bytes[i] = bin.charCodeAt(i);
      }
      Object.defineProperty(out, sha, {
        value: bytes,
        writable: true,
        enumerable: true,
        configurable: true,
      });
    } catch {
      return err({
        code: "InvalidManifest",
        message: `Invalid base64url blob payload for ${sha}`,
        path: `blobs.${sha}`,
      });
    }
  }
  return ok(out);
}
