import {
  bytesToBase64Url,
  decodeBundle,
  err,
  ok,
  verifyRepository,
  type BedstoneError,
  type Result,
  type SignedArtifact,
  type VerifyOptions,
} from "@bedstone/core";
import type { CliIo } from "./io.js";
import type { LoadedVerifiedRepo } from "./store.js";

export interface RemoteConfig {
  readonly url: string;
  readonly token?: string;
}

function normalizeBaseUrl(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

function buildHeaders(
  token: string | undefined,
  extra?: Record<string, string>,
): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  return headers;
}

function extractBedstoneError(
  body: unknown,
  fallbackMessage: string,
): BedstoneError {
  if (body && typeof body === "object" && !Array.isArray(body)) {
    const obj = body as Record<string, unknown>;
    const candidate =
      obj["error"] && typeof obj["error"] === "object"
        ? (obj["error"] as Record<string, unknown>)
        : obj;
    if (
      typeof candidate["code"] === "string" &&
      typeof candidate["message"] === "string"
    ) {
      return candidate as unknown as BedstoneError;
    }
  }
  return {
    code: "InvalidManifest",
    message: fallbackMessage,
  };
}

/**
 * Fetches an NDJSON bundle from a remote BedstoneDO HTTP endpoint and
 * cryptographically verifies the entire repository locally via @bedstone/core.
 */
export async function fetchAndVerifyRemoteRepo(
  remote: RemoteConfig,
  io: CliIo,
  options?: {
    readonly expectedBedstoneId?: string;
    readonly verifyOptions?: VerifyOptions;
  },
): Promise<Result<LoadedVerifiedRepo & { readonly rawBundle: string }, BedstoneError>> {
  const fetchFn = io.fetch;
  if (!fetchFn) {
    return err({
      code: "InvalidManifest",
      message: "HTTP fetch is unavailable in this environment",
    });
  }

  const endpoint = `${normalizeBaseUrl(remote.url)}/bundle`;
  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: "GET",
      headers: buildHeaders(remote.token, {
        Accept: "application/x-ndjson, text/plain",
      }),
    });
  } catch (e) {
    return err({
      code: "InvalidManifest",
      message: `Failed to reach remote endpoint "${endpoint}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }

  if (!response.ok) {
    let parsed: unknown = null;
    try {
      parsed = await response.json();
    } catch {
      // non-JSON error body
    }
    return err(
      extractBedstoneError(
        parsed,
        `Remote GET ${endpoint} failed with HTTP ${response.status}`,
      ),
    );
  }

  const rawBundle = await response.text();
  const decodedRes = await decodeBundle(rawBundle);
  if (!decodedRes.ok) {
    return decodedRes;
  }
  const decoded = decodedRes.value;

  const verifyRes = await verifyRepository(
    {
      expectedBedstoneId: options?.expectedBedstoneId ?? decoded.bedstoneId,
      artifacts: decoded.records.map((r) => ({
        rawJson: r.rawJson,
        expectedDigest: r.digest,
      })),
    },
    {
      ...options?.verifyOptions,
      verifyBlobs: true,
      ports: {
        ...options?.verifyOptions?.ports,
        blobs: decoded.blobStore,
      },
    },
  );
  if (!verifyRes.ok) {
    return verifyRes;
  }

  return ok({
    source: "remote",
    state: verifyRes.value,
    blobStore: decoded.blobStore,
    blobCount: decoded.blobs.size,
    storePaths: null,
    rawBundle,
  });
}

export async function submitRemoteArtifact(
  remote: RemoteConfig,
  artifact: SignedArtifact,
  blobs: ReadonlyMap<string, Uint8Array> | undefined,
  io: CliIo,
): Promise<Result<{ digest?: string; response: unknown }, BedstoneError>> {
  const fetchFn = io.fetch;
  if (!fetchFn) {
    return err({
      code: "InvalidManifest",
      message: "HTTP fetch is unavailable in this environment",
    });
  }

  const encodedBlobs: Record<string, string> = {};
  if (blobs) {
    for (const [sha, bytes] of blobs.entries()) {
      encodedBlobs[sha] = bytesToBase64Url(bytes);
    }
  }

  const endpoint = `${normalizeBaseUrl(remote.url)}/artifacts`;
  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: "POST",
      headers: buildHeaders(remote.token, {
        "Content-Type": "application/json",
        Accept: "application/json",
      }),
      body: JSON.stringify({
        manifest: artifact,
        ...(Object.keys(encodedBlobs).length > 0 ? { blobs: encodedBlobs } : {}),
      }),
    });
  } catch (e) {
    return err({
      code: "InvalidManifest",
      message: `Failed to reach remote endpoint "${endpoint}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }

  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    // ignore non-JSON body
  }

  if (!response.ok) {
    return err(
      extractBedstoneError(
        body,
        `Remote POST ${endpoint} failed with HTTP ${response.status}`,
      ),
    );
  }

  if (body && typeof body === "object" && (body as Record<string, unknown>)["ok"] === false) {
    return err(
      extractBedstoneError(body, `Remote rejected artifact submission`),
    );
  }

  const digest =
    body && typeof body === "object" && typeof (body as Record<string, unknown>)["digest"] === "string"
      ? ((body as Record<string, unknown>)["digest"] as string)
      : undefined;

  return ok({ digest, response: body });
}
