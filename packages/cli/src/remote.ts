import {
  bytesToBase64Url,
  decodeBundle,
  err,
  ok,
  verifyRepository,
  type AlertProjection,
  type ApprovalProjection,
  type ArtifactKind,
  type BedstoneError,
  type FileEntry,
  type FileTree,
  type NoteProjection,
  type Policy,
  type Result,
  type SignedArtifact,
  type StageGateEvaluation,
  type StageProjection,
  type TicketProjection,
  type TreeDiff,
  type VerifiedDelegationAttribution,
  type VerifyOptions,
} from "@bedstone/core";
import type { CliIo } from "./io.js";
import type { LoadedVerifiedRepo } from "./store.js";

export interface RemoteConfig {
  readonly url: string;
  readonly token?: string;
  readonly expectedBedstoneId?: string;
}

export interface RemoteRefsSummary {
  readonly bedstoneId: string;
  readonly inceptionDigest: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly refs: Readonly<Record<string, string>>;
  readonly activePolicyDigest: string;
  readonly artifactCount: number;
  readonly filesCountByRef: Readonly<Record<string, number>>;
  readonly openStagesCount: number;
  readonly ticketsCount: number;
  readonly notesCount: number;
  readonly alertsCount: number;
  readonly approvalsCount: number;
}

export interface RemoteStateWithoutTrees {
  readonly bedstoneId: string;
  readonly rpId: string;
  readonly allowedOrigins: readonly string[];
  readonly inceptionDigest: string;
  readonly refs: Readonly<Record<string, string>>;
  readonly activePolicy: Policy;
  readonly activePolicyDigest: string;
  readonly policyByRef: Readonly<Record<string, Policy>>;
  readonly stages: Readonly<Record<string, StageProjection>>;
  readonly tickets: Readonly<Record<string, TicketProjection>>;
  readonly notes: readonly NoteProjection[];
  readonly alerts: Readonly<Record<string, AlertProjection>>;
  readonly approvals: readonly ApprovalProjection[];
  readonly artifactCount: number;
  readonly pendingOutboxCount: number;
}

export interface RemoteHistoryEntry {
  readonly seq: number;
  readonly digest: string;
  readonly kind: ArtifactKind;
  readonly ref?: string;
  readonly parents: readonly string[];
  readonly policyRef?: string;
  readonly signedAt: number;
  readonly summary: string;
  readonly message?: string;
  readonly signers: readonly string[];
  readonly delegation?: VerifiedDelegationAttribution;
  readonly stageId?: string;
  readonly baseCommit?: string;
  readonly stageDigest?: string;
  readonly ticketId?: string;
}

export interface RemoteHistoryResponse {
  readonly bedstoneId: string;
  readonly totalArtifacts: number;
  readonly count: number;
  readonly entries: readonly RemoteHistoryEntry[];
  readonly nextCursor: number | null;
}

export interface RemoteDiffResponse {
  readonly bedstoneId: string;
  readonly from: {
    readonly label: string;
    readonly kind: "ref" | "stage" | "artifact";
    readonly digest: string;
  };
  readonly to: {
    readonly label: string;
    readonly kind: "ref" | "stage" | "artifact";
    readonly digest: string;
  };
  readonly diff: TreeDiff;
}

export interface RemoteListedFileEntry {
  readonly path: string;
  readonly sha256: string;
  readonly size: number;
  readonly mode: string;
  readonly storage?: "inline" | "r2";
  readonly inline?: boolean;
  readonly encoding?: "utf8" | "base64";
  readonly content?: string;
}

export interface RemoteListFilesResponse {
  readonly bedstoneId: string;
  readonly ref: string;
  readonly prefix: string;
  readonly entries: readonly RemoteListedFileEntry[];
  readonly count: number;
  readonly inline: boolean;
  readonly inlineBytes: number;
  readonly truncated: boolean;
  readonly nextCursor: string | null;
}

export type RemoteJsonOutcome<T> =
  | { readonly status: "ok"; readonly value: T; readonly etag?: string }
  | { readonly status: "route_unavailable" }
  | { readonly status: "error"; readonly error: BedstoneError };

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

export function resolveRemoteEndpoint(
  baseUrl: string,
  pathAndQuery: string,
): Result<string, BedstoneError> {
  if (baseUrl.includes("?") || baseUrl.includes("#")) {
    return err({
      code: "InvalidManifest",
      message: `Remote base URL "${baseUrl}" must not contain query parameters or fragments`,
    });
  }
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Invalid remote URL "${baseUrl}"`,
    });
  }
  if (parsed.protocol === "http:") {
    if (!LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase())) {
      return err({
        code: "InvalidManifest",
        message: `Remote URL "${baseUrl}" must use https:// (http:// is permitted only for loopback hosts localhost, 127.0.0.1, or [::1])`,
      });
    }
  } else if (parsed.protocol !== "https:") {
    return err({
      code: "InvalidManifest",
      message: `Unsupported remote URL scheme "${parsed.protocol}" in "${baseUrl}" (only https:// and loopback http:// are allowed)`,
    });
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return err({
      code: "InvalidManifest",
      message: `Remote URL "${baseUrl}" must not contain embedded credentials`,
    });
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    return err({
      code: "InvalidManifest",
      message: `Remote base URL "${baseUrl}" must not contain query parameters or fragments`,
    });
  }
  const qIdx = pathAndQuery.indexOf("?");
  const rawSubpath = qIdx === -1 ? pathAndQuery : pathAndQuery.slice(0, qIdx);
  const rawQuery = qIdx === -1 ? "" : pathAndQuery.slice(qIdx);
  const normalizedBasePath = parsed.pathname.endsWith("/")
    ? parsed.pathname.slice(0, -1)
    : parsed.pathname;
  const normalizedSubpath = rawSubpath.startsWith("/") ? rawSubpath : `/${rawSubpath}`;
  parsed.pathname = `${normalizedBasePath}${normalizedSubpath}`;
  if (rawQuery.length > 0) {
    parsed.search = rawQuery;
  }
  return ok(parsed.toString());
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

function isUnknownRoute404(body: unknown): boolean {
  if (body === null || typeof body !== "object" || Array.isArray(body)) {
    return true;
  }
  const obj = body as Record<string, unknown>;
  const errObj =
    obj["error"] && typeof obj["error"] === "object"
      ? (obj["error"] as Record<string, unknown>)
      : null;
  if (!errObj || typeof errObj["message"] !== "string") {
    return true;
  }
  return errObj["message"].startsWith("Unknown route ");
}

async function fetchRemoteJson<T>(
  remote: RemoteConfig,
  pathAndQuery: string,
  io: CliIo,
): Promise<RemoteJsonOutcome<T>> {
  const fetchFn = io.fetch;
  if (!fetchFn) {
    return {
      status: "error",
      error: {
        code: "InvalidManifest",
        message: "HTTP fetch is unavailable in this environment",
      },
    };
  }

  if (remote.token !== undefined && /[\r\n]/.test(remote.token)) {
    return {
      status: "error",
      error: {
        code: "InvalidManifest",
        message: "Remote bearer token must not contain CR or LF characters",
      },
    };
  }
  const endpointRes = resolveRemoteEndpoint(remote.url, pathAndQuery);
  if (!endpointRes.ok) {
    return { status: "error", error: endpointRes.error };
  }
  const endpoint = endpointRes.value;
  let response: Response;
  try {
    response = await fetchFn(endpoint, {
      method: "GET",
      headers: buildHeaders(remote.token, {
        Accept: "application/json",
      }),
    });
  } catch (e) {
    return {
      status: "error",
      error: {
        code: "InvalidManifest",
        message: `Failed to reach remote endpoint "${endpoint}": ${e instanceof Error ? e.message : String(e)}`,
      },
    };
  }

  let parsed: unknown = null;
  try {
    parsed = await response.json();
  } catch {
    parsed = null;
  }

  if (response.status === 405 || response.status === 501) {
    return { status: "route_unavailable" };
  }
  if (response.status === 404 && isUnknownRoute404(parsed)) {
    return { status: "route_unavailable" };
  }

  if (!response.ok) {
    return {
      status: "error",
      error: extractBedstoneError(
        parsed,
        `Remote GET ${endpoint} failed with HTTP ${response.status}`,
      ),
    };
  }

  if (
    parsed &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    (parsed as Record<string, unknown>)["ok"] === true &&
    "value" in (parsed as Record<string, unknown>)
  ) {
    const value = (parsed as { value: T }).value;
    if (remote.expectedBedstoneId !== undefined) {
      const actualId =
        value &&
        typeof value === "object" &&
        typeof (value as Record<string, unknown>)["bedstoneId"] === "string"
          ? ((value as Record<string, unknown>)["bedstoneId"] as string)
          : undefined;
      if (actualId !== remote.expectedBedstoneId) {
        return {
          status: "error",
          error: {
            code: "DigestMismatch",
            message: `Remote bedstoneId "${actualId ?? "(missing)"}" does not match expected "${remote.expectedBedstoneId}"`,
            expected: remote.expectedBedstoneId,
            actual: actualId,
            target: "bedstone_id",
          },
        };
      }
    }
    const etag = response.headers.get("etag") ?? undefined;
    return {
      status: "ok",
      value,
      ...(etag ? { etag } : {}),
    };
  }

  return {
    status: "error",
    error: extractBedstoneError(
      parsed,
      `Unexpected JSON response from GET ${endpoint}`,
    ),
  };
}

export async function fetchRemoteRefs(
  remote: RemoteConfig,
  io: CliIo,
): Promise<RemoteJsonOutcome<RemoteRefsSummary>> {
  return fetchRemoteJson<RemoteRefsSummary>(remote, "/refs", io);
}

export async function fetchRemoteStateWithoutTrees(
  remote: RemoteConfig,
  io: CliIo,
): Promise<RemoteJsonOutcome<RemoteStateWithoutTrees>> {
  return fetchRemoteJson<RemoteStateWithoutTrees>(
    remote,
    "/state?includeTrees=false",
    io,
  );
}

export async function fetchRemoteHistory(
  remote: RemoteConfig,
  query: {
    readonly ref?: string;
    readonly kinds?: readonly ArtifactKind[];
    readonly limit?: number;
    readonly cursor?: number;
    readonly reverse?: boolean;
  },
  io: CliIo,
): Promise<RemoteJsonOutcome<RemoteHistoryResponse>> {
  const params = new URLSearchParams();
  if (query.ref !== undefined) params.set("ref", query.ref);
  if (query.kinds && query.kinds.length > 0) {
    params.set("kind", query.kinds.join(","));
  }
  if (query.limit !== undefined) params.set("limit", String(query.limit));
  if (query.cursor !== undefined) params.set("cursor", String(query.cursor));
  if (query.reverse === true) params.set("reverse", "true");
  const qs = params.toString();
  return fetchRemoteJson<RemoteHistoryResponse>(
    remote,
    qs ? `/history?${qs}` : "/history",
    io,
  );
}

export async function fetchRemoteStageGates(
  remote: RemoteConfig,
  stageDigest: string,
  ref: string | undefined,
  io: CliIo,
): Promise<RemoteJsonOutcome<StageGateEvaluation>> {
  const qs = ref !== undefined ? `?ref=${encodeURIComponent(ref)}` : "";
  return fetchRemoteJson<StageGateEvaluation>(
    remote,
    `/stages/${encodeURIComponent(stageDigest)}/gates${qs}`,
    io,
  );
}

export async function fetchRemoteDiff(
  remote: RemoteConfig,
  query: { readonly from: string; readonly to: string },
  io: CliIo,
): Promise<RemoteJsonOutcome<RemoteDiffResponse>> {
  const params = new URLSearchParams();
  params.set("from", query.from);
  params.set("to", query.to);
  return fetchRemoteJson<RemoteDiffResponse>(
    remote,
    `/diff?${params.toString()}`,
    io,
  );
}

export async function fetchRemoteFiles(
  remote: RemoteConfig,
  query: {
    readonly ref?: string;
    readonly prefix?: string;
    readonly inline?: boolean;
    readonly limit?: number;
    readonly cursor?: string;
  },
  io: CliIo,
): Promise<RemoteJsonOutcome<RemoteListFilesResponse>> {
  const params = new URLSearchParams();
  if (query.ref !== undefined) params.set("ref", query.ref);
  if (query.prefix !== undefined && query.prefix.length > 0) {
    params.set("prefix", query.prefix);
  }
  if (query.inline === true) params.set("inline", "true");
  if (query.limit !== undefined) params.set("limit", String(query.limit));
  if (query.cursor !== undefined) params.set("cursor", query.cursor);
  const qs = params.toString();
  return fetchRemoteJson<RemoteListFilesResponse>(
    remote,
    qs ? `/files?${qs}` : "/files",
    io,
  );
}

/**
 * Reconstructs a ref's FileTree metadata from a remote BedstoneDO via paginated
 * GET /files?ref=<ref>&inline=false without downloading blobs or full bundles.
 */
export async function fetchRemoteFileTree(
  remote: RemoteConfig,
  ref: string,
  io: CliIo,
): Promise<RemoteJsonOutcome<{ readonly bedstoneId: string; readonly tree: FileTree }>> {
  const tree: Record<string, FileEntry> = {};
  let cursor: string | undefined;
  let bedstoneId = "";

  for (let page = 0; page < 1000; page++) {
    const res = await fetchRemoteFiles(
      remote,
      { ref, inline: false, limit: 1000, ...(cursor ? { cursor } : {}) },
      io,
    );
    if (res.status !== "ok") {
      return res;
    }
    bedstoneId = res.value.bedstoneId;
    for (const entry of res.value.entries) {
      Object.defineProperty(tree, entry.path, {
        value: { sha256: entry.sha256, size: entry.size, mode: entry.mode },
        writable: true,
        enumerable: true,
        configurable: true,
      });
    }
    if (!res.value.nextCursor) {
      return { status: "ok", value: { bedstoneId, tree } };
    }
    cursor = res.value.nextCursor;
  }

  return {
    status: "error",
    error: {
      code: "InvalidManifest",
      message: "Exceeded maximum page count while listing remote files",
    },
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

  if (remote.token !== undefined && /[\r\n]/.test(remote.token)) {
    return err({
      code: "InvalidManifest",
      message: "Remote bearer token must not contain CR or LF characters",
    });
  }
  const endpointRes = resolveRemoteEndpoint(remote.url, "/bundle");
  if (!endpointRes.ok) {
    return endpointRes;
  }
  const endpoint = endpointRes.value;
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

  const pinnedId = options?.expectedBedstoneId ?? remote.expectedBedstoneId;
  const verifyRes = await verifyRepository(
    {
      expectedBedstoneId: pinnedId ?? decoded.bedstoneId,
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

  if (remote.token !== undefined && /[\r\n]/.test(remote.token)) {
    return err({
      code: "InvalidManifest",
      message: "Remote bearer token must not contain CR or LF characters",
    });
  }
  if (
    remote.expectedBedstoneId !== undefined &&
    artifact.kind !== "inception" &&
    artifact.bedstone_id !== remote.expectedBedstoneId
  ) {
    return err({
      code: "BindingMismatch",
      message: `Artifact bedstone_id "${artifact.bedstone_id}" does not match expected pinned ID "${remote.expectedBedstoneId}"`,
      field: "bedstone_id",
      expected: remote.expectedBedstoneId,
      actual: artifact.bedstone_id,
    });
  }
  const endpointRes = resolveRemoteEndpoint(remote.url, "/artifacts");
  if (!endpointRes.ok) {
    return endpointRes;
  }
  const endpoint = endpointRes.value;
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
