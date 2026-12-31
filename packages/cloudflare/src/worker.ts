import { sha256Hex, type BedstoneError } from "@bedstone/core";
import { BedstoneDO } from "./bedstone-do.js";
import {
  EDGE_BLOB_BEDSTONE_ID_HEADER,
  EDGE_BLOB_LOOKUP_HEADER,
  EDGE_BLOB_SIZE_HEADER,
  formatR2BlobKey,
} from "./blobs.js";
import {
  checkDeclaredBodySize,
  decodePathname,
  invalidPathEncodingError,
} from "./ingress.js";
import {
  rateLimitedError,
  resolveResourceLimits,
  ResourceLimitsConfigError,
  type BedstoneHostError,
  type BedstoneResourceLimits,
  type ResolvedBedstoneResourceLimits,
} from "./resources.js";
import {
  areTokensRequired,
  extractBearerToken,
  tokenVerifierConfigFromEnv,
  verifyCapabilityToken,
} from "./tokens.js";
import {
  bedstoneErrorToHttpStatus,
  type BedstoneEnv,
  type CapabilityTokenVerifierConfig,
} from "./types.js";

export { BedstoneDO };

export interface BedstoneWorkerOptions {
  readonly resourceLimits?: BedstoneResourceLimits;
  /**
   * Serves R2-backed `GET /blobs/:sha256` and `GET /files/:path` bytes from the colo-local Workers Cache API
   * after the Durable Object has authorized each request. Overrides `BEDSTONE_EDGE_BLOB_CACHE`; default off.
   */
  readonly edgeBlobCache?: boolean;
  /**
   * Keys the Worker checks bearer tokens against before it opens a Durable Object. Defaults to the token bindings.
   * Set this when the DO uses `setTokenVerifierConfig()`, or to `null` to only require that a token is present.
   */
  readonly tokenVerifier?: CapabilityTokenVerifierConfig | null;
  /**
   * `true` refuses capability tokens without a `repoKey` at this Worker. Defaults to
   * `BEDSTONE_REQUIRE_REPO_KEY_BINDING`, which the Durable Object enforces too, for direct RPC as well (default: off).
   */
  readonly requireRepoKeyBinding?: boolean;
}

export interface BedstoneWorkerHandler {
  fetch(
    request: Request,
    env: BedstoneEnv,
    ctx: ExecutionContext,
  ): Promise<Response>;
}

/**
 * The DO authorizes every request and resolves it to a live (sha256, size) before the cache is consulted;
 * errors, 304s, and inline blobs are returned as the DO produced them.
 */
async function fetchThroughEdgeBlobCache(
  request: Request,
  fetchFromDo: (request: Request) => Promise<Response>,
  env: BedstoneEnv,
  ctx: ExecutionContext,
): Promise<Response> {
  const lookupRequest = new Request(request);
  lookupRequest.headers.set(EDGE_BLOB_LOOKUP_HEADER, "1");
  const authorized = await fetchFromDo(lookupRequest);
  const bedstoneId = authorized.headers.get(EDGE_BLOB_BEDSTONE_ID_HEADER);
  const size = authorized.headers.get(EDGE_BLOB_SIZE_HEADER);
  const sha256 = authorized.headers.get("x-bedstone-sha256");
  if (
    authorized.status !== 200 ||
    bedstoneId === null ||
    size === null ||
    sha256 === null
  ) {
    return authorized;
  }

  const headers = new Headers(authorized.headers);
  headers.delete(EDGE_BLOB_BEDSTONE_ID_HEADER);
  headers.delete(EDGE_BLOB_SIZE_HEADER);
  headers.delete("content-length");

  const cache = caches.default;
  const cacheKey = `https://bedstone-edge-cache.internal/v1/${bedstoneId}/${sha256}`;
  const hit = await cache.match(cacheKey).catch(() => undefined);
  if (hit?.status === 200 && hit.headers.get("content-length") === size) {
    headers.set("x-bedstone-edge-cache", "hit");
    return new Response(hit.body, { status: 200, headers });
  }

  const bytes = await env.BEDSTONE_BLOBS.get(formatR2BlobKey(bedstoneId, sha256))
    .then(async (object) =>
      object !== null && String(object.size) === size
        ? new Uint8Array(await object.arrayBuffer())
        : null,
    )
    .catch(() => null);
  if (bytes === null || (await sha256Hex(bytes)) !== sha256) {
    return fetchFromDo(request);
  }
  // cache.put refuses `private`, so the stored copy is `public` under an internal key that is never a client URL.
  ctx.waitUntil(
    cache
      .put(
        cacheKey,
        new Response(bytes, {
          headers: {
            "content-type": "application/octet-stream",
            "cache-control": "public, max-age=31536000, immutable",
          },
        }),
      )
      .catch(() => {}),
  );
  headers.set("x-bedstone-edge-cache", "miss");
  return new Response(bytes, { status: 200, headers });
}

function errorResponse(
  error: BedstoneHostError,
  status = bedstoneErrorToHttpStatus(error),
): Response {
  return new Response(JSON.stringify({ ok: false, error }), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...("retryAfterMs" in error && error.retryAfterMs !== undefined
        ? {
            "retry-after": String(
              Math.max(1, Math.ceil(error.retryAfterMs / 1000)),
            ),
          }
        : {}),
    },
  });
}

/**
 * Opening a Durable Object creates its database, so a request without a genuine token must never get that far. The DO
 * still checks the repository id and scope, which the Worker cannot know.
 */
async function rejectUnauthenticated(
  request: Request,
  repoKey: string,
  env: BedstoneEnv,
  options: BedstoneWorkerOptions | undefined,
): Promise<BedstoneError | null> {
  const envConfig = tokenVerifierConfigFromEnv(env);
  const config =
    options?.tokenVerifier !== undefined ? options.tokenVerifier : envConfig;
  if (!areTokensRequired(env, config ?? envConfig)) return null;
  const token = extractBearerToken(request);
  if (token === null) {
    return {
      code: "InsufficientRole",
      message: "Missing scoped capability token",
    };
  }
  if (config === null) return null;
  const verified = await verifyCapabilityToken(token, config, {
    expectedRepoKey: repoKey,
    requireRepoKey:
      options?.requireRepoKeyBinding ?? env.BEDSTONE_REQUIRE_REPO_KEY_BINDING === "true",
  });
  return verified.ok ? null : verified.error;
}

/** Routes `/repos/:repoKey/<action>` HTTP requests to the repository's dedicated `BedstoneDO`. */
export function createBedstoneWorker(
  options?: BedstoneWorkerOptions,
): BedstoneWorkerHandler {
  return {
    async fetch(
      request: Request,
      env: BedstoneEnv,
      ctx: ExecutionContext,
    ): Promise<Response> {
      const url = new URL(request.url);
      if (url.pathname === "/health") {
        return new Response(JSON.stringify({ ok: true, service: "bedstone" }), {
          status: 200,
          headers: { "content-type": "application/json; charset=utf-8" },
        });
      }

      const match = /^\/repos\/([^/]+)(\/.*)$/.exec(url.pathname);
      if (!match) {
        return errorResponse(
          {
            code: "InvalidManifest",
            message: "Expected path /repos/:repoKey/<endpoint>",
          },
          404,
        );
      }

      const repoKey = decodePathname(match[1]!);
      if (repoKey === null) {
        return errorResponse({
          code: "InvalidManifest",
          message: "Invalid percent-encoding in repoKey",
        });
      }
      const subPath = match[2]!;
      if (decodePathname(subPath) === null) {
        return errorResponse(invalidPathEncodingError());
      }

      let limits: ResolvedBedstoneResourceLimits;
      try {
        limits = resolveResourceLimits(
          options?.resourceLimits,
          env.BEDSTONE_RESOURCE_LIMITS,
        );
      } catch (error) {
        if (!(error instanceof ResourceLimitsConfigError)) throw error;
        return errorResponse({
          code: "CorruptProjection",
          message: `Host is misconfigured and refuses to run: ${error.message}`,
          field: "BEDSTONE_RESOURCE_LIMITS",
        });
      }

      const unauthenticated = await rejectUnauthenticated(request, repoKey, env, options);
      if (unauthenticated !== null) return errorResponse(unauthenticated);

      if (env.BEDSTONE_RATE_LIMITER !== undefined) {
        const outcome = await env.BEDSTONE_RATE_LIMITER.limit({
          key: `repo:${repoKey}`,
        });
        if (!outcome.success) {
          return errorResponse(
            rateLimitedError({
              scope: "worker",
              retryAfterMs: 1_000,
              message: `Worker ingress rate limit exceeded for repository "${repoKey}"`,
              nextAction: "Wait and retry with exponential backoff",
            }),
          );
        }
      }

      const method = request.method.toUpperCase();
      const route = `${method} ${subPath.replace(/\/+$/, "") || "/"}`;
      const declared =
        route === "POST /inception" || route === "POST /artifacts"
          ? checkDeclaredBodySize(request, limits.maxJsonRequestBytes, "json_body")
          : route === "PUT /blobs"
            ? checkDeclaredBodySize(request, limits.maxBlobRequestBytes, "blob_body")
            : null;
      if (declared !== null && !declared.ok) return errorResponse(declared.error);

      const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));
      const workerLimits = options?.resourceLimits;
      const fetchFromDo = (forwarded: Request): Promise<Response> =>
        workerLimits !== undefined
          ? (
              stub as unknown as Pick<BedstoneDO, "fetchWithResourceLimits">
            ).fetchWithResourceLimits(forwarded, workerLimits)
          : stub.fetch(forwarded);

      const forwardedUrl = new URL(request.url);
      forwardedUrl.pathname = subPath;
      const forwardedRequest = new Request(forwardedUrl.toString(), request);
      forwardedRequest.headers.delete(EDGE_BLOB_LOOKUP_HEADER);
      const edgeBlobCache =
        options?.edgeBlobCache ?? env.BEDSTONE_EDGE_BLOB_CACHE === "true";
      if (
        edgeBlobCache &&
        method === "GET" &&
        (subPath.startsWith("/blobs/") || subPath.startsWith("/files/"))
      ) {
        return fetchThroughEdgeBlobCache(forwardedRequest, fetchFromDo, env, ctx);
      }
      return fetchFromDo(forwardedRequest);
    },
  };
}
const worker: BedstoneWorkerHandler = createBedstoneWorker();
export default worker;
