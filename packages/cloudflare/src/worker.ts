import { sha256Hex } from "@bedstone/core";
import { BedstoneDO } from "./bedstone-do.js";
import {
  EDGE_BLOB_BEDSTONE_ID_HEADER,
  EDGE_BLOB_LOOKUP_HEADER,
  EDGE_BLOB_SIZE_HEADER,
  formatR2BlobKey,
} from "./blobs.js";
import {
  payloadTooLargeError,
  rateLimitedError,
  resolveResourceLimits,
  type BedstoneResourceLimits,
} from "./resources.js";
import type { BedstoneEnv } from "./types.js";

export { BedstoneDO };

export interface BedstoneWorkerOptions {
  readonly resourceLimits?: BedstoneResourceLimits;
  /**
   * Serves R2-backed `GET /blobs/:sha256` and `GET /files/:path` bytes from the colo-local Workers Cache API
   * after the Durable Object has authorized each request. Overrides `BEDSTONE_EDGE_BLOB_CACHE`; default off.
   */
  readonly edgeBlobCache?: boolean;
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
  stub: DurableObjectStub,
  env: BedstoneEnv,
  ctx: ExecutionContext,
): Promise<Response> {
  const lookupRequest = new Request(request);
  lookupRequest.headers.set(EDGE_BLOB_LOOKUP_HEADER, "1");
  const authorized = await stub.fetch(lookupRequest);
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
    return stub.fetch(request);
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
        return new Response(
          JSON.stringify({
            ok: false,
            error: {
              code: "InvalidManifest",
              message: "Expected path /repos/:repoKey/<endpoint>",
            },
          }),
          {
            status: 404,
            headers: { "content-type": "application/json; charset=utf-8" },
          },
        );
      }

      let repoKey: string;
      try {
        repoKey = decodeURIComponent(match[1]!);
      } catch {
        return new Response(
          JSON.stringify({
            ok: false,
            error: {
              code: "InvalidManifest",
              message: "Invalid percent-encoding in repoKey",
            },
          }),
          {
            status: 400,
            headers: { "content-type": "application/json; charset=utf-8" },
          },
        );
      }

      if (env.BEDSTONE_RATE_LIMITER !== undefined) {
        const outcome = await env.BEDSTONE_RATE_LIMITER.limit({
          key: `repo:${repoKey}`,
        });
        if (!outcome.success) {
          const retryAfterMs = 1_000;
          const error = rateLimitedError({
            scope: "worker",
            retryAfterMs,
            message: `Worker ingress rate limit exceeded for repository "${repoKey}"`,
            nextAction: "Wait and retry with exponential backoff",
          });
          return new Response(JSON.stringify({ ok: false, error }), {
            status: 429,
            headers: {
              "content-type": "application/json; charset=utf-8",
              "retry-after": String(Math.max(1, Math.ceil(retryAfterMs / 1000))),
            },
          });
        }
      }

      const limits = resolveResourceLimits(
        options?.resourceLimits,
        env.BEDSTONE_RESOURCE_LIMITS,
      );
      const subPath = match[2]!;
      const method = request.method.toUpperCase();
      const normalizedSubPath = subPath.replace(/\/+$/, "") || "/";
      const bodyPolicy =
        method === "POST" &&
        (normalizedSubPath === "/inception" || normalizedSubPath === "/artifacts")
          ? {
              maxBytes: limits.maxJsonRequestBytes,
              resource: "json_body" as const,
              nextAction:
                "Upload large blobs separately via PUT /blobs and submit a manifest-only POST /artifacts request",
            }
          : method === "PUT" && normalizedSubPath === "/blobs"
            ? {
                maxBytes: limits.maxBlobRequestBytes,
                resource: "blob_body" as const,
                nextAction:
                  "Reduce blob size below limitBytes or split large content into smaller files",
              }
            : null;
      if (bodyPolicy !== null) {
        const contentLengthRaw = request.headers.get("content-length");
        if (contentLengthRaw !== null) {
          const trimmed = contentLengthRaw.trim();
          if (/^[0-9]+$/.test(trimmed)) {
            const parsedLen = Number(trimmed);
            if (Number.isFinite(parsedLen) && parsedLen > bodyPolicy.maxBytes) {
              const error = payloadTooLargeError({
                resource: bodyPolicy.resource,
                limitBytes: bodyPolicy.maxBytes,
                actualBytes: parsedLen,
                message: `Request body (${parsedLen} bytes) exceeds maximum allowed size of ${bodyPolicy.maxBytes} bytes`,
                nextAction: bodyPolicy.nextAction,
              });
              return new Response(JSON.stringify({ ok: false, error }), {
                status: 413,
                headers: { "content-type": "application/json; charset=utf-8" },
              });
            }
          }
        }
      }
      const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));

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
        return fetchThroughEdgeBlobCache(forwardedRequest, stub, env, ctx);
      }
      return stub.fetch(forwardedRequest);
    },
  };
}

const worker: BedstoneWorkerHandler = createBedstoneWorker();
export default worker;
