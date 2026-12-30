import { BedstoneDO } from "./bedstone-do.js";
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
}

export interface BedstoneWorkerHandler {
  fetch(
    request: Request,
    env: BedstoneEnv,
    ctx: ExecutionContext,
  ): Promise<Response>;
}

/** Routes `/repos/:repoKey/<action>` HTTP requests to the repository's dedicated `BedstoneDO`. */
export function createBedstoneWorker(
  options?: BedstoneWorkerOptions,
): BedstoneWorkerHandler {
  return {
    async fetch(
      request: Request,
      env: BedstoneEnv,
      _ctx: ExecutionContext,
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
      return stub.fetch(forwardedRequest);
    },
  };
}

const worker: BedstoneWorkerHandler = createBedstoneWorker();
export default worker;
