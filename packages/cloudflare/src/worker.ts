import { BedstoneDO } from "./bedstone-do.js";
import {
  MAX_BLOB_REQUEST_BYTES,
  MAX_JSON_REQUEST_BYTES,
  type BedstoneEnv,
} from "./types.js";

export { BedstoneDO };

export interface BedstoneWorkerHandler {
  fetch(
    request: Request,
    env: BedstoneEnv,
    ctx: ExecutionContext,
  ): Promise<Response>;
}

/** Routes `/repos/:repoKey/<action>` HTTP requests to the repository's dedicated `BedstoneDO`. */
export function createBedstoneWorker(): BedstoneWorkerHandler {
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
      const subPath = match[2]!;
      const method = request.method.toUpperCase();
      const normalizedSubPath = subPath.replace(/\/+$/, "") || "/";
      const maxBodyBytes =
        method === "POST" &&
        (normalizedSubPath === "/inception" || normalizedSubPath === "/artifacts")
          ? MAX_JSON_REQUEST_BYTES
          : method === "PUT" && normalizedSubPath === "/blobs"
            ? MAX_BLOB_REQUEST_BYTES
            : null;
      if (maxBodyBytes !== null) {
        const contentLengthRaw = request.headers.get("content-length");
        if (contentLengthRaw !== null) {
          const trimmed = contentLengthRaw.trim();
          if (/^[0-9]+$/.test(trimmed)) {
            const parsedLen = Number(trimmed);
            if (Number.isFinite(parsedLen) && parsedLen > maxBodyBytes) {
              return new Response(
                JSON.stringify({
                  ok: false,
                  error: {
                    code: "InvalidManifest",
                    message: `Request body exceeds maximum allowed size of ${maxBodyBytes} bytes`,
                  },
                }),
                {
                  status: 413,
                  headers: { "content-type": "application/json; charset=utf-8" },
                },
              );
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
