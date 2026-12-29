import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(__dirname, "../..");
export const EVAL_WRANGLER_CONFIG = resolve(REPO_ROOT, "evals/workers/wrangler.toml");
export const EVAL_HMAC_SECRET = "bedstone-eval-hmac-secret-key-v0-2026";

export interface EvalWorkerHandle {
  fetch(input: string, init?: RequestInit): Promise<Response>;
  dispose(): Promise<void>;
}

interface WranglerModule {
  unstable_startWorker(opts: Record<string, unknown>): Promise<EvalWorkerHandle>;
}

export async function startEvalWorker(opts?: {
  readonly requireTokens?: boolean;
}): Promise<EvalWorkerHandle> {
  const cfPkgPath = resolve(REPO_ROOT, "packages/cloudflare/package.json");
  const req = createRequire(cfPkgPath);
  const { unstable_startWorker } = req("wrangler") as WranglerModule;
  const requireTokens = opts?.requireTokens ?? true;

  return unstable_startWorker({
    config: EVAL_WRANGLER_CONFIG,
    dev: {
      server: { hostname: "127.0.0.1", port: 0 },
      persist: false,
      inspector: false,
      logLevel: "error",
    },
    bindings: {
      BEDSTONE_TOKEN_HMAC_SECRET: {
        type: "plain_text",
        value: EVAL_HMAC_SECRET,
      },
      BEDSTONE_REQUIRE_TOKENS: {
        type: "plain_text",
        value: requireTokens ? "true" : "false",
      },
    },
  });
}

export async function postEvalJson<T>(
  worker: EvalWorkerHandle,
  path: string,
  body: unknown,
  headers?: Record<string, string>,
): Promise<{ status: number; data: T; elapsedMs: number }> {
  const t0 = performance.now();
  const res = await worker.fetch(`http://localhost${path}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      ...headers,
    },
    body: JSON.stringify(body),
  });
  const data = (await res.json()) as T;
  const elapsedMs = performance.now() - t0;
  return { status: res.status, data, elapsedMs };
}

export async function getEvalJson<T>(
  worker: EvalWorkerHandle,
  path: string,
  headers?: Record<string, string>,
): Promise<{ status: number; data: T; elapsedMs: number }> {
  const t0 = performance.now();
  const res = await worker.fetch(`http://localhost${path}`, {
    method: "GET",
    headers,
  });
  const data = (await res.json()) as T;
  const elapsedMs = performance.now() - t0;
  return { status: res.status, data, elapsedMs };
}
