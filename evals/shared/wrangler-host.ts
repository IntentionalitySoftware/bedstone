import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

/** Compiled files are in `dist/<area>/`, so this is the root of the repository. */
const ROOT = new URL("../../", import.meta.url);
export const HMAC_SECRET = "bedstone-eval-hmac-secret-key-for-v0.3";

export interface EvalWorker {
  readonly url: Promise<URL>;
  dispose(): Promise<void>;
}

interface Wrangler {
  unstable_startWorker(options: object): Promise<EvalWorker>;
}

/** Starts the eval Worker in a local workerd, with storage in memory. */
export function startEvalWorker(limits: object = {}): Promise<EvalWorker> {
  const require = createRequire(new URL("packages/cloudflare/package.json", ROOT));
  const { unstable_startWorker } = require("wrangler") as Wrangler;
  return unstable_startWorker({
    config: fileURLToPath(new URL("evals/workers/wrangler.toml", ROOT)),
    dev: { server: { hostname: "127.0.0.1", port: 0 }, persist: false, inspector: false, logLevel: "error" },
    bindings: {
      BEDSTONE_TOKEN_HMAC_SECRET: { type: "plain_text", value: HMAC_SECRET },
      BEDSTONE_RESOURCE_LIMITS: { type: "plain_text", value: JSON.stringify(limits) },
    },
  });
}

export async function post<T>(worker: EvalWorker, path: string, body: unknown): Promise<T> {
  const response = await fetch(new URL(path, await worker.url), { method: "POST", body: JSON.stringify(body) });
  if (!response.ok) throw new Error(`${path} answered ${response.status}: ${await response.text()}`);
  return (await response.json()) as T;
}
