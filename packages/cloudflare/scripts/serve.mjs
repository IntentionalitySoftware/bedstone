/** Serves this Worker in a local workerd, with storage in memory. Build the package first. */
import { fileURLToPath } from "node:url";
import { unstable_startWorker } from "wrangler";
import { issueTokenHs256 } from "../dist/tokens.js";

export async function serve(hmacSecret) {
  const worker = await unstable_startWorker({
    config: fileURLToPath(new URL("../wrangler.toml", import.meta.url)),
    dev: { server: { hostname: "127.0.0.1", port: 0 }, persist: false, inspector: false, logLevel: "error" },
    bindings: { BEDSTONE_TOKEN_HMAC_SECRET: { type: "plain_text", value: hmacSecret } },
  });
  return {
    origin: (await worker.url).origin,
    token(repoKey, scopes) {
      const issuedAt = Date.now() - 1000;
      return issueTokenHs256({ repoKey, subject: "parity", scopes, issuedAt, expiresAt: issuedAt + 3_600_000 }, hmacSecret);
    },
    close: () => worker.dispose(),
  };
}
