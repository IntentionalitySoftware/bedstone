import { defineWorkersConfig } from "@cloudflare/vitest-pool-workers/config";

export default defineWorkersConfig({
  test: {
    include: ["test/**/*.workers.spec.ts"],
    poolOptions: {
      workers: {
        singleWorker: true,
        wrangler: {
          configPath: "./wrangler.toml",
        },
        miniflare: {
          bindings: {
            BEDSTONE_TOKEN_HMAC_SECRET: "bedstone-test-hmac-secret-key-v0-2026",
            BEDSTONE_REQUIRE_TOKENS: "true",
          },
        },
      },
    },
  },
});
