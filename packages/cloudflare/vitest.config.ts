import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: {
        configPath: "./wrangler.toml",
      },
      miniflare: {
        // Merged with the flags in wrangler.toml. At this compatibility date workerd reports a rejection before the
        // microtask that handles it has run, and the plugin fails the run on every report.
        compatibilityFlags: ["unhandled_rejection_after_microtask_checkpoint"],
        bindings: {
          BEDSTONE_TOKEN_HMAC_SECRET: "bedstone-test-hmac-secret-key-v0-2026",
          BEDSTONE_REQUIRE_TOKENS: "true",
        },
      },
    }),
  ],
  test: {
    include: ["test/**/*.workers.spec.ts"],
    setupFiles: ["./test/setup.ts"],
    // Several suites race real alarms and timeouts, so files do not compete for the CPU.
    fileParallelism: false,
  },
});
