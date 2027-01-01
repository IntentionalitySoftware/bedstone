import { readdir, readFile } from "node:fs/promises";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

const SUITE = new URL("../../conformance/v0.3/", import.meta.url);

/**
 * Serves the conformance suite to workerd, and the names of its fixtures at `/`. As imported modules the largest
 * fixtures exceed the message size of the socket between Vitest and workerd, which ends the process.
 */
async function serveSuite(request: { readonly url: string }): Promise<Response> {
  const path = new URL(request.url).pathname.slice(1);
  if (path === "") return Response.json((await readdir(new URL("fixtures/", SUITE))).sort().map((name) => `fixtures/${name}`));
  return new Response(await readFile(new URL(path, SUITE)));
}

const workerd = (configPath: string) =>
  cloudflareTest({
    wrangler: { configPath },
    miniflare: {
      // Merged with the flags in the wrangler file. At this compatibility date workerd reports a rejection before the
      // microtask that handles it has run, and the plugin fails the run on every report.
      compatibilityFlags: ["unhandled_rejection_after_microtask_checkpoint"],
      bindings: {
        BEDSTONE_TOKEN_HMAC_SECRET: "bedstone-test-hmac-secret-key-for-v0.3",
        // A limits object of its own for each Durable Object, which a test can change.
        BEDSTONE_RESOURCE_LIMITS: "{}",
      },
      serviceBindings: { CONFORMANCE_SUITE: serveSuite },
    },
  });

export default defineConfig({
  test: {
    // Several suites race real alarms and timeouts, so files do not compete for the CPU.
    fileParallelism: false,
    projects: [
      {
        plugins: [workerd("./wrangler.toml")],
        test: { name: "workerd", include: ["test/*.workers.spec.ts"], setupFiles: ["./test/setup.ts"] },
      },
      {
        plugins: [workerd("./test/no-flag/wrangler.toml")],
        test: { name: "workerd without the flag", include: ["test/no-flag/*.workers.spec.ts"], setupFiles: ["./test/setup.ts"] },
      },
      { test: { name: "node", include: ["test/*.test.ts"], environment: "node" } },
    ],
  },
});
