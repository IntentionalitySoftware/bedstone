import { defineConfig } from "vitest/config";

// `.engine.spec.ts` keeps these out of the root `pnpm test`: each file starts a real Rivet engine process, on a port and
// in a directory that test/fixtures.ts picks for it.
export default defineConfig({
  test: {
    include: ["test/**/*.engine.spec.ts"],
    environment: "node",
    testTimeout: 120_000,
    hookTimeout: 120_000,
    fileParallelism: false,
    env: {
      RIVET_RUN_SERVICES: "0",
    },
  },
});
