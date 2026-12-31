import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { defineConfig } from "vitest/config";

// `.engine.spec.ts` keeps these out of the root `pnpm test`: each file starts a real Rivet engine process.
export default defineConfig({
  test: {
    include: ["test/**/*.engine.spec.ts"],
    environment: "node",
    testTimeout: 120_000,
    hookTimeout: 120_000,
    fileParallelism: false,
    env: {
      RIVETKIT_STORAGE_PATH: mkdtempSync(join(tmpdir(), "bedstone-rivet-")),
      RIVET_RUN_SERVICES: "0",
    },
  },
});
