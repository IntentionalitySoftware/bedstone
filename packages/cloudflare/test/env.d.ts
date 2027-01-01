/// <reference types="@cloudflare/vitest-plugin/types" />
import type { BedstoneEnv } from "../src/index.js";

declare global {
  namespace Cloudflare {
    interface Env extends BedstoneEnv {
      /** Files of conformance/v0.3, from vitest.config.ts. */
      readonly CONFORMANCE_SUITE: Fetcher;
    }
  }
}
