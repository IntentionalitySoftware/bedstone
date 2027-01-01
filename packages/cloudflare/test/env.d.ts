/// <reference types="@cloudflare/vitest-plugin/types" />
import type { BedstoneEnv } from "../src/index.js";

declare global {
  namespace Cloudflare {
    interface Env extends BedstoneEnv {}
  }
}
