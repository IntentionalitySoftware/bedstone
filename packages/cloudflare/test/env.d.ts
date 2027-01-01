/// <reference types="@cloudflare/vitest-plugin/types" />
import type { BedstoneDO, BedstoneEnv } from "../src/index.js";

declare global {
  namespace Cloudflare {
    interface Env extends Omit<BedstoneEnv, "BEDSTONE_DO"> {
      readonly BEDSTONE_DO: DurableObjectNamespace<BedstoneDO>;
    }
  }
}
