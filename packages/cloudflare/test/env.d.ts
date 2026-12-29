import type { BedstoneDO, BedstoneEnv } from "../src/index.js";

declare module "cloudflare:test" {
  interface ProvidedEnv extends Omit<BedstoneEnv, "BEDSTONE_DO"> {
    readonly BEDSTONE_DO: DurableObjectNamespace<BedstoneDO>;
  }
}
