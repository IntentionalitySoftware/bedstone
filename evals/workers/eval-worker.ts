import worker, { BedstoneDO } from "../../packages/cloudflare/dist/worker.js";
import type { BedstoneEnv } from "../../packages/cloudflare/dist/index.js";
import { runCoreBench, type CoreBenchInput } from "../bench/core-suite.js";
import { evaluateCases, type FuzzCase } from "../fuzz/cases.js";

export { BedstoneDO };

/** The Bedstone host, with two routes that run the eval suites inside workerd. */
export default {
  async fetch(request: Request, env: BedstoneEnv, ctx: ExecutionContext): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/eval/fuzz") return Response.json(await evaluateCases(await request.json<readonly FuzzCase[]>()));
    if (pathname === "/eval/bench") return Response.json(await runCoreBench(await request.json<CoreBenchInput>()));
    return worker.fetch(request, env, ctx);
  },
};
