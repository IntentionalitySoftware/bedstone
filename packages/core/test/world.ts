import * as core from "../src/index.js";
// @ts-expect-error The kit is plain JavaScript, shared with the conformance generator.
import { createKit } from "../scripts/kit.mjs";
// @ts-expect-error As above.
import { base as start } from "../scripts/vectors/worlds.mjs";

export { core };
export const kit = createKit(core);
export const base = (policy?: object) => start(kit, policy);

export function must<T>(result: core.Result<T>): T {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
}

/** The error code of a result, or "ok". */
export const codeOf = (result: core.Result<unknown>): string => (result.ok ? "ok" : result.error.code);

/** A small deterministic random source. */
export function random(seed: number): (below: number) => number {
  let state = seed;
  return (below) => {
    state = (Math.imul(state, 1_664_525) + 1_013_904_223) >>> 0;
    return Math.floor((state / 2 ** 32) * below);
  };
}
