import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
// @ts-expect-error The evaluator is plain JavaScript, shared with the conformance runner.
import { createEvaluator } from "../scripts/evaluate-vector.mjs";
import { core } from "./world.js";

const SUITE = new URL("../../../conformance/v0.3/", import.meta.url);
const { vectors } = JSON.parse(readFileSync(new URL("vectors.json", SUITE), "utf8"));
const evaluate = createEvaluator(core, (path: string) => readFileSync(new URL(path, SUITE)));
const categories = [...new Set<string>(vectors.map(({ category }: { category: string }) => category))];

describe("conformance/v0.3", () => {
  it.each(categories)("%s", { timeout: 60_000 }, async (category) => {
    for (const vector of vectors) {
      if (vector.category !== category) continue;
      expect({ id: vector.id, result: JSON.parse(JSON.stringify(await evaluate(vector))) }).toEqual({ id: vector.id, result: vector.expected });
    }
  });
});
