import suite from "../../../conformance/v0.3/vectors.json";

const counts = new Map<string, number>();
for (const { category } of suite.vectors) counts.set(category, (counts.get(category) ?? 0) + 1);

export const VECTOR_COUNT = suite.vectors.length.toLocaleString("en-US");

/** The categories of the suite with their number of vectors, largest first. */
export const VECTOR_CATEGORIES: readonly (readonly [category: string, count: number])[] = [...counts].sort(
  ([, a], [, b]) => b - a,
);
