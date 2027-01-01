import { describe, expect, it } from "vitest";
import { base, core, kit, must, random } from "./world.js";

const entry = (fill: string, mode: "100644" | "100755" = "100644") => ({ sha256: fill.repeat(64), size: 1, mode });

describe("tree deltas", () => {
  it("turn one tree into the other, for any two trees", () => {
    const below = random(7);
    const tree = () =>
      Object.fromEntries(
        ["a", "b/c", "b/d", "é", "__proto", "constructor"]
          .filter(() => below(3) > 0)
          .map((path) => [path, entry("abc"[below(3)]!, below(4) === 0 ? "100755" : "100644")]),
      );
    for (let round = 0; round < 500; round++) {
      const before = tree();
      const after = tree();
      const delta = core.treeDeltaBetween(before, after);
      expect(core.applyTreeDeltas(before, delta ? [delta] : [])).toEqual(after);
      expect(delta === undefined).toBe(core.changedPaths(before, after).length === 0);
    }
  });

  it("replay in order over one base", () => {
    const start = { a: entry("a"), b: entry("b") };
    const deltas = [{ remove: ["a"], set: { c: entry("c") } }, { set: { a: entry("d") }, remove: ["c"] }];
    expect(core.applyTreeDeltas(start, deltas)).toEqual({ a: entry("d"), b: entry("b") });
    expect(start).toEqual({ a: entry("a"), b: entry("b") });
  });
});

describe("resolveTree", () => {
  it("reads the same trees whether they were written whole or as deltas", async () => {
    const forms = [
      [
        { files: { "README.md": "# Example\n", a: "1\n" } },
        { files: { "README.md": "# Example\n", a: "2\n", "b/c": "3\n" } },
        { files: { "b/c": "4\n" } },
      ],
      [
        { delta: { set: { a: "1\n" } } },
        { delta: { set: { a: "2\n", "b/c": "3\n" } } },
        { delta: { set: { "b/c": "4\n" }, remove: ["README.md", "a"] } },
      ],
    ];
    const resolved: core.FileTree[][] = [];
    const views: unknown[] = [];
    for (const form of forms) {
      const log = await base({});
      const commits: string[] = [];
      for (const body of form) commits.push(await log.commit(body));
      const state = await kit.stateOf(log);
      resolved.push(commits.map((digest) => must(core.resolveTree(state, digest))));
      const { changes } = must(await core.changes(state, commits[0]!, commits[2]!, { blobs: log.blobs }));
      const { added, modified, deleted } = must(core.diff(state, commits[0]!, commits[2]!)) as core.TreeDiff;
      const { lines: blamed } = must(core.blame(state, { ref: "main" }, "b/c")) as core.TreeBlame;
      views.push({ changes, added, modified, deleted, blamed: blamed.map(({ origin }) => origin.seq) });
      expect(state.entries.get(commits[1]!)?.artifact).toHaveProperty("delta" in form[1]! ? "treeDelta" : "tree");
    }
    expect(resolved[1]).toEqual(resolved[0]);
    expect(views[1]).toEqual(views[0]);
  });
});
