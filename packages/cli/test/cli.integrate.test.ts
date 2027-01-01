import { beforeEach, describe, expect, it } from "vitest";
import { Workspace, type Appended } from "./support/workspace.js";

interface Report {
  readonly integrator: string;
  readonly sourceStages: readonly string[];
  readonly conflicts: readonly { readonly path: string; readonly stageDigests: readonly string[] }[];
}

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
  for (const name of ["a", "b", "c"]) await work.write(`seed/${name}.txt`, `${name}0\n`);
  await work.json(["init", "--initial-dir", "seed"]);
  await work.json(["policy", "admit", "agent", "--roles", "stage", "--generate"]);
});

async function propose(path: string, text: string): Promise<string> {
  const file = await work.write(`proposals/${text}`, `${text}\n`);
  return (await work.json<Appended>(["stage", "--file", `${path}=${file}`, "--key", "agent"])).digest;
}

describe("integrate", () => {
  it("merges stages that touch other paths, and lands them with one promotion", async () => {
    const first = await propose("a.txt", "a1");
    const second = await propose("b.txt", "b1");
    const landed = await propose("c.txt", "c1");
    await work.json(["promote", landed]);
    expect((await work.failure(["promote", first])).code).toBe("HeadMismatch");

    const integrated = await work.json<Appended & Report>(["integrate", first, second]);
    expect(integrated).toMatchObject({ integrator: "disjointPaths", sourceStages: [first, second], conflicts: [], form: "treeDelta" });
    const { manifest } = await work.json<{ manifest: object }>(["show", integrated.digest]);
    expect(manifest).toMatchObject({ baseCommit: (await headOf("main")), sourceStages: expect.arrayContaining([first, second]) as string[] });
    await work.json(["promote", integrated.digest]);
    await work.json(["diff", "--work-tree", "seed", "ref:main"]);
    const files = await work.json<{ files: { path: string; bytes: string }[] }>(["files", "--ref", "main", "--inline", "100"]);
    expect(files.files.map(({ path, bytes }) => [path, atob(bytes)])).toEqual([["a.txt", "a1\n"], ["b.txt", "b1\n"], ["c.txt", "c1\n"]]);
    await work.json(["verify", "."]);
  });

  async function headOf(ref: string): Promise<string> {
    const { refs } = await work.json<{ refs: { ref: string; head: string }[] }>(["refs"]);
    return refs.find((entry) => entry.ref === ref)!.head;
  }

  it("leaves out a stage that overlaps, names the paths, and writes nothing when none is left", async () => {
    const first = await propose("a.txt", "a1");
    const rival = await propose("a.txt", "a2");
    const before = await work.json(["fingerprint"]);
    const report = await work.json<Report>(["integrate", first, rival, "--dry-run"]);
    expect(report.sourceStages).toHaveLength(1);
    expect(report.conflicts).toMatchObject([{ path: "a.txt" }]);
    expect(await work.json(["fingerprint"])).toEqual(before);
    expect(await work.text(["integrate", first, rival, "--dry-run"])).toContain("conflict: a.txt");

    await work.json(["promote", first]);
    const stages = await work.json<{ stages: object[] }>(["stages"]);
    const none = await work.run(["integrate", rival, "--json"]);
    expect(none).toMatchObject({ exitCode: 1, json: { sourceStages: [] } });
    expect(await work.json<{ stages: object[] }>(["stages"])).toHaveProperty("stages.length", stages.stages.length);
  });

  it("runs an integrator from a module, and checks what it returns", async () => {
    const first = await propose("a.txt", "a1");
    const rival = await propose("a.txt", "a2");
    const integrator = (body: string): string => `export default { name: "last-wins", integrate(input) { ${body} } };\n`;
    const merged = `const tree = Object.assign({}, input.head.tree, ...input.candidates.map((stage) => stage.tree));
      const sourceStages = input.candidates.map((stage) => stage.stageDigest);`;
    await work.write("last-wins.mjs", integrator(`${merged} return { ok: true, value: { tree, sourceStages, conflicts: [] } };`));
    const integrated = await work.json<Appended & Report>(["integrate", first, rival, "--with", "./last-wins.mjs"]);
    expect(integrated).toMatchObject({ integrator: "last-wins", conflicts: [] });
    await work.json(["promote", integrated.digest]);

    const next = await propose("b.txt", "b1");
    const value = "{ tree, sourceStages, conflicts: [], newBlobs: { ['0'.repeat(64)]: new Uint8Array([1]) } }";
    await work.write("lying.mjs", integrator(`${merged} return { ok: true, value: ${value} };`));
    expect((await work.failure(["integrate", next, "--with", "./lying.mjs"])).message).toContain("other bytes");
    await work.write("escaping.mjs", integrator(`${merged} tree["../x"] = tree["a.txt"]; return { ok: true, value: { tree, sourceStages, conflicts: [] } };`));
    expect((await work.failure(["integrate", next, "--with", "./escaping.mjs"])).message).toContain("../x");
    await work.write("broken.mjs", integrator("return input.missing.tree;"));
    expect((await work.failure(["integrate", next, "--with", "./broken.mjs"])).message).toContain('The integrator "last-wins" failed');
    await work.write("empty.mjs", "export {};\n");
    expect((await work.failure(["integrate", next, "--with", "./empty.mjs"])).message).toContain("not an integrator");
    expect((await work.failure(["integrate", next, "--with", "unknown"])).message).toContain("Unknown integrator");
  });
});
