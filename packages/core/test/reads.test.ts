import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { base, codeOf, core, kit, must } from "./world.js";

/** A tree with the README of the inception artifact and one file for each name. */
const files = (...names: string[]) => ({ "README.md": "# Example\n", ...Object.fromEntries(names.map((name) => [name, `${name}\n`])) });

describe("disjointPaths", () => {
  const integrate = async (log: any, stages: string[]) => {
    const state = await kit.stateOf(log);
    return { state, output: must(await core.disjointPaths.integrate(must(core.buildIntegrateInput(state, "main", stages, log.blobs)))) };
  };

  it("merges stages that touch different paths into a stage that can be promoted", async () => {
    const log = await base({ kindRoles: { stage: ["steward", "stage"] } });
    const a = await log.stage({ files: files("a") });
    const b = await log.stage({ files: files("b") });
    await log.commit({ files: files("head") });
    const { state, output } = await integrate(log, [a, b]);
    expect(Object.keys(output.tree).sort()).toEqual(["README.md", "a", "b", "head"]);
    expect(output).toMatchObject({ sourceStages: [a, b], conflicts: [] });
    const draft = must(await core.buildIntegratedStage(state, "main", output, { signedAt: log.now + 1000, summary: "Both" }));
    const { version, kind, repoId, policyRef, signedAt, ...body } = draft;
    expect({ version, kind, repoId, policyRef }).toEqual({ version: "0.3", kind: "stage", repoId: log.repoId, policyRef: log.policyDigest });
    await log.promote(await log.push("stage", body, { by: "founder", at: signedAt }));
    expect((await kit.stateOf(log)).stages.get(a)?.integratedBy).toBe(log.heads.main);
  });

  it("leaves out a stage that overlaps the head or an earlier stage", async () => {
    const log = await base({});
    const first = await log.stage({ files: files("a") });
    const same = await log.stage({ files: { ...files(), a: "other" } });
    const inside = await log.stage({ files: { ...files(), "a/b": "nested" } });
    const { output } = await integrate(log, [first, same, inside]);
    expect(output.sourceStages).toEqual([first]);
    expect(output.conflicts.map(({ reason }) => reason)).toEqual(output.conflicts.map(() => "overlapping_paths"));
    expect(new Set(output.conflicts.flatMap(({ stageDigests }) => stageDigests))).toEqual(new Set([first, same, inside]));
    await log.commit({ files: { ...files(), a: "head" } });
    expect((await integrate(log, [first])).output.sourceStages).toEqual([]);
  });
});

describe("logEntries and annotations", () => {
  it("reads a range of a log ref", async () => {
    const log = await base({ refModes: { events: "log", unborn: "log" } });
    const first = await log.commit({ ref: "events", entries: [log.blob("0"), log.blob("1")] });
    const second = await log.commit({ ref: "events", entries: [{ ...log.blob("2"), type: "text/plain" }] });
    const state = await kit.stateOf(log);
    expect(must(core.logEntries(state, "events", 1, 3))).toEqual([{ index: 1, ...log.blob("1"), appendedBy: first }, { index: 2, ...log.blob("2"), type: "text/plain", appendedBy: second }]);
    expect(must(core.logEntries(state, "events", 3, 3))).toEqual([]);
    for (const [ref, start, end, code] of [["events", 0, 4, "InvalidManifest"], ["events", 2, 1, "InvalidManifest"], ["unborn", 0, 0, "NotFound"], ["none", 0, 0, "NotFound"], ["main", 0, 0, "RefModeMismatch"]] as const) {
      expect(codeOf(core.logEntries(state, ref, start, end))).toBe(code);
    }
  });

  it("lists the records that target an artifact", async () => {
    const log = await base();
    const commit = await log.commit();
    const tag = await log.record({ topic: "tag", targets: [commit] });
    const note = await log.record({ topic: "note", targets: [commit] });
    await log.record({ topic: "note" });
    const state = await kit.stateOf(log);
    expect(core.annotations(state, commit).map(({ digest }) => digest)).toEqual([tag, note]);
    expect(core.annotations(state, commit, "tag").map(({ digest }) => digest)).toEqual([tag]);
  });
});

describe("the package", () => {
  const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");
  const manifest = JSON.parse(read("../package.json"));
  const catalog = JSON.parse(read("../tools.json"));

  it("has no runtime dependency", () => {
    expect(manifest).not.toHaveProperty("dependencies");
    expect(manifest).not.toHaveProperty("peerDependencies");
    expect(manifest.version).toBe("0.3.0");
  });

  it("has a tool catalog that matches the code", () => {
    const { $defs, tools, version } = catalog;
    expect(version).toBe("0.3.0");
    expect($defs.ArtifactKind.enum).toEqual([...core.ARTIFACT_KINDS]);
    expect($defs.Role.enum).toEqual([...core.ROLES]);
    expect($defs.KeyType.enum).toEqual([...core.KEY_TYPES]);
    expect($defs.KeyProfile.enum).toEqual([...core.KEY_PROFILES]);
    expect($defs.ErrorCode.enum).toEqual(Object.keys(core.ERROR_CODES));
    for (const [, name] of JSON.stringify(catalog).matchAll(/"\$ref":"#\/\$defs\/([^"]+)"/g)) expect($defs).toHaveProperty(name!);
    expect(new Set(tools.map(({ name }: { name: string }) => name)).size).toBe(tools.length);
  });

  it("gives every error a class and a status", () => {
    expect(core.errorHttpStatus("PolicyRefStale")).toBe(409);
    expect(core.errorClass("ReferenceUnresolved")).toBe("evidence_missing");
    // A protocol result never looks like a rejected access token (§20).
    const accessControl = Object.entries(core.ERROR_CODES).filter(([, { httpStatus }]) => [401, 403].includes(httpStatus));
    expect(accessControl).toEqual([
      ["Unauthorized", { class: "host_refusal", httpStatus: 401 }],
      ["Forbidden", { class: "host_refusal", httpStatus: 403 }],
    ]);
  });
});
