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

describe("conflicts of disjointPaths", () => {
  it("name every stage inside a directory that another stage replaces with a file", async () => {
    const log = await base({});
    const s1 = await log.stage({ files: files("dir/a") });
    const s2 = await log.stage({ files: files("dir/b") });
    const s3 = await log.stage({ files: files("dir") });
    const output = must(await core.disjointPaths.integrate(must(core.buildIntegrateInput(await kit.stateOf(log), "main", [s1, s2, s3]))));
    expect(output.sourceStages).toEqual([s1, s2]);
    expect(new Set(output.conflicts.filter(({ path }) => path === "dir").flatMap(({ stageDigests }) => stageDigests))).toEqual(new Set([s1, s2, s3]));
  });
});

describe("buildIntegratedStage", () => {
  it("returns no draft that a verifier would refuse", async () => {
    const log = await base({ refModes: { events: "log" } });
    const stage = await log.stage();
    const other = await log.stage({ ref: "side" });
    const commit = await log.commit({ ref: "side" });
    const state = await kit.stateOf(log);
    const options = { signedAt: log.now, summary: "Both" };
    const build = async (sourceStages: unknown, changes: object = {}) =>
      codeOf(await core.buildIntegratedStage(state, "main", { tree: {}, sourceStages: sourceStages as string[] }, { ...options, ...changes }));
    expect(await build([stage])).toBe("ok");
    expect(await build([stage], { ttlMs: undefined })).toBe("ok");
    const many = Array.from({ length: 65 }, (_, i) => i.toString(16).padStart(64, "0"));
    for (const malformed of [[], [stage, stage], many, ["main"]]) {
      expect(await build(malformed)).toBe("InvalidManifest");
      expect(codeOf(core.buildIntegrateInput(state, "main", malformed))).toBe("InvalidManifest");
    }
    expect(await build(["0".repeat(64)])).toBe("NotFound");
    for (const wrong of [other, commit]) {
      expect(await build([wrong])).toBe("BindingMismatch");
      expect(codeOf(core.buildIntegrateInput(state, "main", [wrong]))).toBe("BindingMismatch");
    }
    for (const changes of [{ signedAt: -1 }, { signedAt: 1.5 }, { summary: "x".repeat(16_385) }, { summary: 1 }, { ttlMs: 0 }, { ttlMs: 31_536_000_001 }]) expect(await build([stage], changes)).toBe("InvalidManifest");
  });

  it("checks the tree of an integrator like the tree of any artifact, before it hashes it", async () => {
    const log = await base({});
    const stage = await log.stage();
    const state = await kit.stateOf(log);
    const entry = { sha256: "a".repeat(64), size: 1, mode: "100644" };
    const build = (tree: unknown) => core.buildIntegratedStage(state, "main", { tree: tree as core.FileTree, sourceStages: [stage] }, { signedAt: log.now + 1000, summary: "Merged" });
    const refused: readonly (readonly [unknown, string])[] = [
      [{ dir: entry, "dir/nested.txt": entry }, "output.tree.dir/nested.txt"],
      [{ "../escape": entry }, "output.tree.../escape"],
      [{ "/absolute": entry }, "output.tree./absolute"],
      [{ "a.txt": { ...entry, sha256: "not-a-digest" } }, "output.tree.a.txt.sha256"],
      [{ "a.txt": { ...entry, size: -5 } }, "output.tree.a.txt.size"],
      [{ "a.txt": { ...entry, mode: "644" } }, "output.tree.a.txt.mode"],
      [{ "a.txt": { ...entry, extra: true } }, "output.tree.a.txt"],
      [{ "a.txt": "a" }, "output.tree.a.txt"],
      [[entry], "output.tree"],
      [null, "output.tree"],
      [undefined, "output.tree"],
    ];
    for (const [tree, path] of refused) {
      const built = await build(tree);
      expect([path, built.ok ? "ok" : built.error.code]).toEqual([path, "InvalidManifest"]);
      expect(!built.ok && "path" in built.error ? String(built.error.path).startsWith("output.tree") : false).toBe(true);
    }
    // What it accepts, a verifier accepts as the stage.
    const draft = must(await build({ "README.md": entry, "dir/nested.txt": entry }));
    const { version: _v, kind: _k, repoId: _r, policyRef: _p, signedAt, ...body } = draft;
    const blobs = new Map([[entry.sha256, new Uint8Array()]]);
    expect(blobs.size).toBe(1);
    const made = await log.make("stage", body, { by: "founder", at: signedAt });
    expect(codeOf(await core.verifyCandidate(state, made.artifact))).toBe("ok");
  });

  it("refuses a lineage over 256 stages", async () => {
    const log = await base({});
    const groups: string[] = [];
    for (let group = 0; group < 4; group++) {
      const sources: string[] = [];
      for (let i = 0; i < 63; i++) sources.push(await log.stage({ summary: `${group}-${i}` }));
      groups.push(await log.stage({ sources }));
    }
    const extra = await log.stage({ summary: "extra" });
    const state = await kit.stateOf(log);
    const build = async (sourceStages: string[]) => codeOf(await core.buildIntegratedStage(state, "main", { tree: {}, sourceStages }, { signedAt: log.now, summary: "All" }));
    expect(await build(groups)).toBe("ok");
    expect(await build([...groups, extra])).toBe("BindingMismatch");
  });
});

describe("changes of a large JSON file", () => {
  it("reads a string with millions of escapes, which no stack holds one frame for", async () => {
    const escapes = 4_000_000;
    const log = await base();
    const before = await log.commit({ files: { "a.json": '"a"', "b.json": "1", "c.json": "1" } });
    const after = await log.commit({
      files: { "a.json": `"${"\\n".repeat(escapes)}"`, "b.json": `"${"\\u0041".repeat(1000)}\\x"`, "c.json": `"${"\\\\".repeat(1000)}` },
    });
    const bounds = { maxJsonBytes: 16 * 1024 * 1024 };
    const { changes } = must(await core.changes(await kit.stateOf(log), before, after, { bounds, blobs: log.blobs }));
    expect(changes).toMatchObject([{ path: "a.json", pointer: "", before: "a" }, { path: "b.json" }, { path: "c.json" }]);
    expect((changes[0] as { after: string }).after).toBe("\n".repeat(escapes));
    // Neither of the others is JSON, so each is compared as text.
    for (const change of changes.slice(1)) expect(change).toHaveProperty("patch");
  });
});

describe("members set to undefined", () => {
  it("are absent from the options of a read", async () => {
    const log = await base();
    const stage = await log.stage();
    const state = await kit.stateOf(log);
    const nothing = { maxChanges: undefined, maxJsonBytes: undefined, maxTextPatchBytes: undefined };
    expect(core.timeline(state, { ref: undefined, kind: undefined, limit: undefined } as core.TimelineFilter)).toEqual(core.timeline(state));
    const inception = log.entries[0].digest;
    expect(core.diff(state, inception, stage, { maxEntries: undefined })).toEqual(core.diff(state, inception, stage));
    expect(core.blame(state, { ref: "main", digest: undefined } as unknown as core.Subject, "", { maxEntries: undefined, maxSteps: undefined })).toEqual(core.blame(state, { ref: "main" }, ""));
    expect(await core.changes(state, inception, stage, { bounds: nothing })).toEqual(await core.changes(state, inception, stage));
    const ask = { state, subject: { digest: stage }, asOfMs: log.now, source: "local" } as const;
    expect(await core.explainArtifact({ ...ask, bounds: nothing, checkpoint: { status: "absent", digest: undefined } })).toEqual(await core.explainArtifact(ask));
    expect(codeOf(core.timeline(state, { unknown: undefined } as core.TimelineFilter))).toBe("ok");
    expect(codeOf(core.timeline(state, { unknown: 1 } as core.TimelineFilter))).toBe("InvalidManifest");
  });

  it("do not hide an unknown member of an artifact", async () => {
    const log = await base();
    const { artifact } = log.entries[0];
    expect(codeOf(await core.decodeArtifact({ ...artifact, metadata: undefined }))).toBe("ok");
    expect(codeOf(await core.decodeArtifact({ ...artifact, extra: undefined }))).toBe("InvalidManifest");
    expect(codeOf(await core.decodeArtifact({ ...artifact, policy: { ...artifact.policy, extra: undefined } }))).toBe("InvalidManifest");
    expect(codeOf(await core.verifyCandidate(undefined, { ...artifact, extra: undefined }))).toBe("InvalidManifest");
  });

  it("do not make a malformed checkpoint statement acceptable", async () => {
    const log = await base();
    const state = await kit.stateOf(log);
    const ask = async (checkpoint: unknown) =>
      codeOf(await core.explainArtifact({ state, subject: { ref: "main" }, asOfMs: log.now, source: "local", checkpoint } as core.ExplainInput));
    for (const good of [undefined, { status: "verified", digest: "a".repeat(64), version: 1, pinned: true }]) expect(await ask(good)).toBe("ok");
    for (const bad of [null, {}, "absent", { status: "ok" }, { status: undefined }, { status: "verified", digest: "x" }, { status: "verified", version: 0 }, { status: "verified", pinned: 1 }, { status: "verified", atSeq: 1 }]) {
      expect(await ask(bad)).toBe("InvalidManifest");
    }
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

  it("knows its own version", () => {
    expect(core.CORE_VERSION).toBe(JSON.parse(read("../package.json")).version);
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

  it("has a tool catalog in which every definition is used or is a documented type of the library, and explain takes no statement about a checkpoint", () => {
    const { $defs, tools } = catalog;
    const used = new Set([...JSON.stringify(catalog).matchAll(/"\$ref":"#\/\$defs\/([^"]+)"/g)].map(([, name]) => name));
    // Artifact and BedstoneError name a whole union for readers of the catalog, and tools refer to the members.
    // ExplainCheckpoint is what a caller of explainArtifact states in the library (§19.1). No tool refers to it.
    expect(Object.keys($defs).filter((name) => !used.has(name))).toEqual(["Artifact", "BedstoneError", "ExplainCheckpoint"]);
    const explain = tools.find(({ name }: { name: string }) => name === "bedstone_explain");
    // Core copies the statement into basis without verifying it, so a caller of the tool must not be the one to make it.
    expect(explain.inputSchema.properties).toEqual({
      subject: { $ref: "#/$defs/Subject" },
      asOfMs: { $ref: "#/$defs/Timestamp" },
      expectedId: { $ref: "#/$defs/RepoId" },
      bounds: { $ref: "#/$defs/ExplainBounds" },
    });
    expect([explain.inputSchema.required, explain.inputSchema.additionalProperties]).toEqual([["subject", "asOfMs"], false]);
    expect(JSON.stringify(tools.map(({ inputSchema }: { inputSchema: object }) => inputSchema))).not.toContain("ExplainCheckpoint");
    expect(typeof $defs.ExplainCheckpoint.description).toBe("string");
    expect(Object.keys($defs.ExplainCheckpoint.properties)).toEqual(["status", "digest", "version", "pinned"]);
  });

  it("describes what core and the hosts answer to a submission with one schema", () => {
    const { $defs, tools } = catalog;
    const submitting = tools.filter(({ inputSchema }: { inputSchema: { properties?: object } }) => "artifact" in (inputSchema.properties ?? {}));
    expect(submitting).toHaveLength(core.ARTIFACT_KINDS.length);
    for (const { name, outputSchema } of submitting) expect([name, outputSchema]).toEqual([name, { $ref: "#/$defs/SubmissionResult" }]);
    const { required, properties } = $defs.SubmissionResult;
    expect([required, Object.keys(properties)]).toEqual([["digest"], ["digest", "seq", "logId", "stateFingerprint"]]);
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
