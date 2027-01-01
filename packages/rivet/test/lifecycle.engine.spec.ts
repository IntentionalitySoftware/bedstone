import { describe, expect, it } from "vitest";
import { codeOf, core, createRepo, json, kit, must, now, push, request, sleep, startHarness, sync } from "./fixtures.js";

const GATE = { scope: "security", k: 1 };

describe("a repository", () => {
  it("goes from inception to a gated promotion, and explains it", async (t) => {
    const repo = await createRepo(await startHarness(t), { approvalGates: [{ ...GATE, refs: ["main"] }] });
    const { log, actions } = repo;
    const stage = await log.stage({ files: { "a.txt": "alpha\n" } });
    await sync(repo);
    const early = await log.make("promote", await log.promoteBody(stage));
    expect(await push(repo, early)).toMatchObject({ ok: false, error: { code: "QuorumNotMet", reason: "unmet_gates" } });
    const approval = await log.approve(stage, { scope: "security" });
    const promote = await log.promote(stage, { approvals: [approval] });
    await sync(repo);

    const state = must(await actions.getState());
    expect(state.refs).toEqual([{ ref: "main", mode: "tree", head: promote }]);
    expect(state.fingerprint).toEqual(core.computeStateFingerprint(await kit.stateOf(log)));
    expect(must(await actions.explainArtifact({ subject: { digest: stage }, asOfMs: 1 })).status).toBe("promoted");
    expect(must(await actions.getFile({ subject: { ref: "main" }, path: "a.txt" }))).toMatchObject({ digest: promote, size: 6, mode: "100644" });
  });

  it("is created once, and only as the address says", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness);
    expect(codeOf(await push(repo, repo.log.entries[0]))).toBe("DuplicateArtifact");
    const other = await kit.start({ keys: { founder: ["promoter"] } }, { at: harness.clock.now() });
    expect(codeOf(await push({ log: other, actions: repo.actions }, other.entries[0]))).toBe("BindingMismatch");
  });

  it("streams a bundle that core verifies, and a delta that continues it", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log } = repo;
    const response = await request(repo, "/bundle");
    expect(response.headers.get("content-type")).toBe("application/x-ndjson");
    const full = await response.text();
    expect(must(await repo.actions.exportBundle())).toBe(full);
    expect(must(await core.verifyBundle(full, { expectedId: repo.repoId, verifyBlobs: true })).result).toMatchObject({ artifactCount: 1, toSeq: 1 });

    const { logId } = must(await repo.actions.getFingerprint());
    const held = must(await repo.actions.getState()).fingerprint.stateFingerprint;
    await log.commit({ delta: { set: { "b.txt": "b\n" } } }, now(repo));
    await sync(repo);
    const query = `/bundle?sinceSeq=1&logId=${logId}&baseStateFingerprint=${held}`;
    const delta = await (await request(repo, query)).text();
    expect(JSON.parse(delta.split("\n")[0]!)).toMatchObject({ mode: "delta", fromSeq: 1, toSeq: 2, logId });
    expect(await json(repo, query.replace(logId, "0".repeat(32)))).toMatchObject({ status: 409, body: { error: { code: "CursorStale" } } });
  });

  it("takes tree deltas, log refs, and lanes, and has the same state after a restart", async (t) => {
    const harness = await startHarness(t, {}, { nap: (c) => c.sleep() });
    const repo = await createRepo(harness, { refModes: { events: "log" } });
    const { log, actions } = repo;
    await log.commit({ delta: { set: { "src/a.txt": "one\n", "src/b.txt": "two\n" } } });
    const edited = await log.commit({ delta: { set: { "src/a.txt": "three\n" }, remove: ["src/b.txt"] } });
    await log.commit({ ref: "events", entries: [log.blob("e0\n"), log.blob("e1\n")] });
    const proposals = [await log.stage({ ref: "events" }), await log.stage({ ref: "events" })];
    const appended = await log.promote(proposals);
    const first = await log.record({ topic: "release", series: "stable", payload: { n: 1 } });
    await log.record({ topic: "release", series: "stable", prev: first, payload: { n: 2 } });
    await sync(repo);

    const read = async () => ({
      state: must(await actions.getState()),
      fingerprint: must(await actions.getFingerprint()),
      past: must(await actions.getFingerprint({ atSeq: 3 })),
      files: must(await actions.listFiles({ subject: { digest: edited }, inline: 100 })),
      entries: must(await actions.getLogEntries({ ref: "events", start: 0, end: 4 })),
      bundle: must(await actions.exportBundle()),
    });
    const before = await read();
    expect(before.files.files.map(({ path }) => path)).toEqual(["README.md", "src/a.txt"]);
    expect(Buffer.from(before.files.files[1]!.bytes!).toString()).toBe("three\n");
    expect(before.entries.map(({ appendedBy }) => appendedBy).slice(2)).toEqual([appended, appended]);
    expect(before.state.lanes).toMatchObject([{ topic: "release", series: "stable", length: 2 }]);
    expect(before.past.fingerprint).toEqual(must(core.stateFingerprintAt(await kit.stateOf(log), 3)));

    await (actions as any).nap();
    await sleep(500);
    expect(await read()).toEqual(before);
    await log.commit({ delta: { set: { "later.txt": "later\n" } } });
    await sync(repo);
    expect(must(await actions.getFingerprint()).logId).toBe(before.fingerprint.logId);
    expect(codeOf(await push(repo, await log.make("commit", await log.commitBody({ ref: "events" }), { edit: (body: any) => ({ ...body, logLength: 9 }) })))).toBe("BindingMismatch");
  });

  it("refuses a second writer on the same head, and a ref in the wrong mode", async (t) => {
    const repo = await createRepo(await startHarness(t), { refModes: { events: "log" } });
    const { log } = repo;
    const rivals = await Promise.all(["x", "y", "z"].map(async (name) => log.make("commit", await log.commitBody({ files: { [name]: name } }))));
    const results = await Promise.all(rivals.map((rival) => push(repo, rival)));
    expect(results.map(codeOf).sort()).toEqual(["HeadMismatch", "HeadMismatch", "ok"]);
    const wrong = await log.make("commit", { ...(await log.commitBody()), ref: "events" });
    expect(codeOf(await push(repo, wrong))).toBe("RefModeMismatch");
  });

  it("gives every open stage the status that explain gives it", async (t) => {
    const gates = [
      { ...GATE, refs: ["main"], pathPrefixes: ["secure"] },
      { scope: "legal", k: 1, refs: ["legal"] },
    ];
    const repo = await createRepo(await startHarness(t), { approvalGates: gates });
    const { log, actions, clock } = repo;
    const base = log.heads.main;
    const open = await log.stage({ files: { "plain.txt": "p\n" } });
    const gated = await log.stage({ files: { "secure/key.txt": "k\n" } });
    const rejected = await log.stage({ ref: "legal", base, files: { "l.txt": "l\n" } });
    await log.reject(rejected, { scope: "legal" });
    const expired = await log.stage({ files: { "t.txt": "t\n" }, ttlMs: 5_000 });
    await log.stage({ files: { "s1.txt": "1\n" } });
    await sync(repo);
    clock.advance(20_000);
    const compare = async () => {
      const { stages, asOfMs } = must(await actions.getStages());
      for (const { digest, status } of stages) {
        expect([digest, status]).toEqual([digest, must(await actions.explainArtifact({ subject: { digest }, asOfMs })).status]);
      }
      return Object.fromEntries(stages.map(({ digest, status }) => [digest, status]));
    };
    expect(await compare()).toMatchObject({ [open]: "ready_to_promote", [gated]: "awaiting_approval", [rejected]: "rejected", [expired]: "expired" });

    const merged = await log.stage({ files: { "plain.txt": "p\n", "m.txt": "m\n" }, sources: [open] });
    await log.promote(merged);
    await sync(repo);
    expect(await compare()).toMatchObject({ [open]: "integrated", [gated]: "superseded", [rejected]: "rejected" });
    await log.promote(await log.stage({ files: { "z.txt": "z\n" } }));
    await sync(repo);
    expect(must(await actions.getStages({ targetRef: "legal", status: "rejected" })).stages.map(({ digest }) => digest)).toEqual([rejected]);
    const page = must(await actions.getStages({ limit: 2, includeManifest: true }));
    expect(page.stages[0]!.manifest).toEqual(log.get(page.stages[0]!.digest));
    expect(must(await actions.getStages({ afterSeq: page.nextAfterSeq! })).stages[0]!.seq).toBeGreaterThan(page.nextAfterSeq!);
  });
});
