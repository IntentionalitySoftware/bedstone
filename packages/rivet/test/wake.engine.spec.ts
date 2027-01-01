import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { VERIFIER } from "../src/repository.js";
import { core, createRepo, execSql, expectIntactLog, MINUTE_MS, must, push, refusal, sleep, startHarness, sync, type Repo } from "./fixtures.js";

const verify = vi.hoisted(() => ({ calls: 0 }));
vi.mock("@bedstone/core", async (load) => {
  const real = await load<typeof import("@bedstone/core")>();
  return {
    ...real,
    verifyRepository: (...given: Parameters<typeof real.verifyRepository>) => {
      verify.calls++;
      return real.verifyRepository(...given);
    },
  };
});

const nap = { nap: (c: any) => c.sleep() };

/** Puts the actor to sleep, wakes it with a read, and returns what it says with how often it verified the log. */
async function wake(repo: Repo) {
  await (repo.actions as any).nap();
  await sleep(500);
  verify.calls = 0;
  const state = await repo.actions.getState();
  return { state, verified: verify.calls };
}

describe("waking up", () => {
  it("loads a log that this version has verified without verifying it again", async (t) => {
    const harness = await startHarness(t, {}, nap);
    const repo = await createRepo(harness, { refModes: { events: "log" } });
    const { log, actions, admin } = repo;
    const same = async () => {
      const before = must(await actions.getState());
      const stages = must(await actions.getStages({}));
      const woken = await wake(repo);
      expect([must(woken.state), woken.verified]).toEqual([before, 0]);
      expect(must(await actions.getStages({}))).toEqual(stages);
    };
    await log.commit({ delta: { set: { "a.txt": "a\n" } } });
    await log.commit({ ref: "events", entries: [log.blob("one\n")] });
    const stage = await log.stage({ files: { "b.txt": "b\n" } });
    await log.record({ targets: [stage], ephemeral: true, payload: { note: "kept" } });
    await log.record({ topic: "run", series: "1" });
    await sync(repo);
    await same();

    // What is accepted after a wake is part of the next one.
    await log.promote(stage);
    const due = await log.make("stage", await log.stageBody({ ttlMs: 2 * MINUTE_MS }), { by: "builder" });
    await sync(repo);
    must(await push(repo, due));
    await same();

    harness.clock.advance(3 * MINUTE_MS);
    must(await admin.gcStages());
    expect(refusal(await actions.getArtifact({ digest: due.digest })).code).toBe("StageCollected");
    await same();
    await expectIntactLog(repo);
    await same();
    const bundle = must(await core.verifyBundle(must(await actions.exportBundle()), { expectedId: repo.repoId, verifyBlobs: true }));
    expect(must(await actions.getFingerprint()).fingerprint).toEqual(bundle.result.fingerprint);
  });

  it("verifies the log in full after an upgrade, and whenever a row is not what it was", async (t) => {
    const repo = await createRepo(await startHarness(t, {}, nap));
    await repo.log.commit({ files: { "a.txt": "a\n" } });
    await repo.log.record({ payload: { text: "note" } });
    await sync(repo);
    const expected = must(await repo.actions.getState());
    for (const change of [
      "UPDATE verified_log SET verifier = '@bedstone/rivet@0.2.9'",
      // The same release of this package, with a core that is not the one installed.
      "UPDATE verified_log SET verifier = '@bedstone/rivet@0.3.0 @bedstone/core@0.2.9'",
      "UPDATE verified_log SET verifier = '@bedstone/rivet@0.3.0'",
      "UPDATE verified_log SET log_id = 'other'",
      "UPDATE verified_log SET last_seq = 2",
      "UPDATE verified_log SET state_fingerprint = 'other'",
      "UPDATE verified_log SET rows_digest = 'other'",
      "UPDATE artifacts SET ingested_at = ingested_at + 1 WHERE seq = 2",
      // A repository of a release that kept no such record.
      "DROP TABLE verified_log",
    ]) {
      await execSql(repo, change);
      const first = await wake(repo);
      expect([change, must(first.state), first.verified]).toEqual([change, expected, 1]);
      const second = await wake(repo);
      expect([change, must(second.state), second.verified]).toEqual([change, expected, 0]);
    }
    verify.calls = 0;
    must(await repo.admin.verifyAndRebuild());
    expect(verify.calls).toBe(1);
  });

  it("finds a changed manifest, a missing artifact, and a changed fingerprint", async (t) => {
    const harness = await startHarness(t, {}, nap);
    for (const damage of [
      "UPDATE artifacts SET manifest = replace(manifest, 'needle', 'poodle') WHERE seq = 3",
      "UPDATE artifacts SET manifest = '{' WHERE seq = 3",
      "DELETE FROM artifacts WHERE seq = 3",
      "UPDATE fingerprints SET fingerprint = replace(fingerprint, 'sha256:', 'sha256:0') WHERE seq = 3",
      "INSERT INTO fingerprints (seq, fingerprint) SELECT 9, fingerprint FROM fingerprints WHERE seq = 1",
    ]) {
      const repo = await createRepo(harness);
      await repo.log.commit({ files: { "a.txt": "a\n" } });
      await repo.log.record({ payload: { text: "needle" } });
      await sync(repo);
      await execSql(repo, damage);
      const woken = await wake(repo);
      expect([damage, refusal(woken.state).code]).toEqual([damage, "CorruptProjection"]);
    }
  });

  it("knows its own version, and that of the core whose rules it applies", () => {
    const versionOf = (path: string): string => {
      const { name, version } = JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
      return `${name}@${version}`;
    };
    expect(VERIFIER).toBe(`${versionOf("../package.json")} ${versionOf("../../core/package.json")}`);
    expect(VERIFIER).toContain(`@bedstone/core@${core.CORE_VERSION}`);
  });
});
