import { describe, expect, it } from "vitest";
import { base, core, kit, must, random } from "./world.js";

const SEEDS = Array.from({ length: 12 }, (_, i) => i + 1);
const MINUTE = 60_000;

/** Grows a log with random candidates, valid and invalid, and calls `seen` for each one. */
async function grow(seed: number, steps: number, seen?: (log: any, made: any, nowMs: number) => Promise<boolean>) {
  const pick = random(seed);
  const log = await base({
    keys: { reviewer: { roles: ["approver", "promoter"], approvalScopes: ["security"], notAfter: 1_798_761_600_000 + 40 * MINUTE }, second: { roles: ["approver"], approvalScopes: ["security"] } },
    approvalGates: pick(2) ? [{ scope: "security", k: 1 }] : [],
    refModes: { events: "log" },
  });
  const of = (kind: string) => log.entries.filter(({ artifact }: any) => artifact.kind === kind).map(({ digest }: any) => digest);
  const any = (list: string[]) => list[pick(list.length)]!;
  for (let i = 0; i < steps; i++) {
    const at = log.now + pick(2 * MINUTE);
    const stages = of("stage");
    const ref = any(["main", "main", "topic", "events"]);
    const build: [string, () => Promise<object> | object, object?][] = [["stage", () => log.stageBody({ ref, ...(pick(2) ? { ttlMs: 5 * MINUTE } : {}) }), { by: "builder" }], ["commit", () => log.commitBody({ ref })], ["record", () => log.recordBody()]];
    if (stages.length > 0) {
      const decision = pick(3) ? "approved" : "rejected";
      build.push(
        ["approval", () => log.approvalBody(any(stages), { decision, ...(pick(3) ? { scope: "security" } : {}) }), { by: any(["reviewer", "second"]) }],
        ["promote", () => { const stage = any(stages); const cited = log.entries.filter(({ artifact }: any) => artifact.targetDigest === stage && artifact.decision === "approved").map(({ digest }: any) => digest); return log.promoteBody(stage, cited.length ? { approvals: cited.slice(-2) } : {}); }],
        ["record", () => log.recordBody({ targets: [any(stages)] }), { by: any(["founder", "auditor"]) }],
      );
      const onMain = stages.filter((digest: string) => log.get(digest).targetRef === "main");
      if (onMain.length > 0) build.push(["stage", () => log.stageBody({ sources: [any(onMain)] }), { by: "founder" }]);
    }
    const [kind, body, options] = build[pick(build.length)]!;
    const made = await log.make(kind, await body(), { ...options, at });
    const accepted = seen ? await seen(log, made, at + pick(10 * MINUTE) - 6 * MINUTE) : (await core.verifyCandidate(await kit.stateOf(log), made.artifact)).ok;
    if (accepted) log.add(made);
  }
  return log;
}

describe("live acceptance", () => {
  it.each(SEEDS)("only accepts what offline verification accepts (seed %i)", async (seed) => {
    let accepted = 0;
    await grow(seed, 40, async (log, made, nowMs) => {
      const state = await kit.stateOf(log);
      const live = await core.verifyCandidate(state, made.artifact, { nowMs });
      const offline = await core.verifyRepository([...kit.items(log), made]);
      if (live.ok) {
        accepted++;
        expect(offline.ok).toBe(true);
      }
      return offline.ok;
    });
    expect(accepted).toBeGreaterThan(0);
  });
});

describe("collection", () => {
  it.each(SEEDS)("changes no conclusion about what stays (seed %i)", async (seed) => {
    const log = await grow(seed, 40);
    const state: core.RepositoryState = await kit.stateOf(log);
    const pick = random(seed * 31);
    const discarded = new Set<string>();
    for (const [digest, { lineage }] of state.stages) {
      if (state.durableAt.has(digest)) continue;
      if (pick(2) || [...lineage].some((source) => discarded.has(source))) discarded.add(digest);
    }
    const votes = log.entries.filter(({ artifact }: any) => discarded.has(artifact.targetDigest)).map(({ digest }: any) => digest);
    const collected: core.RepositoryState = await kit.stateOf(log.without(...discarded, ...votes));
    expect([...collected.durableOrder]).toEqual([...state.durableOrder]);
    for (const { seq } of log.entries) expect(must(core.stateFingerprintAt(collected, seq))).toEqual(must(core.stateFingerprintAt(state, seq)));
    for (const digest of state.durableOrder) {
      const input = { subject: { digest }, asOfMs: log.now, source: "local" } as const;
      expect(must(await core.explainArtifact({ ...input, state: collected }))).toEqual(must(await core.explainArtifact({ ...input, state })));
    }
  });
});

describe("fingerprints", () => {
  it.each(SEEDS.slice(0, 4))("are the same when computed step by step, from a prefix, and by the definition (seed %i)", async (seed) => {
    const log = await grow(seed, 30);
    const state: core.RepositoryState = await kit.stateOf(log);
    for (const { seq } of log.entries) {
      const prefix = await kit.stateOf(log.upTo(seq));
      expect(must(core.stateFingerprintAt(state, seq))).toEqual(core.computeStateFingerprint(prefix));
    }
    const { repoId } = state;
    const chain = async (type: string, digests: readonly string[]) => {
      let run = `sha256:${must(await core.digestJson({ type, version: "0.3", repoId }))}`;
      for (const digest of digests) run = `sha256:${await core.sha256Hex(`["${run}","${digest}"]`)}`;
      return run;
    };
    const kinds = (...names: string[]) => log.entries.filter(({ artifact }: any) => names.includes(artifact.kind)).map(({ digest }: any) => digest);
    const fingerprint = core.computeStateFingerprint(state);
    expect(fingerprint.durableOrderDigest).toBe(await chain("bedstone.durable-order", [...state.durableOrder]));
    expect(fingerprint.governanceDigest).toBe(await chain("bedstone.governance", kinds("policy", "delegation", "revocation")));
    expect(fingerprint.recordsDigest).toBe(await chain("bedstone.records", kinds("record")));
    const { stateFingerprint, ...rest } = fingerprint;
    expect(stateFingerprint).toBe(`sha256:${must(await core.digestJson({ type: "bedstone.state", ...rest }))}`);
  });
});

describe("restoring a stored log", () => {
  const recordedOf = (state: core.RepositoryState): core.RecordedEntry[] => {
    const values = new Map(state.fingerprints.map((at) => [at.seq, at.values]));
    return state.log.map(({ seq, digest, artifact }) => ({ seq, digest, artifact, ...(values.has(seq) ? { fingerprint: values.get(seq)! } : {}) }));
  };

  it.each(SEEDS)("gives the state that verification gives, now and after more artifacts (seed %i)", async (seed) => {
    const log = await grow(seed, 40);
    await log.push("revocation", { keyIds: ["auditor"], reason: "lost" });
    const restored = await core.restoreRepository(recordedOf(await kit.stateOf(log)));
    expect(restored).toStrictEqual(await kit.stateOf(log));
    await log.record();
    await log.commit({ files: { "README.md": "after\n" } });
    for (const { seq, artifact } of log.entries.slice(-2)) {
      await core.appendArtifact(restored, must(await core.verifyCandidate(restored, artifact)), seq);
    }
    expect(restored).toStrictEqual(await kit.stateOf(log));
  });

  it("refuses a log and fingerprints that do not fit together", async () => {
    const entries = recordedOf(await kit.stateOf(await grow(3, 30)));
    const last = entries.findLastIndex(({ fingerprint }) => fingerprint);
    const edit = (change: Partial<core.FingerprintValues>) =>
      entries.map((entry, at) => (at === last ? { ...entry, fingerprint: { ...entry.fingerprint!, ...change } } : entry));
    const { fingerprint: _, ...bare } = entries[last]!;
    expect(await core.restoreRepository(entries)).toBeDefined();
    for (const broken of [
      [],
      entries.slice(1),
      entries.with(last, bare),
      edit({ refsDigest: `sha256:${"0".repeat(64)}` }),
      edit({ stateFingerprint: `sha256:${"0".repeat(64)}` }),
      edit({ durableCount: entries[last]!.fingerprint!.durableCount + 1 }),
    ]) expect(await core.restoreRepository(broken)).toBeUndefined();
  });
});

describe("decision order", () => {
  it("gives every arrival order of the same decisions one result", async () => {
    const pick = random(7);
    for (let round = 0; round < 10; round++) {
      const log = await base({ keys: { second: { roles: ["approver", "promoter"], approvalScopes: ["security"] } }, approvalGates: [{ scope: "security", k: 1 + pick(2) }] });
      const stage = await log.stage();
      const votes: any[] = [];
      for (let i = 0; i < 5; i++) {
        votes.push(await log.make("approval", log.approvalBody(stage, { comment: String(i), decision: pick(2) ? "approved" : "rejected", ...(pick(4) ? { scope: "security" } : {}) }), { by: pick(2) ? "reviewer" : "second", at: log.now + 1000 * (1 + pick(3)) }));
      }
      const approvals = votes.filter(({ artifact }) => artifact.decision === "approved").map(({ digest }) => digest);
      const promote = await log.make("promote", await log.promoteBody(stage, approvals.length ? { approvals } : {}), { at: log.now + 10_000 });
      const results = new Set<string>();
      for (let order = 0; order < 6; order++) {
        const arrived = log.clone();
        [...votes].map((vote) => [pick(1000), vote]).sort(([a], [b]) => a - b).forEach(([, vote]) => arrived.add(vote));
        const state = await kit.stateOf(arrived);
        results.add(JSON.stringify([must(core.evaluateStageGates(state, stage, log.now + 10_000)), await core.verifyCandidate(state, promote.artifact)]));
      }
      expect(results.size).toBe(1);
    }
  });
});
