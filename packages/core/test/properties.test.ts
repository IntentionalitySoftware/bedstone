import { describe, expect, it, vi } from "vitest";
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

describe("restoring a log that is not the one that was verified", () => {
  const recordedOf = (state: core.RepositoryState): core.RecordedEntry[] => {
    const values = new Map(state.fingerprints.map((at) => [at.seq, at.values]));
    return state.log.map(({ seq, digest, artifact }) => ({ seq, digest, artifact, ...(values.has(seq) ? { fingerprint: values.get(seq)! } : {}) }));
  };
  const zero = `sha256:${"0".repeat(64)}`;

  it("holds every recorded fingerprint to its place, its form, and its count of durable artifacts", async () => {
    const entries = recordedOf(await kit.stateOf(await grow(5, 40)));
    expect(await core.restoreRepository(entries)).toBeDefined();
    const recorded = entries.flatMap((entry, at) => (entry.fingerprint ? [at] : []));
    expect(recorded.length).toBeGreaterThan(6);
    for (const at of recorded) {
      const { fingerprint } = entries[at]!;
      const { refsDigest: _, ...short } = fingerprint!;
      for (const [what, changed] of [
        ["a count that is one more", { ...fingerprint!, durableCount: fingerprint!.durableCount + 1 }],
        ["a count that is one less", { ...fingerprint!, durableCount: fingerprint!.durableCount - 1 }],
        ["a count that is no integer", { ...fingerprint!, durableCount: String(fingerprint!.durableCount) }],
        ["a digest that is no string", { ...fingerprint!, governanceDigest: 7 }],
        ["a member that is missing", short],
        ["no object", "none"],
        ["null", null],
      ] as const) {
        const edited = entries.with(at, { ...entries[at]!, fingerprint: changed as never });
        expect([at, what, (await core.restoreRepository(edited)) === undefined]).toEqual([at, what, true]);
      }
      // A fingerprint that is missing where the artifact led to one.
      const { fingerprint: __, ...bare } = entries[at]!;
      expect(await core.restoreRepository(entries.with(at, bare))).toBeUndefined();
    }
    // A fingerprint that an artifact without one did not lead to.
    const plain = entries.findIndex(({ fingerprint }) => !fingerprint);
    expect(plain).toBeGreaterThan(0);
    expect(await core.restoreRepository(entries.with(plain, { ...entries[plain]!, fingerprint: entries[plain - 1]!.fingerprint ?? entries[0]!.fingerprint! }))).toBeUndefined();
    // The last one is held to the state itself.
    const last = recorded.at(-1)!;
    for (const change of [{ stateFingerprint: zero }, { durableOrderDigest: zero }, { governanceDigest: zero }, { recordsDigest: zero }, { refsDigest: zero }]) {
      const edited = entries.with(last, { ...entries[last]!, fingerprint: { ...entries[last]!.fingerprint!, ...change } });
      expect([Object.keys(change)[0], (await core.restoreRepository(edited)) === undefined]).toEqual([Object.keys(change)[0], true]);
    }
  });

  it("computes no recorded fingerprint again, so a long log costs the digests of a short one", async () => {
    const digests = async (commits: number): Promise<number> => {
      const log = await base();
      for (let i = 0; i < commits; i++) await log.commit({ files: { "README.md": `# ${i}\n` } });
      const state: core.RepositoryState = await kit.stateOf(log);
      const entries = recordedOf(state);
      expect(entries.filter(({ fingerprint }) => fingerprint)).toHaveLength(commits + 1);
      const counted = vi.spyOn(globalThis.crypto.subtle, "digest");
      try {
        expect(await core.restoreRepository(entries)).toStrictEqual(state);
        return counted.mock.calls.length;
      } finally {
        counted.mockRestore();
      }
    };
    const short = await digests(2);
    expect(short).toBeGreaterThan(0);
    expect(short).toBeLessThan(16);
    expect(await digests(60)).toBe(short);
  });

  it("leaves a digest in an earlier fingerprint to the caller, who knows whether the rows are the stored ones", async () => {
    const state: core.RepositoryState = await kit.stateOf(await grow(5, 40));
    const entries = recordedOf(state);
    const recorded = entries.flatMap((entry, at) => (entry.fingerprint ? [at] : []));
    const at = recorded[recorded.length >> 1]!;
    const edited = entries.with(at, { ...entries[at]!, fingerprint: { ...entries[at]!.fingerprint!, stateFingerprint: zero } });
    // The state that comes back has the fingerprints it was given. A digest over the rows, as a host keeps, tells them apart.
    const restored = await core.restoreRepository(edited);
    expect(restored?.fingerprints.find(({ seq }) => seq === entries[at]!.seq)?.values.stateFingerprint).toBe(zero);
    expect(core.computeStateFingerprint(restored!)).toEqual(core.computeStateFingerprint(state));
  });

  it("checks the fingerprint of a log with one artifact", async () => {
    const [first] = recordedOf(await kit.stateOf(await base()));
    expect(await core.restoreRepository([first!])).toBeDefined();
    const { fingerprint, ...bare } = first!;
    expect(await core.restoreRepository([bare])).toBeUndefined();
    expect(await core.restoreRepository([{ ...bare, fingerprint: { ...fingerprint!, stateFingerprint: zero } }])).toBeUndefined();
    expect(await core.restoreRepository([{ ...bare, fingerprint: { ...fingerprint!, refsDigest: zero } }])).toBeUndefined();
  });

  it("takes only positions from 1 that increase", async () => {
    const entries = recordedOf(await kit.stateOf(await grow(7, 12)));
    const renumber = (seqs: (seq: number, at: number) => number) => entries.map((entry, at) => ({ ...entry, seq: seqs(entry.seq, at) }));
    expect(await core.restoreRepository(renumber((seq) => seq * 3))).toBeDefined();
    for (const broken of [
      renumber((seq) => seq - 1),
      renumber((seq, at) => (at === 0 ? 0 : seq)),
      renumber((seq, at) => (at === 4 ? seq - 1 : seq)),
      renumber((seq, at) => (at === 4 ? seq + 2 : seq)),
      renumber((seq, at) => (at === 2 ? -1 : seq)),
      renumber((seq, at) => (at === 2 ? seq + 0.5 : seq)),
      renumber((seq, at) => (at === 2 ? Number.NaN : seq)),
      renumber((seq, at) => (at === 2 ? (String(seq) as never) : seq)),
    ]) expect(await core.restoreRepository(broken)).toBeUndefined();
  });

  it("returns undefined and does not throw, whatever the entries are", async () => {
    const log = await base();
    const stage = await log.stage({ files: { "a.txt": "a\n" } });
    await log.approve(stage);
    await log.promote(stage);
    await log.commit({ files: { "b.txt": "b\n" } });
    await log.record({ targets: [stage] });
    const entries = recordedOf(await kit.stateOf(log));
    expect(await core.restoreRepository(entries)).toBeDefined();
    const restores = async (log: readonly core.RecordedEntry[]): Promise<boolean> => (await core.restoreRepository(log)) !== undefined;
    // Without one of its artifacts, a later one refers to something that is not there or leads to another fingerprint.
    // Without its last artifact a log is an earlier log, which only the caller can tell from the whole one.
    for (let at = 1; at < entries.length - 1; at++) expect([at, await restores(entries.toSpliced(at, 1))]).toEqual([at, false]);
    expect(await restores(entries.slice(0, -1))).toBe(true);
    // Two durable artifacts in the other order lead to another durable order.
    for (let at = 0; at < entries.length - 1; at++) {
      if (!entries[at]!.fingerprint || !entries[at + 1]!.fingerprint) continue;
      const swapped = entries.with(at, entries[at + 1]!).with(at + 1, entries[at]!).map((entry, i) => ({ ...entry, seq: i + 1 }));
      expect([at, await restores(swapped)]).toEqual([at, false]);
    }
    const twice = [...entries, { ...entries.at(-1)!, seq: entries.at(-1)!.seq + 1 }];
    expect(await core.restoreRepository(twice)).toBeUndefined();
    const garbage: readonly unknown[] = [
      [null],
      [undefined],
      ["entry"],
      [{}],
      [{ seq: 1 }],
      [{ seq: 1, digest: "a".repeat(64), artifact: null }],
      [{ seq: 1, digest: "a".repeat(64), artifact: { kind: "inception" } }],
      [entries[0], null],
      [entries[0], { seq: 2, digest: "b".repeat(64), artifact: { kind: "commit", refMode: "tree", ref: "main", parents: ["b".repeat(64)], treeDelta: { set: {} } } }],
      [entries[0], { seq: 2, digest: "b".repeat(64), artifact: { kind: "promote", refMode: "tree", ref: "main", sourceStages: ["c".repeat(64)] } }],
      [entries[0], { seq: 2, digest: "b".repeat(64), artifact: { kind: "approval", targetDigest: "c".repeat(64) }, fingerprint: "none" }],
      [entries[0], { seq: 2, digest: "b".repeat(64), artifact: { kind: "revocation", policyRef: "c".repeat(64), keyIds: ["founder"] } }],
      [entries[0], { seq: 2, digest: 7, artifact: entries[1]!.artifact }],
      { [Symbol.iterator]: () => ({ next: () => { throw new TypeError("the storage is gone"); } }) },
    ];
    for (const [at, broken] of garbage.entries()) {
      expect([at, (await core.restoreRepository(broken as never)) === undefined]).toEqual([at, true]);
    }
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
