import { describe, expect, it } from "vitest";
import {
  ControlledBlobStore,
  codeOf,
  count,
  createGate,
  createRepo,
  expectIntactLog,
  makeRevocation,
  must,
  post,
  push,
  randomBytes,
  refusal,
  sleep,
  startHarness,
  sync,
  type Repo,
} from "./fixtures.js";

const GATED = { approvalGates: [{ scope: "security", k: 1, refs: ["main"] }] };

/** Holds the first signature check that starts after this call, until `open()`. Access tokens are checked with HMAC. */
function holdNextVerification(t: { onTestFinished(run: () => void): void }) {
  const gate = createGate();
  const { verify } = crypto.subtle;
  let isFirst = true;
  t.onTestFinished(() => void Object.assign(crypto.subtle, { verify }));
  Object.assign(crypto.subtle, {
    verify: async (...args: any[]) => {
      if (args[0] !== "HMAC" && isFirst) {
        isFirst = false;
        await gate.pass();
      }
      return (verify as any).apply(crypto.subtle, args);
    },
  });
  return gate;
}

describe("concurrent writers", () => {
  it("admits all 25 agents that stage at the same moment", async (t) => {
    const agents = Array.from({ length: 25 }, (_, i) => `agent-${i}`);
    const repo = await createRepo(await startHarness(t), { keys: Object.fromEntries(agents.map((id) => [id, ["stage"]])) });
    const { log } = repo;
    const stages = await Promise.all(
      agents.map(async (by, i) => log.make("stage", await log.stageBody({ files: { "README.md": `proposal ${i % 5}\n` } }), { by })),
    );
    for (const bytes of log.blobs.values()) must(await repo.actions.putBlob(bytes));
    const results = await Promise.all(stages.map(({ artifact }) => post(repo, artifact)));
    expect(results.map(({ status }) => status)).toEqual(Array(25).fill(200));
    const { entries } = must(await repo.actions.getTimeline({ kind: "stage" }));
    expect(entries.map(({ seq }) => seq)).toEqual(Array.from({ length: 25 }, (_, i) => i + 2));
    await expectIntactLog(repo);
  });

  it("lets exactly one of several commits move the head", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const { log } = repo;
    const commits = await Promise.all(
      Array.from({ length: 10 }, async (_, i) => log.make("commit", await log.commitBody({ files: { "README.md": `commit ${i}\n` } }))),
    );
    const codes = (await Promise.all(commits.map((commit) => push(repo, commit)))).map(codeOf);
    expect(codes.sort()).toEqual([...Array(9).fill("HeadMismatch"), "ok"]);
    await expectIntactLog(repo);
  });

  const interferences: readonly (readonly [string, (repo: Repo, stage: string) => Promise<any>, string])[] = [
    ["whose approval is withdrawn", (repo, stage) => repo.log.make("approval", repo.log.approvalBody(stage, { decision: "rejected", scope: "security" }), { by: "reviewer" }), "QuorumNotMet"],
    ["whose approver is revoked", (repo) => makeRevocation(repo, "reviewer"), "QuorumNotMet"],
    ["whose signer is revoked", (repo) => repo.log.make("revocation", { keyIds: ["founder"], reason: "stolen" }, { by: "deputy" }), "KeyRevoked"],
  ];
  for (const [name, interfere, expected] of interferences) {
    it(`CONC-1: refuses a promotion ${name} while its signatures are checked`, async (t) => {
      const repo = await createRepo(await startHarness(t), { ...GATED, keys: { second: { roles: ["approver"], approvalScopes: ["security"] } } });
      const { log } = repo;
      const base = log.heads.main;
      const stage = await log.stage();
      const approval = await log.approve(stage, { scope: "security" });
      await sync(repo);
      const promotion = await log.make("promote", await log.promoteBody(stage, { approvals: [approval] }));
      const change = await interfere(repo, stage);
      const gate = holdNextVerification(t);
      const promoting = push(repo, promotion);
      await gate.waitUntilEntered();
      must(await push(repo, change));
      gate.open();
      expect(refusal(await promoting).code).toBe(expected);
      expect(must(await repo.actions.getRefs()).refs).toEqual([{ ref: "main", mode: "tree", head: base }]);
      await expectIntactLog(repo);
    });
  }

  it("still promotes when unrelated writes land while its signatures are checked", async (t) => {
    const repo = await createRepo(await startHarness(t), GATED);
    const { log } = repo;
    const stage = await log.stage();
    const approval = await log.approve(stage, { scope: "security" });
    await sync(repo);
    const promotion = await log.make("promote", await log.promoteBody(stage, { approvals: [approval] }));
    const unrelated = await Promise.all(Array.from({ length: 12 }, async (_, i) => log.make("stage", await log.stageBody({ summary: `${i}` }), { by: "builder" })));
    const gate = holdNextVerification(t);
    const promoting = push(repo, promotion);
    await gate.waitUntilEntered();
    for (const other of unrelated) must(await push(repo, other));
    gate.open();
    must(await promoting);
    await expectIntactLog(repo);
  });

  it("reads stay consistent while artifacts land", async (t) => {
    const repo = await createRepo(await startHarness(t));
    for (let i = 0; i < 25; i++) await repo.log.stage();
    let writing = true;
    const reading = (async () => {
      let reads = 0;
      while (writing) {
        const [{ entries }, { stages }] = [must(await repo.actions.getTimeline({ kind: "stage" })), must(await repo.actions.getStages())];
        expect(stages.length).toBeGreaterThanOrEqual(entries.length);
        const { atSeq } = must(await repo.actions.getFingerprint());
        expect(atSeq).toBeGreaterThan(stages.length);
        reads++;
      }
      return reads;
    })();
    await sync(repo);
    writing = false;
    expect(await reading).toBeGreaterThan(0);
  });
});

describe("rebuilding", () => {
  it("RIVET-04: finishes although every pass sees a new write, and loses none of them", async (t) => {
    const blobStore = new ControlledBlobStore();
    const repo = await createRepo(await startHarness(t, { blobStore }));
    const { log } = repo;
    await log.commit({ files: { "large.bin": randomBytes(300_000) } });
    await sync(repo);
    const stages = await Promise.all(Array.from({ length: 10 }, async (_, i) => log.make("stage", await log.stageBody({ summary: `${i}` }), { by: "builder" })));
    const writes: Promise<any>[] = [];
    blobStore.handlers.get = async () => {
      const stage = stages[writes.length];
      if (stage === undefined) return;
      writes.push(push(repo, stage));
      await sleep(400);
    };
    must(await repo.admin.verifyAndRebuild());
    blobStore.handlers = {};
    expect(writes.length).toBeGreaterThan(0);
    for (const result of await Promise.all(writes)) must(result);
    expect(must(await repo.actions.getStages()).stages).toHaveLength(writes.length);
    await expectIntactLog(repo);
  });
});

describe("restart", () => {
  it("resumes a repository from its database on another runner", async (t) => {
    const blobStore = new ControlledBlobStore();
    const before = await startHarness(t, { blobStore });
    const repo = await createRepo(before);
    const { log } = repo;
    await log.commit({ files: { "large.bin": randomBytes(300_000) } });
    await log.stage();
    await sync(repo);
    const held = { state: must(await repo.actions.getState()), at: must(await repo.actions.getFingerprint()) };
    await before.registry.shutdown();

    const after = await startHarness(t, { blobStore });
    const handle = (token: string) => after.client.bedstone.getOrCreate([repo.key], { params: { token } });
    const resumed = { ...repo, clock: after.clock, actions: handle(repo.token), admin: handle(await repo.mint({ scopes: ["admin"] })) } as Repo;
    expect({ state: must(await resumed.actions.getState()), at: must(await resumed.actions.getFingerprint()) }).toEqual(held);
    await log.commit();
    await sync(resumed);
    expect(await count(resumed, "artifacts")).toBe(4);
    await expectIntactLog(resumed);
  });
});
