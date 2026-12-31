import { decodeBundle, generateEd25519KeyPair, verifyRepository } from "@bedstone/core";
import { describe, expect, it } from "vitest";
import {
  ControlledBlobStore,
  count,
  createGate,
  createRepo,
  HOUR_MS,
  makeCommit,
  makeDecision,
  makePromote,
  makeStage,
  makeTree,
  mint,
  MINUTE_MS,
  must,
  postArtifact,
  randomBytes,
  refusal,
  request,
  startHarness,
  submit,
  ungated,
  waitFor,
  type Repo,
} from "./fixtures.js";

const LARGE = 300_000;

async function expectIntactLog(repo: Repo): Promise<void> {
  const decoded = must(await decodeBundle(must(await repo.handle.exportBundle({ token: repo.token })).ndjson));
  must(
    await verifyRepository(
      {
        expectedBedstoneId: repo.bedstoneId,
        artifacts: decoded.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
      },
      { verifyBlobs: true, ports: { blobs: decoded.blobStore } },
    ),
  );
  expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
}

describe("concurrent writers", () => {
  it("admits all 25 agents that stage at the same moment", async (t) => {
    const pairs = await Promise.all(Array.from({ length: 25 }, () => generateEd25519KeyPair()));
    const repo = await createRepo(await startHarness(t), {
      policy: (base) => ({
        ...base,
        signers: {
          ...base.signers,
          ...Object.fromEntries(
            pairs.map((pair, i) => [
              `agent-${i}`,
              { id: `agent-${i}`, algorithm: "ed25519" as const, public_key: pair.publicKeyBase64Url, roles: ["stage" as const] },
            ]),
          ),
        },
      }),
    });
    const proposals = await Promise.all(
      pairs.map(async (pair, i) => {
        const tree = await makeTree({ "README.md": `proposal ${i % 5}\n` });
        return { tree, artifact: await makeStage(repo, `s-${i}`, tree, { signer: { pair, id: `agent-${i}` } }) };
      }),
    );
    const results = await Promise.all(
      proposals.map(({ artifact, tree }) => postArtifact(repo, artifact, tree.blobs, repo.stageToken)),
    );
    expect(results.map((r) => r.status)).toEqual(Array(25).fill(201));
    expect(new Set(results.map((r) => r.body.value.seq)).size).toBe(25);

    const activity = must(await repo.handle.getProposalActivity({ token: repo.telemetryToken }));
    expect(activity).toMatchObject({ admittedStages: 25, verifiedSubmissions: 25, distinctSigners: 25, distinctProposedTrees: 5, partial: false });
    expect(activity.proposalGroups.map((group) => group.admittedStages)).toEqual([5, 5, 5, 5, 5]);
    await expectIntactLog(repo);
  });

  it("lets exactly one of several commits move the head", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const commits = await Promise.all(
      Array.from({ length: 10 }, async (_, i) => {
        const tree = await makeTree({ "README.md": `commit ${i}\n` });
        return { tree, artifact: await makeCommit(repo, tree, repo.incDigest, `commit ${i}`) };
      }),
    );
    const results = await Promise.all(commits.map(({ artifact, tree }) => submit(repo, artifact, tree.blobs)));
    expect(results.filter((r) => r.ok)).toHaveLength(1);
    for (const result of results) if (!result.ok) expect(result.error.code).toBe("HeadMismatch");
    await expectIntactLog(repo);
  });

  it("CONC-1: refuses a promotion whose approval is withdrawn while it waits on the blob store", async (t) => {
    const blobStore = new ControlledBlobStore();
    const repo = await createRepo(await startHarness(t, { blobStore }));
    const tree = await makeTree({ "large.bin": randomBytes(LARGE) });
    const stage = must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    const approval = must(await submit(repo, await makeDecision(repo, stage.digest, "approved")));

    const gate = createGate();
    blobStore.handlers = { head: gate.pass, get: gate.pass };
    const promoting = submit(repo, await makePromote(repo, stage.digest, tree, [approval.digest]));
    await gate.waitUntilEntered();
    must(await submit(repo, await makeDecision(repo, stage.digest, "rejected")));
    gate.open();
    expect(refusal(await promoting)).toMatchObject({ code: "QuorumNotMet" });
    blobStore.handlers = {};
    expect(must(await repo.handle.getState({ token: repo.token })).refs).toEqual({ main: repo.incDigest });
    await expectIntactLog(repo);
  });

  it("still promotes when unrelated writes land while it waits on the blob store", async (t) => {
    const blobStore = new ControlledBlobStore();
    const repo = await createRepo(await startHarness(t, { blobStore }));
    const tree = await makeTree({ "large.bin": randomBytes(LARGE) });
    const stage = must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    const approval = must(await submit(repo, await makeDecision(repo, stage.digest, "approved")));
    const gate = createGate();
    blobStore.handlers = { head: gate.pass, get: gate.pass };
    const promoting = submit(repo, await makePromote(repo, stage.digest, tree, [approval.digest]));
    await gate.waitUntilEntered();
    for (let i = 0; i < 12; i++) {
      const small = await makeTree({ "a.txt": `${i}\n` });
      must(await submit(repo, await makeStage(repo, `busy-${i}`, small), small.blobs));
    }
    gate.open();
    must(await promoting);
    await expectIntactLog(repo);
  });
});

describe("garbage collection", () => {
  it("GC-1: keeps a blob that an export has pinned, and collects it afterwards", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore, outbox: "enabled" });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "large.bin": randomBytes(LARGE) });
    const sha = tree.tree["large.bin"]!.sha256;
    const stageArtifact = await makeStage(repo, "s", tree, { extra: { ttl_ms: MINUTE_MS } });
    const stage = must(await submit(repo, stageArtifact, tree.blobs));

    const gate = createGate();
    blobStore.handlers = { get: gate.pass };
    const exporting = request(repo, "/bundle").then((response) => response.text());
    await gate.waitUntilEntered();
    harness.clock.advance(2 * MINUTE_MS);
    expect(must(await repo.handle.gcStages({ token: repo.token }))).toMatchObject({
      deletedStages: [stage.digest],
      deletedExternalBlobs: [],
    });
    expect(blobStore.has(sha)).toBe(true);
    expect(await count(repo, "uploaded_blobs WHERE sha256 = ?", sha)).toBe(1);
    gate.open();
    expect(must(await decodeBundle(await exporting)).blobs.has(sha)).toBe(true);

    blobStore.handlers = { delete: async () => Promise.reject(new Error("store is down")) };
    expect(must(await repo.handle.gcStages({ token: repo.token })).deletedExternalBlobs).toEqual([]);
    expect(await count(repo, "uploaded_blobs WHERE sha256 = ?", sha)).toBe(1);
    blobStore.handlers = {};
    expect(must(await repo.handle.gcStages({ token: repo.token })).deletedExternalBlobs).toEqual([sha]);
    expect(blobStore.has(sha)).toBe(false);
    expect(await count(repo, "uploaded_blobs")).toBe(0);

    expect(refusal(await submit(repo, stageArtifact, tree.blobs))).toMatchObject({ code: "BindingMismatch", field: "digest" });
    expect(blobStore.has(sha)).toBe(false);
    expect(await count(repo, "gc_stage_tombstones")).toBe(1);
    expect(await count(repo, "event_outbox WHERE delivered_at IS NULL")).toBe(2);
    await expectIntactLog(repo);
  });

  it("records an upload before the store sees it and forgets it only once it is gone", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "large.bin": randomBytes(LARGE) });
    const sha = tree.tree["large.bin"]!.sha256;
    let trackedAtPut = -1;
    blobStore.handlers = {
      put: async () => {
        trackedAtPut = await count(repo, "uploaded_blobs WHERE sha256 = ?", sha);
        throw new Error("store is down");
      },
    };
    const artifact = await makeStage(repo, "s", tree);
    expect((await submit(repo, artifact, tree.blobs)).ok).toBe(false);
    expect(trackedAtPut).toBe(1);
    expect(await count(repo, "uploaded_blobs WHERE sha256 = ?", sha)).toBe(1);
    expect(await count(repo, "stages")).toBe(0);
    blobStore.handlers = {};
    must(await submit(repo, artifact, tree.blobs));
    expect(await count(repo, "uploaded_blobs")).toBe(0);

    const orphan = randomBytes(LARGE);
    const { sha256 } = must(await repo.handle.putBlob({ bytes: orphan, token: repo.token }));
    must(await repo.handle.gcStages({ token: repo.token }));
    expect(blobStore.has(sha256)).toBe(true);
    harness.clock.advance(HOUR_MS + 1);
    const token = await mint(repo.bedstoneId, ["promote"], { nowMs: harness.clock.now() });
    expect(must(await repo.handle.gcStages({ token })).deletedExternalBlobs).toEqual([sha256]);
    expect(blobStore.has(sha256)).toBe(false);
  });

  it("expires a stage on schedule, without a request", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree, { extra: { ttl_ms: 2_000 } }), tree.blobs));
    const { nextAlarmAt } = must(await repo.handle.getResources({ token: repo.token }));
    expect(nextAlarmAt).not.toBeNull();
    await repo.handle.bedstoneCleanup();
    expect(await count(repo, "stages")).toBe(1);
    await waitFor("the scheduled cleanup", async () => (await count(repo, "stages")) === 0);
    expect(await count(repo, "gc_stage_tombstones")).toBe(1);
    await waitFor("the alarm to clear", async () => must(await repo.handle.getResources({ token: repo.token })).nextAlarmAt === null);
  });

  it("keeps repositories in one blob store apart", async (t) => {
    const blobStore = new ControlledBlobStore();
    const harness = await startHarness(t, { blobStore });
    const first = await createRepo(harness, { files: { "large.bin": randomBytes(LARGE) } });
    const copy = harness.client.bedstone.getOrCreate([`copy-${crypto.randomUUID()}`]);
    must(await copy.submitArtifact({ artifact: first.inception, blobs: first.init.blobs, token: first.token }));
    expect(blobStore.inner.keys()).toHaveLength(2);
  });
});

describe("restart", () => {
  it("resumes a repository from its database", async (t) => {
    const blobStore = new ControlledBlobStore();
    const before = await startHarness(t, { blobStore });
    const repo = await createRepo(before, { policy: ungated, files: { "large.bin": randomBytes(LARGE) } });
    await before.registry.shutdown();

    const after = await startHarness(t, { blobStore });
    const resumed = { ...repo, handle: after.client.bedstone.getOrCreate([repo.key]) } as Repo;
    const tree = await makeTree({ "README.md": "after restart\n" });
    must(await submit(resumed, await makeCommit(resumed, tree), tree.blobs));
    expect(await count(resumed, "artifacts")).toBe(2);
    await expectIntactLog(resumed);
  });
});
