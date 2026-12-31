import { describe, expect, it } from "vitest";
import { createBedstoneActor, ResourceLimitsConfigError, type BedstoneResourceLimits, type TelemetryThresholdNotification } from "../src/index.js";
import {
  count,
  createRepo,
  makeCommit,
  makeEmergencyRevocation,
  makeStage,
  makeTree,
  must,
  postArtifact,
  randomBytes,
  refusal,
  request,
  requestJson,
  startHarness,
  submit,
  ungated,
  waitFor,
  type Repo,
} from "./fixtures.js";

async function telemetryRows(repo: Repo): Promise<number[]> {
  return Promise.all(
    ["telemetry_windows", "telemetry_window_signers", "telemetry_proposal_groups"].map((table) => count(repo, table)),
  );
}

describe("resource limits", () => {
  it("refuses a misspelled or mistyped limit when the actor is defined", () => {
    for (const resourceLimits of [{ maxOpenStages: 5 }, { maxTreeFiles: "5" }, { bandThresholds: { high: 1 } }]) {
      expect(() => createBedstoneActor({ resourceLimits: resourceLimits as BedstoneResourceLimits })).toThrow(ResourceLimitsConfigError);
    }
  });

  it("answers 413 and 429 with typed errors", async (t) => {
    const harness = await startHarness(t, {
      resourceLimits: { maxBlobRequestBytes: 10_000, signerMaxWritesPerWindow: 2 },
    });
    const repo = await createRepo(harness, { policy: ungated });
    const large = await requestJson(repo, "/blobs", { method: "PUT", body: new Uint8Array(randomBytes(20_000)) });
    expect([large.status, large.body.error.code]).toEqual([413, "PayloadTooLarge"]);

    const statuses = [];
    let last;
    for (let i = 0; i < 3; i++) {
      const tree = await makeTree({ "a.txt": `${i}\n` });
      last = await postArtifact(repo, await makeStage(repo, `s-${i}`, tree), tree.blobs);
      statuses.push(last.status);
    }
    expect(statuses).toEqual([201, 201, 429]);
    expect(last!.body.error).toMatchObject({ code: "RateLimited", scope: "signer" });
    expect(Number(last!.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  it("pauses stages, then all but recovery writes, as storage fills", async (t) => {
    const roomy = await startHarness(t);
    const repo = await createRepo(roomy, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "before", tree), tree.blobs));
    const { databaseSizeBytes } = must(await repo.handle.getResources({ token: repo.token }));
    await roomy.registry.shutdown();
    const reopen = async (resourceLimits: BedstoneResourceLimits) => {
      const harness = await startHarness(t, { resourceLimits });
      return { harness, repo: { ...repo, handle: harness.client.bedstone.getOrCreate([repo.key]) } as Repo };
    };

    const constrained = await reopen({
      operatingStorageBudgetBytes: Math.ceil(databaseSizeBytes / 0.87),
      recoveryReserveBytes: 1,
    });
    const paused = await postArtifact(constrained.repo, await makeStage(repo, "constrained", tree), tree.blobs);
    expect([paused.status, paused.headers.get("x-bedstone-capacity-band")]).toEqual([507, "constrained"]);
    expect(paused.body.error).toMatchObject({ code: "CapacityExceeded", resource: "storage", retryable: true });
    await constrained.harness.registry.shutdown();

    const critical = await reopen({
      operatingStorageBudgetBytes: Math.ceil(databaseSizeBytes * 1.9),
      recoveryReserveBytes: Math.floor(databaseSizeBytes * 0.94),
    });
    const rows = await telemetryRows(critical.repo);
    for (let i = 0; i < 3; i++) {
      expect(refusal(await submit(critical.repo, await makeCommit(repo, tree), tree.blobs))).toMatchObject({
        code: "CapacityExceeded",
        capacityBand: "critical",
      });
    }
    expect(await telemetryRows(critical.repo)).toEqual(rows);
    must(await submit(critical.repo, await makeEmergencyRevocation(repo)));
    expect((await request(critical.repo, "/bundle")).status).toBe(200);
  });
});

describe("observer telemetry", () => {
  it("counts proposals and refusals without touching the repository", async (t) => {
    const crossed: TelemetryThresholdNotification[] = [];
    const harness = await startHarness(t, {
      telemetryThreshold: {
        thresholds: { minAdmittedStages: 2 },
        onTelemetryThreshold: (notification) => void crossed.push(notification),
      },
    });
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "secret contents\n" });
    const first = await makeStage(repo, "s-1", tree);
    const { digest } = must(await submit(repo, first, tree.blobs));
    must(await submit(repo, await makeStage(repo, "s-2", tree), tree.blobs));
    refusal(await submit(repo, first, tree.blobs));
    expect((await postArtifact(repo, first, tree.blobs, null)).status).toBe(403);

    const activity = await requestJson(repo, "/telemetry/proposal-activity", {}, repo.telemetryToken);
    expect(activity.body.value).toMatchObject({
      type: "proposal_activity",
      admittedStages: 2,
      exactRetries: 1,
      distinctSigners: 1,
      preAuthRefusals: 1,
      proposalGroups: [{ targetRef: "main", admittedStages: 2, exactRetries: 1 }],
    });
    expect(JSON.stringify(activity.body)).not.toContain("secret");
    await waitFor("the threshold callback", () => crossed.length > 0);
    expect(crossed).toHaveLength(1);

    const asOfMs = harness.clock.now();
    const snapshot = async () => ({
      ndjson: must(await repo.handle.exportBundle({ token: repo.token })).ndjson,
      explained: JSON.stringify(must(await repo.handle.explainArtifact({ subject: digest, asOfMs, token: repo.token }))),
    });
    const before = await snapshot();
    expect(before.ndjson).not.toContain("proposal_activity");
    const purged = must(await repo.handle.purgeTelemetry({ token: repo.telemetryToken }));
    expect(purged.purgedWindows).toBeGreaterThan(0);
    expect(await snapshot()).toEqual(before);
    expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
    expect(must(await repo.handle.getProposalActivity({ token: repo.telemetryToken })).admittedStages).toBe(0);
  });
});
