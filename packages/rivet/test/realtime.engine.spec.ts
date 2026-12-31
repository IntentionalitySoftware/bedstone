import { describe, expect, it } from "vitest";
import type { BedstoneRealtimeEvent } from "../src/index.js";
import {
  createRepo,
  makeDecision,
  makePromote,
  makeStage,
  makeTree,
  must,
  postArtifact,
  refusal,
  sleep,
  startHarness,
  submit,
  waitFor,
  type Harness,
  type Repo,
} from "./fixtures.js";

function subscribe(harness: Harness, repo: Repo, token: string | undefined) {
  const events: BedstoneRealtimeEvent[] = [];
  const connection = harness.client.bedstone
    .getOrCreate([repo.key], { params: token === undefined ? {} : { token } })
    .connect();
  connection.on("bedstone:event", (event) => void events.push(event as BedstoneRealtimeEvent));
  return { events, connection };
}

describe("realtime events", () => {
  it("tells readers about commits, and no one else", async (t) => {
    const harness = await startHarness(t, { broadcastEvents: true });
    const repo = await createRepo(harness);
    const reader = subscribe(harness, repo, repo.readToken);
    const refused = [undefined, repo.stageToken].map((token) => subscribe(harness, repo, token));
    await reader.connection.getResources({ token: repo.token });
    await sleep(500);

    const tree = await makeTree({ "a.txt": "private contents\n" });
    const posted = await postArtifact(repo, await makeStage(repo, "private summary", tree), tree.blobs);
    const stageDigest = posted.body.value.digest as string;
    refusal(await submit(repo, await makePromote(repo, stageDigest, tree)));
    const approval = must(await submit(repo, await makeDecision(repo, stageDigest, "approved")));
    const promoted = must(await submit(repo, await makePromote(repo, stageDigest, tree, [approval.digest])));

    await waitFor("three events", () => reader.events.length >= 3);
    await sleep(200);
    expect(reader.events).toEqual([
      { kind: "stage", digest: stageDigest, ref: "main", stageDigest, checkpointVersion: null },
      { kind: "approval", digest: approval.digest, ref: null, stageDigest, checkpointVersion: null },
      { kind: "promote", digest: promoted.digest, ref: "main", stageDigest, checkpointVersion: null },
    ]);
    expect(JSON.stringify(reader.events)).not.toContain("private");
    for (const { events } of refused) expect(events).toEqual([]);
    for (const { connection } of [reader, ...refused]) await connection.dispose();
  });

  it("stays silent unless enabled", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness);
    const reader = subscribe(harness, repo, repo.readToken);
    await reader.connection.getResources({ token: repo.token });
    const tree = await makeTree({ "a.txt": "a\n" });
    must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    await sleep(500);
    expect(reader.events).toEqual([]);
    await reader.connection.dispose();
  });
});

describe("typed actions", () => {
  it("refuse unknown fields, wrong types, and test-only overrides", async (t) => {
    const repo = await createRepo(await startHarness(t));
    const call = (name: string, input: unknown) =>
      (repo.handle as unknown as Record<string, (input: unknown) => Promise<any>>)[name]!(input);
    for (const [name, input] of [
      ["gcStages", { token: repo.token, nowMs: 9e12 }],
      ["gcStages", { token: repo.token, orphanBlobGraceMs: 0 }],
      ["submitArtifact", { token: repo.token, artifact: {}, enforceClockWindow: false }],
      ["getBlob", { token: repo.token }],
      ["getHistory", { token: repo.token, limit: "5" }],
      ["putBlob", { token: repo.token, bytes: "text" }],
      ["getState", "nonsense"],
    ] as const) {
      expect([name, refusal(await call(name, input))]).toMatchObject([name, { code: "InvalidManifest" }]);
    }
    expect((await call("getState", undefined)).ok).toBe(false);
  });
});
