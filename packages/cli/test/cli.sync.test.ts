import { readFile, stat } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import { applyDelta, decodeBundle, encodeBundle, stateAt, verifyBundle, verifyRepository, type Result } from "@bedstone/core";
import type { KeyFile } from "../src/index.js";
import { TestHost } from "./support/host.js";
import { Workspace, type Appended } from "./support/workspace.js";

interface Synced {
  readonly cursor: { readonly logId: string; readonly seq: number };
  readonly appliedCount: number;
  readonly attestedThroughSeq: number;
  readonly fingerprint: { readonly stateFingerprint: string };
}

let work: Workspace;
let host: TestHost;
let remote: readonly string[];

async function start(checkpointKey?: KeyFile): Promise<void> {
  host = new TestHost({ now: () => work.now, ...(checkpointKey ? { checkpointKey } : {}) });
  work.fetch = host.fetch;
  remote = ["--remote", host.url()];
}

beforeEach(async () => {
  work = await Workspace.create();
  await start();
});

const note = (body: string): Promise<Appended> =>
  work.json<Appended>(["record", "--topic", "note", "--payload", JSON.stringify({ body }), ...remote]);
const sync = (...args: string[]): Promise<Synced> => work.json<Synced>(["sync", "--dir", "mirror", ...remote, ...args]);
const syncFailure = (...args: string[]): ReturnType<Workspace["failure"]> => work.failure(["sync", "--dir", "mirror", ...remote, ...args]);
const storedLog = (): Promise<string> => readFile(work.path("mirror/.bedstone/log.ndjson"), "utf8");

describe("sync", () => {
  it("starts with the whole log, then asks only for what follows its cursor", async () => {
    await work.write("seed/a.txt", "a\n");
    await work.json(["init", "--initial-dir", "seed", ...remote]);
    const first = await sync();
    expect(first).toMatchObject({ cursor: { logId: "ab".repeat(16), seq: 1 }, appliedCount: 1, attestedThroughSeq: 0 });

    await note("one");
    await work.write("b.txt", "b\n");
    const stage = await work.json<Appended>(["stage", "--file", "b.txt", ...remote]);
    await work.json(["promote", stage.digest, ...remote]);
    host.forget();
    const second = await sync();
    expect(second).toMatchObject({ cursor: { seq: 4 }, appliedCount: 3 });
    expect(host.requests).toHaveLength(1);
    expect(Object.fromEntries(host.requests[0]!.url.searchParams)).toEqual({
      sinceSeq: "1",
      logId: "ab".repeat(16),
      baseStateFingerprint: first.fingerprint.stateFingerprint,
    });

    expect(await sync()).toMatchObject({ cursor: { seq: 4 }, appliedCount: 0 });
    const mirror = ["--dir", "mirror"];
    expect(await work.json(["fingerprint", ...mirror])).toEqual(await work.json(["fingerprint", ...remote]));
    expect(await work.text(["files", "--ref", "main", ...mirror])).toContain("b.txt");
    await work.json(["verify", "mirror", "--expect-fingerprint", second.fingerprint.stateFingerprint]);
  });

  it("drops nothing when a host gave a sequence number to an artifact that the next delta does not hold", async () => {
    await work.json(["init", ...remote]);
    await sync();
    const before = await storedLog();
    host.intercept = () => new Response("not a bundle\n");
    expect((await syncFailure()).code).not.toBe("");
    host.intercept = () => Response.json({ ok: false, error: { code: "ServiceUnavailable", message: "Busy" } }, { status: 503 });
    await syncFailure();
    expect(await storedLog()).toBe(before);
  });

  it("refuses local writes to a copy, because the host numbers its log", async () => {
    await work.json(["init", ...remote]);
    await sync();
    const refused = await work.failure(["record", "--topic", "note", "--dir", "mirror", "--key", ".bedstone/keys/founder.json"]);
    expect(refused.message).toContain("--remote");
  });

  it("notices another log under the same address, and replaces its copy only when told to", async () => {
    await work.json(["init", ...remote]);
    await note("one");
    await sync();
    await note("two");
    await work.json(["export", "--out", "log.ndjson", ...remote]);
    const restored = (await readFile(work.path("log.ndjson"), "utf8")).replace("ab".repeat(16), "cd".repeat(16));
    host.intercept = ({ url }) =>
      url.includes("sinceSeq") ? Response.json({ ok: false, error: { code: "CursorStale", message: "Another log" } }, { status: 409 }) : new Response(restored);
    const stale = await syncFailure();
    expect(stale).toMatchObject({ code: "CursorStale" });
    expect(stale.message).toContain("sync --full");
    expect(await sync("--full")).toMatchObject({ cursor: { logId: "cd".repeat(16), seq: 3 }, appliedCount: 1 });
  });

  it("never replaces its copy with a log that lacks part of it, or with another repository", async () => {
    await work.json(["init", ...remote]);
    await work.json(["export", "--out", "early.ndjson", ...remote]);
    await note("one");
    await sync();
    const before = await storedLog();
    const from = (bundle: string): readonly string[] => ["sync", "--dir", "mirror", "--full", "--bundle", bundle];
    expect((await work.failure(from("early.ndjson"))).code).toBe("HeadMismatch");
    await work.json(["init", "--dir", "other"]);
    await work.json(["export", "--dir", "other", "--out", "other.ndjson"]);
    expect((await work.failure(from("other.ndjson"))).code).toBe("DigestMismatch");
    expect(await storedLog()).toBe(before);
  });

  it("applies delta bundles from files, in order", async () => {
    await work.json(["init", ...remote]);
    await work.json(["export", "--out", "full.ndjson", ...remote]);
    await note("one");
    await note("two");
    await work.json(["export", "--since-seq", "1", "--out", "delta.ndjson", ...remote]);
    await note("three");
    await work.json(["export", "--since-seq", "3", "--out", "later.ndjson", ...remote]);
    const from = (bundle: string): readonly string[] => ["sync", "--dir", "mirror", "--bundle", bundle];
    expect((await work.failure(from("delta.ndjson"))).message).toContain("full bundle first");
    await work.json(from("full.ndjson"));
    expect((await work.failure(from("full.ndjson"))).message).toContain("--full");
    expect((await work.failure(from("later.ndjson"))).code).toBe("CursorStale");
    expect(await work.json(from("delta.ndjson"))).toMatchObject({ cursor: { seq: 3 }, appliedCount: 2 });
    expect(await work.json(from("later.ndjson"))).toMatchObject({ cursor: { seq: 4 }, appliedCount: 1 });
    expect((await work.failure(["verify", "delta.ndjson"])).code).not.toBe("");
  });

  it("keeps the last checkpoint as a pin, and refuses a log that goes back before it", async () => {
    const { keyFile } = await work.json<{ keyFile: string }>(["keygen", "witness"]);
    await start(JSON.parse(await readFile(keyFile, "utf8")) as KeyFile);
    await work.json(["init", ...remote]);
    await work.json(["policy", "admit", "witness", "--roles", "observer", ...remote]);
    await sync();
    expect((await syncFailure("--require-checkpoint")).code).toBe("CheckpointRequired");
    await work.json(["policy", "set", "--checkpoint-keys", "witness", ...remote]);
    expect(await sync("--require-checkpoint")).toMatchObject({ attestedThroughSeq: 3, checkpoint: { checkpointVersion: 1 } });
    await work.json(["export", "--out", "early.ndjson", ...remote]);
    await note("one");
    await note("two");
    host.forget();
    expect(await sync("--require-checkpoint")).toMatchObject({ attestedThroughSeq: 5, checkpoint: { checkpointVersion: 3 } });
    expect(host.requests[0]!.url.searchParams.get("checkpointsAfter")).toBe("1");
    expect(await work.json(["checkpoint", "--dir", "mirror"])).toEqual(await work.json(["checkpoint", ...remote]));
    expect((await work.failure(["sync", "--dir", "mirror", "--full", "--bundle", "early.ndjson"])).code).toBe("HeadMismatch");
  });

  it("refuses a store that someone edited, until it is fetched again", async () => {
    await work.json(["init", ...remote]);
    await note("one");
    await sync();
    const log = await storedLog();
    await work.write("mirror/.bedstone/log.ndjson", log.split("\n").slice(0, 2).join("\n") + "\n");
    expect((await work.failure(["timeline", "--dir", "mirror"])).code).toBe("CorruptProjection");
    expect((await syncFailure()).code).toBe("CorruptProjection");
    await sync("--full");
    expect(await storedLog()).toBe(log);
  });

  it("writes nothing when the repository is not the expected one", async () => {
    await work.json(["init", ...remote]);
    expect((await syncFailure("--expected-id", `bedstone:${"1".repeat(64)}`)).code).toBe("DigestMismatch");
    await expect(stat(work.path("mirror"))).rejects.toThrow();
  });
});

function must<T>(result: Result<T>): T {
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
}

describe("sync into a store that numbers its own log", () => {
  it("is refused before anything is fetched or written, so that the store keeps its stages and stays writable", async () => {
    await work.json(["init"]);
    await work.json(["export", "--out", "before.ndjson"]);
    const staged = await work.json<Appended>(["stage", "--file", await work.write("a.txt", "a\n")]);
    await work.json(["export", "--since-seq", "2", "--out", "own-delta.ndjson"]);
    // A host that holds the same repository, to sync from.
    await work.json(["sync", "--dir", "replica", "--bundle", "before.ndjson"]);
    host.intercept = () => new Response("never read");
    const origin = (): Promise<string> => readFile(work.path(".bedstone/log.ndjson"), "utf8");
    const before = await origin();

    host.forget();
    for (const from of [["--full", "--bundle", "before.ndjson"], ["--bundle", "before.ndjson"], ["--bundle", "own-delta.ndjson"], remote, ["--full", ...remote]]) {
      const refused = await work.failure(["sync", ...from]);
      expect([from, refused.code]).toEqual([from, "CliError"]);
      expect(refused.message).toContain("numbers its own log");
      expect(refused.message).toContain("--dir ./replica");
      expect(await origin()).toBe(before);
    }
    expect(host.requests).toEqual([]);

    expect(await work.json(["stages"])).toMatchObject({ stages: [{ digest: staged.digest }] });
    expect(await work.json<Appended>(["stage", "--file", await work.write("b.txt", "b\n")])).toMatchObject({ seq: 3 });
    // The copy in a directory of its own is what sync is for.
    await work.json(["export", "--out", "after.ndjson"]);
    expect(await work.json<Synced>(["sync", "--dir", "replica", "--full", "--bundle", "after.ndjson"])).toMatchObject({ cursor: { seq: 3 }, appliedCount: 2 });
    expect((await work.failure(["stage", "--dir", "replica", "--file", "a.txt", "--key", ".bedstone/keys/founder.json"])).message).toContain("--remote");
  });
});

describe("sync --full into a copy", () => {
  interface Served {
    readonly atSeq: number;
    readonly checkpoint: { readonly checkpointVersion: number };
  }
  interface Page {
    readonly checkpoints: readonly Served[];
  }
  const mirror = ["--dir", "mirror"];
  const held = async (): Promise<readonly (readonly [number, number])[]> =>
    (await work.json<Page>(["checkpoint", "--after-version", "0", ...mirror])).checkpoints.map(({ atSeq, checkpoint }) => [checkpoint.checkpointVersion, atSeq]);

  async function witnessed(): Promise<void> {
    const { keyFile } = await work.json<{ keyFile: string }>(["keygen", "witness"]);
    await start(JSON.parse(await readFile(keyFile, "utf8")) as KeyFile);
    await work.json(["init", ...remote]);
    await work.json(["policy", "admit", "witness", "--roles", "observer", ...remote]);
    await work.json(["policy", "set", "--checkpoint-keys", "witness", ...remote]);
    await sync("--require-checkpoint");
    await note("one");
    await sync("--require-checkpoint");
  }

  it("keeps the checkpoints of the same numbering, so that the copy still proves what it proved", async () => {
    await witnessed();
    expect(await held()).toEqual([[1, 3], [2, 4]]);
    const latest = await work.json<Served>(["checkpoint", ...mirror]);
    const pin = JSON.parse((await storedLog()).split("\n")[0]!).pinnedCheckpoint as { checkpointVersion: number };
    expect(pin.checkpointVersion).toBe(2);

    // A bundle of the same log that carries no checkpoint, because it was asked for those after the pin.
    await work.json(["export", "--checkpoints-after", "2", "--out", "bare.ndjson", ...remote]);
    expect(await readFile(work.path("bare.ndjson"), "utf8")).not.toContain('"type":"checkpoint"');
    await work.json(["sync", ...mirror, "--full", "--bundle", "bare.ndjson"]);
    expect(await held()).toEqual([[1, 3], [2, 4]]);
    expect(await work.json(["checkpoint", ...mirror])).toEqual(latest);
    expect(await work.json(["verify", "mirror", "--require-checkpoint"])).toMatchObject({ attestedThroughSeq: 4, checkpoint: { checkpointVersion: 2 } });
    expect(JSON.parse((await storedLog()).split("\n")[0]!).pinnedCheckpoint).toEqual(pin);

    // From the host, a full refresh asks for the pinned checkpoint again and keeps the earlier one.
    host.forget();
    expect(await sync("--full", "--require-checkpoint")).toMatchObject({ cursor: { seq: 4 }, appliedCount: 0, attestedThroughSeq: 4 });
    expect(host.requests[0]!.url.searchParams.get("checkpointsAfter")).toBe("1");
    expect(await held()).toEqual([[1, 3], [2, 4]]);
    expect(await work.json(["checkpoint", ...mirror])).toEqual(latest);
    await work.json(["verify", "mirror", "--require-checkpoint"]);
  });

  it("takes a full copy with --require-checkpoint when the latest checkpoint is the one it pinned, from a host and from a bundle", async () => {
    await witnessed();
    const pinOf = async (): Promise<{ checkpointVersion: number }> => JSON.parse((await storedLog()).split("\n")[0]!).pinnedCheckpoint;
    const pin = await pinOf();
    const latest = await work.json<Served>(["checkpoint", ...remote]);
    // The host has signed nothing since the pin, so asking for the checkpoints after the pin would bring none.
    expect([pin.checkpointVersion, latest.checkpoint.checkpointVersion]).toEqual([2, 2]);
    const full = { cursor: { seq: 4 }, appliedCount: 0, attestedThroughSeq: 4, checkpoint: { checkpointVersion: 2 } };

    host.forget();
    expect(await sync("--full", "--require-checkpoint")).toMatchObject(full);
    expect(host.requests.map(({ url }) => [url.pathname.split("/").at(-1), url.searchParams.get("checkpointsAfter")])).toEqual([["bundle", "1"]]);
    expect([await held(), await pinOf()]).toEqual([[[1, 3], [2, 4]], pin]);

    // A bundle of the whole log, which carries its latest checkpoint: the pinned one.
    await work.json(["export", "--out", "pinned.ndjson", ...remote]);
    const carried = must(await decodeBundle(await readFile(work.path("pinned.ndjson")))).checkpoints.map(({ checkpoint }) => checkpoint.checkpointVersion);
    expect(carried).toEqual([2]);
    expect(await work.json<Synced>(["sync", ...mirror, "--full", "--bundle", "pinned.ndjson", "--require-checkpoint"])).toMatchObject(full);
    expect([await held(), await pinOf()]).toEqual([[[1, 3], [2, 4]], pin]);
    expect(await work.json(["verify", "mirror", "--require-checkpoint"])).toMatchObject({ attestedThroughSeq: 4, checkpoint: { checkpointVersion: 2 } });

    // A bundle without a checkpoint is no evidence of its own, and the copy stays as it is.
    await work.json(["export", "--checkpoints-after", "2", "--out", "bare.ndjson", ...remote]);
    const before = await storedLog();
    expect((await work.failure(["sync", ...mirror, "--full", "--bundle", "bare.ndjson", "--require-checkpoint"])).code).toBe("CheckpointRequired");
    expect(await storedLog()).toBe(before);
  });

  it("does not place a checkpoint by the old numbering in a log that was numbered anew", async () => {
    await witnessed();
    await work.json(["export", "--checkpoints-after", "1", "--out", "log.ndjson", ...remote]);
    const bytes = await readFile(work.path("log.ndjson"));
    const decoded = must(await decodeBundle(bytes));
    const moved = must(await verifyRepository(decoded.artifacts.map(({ artifact, seq }) => ({ artifact, seq: seq + 10 }))));
    const renumbered = { logId: "cd".repeat(16), toSeq: decoded.header.toSeq + 10, blobs: decoded.blobs };
    const [latest] = decoded.checkpoints.slice(-1);

    // The new numbering with no checkpoint: the pin stays, and no checkpoint claims a position it does not describe.
    await work.write("bare.ndjson", must(await encodeBundle(moved, renumbered)));
    expect(await work.json<Synced>(["sync", ...mirror, "--full", "--bundle", "bare.ndjson"])).toMatchObject({ cursor: { logId: "cd".repeat(16), seq: 14 } });
    expect(await held()).toEqual([]);
    expect((await work.failure(["checkpoint", ...mirror])).code).toBe("NotFound");
    expect((await work.failure(["verify", "mirror"])).code).toBe("CheckpointRequired");
    expect(JSON.parse((await storedLog()).split("\n")[0]!).pinnedCheckpoint).toMatchObject({ checkpointVersion: 2 });

    // The new numbering with the pinned checkpoint where that numbering places it.
    await work.write("placed.ndjson", must(await encodeBundle(moved, { ...renumbered, checkpoints: [{ atSeq: latest!.atSeq + 10, checkpoint: latest!.checkpoint }] })));
    expect(await work.json<Synced>(["sync", ...mirror, "--full", "--bundle", "placed.ndjson", "--require-checkpoint"])).toMatchObject({ attestedThroughSeq: 14 });
    expect(await held()).toEqual([[2, 14]]);
    await work.json(["verify", "mirror", "--require-checkpoint"]);
  });
});

describe("export --since-seq", () => {
  const FIXTURE = new URL("../../../conformance/v0.3/fixtures/checkpoint-v1-to-v2-valid.ndjson", import.meta.url);

  it("leaves out a checkpoint from before the cursor, so that the delta decodes and applies", async () => {
    const fixture = await readFile(FIXTURE);
    await work.write("full.ndjson", fixture);
    const { state, bundle } = must(await verifyBundle(fixture));
    const { logId, toSeq } = bundle.header;
    expect([toSeq, bundle.checkpoints.at(-1)!.atSeq]).toEqual([4, 2]);

    for (const [sinceSeq, checkpointCount] of [[1, 1], [2, 1], [3, 0], [4, 0]] as const) {
      for (const after of [[], ["--checkpoints-after", "0"]]) {
        const out = `delta-${sinceSeq}-${after.length}.ndjson`;
        await work.json(["export", "--bundle", "full.ndjson", "--since-seq", String(sinceSeq), ...after, "--out", out]);
        const delta = must(await decodeBundle(await readFile(work.path(out))));
        expect(delta.header).toMatchObject({ mode: "delta", fromSeq: sinceSeq, toSeq: 4 });
        expect(delta.checkpoints.length > 0 ? 1 : 0, out).toBe(checkpointCount);
        const replica = { state: (await stateAt(state, sinceSeq))!, cursor: { logId, seq: sinceSeq } };
        const applied = must(await applyDelta(replica, delta, { blobs: bundle.blobs }));
        expect(applied.result).toMatchObject({ cursor: { logId, seq: 4 }, attestedThroughSeq: checkpointCount === 1 ? 2 : 0 });
      }
    }

    // The same through the store that `sync` keeps.
    await work.json(["sync", "--dir", "mirror", "--bundle", "full.ndjson"]);
    await work.json(["export", "--dir", "mirror", "--since-seq", "3", "--out", "from-store.ndjson"]);
    expect(await readFile(work.path("from-store.ndjson"), "utf8")).toBe(await readFile(work.path("delta-3-0.ndjson"), "utf8"));
  });
});

describe("fingerprint", () => {
  it("prints the fingerprint at any position, and fails on another than the expected one", async () => {
    await work.json(["init", ...remote]);
    interface Printed {
      readonly atSeq: number;
      readonly fingerprint: { readonly stateFingerprint: string };
    }
    const first = await work.json<Printed>(["fingerprint", ...remote]);
    await note("one");
    const second = await work.json<Printed>(["fingerprint", ...remote]);
    expect(second.fingerprint).not.toEqual(first.fingerprint);
    expect(await work.json(["fingerprint", "--at-seq", "1", ...remote])).toEqual(first);
    await work.json(["fingerprint", "--expect", second.fingerprint.stateFingerprint, ...remote]);
    const mismatch = await work.run(["fingerprint", "--expect", first.fingerprint.stateFingerprint, ...remote]);
    expect(mismatch.exitCode).toBe(1);
  });
});
