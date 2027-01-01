import { readFile, stat } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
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
