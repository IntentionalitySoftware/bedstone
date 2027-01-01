import { describe, expect, it } from "vitest";
import { base, codeOf, core, kit, must } from "./world.js";

const logId = "0123456789abcdef".repeat(2);
const world = async () => {
  const log = await base();
  const stage = await log.stage({ files: { "a.txt": "caf\u00e9 \u{1F600}" } });
  await log.promote(stage);
  await log.record({ attachments: [log.blob("attached")] });
  return log;
};
const fullBundle = async (log: any, blobs: core.BlobSource | "none" = log.blobs) => must(await core.encodeBundle(await kit.stateOf(log), { logId, blobs }));
const deltaOf = (log: any, since: number, blobs: core.BlobSource | "none" = log.blobs) => kit.delta(log, { logId, since, blobs });

async function* chunks(text: string, size: number): AsyncGenerator<Uint8Array> {
  const bytes = new TextEncoder().encode(text);
  for (let i = 0; i < bytes.length; i += size) yield bytes.subarray(i, i + size);
}

describe("bundles", () => {
  it("round-trip, and are the same bytes each time", async () => {
    const log = await world();
    const text = await fullBundle(log);
    expect(text).toBe(await fullBundle(log));
    expect(text).toBe(await kit.bundle(log, { logId }));
    const { result, state, bundle } = must(await core.verifyBundle(text, { verifyBlobs: true, expectedId: log.repoId }));
    expect(result).toMatchObject({ logId, toSeq: 4, artifactCount: 4, attestedThroughSeq: 0, refs: [{ ref: "main", mode: "tree", head: log.heads.main }] });
    expect(must(await core.encodeBundle(state, { logId, blobs: bundle.blobs }))).toBe(text);
  });

  it("decode the same in pieces of any size, whole or cut short", async () => {
    const text = await fullBundle(await world());
    const whole = must(await core.decodeBundle(text));
    for (const size of [1, 7, 1000]) expect(must(await core.decodeBundle(chunks(text, size)))).toEqual(whole);
    for (const end of [0, 1, 100, text.length - 1]) {
      const cut = text.slice(0, end);
      expect(codeOf(await core.decodeBundle(cut))).toBe("BundleTruncated");
      expect(codeOf(await core.decodeBundle(chunks(cut, 3)))).toBe("BundleTruncated");
    }
  });

  it("refuse the wrong repository", async () => {
    expect(codeOf(await core.verifyBundle(await fullBundle(await world()), { expectedId: `bedstone:${"0".repeat(64)}` }))).toBe("DigestMismatch");
  });

  it("cannot be written without a blob they promise", async () => {
    expect(codeOf(await core.encodeBundle(await kit.stateOf(await world()), { logId, blobs: new Map() }))).toBe("BlobUnavailable");
  });
});

describe("applyDelta", () => {
  it("returns a new replica and leaves the old one alone", async () => {
    const log = await world();
    const replica: core.Replica = { state: await kit.stateOf(log.upTo(2)), cursor: { logId, seq: 2 } };
    const before = core.computeStateFingerprint(replica.state);
    const applied = must(await core.applyDelta(replica, await deltaOf(log, 2), { blobs: log.blobs }));
    expect(core.computeStateFingerprint(applied.replica.state)).toEqual(core.computeStateFingerprint(await kit.stateOf(log)));
    expect(applied.replica.cursor).toEqual({ logId, seq: 4 });
    expect(applied.added.map(({ seq }) => seq)).toEqual([3, 4]);
    expect(core.computeStateFingerprint(replica.state)).toEqual(before);
    expect(replica.state.log).toHaveLength(2);
  });

  it("checks blobs against the bundle and then against the replica's own", async () => {
    const log = await world();
    const replica: core.Replica = { state: await kit.stateOf(log.upTo(1)), cursor: { logId, seq: 1 } };
    const bare = await deltaOf(log, 1, "none");
    expect(codeOf(await core.applyDelta(replica, bare))).toBe("ok");
    expect(codeOf(await core.applyDelta(replica, bare, { blobs: log.blobs }))).toBe("ok");
    expect(codeOf(await core.applyDelta(replica, bare, { blobs: new Map() }))).toBe("BlobUnavailable");
    expect(codeOf(await core.applyDelta(replica, await deltaOf(log, 1), { blobs: new Map() }))).toBe("ok");
  });

  it("reaches the same state in many deltas as in one", async () => {
    const log = await world();
    await log.reject(await log.stage(), { by: "deputy" });
    let replica: core.Replica = { state: await kit.stateOf(log.upTo(1)), cursor: { logId, seq: 1 } };
    for (const { seq } of log.entries.slice(1)) replica = must(await core.applyDelta(replica, await deltaOf(log.upTo(seq), seq - 1))).replica;
    expect(await core.encodeBundle(replica.state, { logId, blobs: log.blobs })).toEqual(await core.encodeBundle(await kit.stateOf(log), { logId, blobs: log.blobs }));
  });

  it("refuses a delta for another repository", async () => {
    const log = await world();
    const other = await kit.start({ keys: { founder: ["promoter"] } });
    expect(codeOf(await core.applyDelta({ state: await kit.stateOf(other), cursor: { logId, seq: 2 } }, await deltaOf(log, 2)))).toBe("BindingMismatch");
  });
});
