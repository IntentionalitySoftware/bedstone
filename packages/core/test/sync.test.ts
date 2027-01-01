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

  it("end at the exporter's position: after the last artifact when the log was collected there, and never before it", async () => {
    const log = await world();
    const state = await kit.stateOf(log);
    expect(state.log.at(-1)!.seq).toBe(4);
    const base = must(core.stateFingerprintAt(state, 2)).stateFingerprint;
    for (const toSeq of [1, 2, 3]) {
      for (const cursor of [{}, { sinceSeq: 2, baseStateFingerprint: base }]) {
        const refused = await core.encodeBundle(state, { logId, toSeq, blobs: log.blobs, ...cursor });
        expect(refused).toMatchObject({ ok: false, error: { code: "InvalidManifest", path: "toSeq" } });
      }
    }
    // Two positions after the last artifact were collected: the bundle says so, verifies, and a delta leads there.
    const full = must(await core.encodeBundle(state, { logId, toSeq: 6, blobs: log.blobs }));
    const verified = must(await core.verifyBundle(full, { verifyBlobs: true }));
    expect(verified.result).toMatchObject({ toSeq: 6, artifactCount: 4 });
    expect(verified.result.fingerprint).toEqual(core.computeStateFingerprint(state));
    const replica = { state: (await core.stateAt(state, 2))!, cursor: { logId, seq: 2 } };
    const delta = must(await core.encodeBundle(state, { logId, toSeq: 6, sinceSeq: 2, baseStateFingerprint: base, blobs: log.blobs }));
    expect(must(await core.decodeBundle(delta)).header).toMatchObject({ mode: "delta", fromSeq: 2, toSeq: 6 });
    const applied = must(await core.applyDelta(replica, delta, { blobs: new Map() }));
    expect(applied.result).toMatchObject({ cursor: { logId, seq: 6 }, appliedCount: 2 });
    expect(applied.result.fingerprint).toEqual(core.computeStateFingerprint(state));
    const empty = must(await core.encodeBundle(state, { logId, toSeq: 6, sinceSeq: 6, baseStateFingerprint: core.computeStateFingerprint(state).stateFingerprint, blobs: "none" }));
    expect(must(await core.applyDelta(applied.replica, empty)).result).toMatchObject({ cursor: { seq: 6 }, appliedCount: 0 });
  });

  it("cannot be written without a blob they promise", async () => {
    expect(codeOf(await core.encodeBundle(await kit.stateOf(await world()), { logId, blobs: new Map() }))).toBe("BlobUnavailable");
  });
});

describe("the length of a record", () => {
  const PLAIN = 4_194_304 + 1024;
  /** A stream that never ends, and counts how much of it was read. */
  function endless(start: string): { readonly source: AsyncIterable<Uint8Array>; readonly read: () => number } {
    let read = 0;
    const source = (async function* () {
      const fill = new Uint8Array(65_536).fill(0x20);
      for (let chunk = new TextEncoder().encode(start); ; chunk = fill) {
        read += chunk.length;
        yield chunk;
      }
    })();
    return { source, read: () => read };
  }

  it("is limited while the record arrives, so that no stream can exhaust memory", async () => {
    const plain = endless('{"digest":"');
    expect(codeOf(await core.decodeBundle(plain.source))).toBe("InvalidManifest");
    expect(plain.read()).toBeLessThan(PLAIN + 2 * 65_536);
    const blob = endless('{"bytes":"');
    expect(codeOf(await core.decodeBundle(blob.source, { maxRecordBytes: 8_000_000 }))).toBe("PayloadTooLarge");
    expect(blob.read()).toBeLessThan(8_000_000 + 2 * 65_536);
  });

  it("has the same limits for text, for bytes, and in pieces", async () => {
    const line = (start: string, length: number) => `${start}${" ".repeat(length - start.length)}`;
    const long = [
      [line("{", PLAIN), {}, "BundleTruncated"], [line("{", PLAIN + 1), {}, "InvalidManifest"], [line('{"bytes":', PLAIN + 1), {}, "BundleTruncated"],
      [line('{"bytes":', 5_000_001), { maxRecordBytes: 5_000_000 }, "PayloadTooLarge"], [line("{", 101), { maxRecordBytes: 100 }, "PayloadTooLarge"], [line("{", 100), { maxRecordBytes: 100 }, "BundleTruncated"],
      [`{${"\u00e9".repeat(50)}`, { maxRecordBytes: 100 }, "PayloadTooLarge"], ["", { maxRecordBytes: 0 }, "InvalidManifest"], ["", { maxRecordBytes: 1.5 }, "InvalidManifest"],
    ] as const;
    for (const [text, options, code] of long) {
      for (const source of [text, new TextEncoder().encode(text), chunks(text, 999_983)]) expect(codeOf(await core.decodeBundle(source, options))).toBe(code);
    }
  });

  it("can be set for every function that reads a bundle", async () => {
    const log = await world();
    const text = await fullBundle(log);
    expect(codeOf(await core.verifyBundle(text, { maxRecordBytes: 300 }))).toBe("PayloadTooLarge");
    const replica: core.Replica = { state: await kit.stateOf(log.upTo(2)), cursor: { logId, seq: 2 } };
    expect(codeOf(await core.applyDelta(replica, await deltaOf(log, 2), { maxRecordBytes: 300 }))).toBe("PayloadTooLarge");
    expect(codeOf(await core.applyDelta(replica, await deltaOf(log, 2), { maxRecordBytes: undefined }))).toBe("ok");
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

  it("does not verify again what the replica holds", async () => {
    const log = await base();
    const early = await log.stage();
    for (let i = 0; i < 5; i++) await log.record();
    await log.promote(early);
    const replica: core.Replica = { state: await kit.stateOf(log.upTo(7).without(early)), cursor: { logId, seq: 7 } };
    const delta = await deltaOf(log, 7);
    const { subtle } = globalThis.crypto;
    const verify = subtle.verify.bind(subtle);
    let verified = 0;
    Object.defineProperty(subtle, "verify", { value: (...args: Parameters<typeof verify>) => (verified++, verify(...args)), configurable: true });
    try {
      const applied = must(await core.applyDelta(replica, delta, { blobs: new Map() }));
      expect(applied.added.map(({ seq }) => seq)).toEqual([2, 8]);
      expect(core.computeStateFingerprint(applied.replica.state)).toEqual(core.computeStateFingerprint(await kit.stateOf(log)));
    } finally {
      delete (subtle as unknown as Record<string, unknown>)["verify"];
    }
    expect(verified).toBe(2 + log.entries.length);
  });

  it("refuses a delta for another repository", async () => {
    const log = await world();
    const other = await kit.start({ keys: { founder: ["promoter"] } });
    expect(codeOf(await core.applyDelta({ state: await kit.stateOf(other), cursor: { logId, seq: 2 } }, await deltaOf(log, 2)))).toBe("BindingMismatch");
  });
});

describe("the intermediates of a checkpoint", () => {
  it("can be text, bytes, or parsed, and are all decoded strictly", async () => {
    const log = await base({ checkpointPolicy: { keyIds: ["witness"] } });
    const chain: any[] = [await kit.checkpoint(log)];
    for (let i = 0; i < 3; i++) {
      await log.record();
      chain.push(await kit.checkpoint(log, { previous: chain.at(-1) }));
    }
    const state = await kit.stateOf(log);
    const [first, second, third, last] = chain.map(({ artifact }) => artifact);
    const check = async (...intermediates: core.JsonInput[]) =>
      codeOf(await core.verifyCheckpoint(state, last, { pinnedCheckpoint: kit.pinOf(chain[0]), intermediates }));
    const text = (value: object): string => must(core.canonicalizeJcs(value));
    const bytes = (value: object): Uint8Array => new TextEncoder().encode(text(value));
    expect(await check(bytes(second), bytes(third))).toBe("ok");
    expect(await check(text(third), second)).toBe("ok");
    expect(await check(bytes(first), second, third, last)).toBe("ok");
    expect(await check(bytes(second))).toBe("CheckpointRequired");
    expect(await check(bytes(second), second, third)).toBe("CheckpointRequired");
    expect(await check(second, third, { ...second, checkpointVersion: 2.5 })).toBe("InvalidManifest");
    expect(await check(second, third, `${text(second).slice(0, -1)},"checkpointVersion":9}`)).toBe("InvalidManifest");
    expect(await check(second, third, new Uint8Array([0xff]))).toBe("InvalidManifest");
    expect(await check(second, third, ` ${text(second)}`)).toBe("DigestMismatch");
    expect(await check(second, third, { ...second, extra: undefined })).toBe("InvalidManifest");
  });
});
