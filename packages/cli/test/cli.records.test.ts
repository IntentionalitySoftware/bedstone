import { beforeEach, describe, expect, it } from "vitest";
import { sha256Hex, utf8Encode } from "@bedstone/core";
import { Workspace, type Appended } from "./support/workspace.js";

const OTHER_REPO = `bedstone:${"7".repeat(64)}`;
const OTHER_DIGEST = "8".repeat(64);

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
  await work.json(["init"]);
});

interface Entries {
  readonly entries: readonly { readonly digest: string; readonly durable: boolean }[];
}
const digests = ({ entries }: Entries): readonly string[] => entries.map(({ digest }) => digest);

describe("record", () => {
  it("writes a payload from the command line, a file, or standard input, with attachments", async () => {
    await work.write("payload.json", '{"from":"file"}');
    await work.write("report.txt", "all good\n");
    await work.write("trace.txt", "trace\n");
    const inline = await work.json<Appended>(["record", "--topic", "note", "--payload", '{"from":"inline"}', "--schema", "example/note@1"]);
    const file = await work.json<Appended>(["record", "--topic", "note", "--payload", "payload.json", "--attach", "log=report.txt", "--attach", "trace.txt"]);
    const piped = await work.json<Appended>(["record", "--topic", "note", "--payload", "-"], { readStdin: async () => utf8Encode('{"from":"stdin"}') });
    const show = async ({ digest }: Appended): Promise<object> => (await work.json<{ manifest: object }>(["show", digest])).manifest;
    expect(await show(inline)).toMatchObject({ payload: { from: "inline" }, schema: "example/note@1", targetDigests: [] });
    expect(await show(piped)).toMatchObject({ payload: { from: "stdin" } });
    const [report, trace] = await Promise.all(["all good\n", "trace\n"].map(async (text) => sha256Hex(utf8Encode(text))));
    expect(await show(file)).toMatchObject({
      payload: { from: "file" },
      attachments: expect.arrayContaining([{ sha256: report, size: 9, name: "log" }, { sha256: trace, size: 6, name: "trace.txt" }]),
    });
    expect((await work.failure(["record", "--topic", "note", "--payload", "[1]"])).code).toBe("CliError");
    expect((await work.failure(["record", "--topic", "note", "--payload", '{"a":1,"a":2}'])).message).toContain("not valid JSON");
    expect((await work.failure(["record"])).message).toContain("--topic");
  });

  it("names artifacts of other repositories and finds them in the timeline", async () => {
    const target = `${OTHER_REPO}/${OTHER_DIGEST}`;
    const receipt = await work.json<Appended>(["record", "--topic", "receipt", "--external-target", target]);
    await work.json(["record", "--topic", "receipt"]);
    for (const filter of [OTHER_REPO, target]) {
      expect(digests(await work.json<Entries>(["timeline", "--external-target", filter]))).toEqual([receipt.digest]);
    }
    expect((await work.failure(["record", "--topic", "receipt", "--external-target", OTHER_REPO])).message).toContain("<repoId>/<digest>");
  });

  it("warns that a record pins a stage, and leaves the stage as it was with --ephemeral", async () => {
    await work.write("a.txt", "a\n");
    const stage = await work.json<Appended>(["stage", "--file", "a.txt"]);
    const before = await work.json<{ fingerprint: object }>(["fingerprint"]);
    const note = ["record", "--topic", "note", "--target", stage.digest];

    const quiet = await work.run([...note, "--ephemeral", "--json"]);
    expect(quiet).toMatchObject({ exitCode: 0, stderr: "", json: { pins: [] } });
    expect(await work.json<{ fingerprint: object }>(["fingerprint"])).toMatchObject({ fingerprint: before.fingerprint });
    const { digest } = quiet.json as unknown as Appended;
    expect(await work.json(["explain", digest])).toMatchObject({ durable: false, details: { ephemeral: true } });

    const pinned = await work.run([...note, "--json"]);
    expect(pinned).toMatchObject({ exitCode: 0, json: { pins: [stage.digest] } });
    expect(pinned.stderr).toMatch(/^Warning: this record pins .* Use --ephemeral/);
    // The stage became durable, and with it the ephemeral record about it.
    const timeline = await work.json<Entries>(["timeline"]);
    expect(timeline.entries.every(({ durable }) => durable)).toBe(true);
  });

  it("refuses a topic that the policy gives to another role", async () => {
    await work.json(["policy", "admit", "bot", "--roles", "contributor", "--generate"]);
    await work.json(["policy", "set", "--topic-roles", "release=steward"]);
    expect((await work.failure(["record", "--topic", "release", "--key", "bot"])).code).toBe("InsufficientRole");
    await work.json(["record", "--topic", "release"]);
    await work.json(["record", "--topic", "note", "--key", "bot"]);
  });
});

describe("timeline", () => {
  it("pages in both directions and filters by topic, author, and target", async () => {
    for (let n = 1; n <= 5; n++) await work.json(["record", "--topic", n % 2 ? "odd" : "even", "--payload", `{"n":${n}}`]);
    interface Page {
      readonly entries: readonly { readonly seq: number }[];
      readonly nextSinceSeq?: number;
      readonly nextBeforeSeq?: number;
    }
    const page = async (...args: string[]): Promise<Page> => work.json<Page>(["timeline", "--limit", "4", ...args]);
    const seqs = ({ entries }: Page): readonly number[] => entries.map(({ seq }) => seq);
    const up = await page("--order", "asc");
    expect([seqs(up), up.nextSinceSeq]).toEqual([[1, 2, 3, 4], 4]);
    const upRest = await page("--since-seq", "4");
    expect([seqs(upRest), upRest.nextSinceSeq]).toEqual([[5, 6], undefined]);
    const down = await page("--order", "desc");
    expect([seqs(down), down.nextBeforeSeq]).toEqual([[6, 5, 4, 3], 3]);
    const downRest = await page("--order", "desc", "--before-seq", "3");
    expect([seqs(downRest), downRest.nextBeforeSeq]).toEqual([[2, 1], undefined]);
    expect(seqs(await page("--topic", "even"))).toEqual([3, 5]);
    expect(seqs(await page("--author-key-id", "nobody"))).toEqual([]);
    expect((await work.failure(["timeline", "--order", "sideways"])).code).toBe("InvalidManifest");
    expect(await work.text(["timeline", "--limit", "1"])).toContain("More: --since-seq 1");
  });
});

describe("search", () => {
  it("finds files and records that hold every term, page by page", async () => {
    await work.write("seed/docs/a.md", "The Refund limit is 200.\n");
    await work.write("seed/docs/b.md", "Nothing here.\n");
    await work.write("seed/src/c.ts", "const refund = 'limit';\n");
    await work.write("seed/logo.bin", new Uint8Array([0, 1, 2]));
    const stage = await work.json<Appended>(["stage", "--from", "seed"]);
    await work.json(["promote", stage.digest]);
    const record = await work.json<Appended>(["record", "--topic", "note", "--payload", '{"body":"refund LIMIT raised"}']);
    interface Found {
      readonly hits: readonly { readonly kind: string; readonly path?: string; readonly digest?: string; readonly snippet: string }[];
      readonly nextCursor?: string;
      readonly partial: boolean;
    }
    const found = await work.json<Found>(["search", "refund", "limit"]);
    expect(found.hits.map(({ path, digest }) => path ?? digest)).toEqual(["docs/a.md", "src/c.ts", record.digest]);
    expect(found.hits[0]!.snippet).toContain("Refund limit");
    expect(found.partial).toBe(true);
    const under = await work.json<Found>(["search", "refund", "--path-prefix", "docs/"]);
    expect(under.hits.map(({ path }) => path)).toEqual(["docs/a.md"]);
    expect((await work.json<Found>(["search", "refund", "--kinds", "record"])).hits).toHaveLength(1);
    const first = await work.json<Found>(["search", "refund", "--limit", "2"]);
    const second = await work.json<Found>(["search", "refund", "--limit", "2", "--cursor", first.nextCursor!]);
    expect([...first.hits, ...second.hits]).toEqual(found.hits.map((hit) => expect.objectContaining({ kind: hit.kind })));
    expect(second).not.toHaveProperty("nextCursor");
    expect((await work.failure(["search", " "])).code).toBe("CliError");
    expect((await work.failure(["search", "a", "--kinds", "blob"])).code).toBe("CliError");
  });
});
