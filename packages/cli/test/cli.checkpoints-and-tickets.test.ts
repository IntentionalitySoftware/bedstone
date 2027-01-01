import { readFile, symlink } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import {
  buildCheckpoint,
  decodeBundle,
  encodeBundle,
  signManifest,
  verifyBundle,
  verifyRepository,
  type Checkpoint,
  type CheckpointPin,
  type PlacedCheckpoint,
  type Result,
} from "@bedstone/core";
import type { KeyFile } from "../src/index.js";
import { TestHost, signerOf } from "./support/host.js";
import { Workspace, type Appended } from "./support/workspace.js";

function must<T>(result: Result<T>): T {
  if (!result.ok) throw new Error(result.error.message);
  return result.value;
}

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

/** Creates a repository whose policy names `witness` as its checkpoint key. */
async function initWithWitness(): Promise<void> {
  await work.json(["init"]);
  await work.json(["policy", "admit", "witness", "--roles", "observer", "--generate"]);
  await work.json(["policy", "set", "--checkpoint-keys", "witness", "--checkpoint-k", "1"]);
}

interface Previous {
  readonly checkpointVersion: number;
  readonly checkpointDigest: string;
}

/** Writes a copy of a bundle with a new checkpoint by the witness, optionally without some artifacts. */
async function attest(source: string, target: string, previous?: Previous, omitted?: string): Promise<void> {
  const decoded = must(await decodeBundle(await readFile(work.path(source))));
  const artifacts = decoded.artifacts.filter(({ digest }) => digest !== omitted);
  let { state } = must(await verifyBundle(await readFile(work.path(source))));
  if (omitted !== undefined) {
    state = must(await verifyRepository(artifacts.map(({ artifact, seq }) => ({ artifact, seq }))));
  }
  const key = JSON.parse(await readFile(work.path(".bedstone/keys/witness.json"), "utf8")) as KeyFile;
  const unsigned = must(buildCheckpoint(state, { signedAt: (work.now += 1000), signers: [{ keyId: "witness" }], ...(previous ? { previous } : {}) }));
  const checkpoint = must(await signManifest(unsigned, [await signerOf(key)])).artifact as Checkpoint;
  const checkpoints: PlacedCheckpoint[] = [{ atSeq: decoded.header.toSeq, checkpoint }];
  const { logId, toSeq } = decoded.header;
  await work.write(target, must(await encodeBundle(state, { logId, toSeq, blobs: decoded.blobs, checkpoints })));
}

const readPin = async (path: string): Promise<CheckpointPin> => JSON.parse(await readFile(work.path(path), "utf8")) as CheckpointPin;

describe("checkpoints", () => {
  it("requires the checkpoint that the policy promises, advances a pin, and refuses rollback, equivocation, and omission", async () => {
    await initWithWitness();
    const evidence = await work.json<Appended>(["record", "--topic", "note", "--payload", '{"body":"A"}']);
    await work.json(["export", "--out", "plain.ndjson"]);
    expect((await work.failure(["verify", "plain.ndjson"])).code).toBe("CheckpointRequired");
    expect((await work.failure(["verify", "plain.ndjson", "--require-checkpoint"])).code).toBe("CheckpointRequired");
    await work.json(["verify", "plain.ndjson", "--allow-missing-checkpoint"]);

    await attest("plain.ndjson", "v1.ndjson");
    const first = await work.json<{ attestedThroughSeq: number; checkpoint: Previous }>(["verify", "v1.ndjson", "--pin-file", "pin.json"]);
    expect(first).toMatchObject({ attestedThroughSeq: 4, checkpoint: { checkpointVersion: 1, verifiedSigners: ["witness"] } });
    const pin = await readPin("pin.json");
    expect(pin).toMatchObject({ checkpointVersion: 1, checkpointDigest: first.checkpoint.checkpointDigest });

    await work.json(["record", "--topic", "note", "--payload", '{"body":"B"}']);
    await work.json(["export", "--out", "plain-2.ndjson"]);
    await attest("plain-2.ndjson", "omitted.ndjson", pin, evidence.digest);
    expect((await work.failure(["verify", "omitted.ndjson", "--pin-file", "pin.json"])).code).toMatch(/^(DigestMismatch|HeadMismatch|BindingMismatch)$/);
    expect(await readPin("pin.json")).toEqual(pin);

    await attest("plain-2.ndjson", "v2.ndjson", pin);
    await attest("plain-2.ndjson", "v2-fork.ndjson", pin);
    await work.json(["verify", "v2.ndjson", "--pin-file", "pin.json"]);
    const advanced = await readPin("pin.json");
    expect(advanced.checkpointVersion).toBe(2);
    expect((await work.failure(["verify", "v1.ndjson", "--pin-file", "pin.json"])).code).toBe("HeadMismatch");
    expect((await work.failure(["verify", "v2-fork.ndjson", "--pin-file", "pin.json"])).code).toBe("BindingMismatch");
    expect(await readPin("pin.json")).toEqual(advanced);

    const victim = await work.write("victim.txt", "DO NOT OVERWRITE\n");
    await symlink(victim, work.path("evil-pin.json"));
    expect((await work.failure(["verify", "v2.ndjson", "--pin-file", "evil-pin.json"])).message).toContain("symlink");
    expect(await readFile(victim, "utf8")).toBe("DO NOT OVERWRITE\n");
  });

  it("keeps a checkpoint when it exports a bundle again, never makes one, and refuses a tampered one", async () => {
    await initWithWitness();
    await work.json(["export", "--out", "plain.ndjson"]);
    expect(await readFile(work.path("plain.ndjson"), "utf8")).not.toContain('"type":"checkpoint"');
    await attest("plain.ndjson", "signed.ndjson");
    const signed = await readFile(work.path("signed.ndjson"), "utf8");

    const remote = ["--remote", "https://host.example/repos/demo"];
    work.fetch = async () => new Response(signed);
    for (const source of [["--bundle", "signed.ndjson"], remote]) {
      await work.json(["export", "--out", "again.ndjson", ...source]);
      expect(await readFile(work.path("again.ndjson"), "utf8")).toBe(signed);
      expect(await work.text(["export", ...source])).toBe(signed);
      expect(await work.json(["verify", "again.ndjson", "--require-checkpoint"])).toMatchObject({ attestedThroughSeq: 3 });
    }

    const lines = signed.split("\n");
    const at = lines.findIndex((line) => line.includes('"type":"checkpoint"'));
    const sig = /"sig":"([^"]+)"/.exec(lines[at]!)![1]!;
    lines[at] = lines[at]!.replace(sig, `${sig[0] === "A" ? "B" : "A"}${sig.slice(1)}`);
    const tampered = lines.join("\n");
    await work.write("tampered.ndjson", tampered);
    work.fetch = async () => new Response(tampered);
    for (const source of [["--bundle", "tampered.ndjson"], remote]) {
      expect((await work.failure(["export", "--out", "never.ndjson", ...source])).code).toBe("SignatureInvalid");
    }
    await expect(readFile(work.path("never.ndjson"))).rejects.toThrow();
  });

  it("reads the checkpoints of a host, and explains against a pin", async () => {
    const key = await work.json<{ keyFile: string }>(["keygen", "witness"]);
    const checkpointKey = JSON.parse(await readFile(key.keyFile, "utf8")) as KeyFile;
    const host = new TestHost({ now: () => work.now, checkpointKey });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    await work.json(["init", ...remote]);
    await work.json(["policy", "admit", "witness", "--roles", "observer", ...remote]);
    expect((await work.failure(["checkpoint", ...remote])).code).toBe("NotFound");
    await work.json(["policy", "set", "--checkpoint-keys", "witness", ...remote]);
    await work.json(["record", "--topic", "note", ...remote]);

    const latest = await work.json<{ digest: string; atSeq: number }>(["checkpoint", ...remote]);
    expect(latest).toMatchObject({ atSeq: 4, checkpoint: { checkpointVersion: 2 } });
    const all = await work.json<Page>(["checkpoint", "--after-version", "0", ...remote]);
    expect(all.checkpoints.map(({ atSeq }) => atSeq)).toEqual([3, 4]);
    expect(all.nextAfterVersion).toBeUndefined();

    await work.json(["export", "--out", "log.ndjson", ...remote]);
    await work.json(["verify", "log.ndjson", "--pin-file", "pin.json"]);
    expect(await work.json(["checkpoint", "--bundle", "log.ndjson"])).toEqual(latest);
    const explained = ["explain", "--ref", "main", "--pin-file", "pin.json"];
    for (const source of [["--bundle", "log.ndjson"], remote]) {
      expect(await work.json([...explained, ...source])).toMatchObject({
        basis: { checkpoint: "verified", checkpointDigest: latest.digest, checkpointVersion: 2, freshness: "pinned" },
      });
    }
    expect(await work.json(["explain", "--ref", "main", ...remote])).toMatchObject({ basis: { checkpoint: "verified", freshness: "unpinned" } });
  });
});

interface Page {
  readonly checkpoints: readonly { readonly atSeq: number; readonly digest: string; readonly checkpoint: { readonly checkpointVersion: number } }[];
  readonly nextAfterVersion?: number;
}

describe("checkpoint --after-version", () => {
  it("prints the same page object from a store, a bundle, a host, and a verified copy of the host's log", async () => {
    const key = await work.json<{ keyFile: string }>(["keygen", "witness"]);
    const checkpointKey = JSON.parse(await readFile(key.keyFile, "utf8")) as KeyFile;
    const host = new TestHost({ now: () => work.now, checkpointKey });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    const { repoId } = await work.json<{ repoId: string }>(["init", ...remote]);
    await work.json(["policy", "admit", "witness", "--roles", "observer", ...remote]);
    await work.json(["policy", "set", "--checkpoint-keys", "witness", ...remote]);
    for (const body of ["A", "B", "C"]) await work.json(["record", "--topic", "note", "--payload", JSON.stringify({ body }), ...remote]);
    await work.json(["export", "--checkpoints-after", "0", "--out", "all.ndjson", ...remote]);
    await work.json(["sync", "--dir", "mirror", "--bundle", "all.ndjson"]);

    const sources = [remote, [...remote, "--verify-remote"], [...remote, "--expected-id", repoId], ["--bundle", "all.ndjson"], ["--dir", "mirror"]];
    const pages: readonly (readonly string[])[] = [
      ["--after-version", "0"],
      ["--after-version", "0", "--limit", "1"],
      ["--after-version", "1", "--limit", "2"],
      ["--after-version", "2", "--limit", "2"],
      ["--after-version", "4"],
      ["--after-version", "99"],
    ];
    for (const page of pages) {
      const [first, ...others] = await Promise.all(sources.map(async (source) => (await work.run(["checkpoint", ...page, ...source, "--json"])).stdout));
      expect(first, page.join(" ")).toMatch(/^\{"checkpoints":\[/);
      for (const other of others) expect(other, page.join(" ")).toBe(first);
    }

    // The pages lead through every checkpoint, and the last one names no next page.
    const versions: number[] = [];
    for (let after: number | undefined = 0; after !== undefined; ) {
      const page: Page = await work.json<Page>(["checkpoint", "--after-version", String(after), "--limit", "3", "--dir", "mirror"]);
      versions.push(...page.checkpoints.map(({ checkpoint }) => checkpoint.checkpointVersion));
      after = page.nextAfterVersion;
    }
    expect(versions).toEqual([1, 2, 3, 4]);
    expect(await work.json(["checkpoint", "--after-version", "0", "--limit", "1", "--dir", "mirror"])).toMatchObject({ nextAfterVersion: 1 });
    expect(await work.json(["checkpoint", "--after-version", "99", ...remote])).toEqual({ checkpoints: [] });
    expect(await work.text(["checkpoint", "--after-version", "3", "--dir", "mirror"])).toBe(await work.text(["checkpoint", "--after-version", "3", ...remote]));

    // An answer in the old form, a bare list, is not what the route answers with.
    host.intercept = ({ url }) => (url.includes("/checkpoints") ? Response.json({ ok: true, value: [] }) : undefined);
    expect((await work.failure(["checkpoint", "--after-version", "0", ...remote])).message).toContain("Unexpected response");
  });
});

describe("lanes of records", () => {
  it("chains each record of a series to the one before it, and refuses a stale predecessor", async () => {
    await work.json(["init"]);
    const ticket = (status: string, ...args: string[]): readonly string[] => [
      ...["record", "--topic", "ticket", "--series", "issue-42", "--payload", JSON.stringify({ status })],
      ...args,
    ];
    const first = await work.json<Appended>(ticket("open"));
    const second = await work.json<Appended>(ticket("in_progress"));
    const third = await work.json<Appended>(ticket("resolved"));
    expect([first, second, third].map((entry) => entry["prevRecordDigest"])).toEqual([undefined, first.digest, second.digest]);
    expect((await work.failure(ticket("reopened", "--prev", first.digest))).code).toBe("HeadMismatch");
    const lane = await work.json<{ entries: { digest: string }[] }>(["timeline", "--topic", "ticket", "--series", "issue-42"]);
    expect(lane.entries.map(({ digest }) => digest)).toEqual([first.digest, second.digest, third.digest]);
    expect(await work.json(["explain", second.digest])).toMatchObject({ details: { lane: { head: third.digest, length: 3, position: 2 } } });
  });
});
