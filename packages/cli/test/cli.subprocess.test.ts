import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { T0, Workspace, type Appended } from "./support/workspace.js";

const BIN = fileURLToPath(new URL("../dist/bin.js", import.meta.url));
const RUNTIMES = ["node", "bun"] as const;
type Runtime = (typeof RUNTIMES)[number];

function spawn(work: Workspace, runtime: Runtime, args: readonly string[], input?: string): SpawnSyncReturns<string> {
  return spawnSync(runtime, [BIN, ...args], {
    cwd: work.dir,
    encoding: "utf8",
    env: { ...process.env, NODE_NO_WARNINGS: "1" },
    maxBuffer: 16 * 1024 * 1024,
    ...(input !== undefined ? { input } : {}),
  });
}

function succeed<T = Appended>(work: Workspace, runtime: Runtime, args: readonly string[]): T {
  const result = spawn(work, runtime, [...args, "--json"]);
  expect(result.status, `${runtime} bedstone ${args.join(" ")}\n${result.stdout}${result.stderr}`).toBe(0);
  return JSON.parse(result.stdout) as T;
}

describe("the built program, in Node and in Bun", () => {
  it("writes one log from both runtimes and reads it with the same bytes and exit codes", async () => {
    const work = await Workspace.create();
    await work.write("seed/spec.md", "# v0\n");
    await work.write("next/spec.md", "# v1\n");
    await work.write("next/extra.txt", "extra\n");
    let clock = T0;
    const signedAt = (): readonly string[] => ["--signed-at", String((clock += 1000))];
    // Each runtime signs with keys that the other one made.
    succeed(work, "node", ["init", "--initial-dir", "seed", ...signedAt()]);
    succeed(work, "bun", ["policy", "admit", "agent", "--roles", "stage,contributor", "--generate", "--hybrid-with", "ecdsa-p384", ...signedAt()]);
    const stage = succeed(work, "node", ["stage", "--from", "next", "--key", "agent", ...signedAt()]);
    succeed(work, "bun", ["promote", stage.digest, ...signedAt()]);
    succeed(work, "node", ["record", "--topic", "note", "--payload", '{"body":"é \\u0000"}', "--key", "agent", ...signedAt()]);
    succeed(work, "node", ["export", "--out", "node.ndjson"]);
    succeed(work, "bun", ["export", "--out", "bun.ndjson"]);
    const bundle = await readFile(work.path("node.ndjson"), "utf8");
    expect(await readFile(work.path("bun.ndjson"), "utf8")).toBe(bundle);

    const same = (args: readonly string[], status: number, input?: string): string => {
      const [node, bun] = RUNTIMES.map((runtime) => spawn(work, runtime, args, input)) as [SpawnSyncReturns<string>, SpawnSyncReturns<string>];
      expect(node.status, `${args.join(" ")}\n${node.stdout}${node.stderr}`).toBe(status);
      expect([bun.status, bun.stdout, bun.stderr], args.join(" ")).toEqual([node.status, node.stdout, node.stderr]);
      return node.stdout;
    };
    const from = ["--bundle", "node.ndjson"];
    for (const args of [
      ["verify", "node.ndjson"],
      ["inspect", ...from],
      ["timeline", ...from],
      ["fingerprint", ...from],
      ["files", "--ref", "main", "--inline", "100", ...from],
      ["changes", stage.digest, "ref:main", ...from],
      ["blame", "--ref", "main", "spec.md", ...from],
      ["explain", stage.digest, "--as-of-ms", String(clock), ...from],
      ["--help"],
    ]) {
      same(args, 0);
      same([...args, "--json"], 0);
    }
    same(["verify", "-", "--json"], 0, bundle);
    const spaced = same(["verify", "-", "--json"], 1, bundle.replace('"type":"artifact"', '"type":"artifact" '));
    expect(JSON.parse(spaced)).toMatchObject({ ok: false });
    same(["explain", "ref:main", "--unknown"], 1);
  }, 60_000);
});
