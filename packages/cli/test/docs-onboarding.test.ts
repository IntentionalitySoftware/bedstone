import { execFile } from "node:child_process";
import { chmod, readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";
import type { KeyFile } from "../src/index.js";
import { TestHost } from "./support/host.js";
import { Gateway } from "./support/server.js";
import { Workspace, type Appended } from "./support/workspace.js";

const file = (path: string): string => fileURLToPath(new URL(path, import.meta.url));
const README = await readFile(file("../README.md"), "utf8");
const SNIPPETS = [...README.matchAll(/```bash\n([\s\S]*?)```/g)].map(([, code]) => code!);

function snippet(marker: string): string {
  const found = SNIPPETS.filter((code) => code.includes(marker));
  expect(found, marker).toHaveLength(1);
  return found[0]!;
}

/** Runs a published snippet as it stands, in a real shell where `bedstone` is the built program. */
async function runSnippet(work: Workspace, code: string, env: Readonly<Record<string, string>> = {}): Promise<string> {
  const program = await work.write("bin/bedstone", `#!/bin/sh\nexec node "${file("../dist/bin.js")}" "$@"\n`);
  await chmod(program, 0o755);
  const { stdout } = await promisify(execFile)("bash", ["-euo", "pipefail", "-c", code], {
    cwd: work.dir,
    env: { ...process.env, NODE_NO_WARNINGS: "1", PATH: `${work.path("bin")}:${process.env["PATH"]}`, ...env },
  });
  return stdout;
}

describe("the README", () => {
  it("has a quickstart that works in an empty directory", async () => {
    const work = await Workspace.create();
    const printed = await runSnippet(work, snippet("bedstone policy admit builder"));
    expect(printed).toContain("status: ready_to_promote");
    expect(printed).toContain("VERIFIED bedstone:");
  }, 30_000);

  it("has a signing example that lands a stage with a quorum of two", async () => {
    const work = await Workspace.create();
    work.now = Date.now() - 60_000;
    await work.json(["init"]);
    await work.json(["policy", "admit", "reviewer", "--roles", "promoter", "--generate"]);
    await work.json(["policy", "set", "--k", "2"]);
    await work.write("a.txt", "a\n");
    const { digest } = await work.json<Appended>(["stage", "--file", "a.txt"]);
    await runSnippet(work, snippet("--prepare draft.json"), { STAGE: digest });
    const { manifest } = await work.json<{ manifest: { signers: object[] } }>(["show", "ref:main"]);
    expect(manifest.signers).toEqual([{ keyId: "founder" }, { keyId: "reviewer" }]);
  }, 30_000);

  it("has host and checkpoint examples that work over HTTP with an access token", async () => {
    const work = await Workspace.create();
    const { keyFile } = await work.json<{ keyFile: string }>(["keygen", "host-checkpoint"]);
    const checkpointKey = JSON.parse(await readFile(keyFile, "utf8")) as KeyFile;
    const host = new TestHost({ now: Date.now, token: "docs-token", checkpointKey });
    const gateway = await Gateway.start(host, "/repos/demo");
    try {
      await work.write("release.json", '{"channel":"stable"}\n');
      const code = snippet("bedstone init --remote").replaceAll("https://host.example", gateway.origin).replace("BEDSTONE_TOKEN=...", "BEDSTONE_TOKEN=docs-token");
      await runSnippet(work, code);
      expect(await work.json(["timeline", "--dir", "copy"])).toMatchObject({ entries: [{ kind: "inception" }, { kind: "stage" }] });

      const remote = ["--remote", `${gateway.origin}/repos/demo`];
      const live = { fetch: globalThis.fetch, env: { BEDSTONE_TOKEN: "docs-token" }, now: Date.now };
      await work.json(["policy", "admit", "host-checkpoint", "--roles", "observer", ...remote], live);
      await work.json(["policy", "set", "--checkpoint-keys", "host-checkpoint", ...remote], live);
      await work.json(["export", "--out", "repo.ndjson", ...remote], live);
      const { fingerprint } = await work.json<{ fingerprint: { stateFingerprint: string } }>(["fingerprint", ...remote], live);
      const printed = await runSnippet(work, snippet("--pin-file repo.pin.json").replace("<fingerprint>", fingerprint.stateFingerprint));
      expect(printed.match(/^VERIFIED /gm)).toHaveLength(2);
      expect(JSON.parse(await readFile(work.path("repo.pin.json"), "utf8"))).toMatchObject({ checkpointVersion: 1 });
      expect(gateway.requests.every(({ authorization }) => authorization === "Bearer docs-token")).toBe(true);
    } finally {
      await gateway.stop();
    }
  }, 30_000);

  it("names only commands and options that exist, and every command that does", async () => {
    const work = await Workspace.create();
    const { commands } = await work.json<{ commands: string[] }>(["--help"]);
    const help = (await Promise.all(commands.map((name) => work.text([...name.split(" "), "--help"])))).join("\n");
    const options = new Set(help.match(/--[a-z][a-z-]*/g));
    expect([...new Set(README.match(/(?<=[\s`|])--[a-z][a-z-]*/g))].filter((option) => !options.has(option))).toEqual([]);
    for (const name of commands) {
      const [group, member] = name.split(" ") as [string, string?];
      expect(README, name).toMatch(member === undefined ? `\`${group}\`` : new RegExp(`\`${group} [^\`]*\\b${member}\\b`));
    }
  });
});

describe("the published pages", () => {
  it.each([
    ...["index", "quickstart", "examples", "deploy/index", "deploy/rivet", "cli", "core", "architecture", "protocol", "schemas/index", "conformance"].map((page) => `site/src/pages/${page}.astro`),
    "site/public/llms.txt",
    "README.md",
  ])("%s does not bring back names that never existed", async (path) => {
    const text = await readFile(file(`../../../${path}`), "utf8");
    for (const wrong of ["--promotion-k", "@bedstone/worker", "issueCapabilityToken(", '"key_id"']) {
      expect(text, wrong).not.toContain(wrong);
    }
  });
});
