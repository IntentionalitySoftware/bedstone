import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const BIN = fileURLToPath(new URL("../dist/bin.js", import.meta.url));
const read = (path: string): string => readFileSync(new URL(`../../../${path}`, import.meta.url), "utf8");
const has = (tool: string): boolean => spawnSync(tool, ["--version"], { stdio: "ignore" }).status === 0;

const made: string[] = [];
afterEach(() => {
  for (const dir of made.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Runs commands as a reader would paste them: in an empty directory, with `bedstone` on the path, stopping at the first failure. */
function paste(commands: string): { readonly status: number | null; readonly stdout: string; readonly stderr: string; readonly dir: string } {
  const root = mkdtempSync(join(tmpdir(), "bedstone-docs-"));
  made.push(root);
  const [bin, dir] = [join(root, "bin"), join(root, "work")];
  mkdirSync(bin);
  mkdirSync(dir);
  writeFileSync(join(bin, "bedstone"), `#!/bin/sh\nexec node --no-warnings "${BIN}" "$@"\n`);
  chmodSync(join(bin, "bedstone"), 0o755);
  const env = { ...process.env, PATH: `${bin}:${process.env["PATH"]}`, NODE_NO_WARNINGS: "1" };
  const { status, stdout, stderr } = spawnSync("bash", ["-euo", "pipefail", "-c", commands], { cwd: dir, env, encoding: "utf8", maxBuffer: 2 ** 26 });
  return { status, stdout, stderr, dir };
}

/** The fenced shell blocks of a Markdown file that run `bedstone`. */
function fences(markdown: string): readonly string[] {
  return [...markdown.matchAll(/```bash\n([\s\S]*?)```/g)].map(([, code]) => code!).filter((code) => code.includes("bedstone "));
}

/** The commands that a page of the site shows under a name. */
function block(page: string, name: string): string {
  const found = new RegExp(`const ${name} = String\\.raw\`([\\s\\S]*?)\`;`).exec(page);
  if (!found) throw new Error(`The page has no commands named ${name}`);
  return found[1]!;
}

describe.skipIf(!has("bash"))("the commands that the documentation shows", () => {
  it("run as they are pasted, from the README of the repository", () => {
    for (const path of ["README.md"]) {
      const quickstart = fences(read(path)).find((code) => code.includes("bedstone init\n") && code.includes("bedstone verify"));
      expect(quickstart, path).toBeDefined();
      const ran = paste(quickstart!);
      expect([path, ran.status, ran.stderr]).toEqual([path, 0, ""]);
      expect(ran.stdout).toContain("Appended promote");
      expect(ran.stdout).toContain("VERIFIED bedstone:");
      // No line is a redirection from a file that a placeholder names.
      expect(quickstart).not.toMatch(/<[a-z ]+>/);
    }
  }, 120_000);

  it("run as they are pasted, from the first page of the site", () => {
    const ran = paste(block(read("site/src/pages/index.astro"), "localDemoCommands"));
    expect([ran.status, ran.stderr]).toEqual([0, ""]);
    expect(ran.stdout).toContain("status: ready_to_promote");
    expect(ran.stdout).toContain("VERIFIED bedstone:");
  }, 120_000);

  it.skipIf(!has("jq"))("run one after the other, as the CLI reference says they do", () => {
    const page = read("site/src/pages/cli.astro");
    expect(page).toContain("The examples below build on each other.");
    const names = ["initKeygenCode", "policyCode", "delegateCode", "stagePromoteCode", "integrateCode", "recordCode", "signCode", "explainCode", "exportCode"];
    // Every block of commands on the page is one of these, or needs a host or another language.
    const all = [...page.matchAll(/^const (\w+Code) = /gm)].map(([, name]) => name);
    expect(all).toEqual([...names, "hostCode", "programmaticCode"]);
    const ran = paste(names.map((name) => `echo "## ${name}"\n${block(page, name)}`).join("\n"));
    const reached = ran.stdout.split("\n").filter((line) => line.startsWith("## ")).map((line) => line.slice(3));
    expect([reached, ran.status]).toEqual([names, 0]);
    expect(existsSync(join(ran.dir, "delta.ndjson"))).toBe(true);
    expect(ran.stdout.match(/VERIFIED bedstone:/g)).toHaveLength(3);
  }, 300_000);
});
