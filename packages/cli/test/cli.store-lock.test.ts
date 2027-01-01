import { spawn } from "node:child_process";
import { readFile, readdir, stat, writeFile } from "node:fs/promises";
import { hostname } from "node:os";
import { fileURLToPath } from "node:url";
import { beforeEach, describe, expect, it } from "vitest";
import { ok } from "@bedstone/core";
import { storePaths, withStoreLock } from "../src/store.js";
import { Workspace, type Appended } from "./support/workspace.js";

const BIN = fileURLToPath(new URL("../dist/bin.js", import.meta.url));

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
  await work.json(["init"]);
});

interface Entry {
  readonly seq: number;
  readonly digest: string;
}

/** The positions of the log, after the whole store verified again. */
async function verifiedSeqs(): Promise<readonly number[]> {
  await work.json(["verify", "."]);
  await work.json(["refs"]);
  const { entries } = await work.json<{ entries: readonly Entry[] }>(["timeline", "--limit", "1000"]);
  return entries.map(({ seq }) => seq);
}

const lockFile = (): string => work.path(".bedstone/lock");
const exists = (path: string): Promise<boolean> => stat(path).then(() => true, () => false);

function runProcess(args: readonly string[]): Promise<{ readonly status: number | null; readonly stdout: string; readonly stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn("node", [BIN, ...args], { cwd: work.dir, env: { ...process.env, NODE_NO_WARNINGS: "1" } });
    let [stdout, stderr] = ["", ""];
    child.stdout.on("data", (chunk) => (stdout += String(chunk)));
    child.stderr.on("data", (chunk) => (stderr += String(chunk)));
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

describe("several writers of one local store", () => {
  it("each get a position of their own when they run in one process", async () => {
    let next = 2;
    for (let round = 0; round < 5; round++) {
      const files = await Promise.all(Array.from({ length: 8 }, (_, i) => work.write(`round-${round}/file-${i}.txt`, `${round}:${i}\n`)));
      const staged = await Promise.all(files.map((file) => work.json<Appended>(["stage", "--file", file, "--summary", file])));
      const seqs = staged.map(({ seq }) => seq).sort((a, b) => a - b);
      expect(seqs).toEqual(Array.from({ length: 8 }, (_, i) => next + i));
      next += 8;
    }
    expect(await verifiedSeqs()).toEqual(Array.from({ length: 41 }, (_, i) => i + 1));
    expect(await exists(lockFile())).toBe(false);
  }, 60_000);

  it("each get a position of their own when they are separate processes", async () => {
    const files = await Promise.all(Array.from({ length: 12 }, (_, i) => work.write(`file-${i}.txt`, `${i}\n`)));
    const results = await Promise.all(files.map((file) => runProcess(["stage", "--file", file, "--summary", file, "--json"])));
    for (const { status, stdout, stderr } of results) expect(status, `${stdout}${stderr}`).toBe(0);
    const seqs = results.map(({ stdout }) => (JSON.parse(stdout) as Appended).seq).sort((a, b) => a - b);
    expect(seqs).toEqual(Array.from({ length: 12 }, (_, i) => i + 2));
    expect(await verifiedSeqs()).toEqual(Array.from({ length: 13 }, (_, i) => i + 1));
    expect(await exists(lockFile())).toBe(false);
  }, 60_000);

  it("refuse an artifact that no longer fits what another one wrote, and leave the log as it was", async () => {
    const [a, b] = [await work.write("a.txt", "a\n"), await work.write("b.txt", "b\n")];
    // Both commits are built on the same head, so only one of them can land.
    const results = await Promise.all([a, b].map((file) => work.run(["commit", "--file", file, "--json"])));
    const codes = results.map(({ exitCode }) => exitCode).sort();
    expect(codes).toEqual([0, 1]);
    const refused = results.find(({ exitCode }) => exitCode === 1)!.json as { error: { code: string; message: string } };
    expect(refused.error.code).toBe("HeadMismatch");
    expect(refused.error.message).toContain("run it again");
    expect(await verifiedSeqs()).toEqual([1, 2]);
  });

  it("create one repository when two start in the same directory", async () => {
    const fresh = await Workspace.create();
    const results = await Promise.all(["one", "two"].map((id) => fresh.run(["init", "--key-id", id, "--json"])));
    expect(results.map(({ exitCode }) => exitCode).sort()).toEqual([0, 1]);
    const created = results.find(({ exitCode }) => exitCode === 0)!.json as Appended;
    expect(await fresh.json(["inspect"])).toMatchObject({ repoId: created.repoId });
  });
});

describe("the lock of a store", () => {
  it("is taken over from a process that ended without releasing it", async () => {
    // No process has this ID any more: PIDs are not reused this quickly.
    const gone = await new Promise<number>((resolve) => {
      const done = spawn("node", ["-e", ""]);
      done.on("close", () => resolve(done.pid!));
    });
    await writeFile(lockFile(), `${JSON.stringify({ pid: gone, host: hostname(), token: "left-behind" })}\n`);
    const staged = await work.json<Appended>(["stage", "--file", await work.write("a.txt", "a\n")]);
    expect(staged.seq).toBe(2);
    expect(await exists(lockFile())).toBe(false);
    expect((await readdir(work.path(".bedstone"))).filter((name) => name.startsWith("lock"))).toEqual([]);
    expect(await verifiedSeqs()).toEqual([1, 2]);
  });

  it("makes a writer wait for its holder, and then refuse with nothing written", async () => {
    const paths = storePaths(work.dir);
    const before = await readFile(paths.log, "utf8");
    let release!: () => void;
    const holding = withStoreLock(paths, () => new Promise((resolve) => (release = () => resolve(ok("released")))));
    while (!(await exists(paths.lock))) await new Promise((done) => setTimeout(done, 5));

    const order: string[] = [];
    const refused = await withStoreLock(paths, async () => ok(order.push("second")), { waitMs: 150 });
    expect(refused).toMatchObject({ ok: false, error: { code: "CliError" } });
    expect(!refused.ok && refused.error.message).toMatch(/^Process \d+ is writing to the store .*Run the command again\.$/);
    expect(order).toEqual([]);
    expect(await readFile(paths.log, "utf8")).toBe(before);

    const waiting = withStoreLock(paths, async () => ok(order.push("third")));
    setTimeout(release, 50);
    expect(await holding).toEqual({ ok: true, value: "released" });
    expect(await waiting).toEqual({ ok: true, value: 1 });
    expect(await exists(paths.lock)).toBe(false);
  });

  it("tells its holder when another process took it over", async () => {
    const paths = storePaths(work.dir);
    const seen = await withStoreLock(paths, async (lock) => {
      const first = await lock.held();
      await writeFile(paths.lock, `${JSON.stringify({ pid: process.pid, host: hostname(), token: "another" })}\n`);
      return ok([first, await lock.held()]);
    });
    expect(seen).toEqual({ ok: true, value: [true, false] });
    // The lock now belongs to the other holder, so it stays.
    expect(await exists(paths.lock)).toBe(true);
  });
});
