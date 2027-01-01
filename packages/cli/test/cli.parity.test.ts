import { beforeAll, describe, expect, it } from "vitest";
import { buildShowcase, EXTERNAL_DIGEST, EXTERNAL_REPO, type Showcase } from "./support/showcase.js";

/** The exit gate of phase 5 (§23): the same log gives the same bytes wherever it is read from (§21.3). */
describe("local, bundle, and remote reads print identical JSON", () => {
  let showcase: Showcase;

  beforeAll(async () => {
    showcase = await buildShowcase();
  }, 60_000);

  async function outputs(args: readonly string[]): Promise<Readonly<Record<keyof Showcase["sources"], string>>> {
    const { work, sources } = showcase;
    const print = async (source: readonly string[]): Promise<string> => {
      const { exitCode, stdout, stderr } = await work.run([...args, ...source, "--json"]);
      expect(exitCode, `${args.join(" ")} ${source.join(" ")}\n${stdout}${stderr}`).toBe(0);
      return stdout;
    };
    return { local: await print(sources.local), bundle: await print(sources.bundle), remote: await print(sources.remote) };
  }

  async function expectParity(args: readonly string[]): Promise<void> {
    const { local, bundle, remote } = await outputs(args);
    expect(bundle, args.join(" ")).toBe(local);
    expect(remote, args.join(" ")).toBe(local);
  }

  const d = (name: string): string => showcase.digests[name]!;

  it("show, for an artifact of every kind", async () => {
    for (const digest of Object.values(showcase.digests)) await expectParity(["show", digest]);
  });

  it("timeline, with every filter", async () => {
    for (const filter of [
      [],
      ["--order", "desc"],
      ["--order", "desc", "--before-seq", "9", "--limit", "3"],
      ["--since-seq", "4", "--limit", "5"],
      ["--ref", "main"],
      ["--ref", "events"],
      ["--kind", "stage"],
      ["--topic", "alert", "--series", "drift"],
      ["--author-key-id", "worker"],
      ["--target-digest", d("stage")],
      ["--external-target", EXTERNAL_REPO],
      ["--external-target", `${EXTERNAL_REPO}/${EXTERNAL_DIGEST}`],
    ]) {
      await expectParity(["timeline", ...filter]);
    }
  });

  it("diff and changes", async () => {
    await expectParity(["diff", d("inception"), d("promote")]);
    await expectParity(["diff", d("inception"), "ref:main"]);
    await expectParity(["diff", d("firstEvents"), d("secondEvents")]);
    for (const command of [["diff", "--content"], ["changes"]]) {
      await expectParity([...command, d("inception"), d("promote")]);
      await expectParity([...command, d("promote"), d("openStage")]);
      await expectParity([...command, "--max-changes", "1", d("inception"), d("promote")]);
      await expectParity([...command, "--max-text-patch-bytes", "8", d("inception"), d("promote")]);
    }
  });

  it("blame", async () => {
    await expectParity(["blame", "--ref", "main", "README.md"]);
    await expectParity(["blame", "--ref", "main", "src"]);
    await expectParity(["blame", d("promote"), "refunds.json"]);
    await expectParity(["blame", "--ref", "events", "0:3"]);
  });

  it("fingerprint, now and at every earlier position", async () => {
    await expectParity(["fingerprint"]);
    const { entries } = await showcase.work.json<{ entries: readonly unknown[] }>(["timeline", ...showcase.sources.local]);
    for (let seq = 1; seq <= entries.length; seq++) await expectParity(["fingerprint", "--at-seq", String(seq)]);
  });

  it("files, log, refs, stages, and gates", async () => {
    await expectParity(["files", "--ref", "main"]);
    await expectParity(["files", d("openStage"), "--prefix", "src/", "--inline", "4096"]);
    await expectParity(["log", "--ref", "events"]);
    await expectParity(["log", "--ref", "events", "--start", "1", "--end", "2"]);
    await expectParity(["refs"]);
    const at = ["--as-of-ms", showcase.asOfMs];
    await expectParity(["stages", ...at]);
    await expectParity(["stages", ...at, "--include-manifest", "--target-ref", "main"]);
    await expectParity(["stages", ...at, "--author-key-id", "worker"]);
    await expectParity(["stages", ...at, "--delegation", d("delegation")]);
    await expectParity(["stages", ...at, "--status", "rejected"]);
    await expectParity(["stages", ...at, "--limit", "1"]);
    await expectParity(["gates", d("openStage"), ...at]);
  });

  it("explain, for every artifact and ref, except for the source that it echoes", async () => {
    const at = ["--as-of-ms", showcase.asOfMs];
    const subjects = [...Object.values(showcase.digests).map((digest) => [digest]), ["--ref", "main"], ["--ref", "events"]];
    for (const subject of subjects) {
      const printed = await outputs(["explain", ...subject, ...at]);
      for (const [source, text] of Object.entries(printed)) {
        expect(text).toContain(`"source":"${source}"`);
        expect(text.replace(`"source":"${source}"`, '"source":"local"')).toBe(printed.local);
      }
    }
  });

  it("a digest prefix resolves to the same artifact everywhere", async () => {
    for (const command of ["show", "files"]) await expectParity([command, d("stage").slice(0, 12)]);
  });

  it("prints the same text for people everywhere", async () => {
    const { work, sources, asOfMs } = showcase;
    for (const args of [["show", d("delegation")], ["fingerprint"], ["gates", d("openStage"), "--as-of-ms", asOfMs], ["explain", d("stage"), "--as-of-ms", asOfMs]]) {
      const [local, bundle, remote] = await Promise.all(
        Object.entries(sources).map(async ([name, source]) => (await work.text([...args, ...source])).replace(`source: ${name}`, "source: -")),
      );
      expect(bundle).toBe(local);
      expect(remote).toBe(local);
    }
  });

  it("a verified remote copy gives the same bytes as the host's own answer, for every read command", async () => {
    const { work, sources, asOfMs, repoId } = showcase;
    const at = ["--as-of-ms", asOfMs];
    for (const args of [
      ["show", d("stage")],
      ["timeline"],
      ["timeline", "--order", "desc", "--limit", "3"],
      ["timeline", "--since-seq", "4", "--limit", "5"],
      ["files", "--ref", "main"],
      ["files", d("openStage"), "--prefix", "src/", "--inline", "4096"],
      ["stages", ...at],
      ["stages", ...at, "--limit", "1"],
      ["stages", ...at, "--status", "rejected"],
      ["gates", d("openStage"), ...at],
      ["diff", d("inception"), d("promote")],
      ["diff", "--content", d("inception"), d("promote")],
      ["changes", d("inception"), d("promote")],
      ["blame", "--ref", "main", "README.md"],
      ["log", "--ref", "events"],
      ["refs"],
      ["fingerprint"],
      ["fingerprint", "--at-seq", "3"],
      ["explain", d("stage"), ...at],
      ["explain", "--ref", "main", ...at],
      // This host signs no checkpoints, so the page is the empty one.
      ["checkpoint", "--after-version", "0"],
      ["checkpoint", "--after-version", "0", "--limit", "1"],
    ]) {
      const direct = await work.run([...args, ...sources.remote, "--json"]);
      expect(direct.exitCode, `${args.join(" ")}\n${direct.stdout}`).toBe(0);
      // `explain` says whether an expected ID was given, so its answers differ there by design.
      for (const evidence of args[0] === "explain" ? [["--verify-remote"]] : [["--verify-remote"], ["--expected-id", repoId]]) {
        const verified = await work.run([...args, ...sources.remote, ...evidence, "--json"]);
        expect(verified.exitCode, `${args.join(" ")} ${evidence.join(" ")}\n${verified.stdout}`).toBe(0);
        expect(verified.stdout, `${args.join(" ")} ${evidence.join(" ")}`).toBe(direct.stdout);
      }
    }
    expect((await work.run(["checkpoint", "--after-version", "0", ...sources.remote, "--json"])).stdout).toBe('{"checkpoints":[]}\n');
    for (const source of Object.values(sources)) {
      expect((await work.run(["checkpoint", "--after-version", "0", ...source, "--json"])).stdout).toBe('{"checkpoints":[]}\n');
    }
  });
});
