import { readFile, readdir, stat } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import { TestHost } from "./support/host.js";
import { T0, Workspace, type Appended } from "./support/workspace.js";

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

describe("checks that come before anything is sent or written", () => {
  it("refuses a signer whose window has not opened by the clock, whatever date the artifact carries", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    await work.json(["init", ...remote]);
    const opens = T0 + 100_000;
    await work.json(["policy", "admit", "later", "--roles", "contributor", "--generate", "--not-before", String(opens), ...remote]);
    host.forget();
    const note = ["record", "--topic", "note", "--key", "later", ...remote];
    for (const args of [note, [...note, "--signed-at", String(opens + 1)]]) {
      expect((await work.failure(args)).code).toBe("KeyExpired");
    }
    expect(host.requests.filter(({ method }) => method !== "GET")).toEqual([]);
    work.now = opens;
    await work.json(note);
  });

  it("creates no repository other than the one that --expected-id names, in a store or on a host", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    await work.json(["keygen", "founder", "--type", "ed25519", "--out", "founder.json"]);
    const founded = ["init", "--key", "founder.json", "--signed-at", String(T0)];
    const { repoId } = await work.json<Appended>([...founded, "--dir", "first"]);
    const other = `bedstone:${"1".repeat(64)}`;

    for (const where of [["--dir", "second"], ["--dir", "second", ...remote]]) {
      // The key is not the one the repository was founded with, so the repository is another one.
      for (const args of [["init", ...where, "--expected-id", repoId], [...founded, ...where, "--expected-id", other], [...founded, ...where, "--expected-id", "not an ID"]]) {
        expect(await work.failure(args)).toMatchObject({ code: "DigestMismatch", expected: args.at(-1) });
      }
    }
    expect(host.requests).toEqual([]);
    await expect(stat(work.path("second/.bedstone/log.ndjson"))).rejects.toThrow();
    expect(await readdir(work.path("second/.bedstone/keys"))).toEqual([]);

    // The same key and date found the same repository, which is then the expected one.
    expect(await work.json<Appended>([...founded, "--dir", "second", "--expected-id", repoId])).toMatchObject({ repoId });
    expect(await work.json<Appended>([...founded, "--dir", "third", ...remote, "--expected-id", repoId])).toMatchObject({ repoId });
    expect(host.paths()).toEqual(["POST /repos/demo/inception"]);
  });

  it("leaves the store as it was when an artifact is refused", async () => {
    await work.json(["init"]);
    await work.json(["policy", "admit", "observer", "--roles", "observer", "--generate"]);
    const before = await readFile(work.path(".bedstone/log.ndjson"), "utf8");
    await work.write("a.txt", "a\n");
    expect((await work.failure(["stage", "--file", "a.txt", "--key", "observer"])).code).toBe("InsufficientRole");
    expect(await readFile(work.path(".bedstone/log.ndjson"), "utf8")).toBe(before);
  });
});

describe("a delegation is never wider than its issuer", () => {
  it("ends with the window of the issuer, although the certificate names a later end", async () => {
    await work.json(["init"]);
    await work.json(["policy", "set", "--kind-roles", "delegation=contributor"]);
    const closes = T0 + 60_000;
    await work.json(["policy", "admit", "issuer", "--roles", "contributor", "--generate", "--not-after", String(closes)]);
    const issued = await work.json<Appended>([
      ...["delegate", "issue", "--delegate-id", "worker", "--generate", "--kinds", "record"],
      ...["--ttl-ms", "600000", "--key", "issuer"],
    ]);
    const note = ["record", "--topic", "note", "--key", "worker", "--delegation", issued.digest];
    await work.json(note);
    work.now = closes + 1000;
    expect((await work.failure(note)).code).toBe("DelegationExpired");
  });
});

describe("bundles that someone changed", () => {
  it("refuses a bundle whose artifacts are in another order, under other numbers, or not all there", async () => {
    await work.json(["init"]);
    for (const body of ["A", "B"]) await work.json(["record", "--topic", "note", "--payload", JSON.stringify({ body })]);
    const { stateFingerprint } = (await work.json<{ fingerprint: { stateFingerprint: string } }>(["fingerprint"])).fingerprint;
    await work.json(["export", "--out", "log.ndjson"]);
    const lines = (await readFile(work.path("log.ndjson"), "utf8")).trimEnd().split("\n");
    const [header, inception, a, b, ...rest] = lines as [string, string, string, string, ...string[]];
    const verify = async (...changed: string[]): Promise<string> => {
      await work.write("changed.ndjson", `${changed.join("\n")}\n`);
      return (await work.failure(["verify", "changed.ndjson", "--expect-fingerprint", stateFingerprint])).code;
    };
    const renumber = (line: string, seq: number): string => line.replace(/"seq":\d+/, `"seq":${seq}`);
    await work.json(["verify", "log.ndjson", "--expect-fingerprint", stateFingerprint]);
    expect(await verify(header, inception, b, a, ...rest)).toBe("InvalidManifest");
    expect(await verify(header, inception, renumber(b, 2), renumber(a, 3), ...rest)).toBe("DigestMismatch");
    expect(await verify(header, inception, a, ...rest)).toBe("BundleTruncated");
  });
});
