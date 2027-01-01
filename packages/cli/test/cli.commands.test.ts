import { beforeEach, describe, expect, it } from "vitest";
import { TestHost } from "./support/host.js";
import { Workspace, type Appended } from "./support/workspace.js";

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

/** Every command of §21.3, and the other commands and names that the CLI adds to them. */
const COMMANDS = [
  ...["keygen", "init", "policy show", "policy admit", "policy remove", "policy gate", "policy set", "policy apply", "policy check-source"],
  ...["revoke", "delegate issue", "delegate list", "delegate revoke", "stage", "approve", "reject", "promote", "commit", "integrate", "record"],
  ...["sign", "submit", "fingerprint", "timeline", "show", "files", "stages", "gates", "search", "diff", "changes", "blame", "explain", "log"],
  ...["refs", "inspect", "export", "sync", "verify", "checkpoint", "health", "resources", "telemetry", "repos", "erase"],
  ...["artifact", "bundle", "delegation issue", "revocation", "policy-match"],
];

describe("help and errors", () => {
  it("prints its version and help for every command", async () => {
    expect(await work.text(["--version"])).toBe("0.3.0\n");
    expect(await work.json(["-V"])).toEqual({ version: "0.3.0" });
    const help = await work.text(["--help"]);
    for (const name of ["keygen", "policy check-source", "integrate", "sync", "fingerprint"]) expect(help).toContain(`  ${name} `);
    expect(await work.text([])).toBe(help);
    for (const name of COMMANDS) expect(await work.text([...name.split(" "), "--help"]), name).toContain("Usage: bedstone ");
  });

  it("names what is wrong with a command line, as text and as JSON", async () => {
    const unknown = await work.run(["bogus"]);
    expect(unknown).toMatchObject({ exitCode: 1, stdout: "" });
    expect(unknown.stderr).toContain('Error [CliError]: Unknown command "bogus"');
    expect((await work.failure(["bogus", "--whatever"])).message).toContain("bogus");
    expect((await work.failure(["policy"])).message).toContain("policy admit");
    expect((await work.failure(["timeline", "--limit", "many"])).message).toContain("--limit takes an integer");
    expect((await work.failure(["timeline", "--bundle", "a", "--remote", "b"])).message).toContain("exclude");
    for (const removed of ["notes", "alerts", "tickets"]) expect((await work.failure([removed, "list"])).code).toBe("CliError");
  });

  it("says when there is no repository, when there already is one, and when an argument names nothing", async () => {
    expect((await work.failure(["refs"])).message).toContain("bedstone init");
    await work.json(["init"]);
    expect((await work.failure(["init"])).message).toContain("already");
    expect((await work.failure(["promote", "0".repeat(64)])).message).toContain("not a stage");
    expect((await work.failure(["show", "0".repeat(64)])).code).toBe("NotFound");
    expect((await work.failure(["verify", ".", "--expected-id", `bedstone:${"f".repeat(64)}`])).code).toBe("DigestMismatch");
  });

  it("accepts global options before the command", async () => {
    await work.json(["init", "--dir", "repo"]);
    const before = await work.run(["--dir", "repo", "--json", "refs"]);
    expect(before.stdout).toBe((await work.run(["refs", "--dir", "repo", "--json"])).stdout);
    expect(before.exitCode).toBe(0);
  });
});

describe("content from disk", () => {
  it("compares with a working directory, stages a removal, and lists files with their bytes", async () => {
    await work.write("keep.txt", "keep\n");
    await work.write("drop.txt", "drop\n");
    expect(await work.text(["init", "--initial-dir", "."])).toContain("Created repository bedstone:");
    await work.write("keep.txt", "keep v2\n");
    await work.write("added.txt", "new\n");
    expect(await work.json(["diff", "--work-tree", ".", "ref:main"])).toMatchObject({
      stats: { added: 1, modified: 1, deleted: 0, unchanged: 1 },
    });
    const stage = await work.json<Appended>(["stage", "--remove", "drop.txt"]);
    expect(await work.text(["diff", "ref:main", stage.digest])).toContain("  D drop.txt");
    expect((await work.failure(["stage", "--remove", "absent.txt"])).message).toContain("absent.txt");

    const listed = await work.json<{ files: { path: string; bytes: string }[] }>(["files", "--prefix", "keep.txt", "--inline", "100"]);
    expect(listed.files).toMatchObject([{ path: "keep.txt", bytes: Buffer.from("keep\n").toString("base64url") }]);
    expect(await work.text(["verify", "."])).toContain("VERIFIED bedstone:");
    expect(await work.text(["inspect"])).toContain("repoId: bedstone:");
    expect(await work.text(["timeline"])).toMatch(/ inception .*\n.* stage main by founder/);
  });

  it("writes a delta when it is smaller, and the full tree for --full-tree or the first content of a ref", async () => {
    for (let index = 0; index < 20; index++) await work.write(`seed/file-${index}.txt`, `${index}\n`);
    await work.json(["init", "--initial-dir", "seed"]);
    await work.write("one.txt", "one\n");
    const form = async (...args: string[]): Promise<[unknown, boolean, boolean]> => {
      const { digest, form } = await work.json<Appended>([...args, "--file", "one.txt"]);
      const { manifest } = await work.json<{ manifest: object }>(["show", digest]);
      return [form, "tree" in manifest, "treeDelta" in manifest];
    };
    expect(await form("stage")).toEqual(["treeDelta", false, true]);
    expect(await form("stage", "--full-tree")).toEqual(["tree", true, false]);
    expect(await form("stage", "--ref", "release")).toEqual(["tree", true, false]);
    await work.json(["policy", "set", "--commit-roles", "draft=contributor"]);
    expect(await form("commit", "--ref", "draft")).toEqual(["tree", true, false]);
    await work.write("one.txt", "two\n");
    expect(await form("commit", "--ref", "draft", "--delta")).toEqual(["treeDelta", false, true]);
    expect((await work.failure(["stage", "--ref", "release", "--file", "one.txt", "--delta"])).message).toContain("first content");

    const head = await work.json<{ files: object[] }>(["files", "--ref", "draft"]);
    expect(head.files).toHaveLength(21);
    await work.json(["verify", "."]);
  });

  it("appends to a log ref with commits and with a promoted stage", async () => {
    await work.json(["init"]);
    await work.json(["policy", "set", "--ref-mode", "events=log", "--commit-roles", "events=contributor"]);
    await work.write("1.json", "1");
    await work.write("2.json", "2");
    await work.json(["commit", "--ref", "events", "--entry", "n=1.json"]);
    const stage = await work.json<Appended>(["stage", "--ref", "events", "--entry", "2.json"]);
    await work.json(["promote", stage.digest]);
    const entries = await work.json<{ index: number; type?: string }[]>(["log", "--ref", "events"]);
    expect(entries.map(({ index, type }) => [index, type])).toEqual([[0, "n"], [1, undefined]]);
    expect((await work.failure(["commit", "--ref", "events", "--file", "1.json"])).message).toContain("log ref");
    expect((await work.failure(["commit", "--entry", "1.json"])).message).toContain("tree ref");
  });
});

describe("reads from a host", () => {
  it("asks the route that answers each command and never downloads the bundle", async () => {
    const host = new TestHost({ now: () => work.now, token: "tok", search: true });
    work.fetch = host.fetch;
    work.env = { BEDSTONE_TOKEN: "tok" };
    const remote = ["--remote", host.url()];
    const { digest } = await work.json<Appended>(["init", ...remote]);
    const at = ["--as-of-ms", "1798700100000"];
    const expected: readonly (readonly [readonly string[], string])[] = [
      [["show", digest], `/artifacts/${digest}`],
      [["refs"], "/refs"],
      [["files", digest, "--prefix", "a/", "--inline", "10"], `/files?digest=${digest}&prefix=a&inline=10&limit=256`],
      [["timeline", "--order", "desc", "--before-seq", "9", "--limit", "2"], "/timeline?beforeSeq=9&order=desc&limit=2"],
      [["diff", digest, digest], `/diff?from=${digest}&to=${digest}`],
      [["changes", digest, digest, "--max-changes", "3"], `/diff?from=${digest}&to=${digest}&content=true&maxChanges=3`],
      [["blame", "--ref", "main", ""], "/blame?ref=main&path="],
      [["explain", digest, ...at], `/explain?digest=${digest}&asOfMs=1798700100000`],
      [["stages", "--target-ref", "main", ...at], "/stages?targetRef=main&asOfMs=1798700100000&limit=1000"],
      [["fingerprint", "--at-seq", "1"], "/fingerprint?atSeq=1"],
      [["search", "a b", "--kinds", "file"], "/search?q=a+b&ref=main&kinds=file&limit=20"],
      [["resources"], "/resources"],
      [["telemetry"], "/telemetry"],
    ];
    for (const [args, path] of expected) {
      host.forget();
      await work.json([...args, ...remote]);
      expect(host.requests.map(({ url }) => url.href), args[0]).toEqual([`${host.url()}${path}`]);
    }
    expect(host.requests.every(({ authorization }) => authorization === "Bearer tok")).toBe(true);
  });

  it("reads every page of a file list, by digest after the first page", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    for (let index = 0; index < 300; index++) await work.write(`seed/${String(index).padStart(3, "0")}.txt`, String(index));
    const { digest } = await work.json<Appended>(["init", "--initial-dir", "seed", "--remote", host.url()]);
    host.forget();
    const listed = await work.json<{ files: { path: string }[]; ref: string }>(["files", "--ref", "main", "--inline", "10", "--remote", host.url()]);
    expect(listed.files).toHaveLength(300);
    expect(listed).toMatchObject({ ref: "main", digest });
    expect(listed).not.toHaveProperty("nextCursor");
    expect(host.requests.map(({ url }) => [url.searchParams.get("ref"), url.searchParams.get("digest")])).toEqual([["main", null], [null, digest]]);
  });
});

describe("hosts", () => {
  it("reports health, lists repositories, and erases one only with its full ID", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const first = await work.json<Appended>(["init", "--dir", "one", "--remote", host.url("one")]);
    const second = await work.json<Appended>(["init", "--dir", "two", "--remote", host.url("two")]);
    const remote = ["--remote", host.url("one")];
    const everyType = { "ml-dsa-65": true, "ecdsa-p384": true, "ecdsa-p256": true, ed25519: true, "webauthn-es256": true };
    for (const source of [[], remote]) {
      expect(await work.json(["health", ...source])).toEqual({ status: "ok", protocolVersion: "0.3", crypto: { keyTypes: everyType } });
    }
    const ids = [first.repoId, second.repoId].sort();
    const page = await work.json<{ repos: { repoId: string }[]; nextAfterRepoId: string }>(["repos", "--limit", "1", ...remote]);
    expect(page.repos.map(({ repoId }) => repoId)).toEqual([ids[0]]);
    const rest = await work.json<{ repos: { repoId: string }[] }>(["repos", "--after-repo-id", page.nextAfterRepoId, ...remote]);
    expect(rest.repos.map(({ repoId }) => repoId)).toEqual([ids[1]]);

    host.forget();
    expect((await work.failure(["erase", ...remote])).message).toContain("--confirm");
    expect((await work.failure(["erase", "--confirm", first.repoId.slice(0, 20), ...remote])).code).toBe("CliError");
    expect((await work.failure(["erase", "--confirm", first.repoId, "--expected-id", second.repoId, ...remote])).code).toBe("CliError");
    expect(host.requests).toEqual([]);
    expect((await work.failure(["erase", "--confirm", second.repoId, ...remote])).code).toBe("BindingMismatch");
    expect(await work.json(["erase", "--confirm", first.repoId, ...remote])).toMatchObject({ repoId: first.repoId });
    expect((await work.failure(["refs", ...remote])).code).toBe("RepositoryErased");
  });
});
