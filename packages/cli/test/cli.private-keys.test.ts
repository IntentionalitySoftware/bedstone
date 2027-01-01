import { chmod, mkdir, readFile, readdir, stat, writeFile } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import { TestHost } from "./support/host.js";
import { Workspace, type Appended } from "./support/workspace.js";

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
  await work.json(["init"]);
});

const modeOf = async (...path: string[]): Promise<number> => (await stat(work.path(...path))).mode & 0o777;

describe("a private key", () => {
  it("is never added to a repository by accident", async () => {
    const pem = (label: string): string => `-----BEGIN ${label}-----\nMC4CAQAwBQYDK2Vw\n-----END ${label}-----\n`;
    await work.json(["keygen", "loose", "--out", "site/deep/loose-key.json"]);
    await work.write("site/index.html", "hello\n");
    const stored = await readFile(work.path("site/deep/loose-key.json"), "utf8");
    const wrapped = await work.write("wrapped.json", JSON.stringify({ keys: [JSON.parse(stored)] }));
    const files = [await work.write("pkcs8.pem", pem("PRIVATE KEY")), await work.write("id_rsa", pem("OPENSSH PRIVATE KEY")), await work.write("gpg.asc", pem("PGP PRIVATE KEY BLOCK")), wrapped];
    const attempts = [
      ["commit", "--from", "site"],
      ["stage", "--from", "site"],
      ["commit", "--file", ".bedstone/keys/founder.json"],
      ["commit", "--file", "readme=.bedstone/keys/founder.json"],
      ["record", "--topic", "t", "--attach", "site/deep/loose-key.json"],
      ["record", "--topic", "t", "--payload", "site/deep/loose-key.json"],
      ...files.map((file) => ["commit", "--file", file]),
    ];
    for (const args of attempts) {
      const { code, message } = await work.failure(args);
      expect([args, code]).toEqual([args, "CliError"]);
      expect(message).toMatch(/^Refusing to add .*--allow-private-keys/);
    }
    await work.json(["policy", "set", "--ref-mode", "events=log"]);
    expect((await work.failure(["commit", "--ref", "events", "--entry", "pkcs8.pem"])).message).toMatch(/^Refusing to add/);
    const fresh = await Workspace.create();
    expect((await fresh.failure(["init", "--initial-dir", work.path("site")])).message).toMatch(/^Refusing to add/);
    expect(await readdir(fresh.path(".bedstone/blobs"))).toEqual([]);
    expect((await readdir(work.path(".bedstone/blobs")))).toEqual([]);

    // Text about keys is not a key, and someone who means it can say so.
    await work.json(["commit", "--file", await work.write("notes.md", 'Keep the "privateKey" member and your PRIVATE KEY safe\n')]);
    await work.json(["commit", "--from", "site", "--allow-private-keys"]);
    await work.json(["record", "--topic", "t", "--attach", "pkcs8.pem", "--allow-private-keys"]);
    await work.json(["diff", "--work-tree", "site", "ref:main"]);
  });

  it("is also refused in the form that a host takes its checkpoint key in", async () => {
    await work.json(["keygen", "witness", "--out", "witness.json"]);
    const { type, privateKey } = JSON.parse(await readFile(work.path("witness.json"), "utf8")) as { type: string; privateKey: string };
    const hostKey = await work.write("deploy/checkpoint-key.json", JSON.stringify({ keyId: "witness", type, privateKey }));
    const listed = await work.write("deploy/keys.json", JSON.stringify([{ keyId: "witness", type, privateKey }]));
    for (const args of [["commit", "--file", hostKey], ["stage", "--from", "deploy"], ["record", "--topic", "t", "--attach", listed], ["record", "--topic", "t", "--payload", hostKey]]) {
      expect((await work.failure(args)).message).toMatch(/^Refusing to add .*holds a Bedstone private key.*--allow-private-keys/);
    }
    // Members with these names are not a key unless they come together.
    await work.json(["commit", "--file", await work.write("form.json", JSON.stringify({ keyId: "witness", privateKey: "kept elsewhere" }))]);
    await work.json(["commit", "--file", hostKey, "--allow-private-keys"]);
  });

  it("has a file of its own for every key ID, and is only replaced by a key of the same ID", async () => {
    const ids = ["a:b", "a@b", "a+b", "a_b"];
    for (const id of ids) await work.json(["keygen", id]);
    expect((await readdir(work.path(".bedstone/keys"))).sort()).toEqual(["a%2Bb.json", "a%3Ab.json", "a%40b.json", "a_b.json", "founder.json"]);
    for (const id of ids) await work.json(["policy", "admit", id, "--roles", "stage"]);

    const before = await readFile(work.path(".bedstone/keys/a_b.json"), "utf8");
    const refused = await work.failure(["keygen", "other", "--out", ".bedstone/keys/a_b.json", "--force"]);
    expect(refused.message).toContain('already holds the key "a_b"');
    expect(await readFile(work.path(".bedstone/keys/a_b.json"), "utf8")).toBe(before);
    await work.json(["keygen", "a_b", "--force"]);
    expect(await readFile(work.path(".bedstone/keys/a_b.json"), "utf8")).not.toBe(before);
  });

  it("is still found under the name that earlier releases gave it", async () => {
    await work.json(["keygen", "ci:bot", "--out", ".bedstone/keys/ci_bot.json"]);
    await work.json(["policy", "admit", "ci:bot", "--roles", "stage"]);
    await work.json(["stage", "--file", await work.write("a.txt", "a\n"), "--key", "ci:bot"]);
    // The same name can belong to another key, which is then not the one that was asked for.
    expect((await work.failure(["commit", "--file", "a.txt", "--key", "ci@bot"])).message).toContain('no signing key "ci@bot"');
  });

  it.skipIf(process.platform === "win32")("gets a warning when others can read it, and a directory that they cannot", async () => {
    await work.write("a.txt", "a\n");
    await chmod(work.path(".bedstone/keys/founder.json"), 0o644);
    const warned = await work.run(["commit", "--file", "a.txt"]);
    expect([warned.exitCode, warned.stderr]).toEqual([0, expect.stringMatching(/^Warning: others on this machine can open the key file .*chmod 600/)]);
    await chmod(work.path(".bedstone/keys/founder.json"), 0o600);
    expect((await work.run(["record", "--topic", "t"])).stderr).toBe("");
    await chmod(work.path(".bedstone/keys"), 0o755);
    await work.json(["keygen", "carol"]);
    expect([await modeOf(".bedstone/keys"), await modeOf(".bedstone/keys/carol.json")]).toEqual([0o700, 0o600]);
  });
});

describe("sign", () => {
  it("shows what it signs before it signs it, and signs nothing that it cannot name", async () => {
    await work.write("a.txt", "a\n");
    await work.json(["commit", "--file", "a.txt", "--message", "Ship it", "--prepare", "draft.json"]);
    const draft = JSON.parse(await readFile(work.path("draft.json"), "utf8"));
    const order: string[] = [];
    const io = { writeStderr: (text: string) => void order.push(text), writeStdout: (text: string) => void order.push(text) };
    const signed = await work.run(["sign", "draft.json", "--key", "founder"], io);
    expect(signed.exitCode).toBe(0);
    for (const shown of ["About to sign this commit:", `digest: ${draft.digest}`, `repoId: ${draft.manifest.repoId}`, "ref: main", "message: Ship it"]) {
      expect(signed.stderr).toContain(shown);
    }
    expect(order.at(-1)).toContain(`Signed commit ${draft.digest} as founder`);

    // It is shown even when signing then fails.
    const without = await work.run(["sign", "draft.json", "--key", "nobody"]);
    expect([without.exitCode, without.stderr.startsWith("About to sign this commit:")]).toEqual([1, true]);

    const save = (name: string, value: object) => work.write(name, JSON.stringify(value));
    const changed = { ...draft.manifest, message: "Something else" };
    const { digest: _, ...undigested } = draft;
    await save("changed.json", { ...draft, manifest: changed });
    await save("undigested.json", { ...undigested, manifest: changed });
    await save("challenge.json", { ...draft, webauthnChallenge: "AAAA" });
    await save("nonsense.json", { signers: [{ keyId: "founder" }], kind: { x: 1 }, hello: "world" });
    await save("v2.json", { ...draft.manifest, version: "0.2" });
    for (const [file, code] of [["changed", "DigestMismatch"], ["undigested", "CliError"], ["challenge", "DigestMismatch"], ["nonsense", "CliError"], ["v2", "CliError"]]) {
      expect([file, (await work.failure(["sign", `${file}.json`, "--key", "founder"])).code]).toEqual([file, code]);
    }
    expect((await work.failure(["sign", "draft.json", "--key", "founder", "--expect-digest", "0".repeat(64)])).code).toBe("DigestMismatch");
    expect((await work.failure(["sign", "draft.json", "--key", "founder", "--expected-id", `bedstone:${"0".repeat(64)}`])).code).toBe("DigestMismatch");
    await work.json(["sign", "draft.json", "--key", "founder", "--expect-digest", draft.digest, "--expected-id", draft.manifest.repoId, "--out", "sig.json"]);
    await work.json(["submit", "draft.json", "--signature-file", "sig.json"]);
  });
});

describe("sync --full on a damaged store", () => {
  it("still takes only the repository, the history, and the checkpoint that the store held", async () => {
    const key = await work.json<{ keyFile: string }>(["keygen", "witness", "--type", "ed25519"]);
    const writer = await Workspace.create();
    const host = new TestHost({ now: () => writer.now, checkpointKey: JSON.parse(await readFile(key.keyFile, "utf8")) });
    writer.fetch = work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    const { repoId } = await writer.json<Appended>(["init", ...remote]);
    await mkdir(writer.path("keys"), { recursive: true });
    await writeFile(writer.path("keys/witness.json"), await readFile(key.keyFile), { mode: 0o600 });
    await writer.json(["policy", "admit", "witness", "--public-key", "keys/witness.json", "--roles", "observer", ...remote]);
    await writer.json(["policy", "set", "--checkpoint-keys", "witness", ...remote]);
    await writer.json(["export", "--out", "old.ndjson", ...remote]);
    await writer.json(["commit", "--file", await writer.write("a.txt", "a\n"), ...remote]);
    const mirror = await Workspace.create();
    mirror.fetch = host.fetch;
    await mirror.json(["sync", "--require-checkpoint", ...remote]);
    await work.json(["export", "--out", "other.ndjson"]);

    const path = mirror.path(".bedstone/log.ndjson");
    const [header, ...lines] = (await readFile(path, "utf8")).split("\n");
    const pinned = JSON.parse(header!).pinnedCheckpoint;
    expect(pinned.checkpointVersion).toBeGreaterThan(0);
    await writeFile(path, [header!.replace(/"lastSeq":[0-9]+/, '"lastSeq":1'), ...lines].join("\n"));
    expect((await mirror.failure(["inspect"])).code).toBe("CorruptProjection");
    expect((await mirror.failure(["sync", ...remote])).code).toBe("CorruptProjection");

    expect((await mirror.failure(["sync", "--full", "--bundle", work.path("other.ndjson")])).code).toBe("DigestMismatch");
    expect((await mirror.failure(["sync", "--full", "--bundle", writer.path("old.ndjson")])).code).not.toBe("CliError");
    expect((await mirror.failure(["inspect"])).code).toBe("CorruptProjection");
    expect(await mirror.json(["sync", "--full", ...remote])).toMatchObject({ repoId });
    await mirror.json(["inspect"]);
    expect(JSON.parse((await readFile(path, "utf8")).split("\n")[0]!).pinnedCheckpoint).toEqual(pinned);
  });
});
