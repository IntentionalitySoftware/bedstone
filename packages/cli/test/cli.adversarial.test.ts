import { chmod, mkdir, readFile, readdir, stat, symlink } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import { TestHost } from "./support/host.js";
import { T0, Workspace, type Appended } from "./support/workspace.js";

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

describe("authority", () => {
  it("refuses a promotion and a policy by a stage-only key, and a stage that lost the race for its base", async () => {
    await work.json(["init"]);
    for (const id of ["agent-a", "agent-b"]) await work.json(["policy", "admit", id, "--roles", "stage", "--generate"]);
    await work.write("a/spec.md", "# Attempt A\n");
    await work.write("b/spec.md", "# Attempt B\n");
    const a = await work.json<Appended>(["stage", "--from", "a", "--key", "agent-a"]);
    const b = await work.json<Appended>(["stage", "--from", "b", "--key", "agent-b"]);

    expect((await work.failure(["promote", a.digest, "--key", "agent-a"])).code).toBe("InsufficientRole");
    const elevate = ["policy", "admit", "agent-a", "--roles", "promoter", "--key", "agent-a"];
    expect((await work.failure(elevate)).code).toBe("InsufficientRole");
    await work.json(["promote", a.digest]);
    expect((await work.failure(["promote", b.digest])).code).toBe("HeadMismatch");
    await work.json(["verify", "."]);
  });

  it("refuses an expired key, a revoked key, and one key that signs twice, and keeps what they signed before", async () => {
    await work.json(["init"]);
    await work.write("a.txt", "v1\n");
    const window = ["--not-before", String(T0), "--not-after", String(T0 + 60_000)];
    await work.json(["policy", "admit", "temp-agent", "--roles", "stage", ...window, "--generate"]);
    const stage = ["stage", "--file", "a.txt", "--key", "temp-agent"];
    await work.json(stage);
    work.now = T0 + 90_000;
    expect((await work.failure(stage)).code).toBe("KeyExpired");
    work.now = T0 + 20_000;
    await work.json(["revoke", "--key-ids", "temp-agent", "--reason", "Lost laptop"]);
    expect((await work.failure(stage)).code).toBe("KeyRevoked");
    await work.json(["verify", "."]);

    await work.json(["policy", "admit", "second", "--roles", "promoter", "--generate"]);
    await work.json(["policy", "set", "--k", "2"]);
    const fresh = await work.json<Appended>(["stage", "--file", "a.txt"]);
    expect((await work.failure(["promote", fresh.digest])).code).toBe("QuorumNotMet");
    expect((await work.failure(["promote", fresh.digest, "--key", "founder", "--key", "founder"])).message).toContain("only once");
  });

  it("verifies the work of a one-hour key ten days later, and never lets that depend on the clock", async () => {
    const mismatch = ["init", "--rp-id", "bedstone.dev", "--allowed-origin", "https://evil.example"];
    expect((await work.failure(mismatch)).code).toBe("InvalidManifest");
    const origins = ["--allowed-origin", "https://bedstone.dev", "--allowed-origin", "https://app.bedstone.dev"];
    const { digest } = await work.json<Appended>(["init", "--rp-id", "bedstone.dev", ...origins]);
    expect(await work.json(["show", digest])).toMatchObject({ manifest: { allowedOrigins: ["https://bedstone.dev", "https://app.bedstone.dev"] } });

    const notAfter = T0 + 3_600_000;
    await work.json(["policy", "admit", "one-hour", "--roles", "stage", "--not-after", String(notAfter), "--generate"]);
    await work.write("spec.md", "# Short-lived proposal\n");
    const stage = await work.json<Appended>(["stage", "--file", "spec.md", "--key", "one-hour"]);
    await work.json(["promote", stage.digest]);
    await work.json(["export", "--out", "history.ndjson"]);

    const early = await work.run(["verify", "history.ndjson", "--json"]);
    work.now = notAfter + 10 * 86_400_000;
    const late = await work.run(["verify", "history.ndjson", "--json"]);
    expect(late).toEqual(early);
    expect(late.exitCode).toBe(0);
    expect((await work.failure(["stage", "--file", "spec.md", "--key", "one-hour"])).code).toBe("KeyExpired");
    for (const removed of ["--enforce-clock", "--require-active-policy-head"]) {
      expect((await work.failure(["verify", "history.ndjson", removed])).code).toBe("CliError");
    }
  });

  it("refuses an artifact dated in the future of the clock", async () => {
    await work.json(["init"]);
    const record = ["record", "--topic", "note", "--signed-at", String(work.now + 400_000)];
    expect((await work.failure(record)).code).toBe("ClockSkew");
  });
});

describe("symlinks", () => {
  it("never writes a key through a live or a dangling symlink, and replaces a file with mode 0600", async () => {
    const target = await work.write("target.txt", "ORIGINAL\n");
    await chmod(target, 0o644);
    await symlink(target, work.path("live.json"));
    await symlink(work.path("missing.txt"), work.path("dangling.json"));
    for (const link of ["live.json", "dangling.json"]) {
      expect((await work.failure(["keygen", "attacker", "--out", link, "--force"])).message).toContain("symlink");
    }
    expect(await readFile(target, "utf8")).toBe("ORIGINAL\n");
    expect((await stat(target)).mode & 0o777).toBe(0o644);
    await expect(stat(work.path("missing.txt"))).rejects.toThrow();

    const regular = await work.write("regular.json", "old");
    expect((await work.failure(["keygen", "legit", "--out", "regular.json"])).message).toContain("--force");
    await work.json(["keygen", "legit", "--out", "regular.json", "--force"]);
    expect((await stat(regular)).mode & 0o777).toBe(0o600);
  });

  it("never reads content or writes a store or a bundle through a symlink", async () => {
    await work.write("secrets/secret.txt", "DO_NOT_STAGE\n");
    await work.write("work/public.txt", "public\n");
    await symlink(work.path("secrets/secret.txt"), work.path("work/password.txt"));
    await symlink(work.path("secrets"), work.path("linked"));
    await work.json(["init", "--dir", "repo"]);
    const repo = ["--dir", "repo"];
    for (const args of [
      ["stage", "--file", "password.txt=work/password.txt", ...repo],
      ["record", "--topic", "note", "--attach", "work/password.txt", ...repo],
      ["record", "--topic", "note", "--payload", "work/password.txt", ...repo],
    ]) {
      expect((await work.failure(args)).message, args[0]).toContain("symlink");
    }
    expect((await work.failure(["stage", "--from", "linked", ...repo])).message).toContain("symlink");
    expect((await work.failure(["init", "--dir", "other", "--initial-dir", "linked"])).message).toContain("symlink");

    const stage = await work.json<Appended>(["stage", "--from", "work", ...repo]);
    const { files } = await work.json<{ files: { path: string }[] }>(["files", stage.digest, ...repo]);
    expect(files.map(({ path }) => path)).toEqual(["public.txt"]);

    const target = await work.write("authorized_keys", "ORIGINAL\n");
    await mkdir(work.path("planted-key/.bedstone/keys"), { recursive: true });
    await symlink(target, work.path("planted-key/.bedstone/keys/founder.json"));
    await mkdir(work.path("planted-keys/.bedstone"), { recursive: true });
    await symlink(work.path("secrets"), work.path("planted-keys/.bedstone/keys"));
    await mkdir(work.path("planted-store"), { recursive: true });
    await symlink(work.path("secrets"), work.path("planted-store/.bedstone"));
    for (const dir of ["planted-key", "planted-keys", "planted-store"]) {
      expect((await work.failure(["init", "--dir", dir])).message, dir).toContain("symlink");
    }
    await symlink(target, work.path("bundle.ndjson"));
    expect((await work.failure(["export", "--out", "bundle.ndjson", ...repo])).message).toContain("symlink");
    expect(await readFile(target, "utf8")).toBe("ORIGINAL\n");
    expect(await readdir(work.path("secrets"))).toEqual(["secret.txt"]);
  });
});

describe("hosts that lie", () => {
  it("rejects another repository under --expected-id, for every read and before a write is signed", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const wanted = await work.json<Appended>(["init", "--dir", "wanted", "--remote", host.url("wanted")]);
    await work.json(["init", "--dir", "attacker", "--remote", host.url("attacker")]);
    await work.write("file.txt", "hello\n");
    const commands = [
      ["inspect"],
      ["refs"],
      ["timeline"],
      ["fingerprint"],
      ["stages"],
      ["files"],
      ["explain", "--ref", "main"],
      ["diff", "ref:main", "ref:main"],
      ["changes", "ref:main", "ref:main"],
      ["policy", "show"],
      ["export", "--out", "copy.ndjson"],
    ];
    for (const args of commands) {
      const pin = ["--expected-id", wanted.repoId, "--remote"];
      expect((await work.failure([...args, ...pin, host.url("attacker")])).code, args[0]).toBe("DigestMismatch");
      await work.json([...args, ...pin, host.url("wanted")]);
    }
    host.forget();
    const pin = ["--expected-id", wanted.repoId, "--remote", host.url("attacker")];
    for (const args of [["stage", "--file", "file.txt", "--dir", "attacker"], ["promote", "0".repeat(64), "--dir", "attacker"]]) {
      expect((await work.failure([...args, ...pin])).code).toBe("DigestMismatch");
    }
    expect(host.requests.every(({ method }) => method === "GET")).toBe(true);
  });

  it("notices another artifact, other blob bytes, and a file list that does not match its bytes", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    await work.write("seed/a.txt", "a\n");
    const remote = ["--remote", host.url()];
    const inception = await work.json<Appended>(["init", "--initial-dir", "seed", ...remote]);
    const record = await work.json<Appended>(["record", "--topic", "note", ...remote]);
    const entry = await work.json<object>(["show", record.digest, ...remote]);

    host.intercept = () => Response.json({ ok: true, value: entry });
    expect((await work.failure(["show", inception.digest, ...remote])).code).toBe("DigestMismatch");

    const listed = { path: "a.txt", sha256: "87428fc522803d31065e7bce3cf03fe475096631e5e07bbd7a0fde60c4cf25c7", size: 2, mode: "100644", bytes: "Yg" };
    host.intercept = () => Response.json({ ok: true, value: { digest: inception.digest, treeDigest: "", files: [listed] } });
    expect((await work.failure(["files", "--inline", "100", ...remote])).code).toBe("DigestMismatch");

    host.intercept = ({ url }) => (url.includes("/blobs/") ? new Response("other bytes") : undefined);
    const other = await work.write("b.txt", "b\n");
    await work.json(["stage", "--file", other, ...remote]);
    const search = ["search", "a", "--verify-remote", ...remote];
    expect((await work.failure(search)).code).toBe("DigestMismatch");
  });

  it("keeps the key of an admitted signer when a host may have accepted the policy, and removes it when it refused", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    await work.json(["init", ...remote]);
    const keys = (): Promise<string[]> => readdir(work.path(".bedstone/keys"));
    const admit = (id: string): readonly string[] => ["policy", "admit", id, "--roles", "stage", "--generate", ...remote];

    const refusal = { code: "RateLimited", message: "Slow down", retryAfterMs: 1000 };
    host.intercept = ({ method }) => (method === "POST" ? Response.json({ ok: false, error: refusal }, { status: 429 }) : undefined);
    expect(await work.failure(admit("refused"))).toEqual(refusal);
    expect(await keys()).toEqual(["founder.json"]);

    host.intercept = ({ method }) => (method === "POST" ? new Response("bad gateway", { status: 502 }) : undefined);
    expect(await work.failure(admit("uncertain"))).toMatchObject({ code: "CliError", outcome: "unknown" });
    expect((await keys()).sort()).toEqual(["founder.json", "uncertain.json"]);
  });
});
