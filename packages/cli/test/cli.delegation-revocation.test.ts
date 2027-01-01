import { readFile, stat, symlink } from "node:fs/promises";
import { beforeEach, describe, expect, it } from "vitest";
import { T0, Workspace, type Appended } from "./support/workspace.js";

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
  await work.write("src/hello.ts", "export const x = 1;\n");
  await work.write("other/other.ts", "export const y = 1;\n");
  await work.json(["init"]);
});

const admitIssuer = (...args: string[]): Promise<Appended> =>
  work.json<Appended>(["policy", "admit", "issuer", ...(args[0] === "--roles" ? [] : ["--roles", "promoter,contributor"]), "--generate", ...args]);

interface Listed {
  readonly delegations: readonly { readonly digest: string; readonly status: string; readonly delegateKeyId: string }[];
}

describe("delegation", () => {
  it("lets a generated key stage and record within its scope, and attributes what it signs", async () => {
    await admitIssuer();
    const issued = await work.json<Appended & { keyFile: string }>([
      ...["delegate", "issue", "--delegate-id", "worker", "--generate", "--kinds", "stage,record", "--path-prefixes", "src"],
      ...["--refs", "main", "--topics", "note", "--ttl-ms", "600000", "--claim", "job=build-42", "--claim", "env=ci", "--key", "issuer"],
    ]);
    expect(issued).toMatchObject({ delegateKeyId: "worker", delegateProfile: "ml-dsa-65" });
    expect((await stat(issued.keyFile)).mode & 0o777).toBe(0o600);
    const { manifest } = await work.json<{ manifest: object }>(["show", issued.digest]);
    expect(manifest).toMatchObject({
      issuerKeyId: "issuer",
      allowedKinds: ["stage", "record"],
      allowedRefs: ["main"],
      allowedPathPrefixes: ["src"],
      allowedTopics: ["note"],
      claims: { job: "build-42", env: "ci" },
    });

    const under = ["--key", "worker", "--delegation", issued.digest.slice(0, 10)];
    await work.write("src/hello.ts", "export const x = 2;\n");
    const stage = await work.json<Appended>(["stage", "--file", "src/hello.ts", ...under]);
    expect(await work.json(["explain", stage.digest])).toMatchObject({
      subject: { authorKeyIds: ["worker"], delegation: { issuerKeyId: "issuer", delegateKeyId: "worker", claims: { job: "build-42", env: "ci" } } },
    });
    await work.json(["record", "--topic", "note", "--payload", '{"body":"CI note"}', ...under]);
    for (const outside of [
      ["stage", "--file", "other/other.ts"],
      ["stage", "--file", "src/hello.ts", "--ref", "release"],
      ["record", "--topic", "alert"],
    ]) {
      expect((await work.failure([...outside, ...under])).code, outside.join(" ")).toBe("DelegationScopeExceeded");
    }
    expect((await work.failure(["stage", "--file", "src/hello.ts", "--key", "worker"])).code).toBe("InsufficientRole");

    const list = await work.json<Listed>(["delegate", "list"]);
    expect(list.delegations).toMatchObject([{ digest: issued.digest, status: "active", delegateKeyId: "worker" }]);
    const later = await work.json<Listed>(["delegation", "list", "--status", "expired", "--as-of-ms", String(work.now + 3_600_000)]);
    expect(later.delegations).toHaveLength(1);
    expect((await work.json<Listed>(["delegate", "list", "--issuer", "founder"])).delegations).toEqual([]);

    await work.json(["delegate", "revoke", issued.digest, "--key", "issuer"]);
    expect((await work.failure(["stage", "--file", "src/hello.ts", ...under])).code).toBe("DelegationRevoked");
    await work.json(["verify", "."]);
  });

  it("takes the public half of a key made elsewhere, and never the private half", async () => {
    await admitIssuer();
    const key = await work.json<{ profile: string }>(["keygen", "worker", "--hybrid-with", "ecdsa-p384", "--out", "elsewhere/worker.json"]);
    const issued = await work.json<Appended>(["delegate", "issue", "--delegate-id", "worker", "--delegate-key", "elsewhere/worker.json", "--key", "issuer"]);
    expect(issued["delegateProfile"]).toBe(key.profile);
    const { privateKey } = JSON.parse(await readFile(work.path("elsewhere/worker.json"), "utf8")) as { privateKey: string };
    expect(await readFile(work.path(".bedstone/log.ndjson"), "utf8")).not.toContain(privateKey);
    await work.json(["stage", "--file", "src/hello.ts", "--key", "elsewhere/worker.json", "--delegation", issued.digest]);
  });

  it("refuses a delegate that is a policy key, a lifetime over the limit, and a window that is over", async () => {
    await admitIssuer("--not-after", String(T0 + 120_000));
    await work.json(["policy", "set", "--max-delegation-ttl-ms", "60000"]);
    const issue = (id: string, ...args: string[]): readonly string[] => [
      ...["delegate", "issue", "--delegate-id", id, "--generate", "--key", "issuer"],
      ...args,
    ];
    expect((await work.failure(issue("founder", "--out", "f.json", "--ttl-ms", "1000"))).code).toBe("DelegationInvalid");
    await expect(stat(work.path("f.json"))).rejects.toThrow();
    expect((await work.failure(issue("long", "--ttl-ms", "60001"))).code).toBe("DelegationInvalid");
    const short = await work.json<Appended>(issue("short", "--ttl-ms", "20000", "--max-stage-ttl-ms", "15000"));
    const stage = ["stage", "--file", "src/hello.ts", "--key", "short", "--delegation", short.digest];
    expect((await work.failure([...stage, "--ttl-ms", "15001"])).code).toBe("DelegationScopeExceeded");
    await work.json([...stage, "--ttl-ms", "15000"]);
    work.now += 30_000;
    expect((await work.failure([...stage, "--ttl-ms", "15000"])).code).toBe("DelegationExpired");
  });

  it("never writes a generated key through a symlink", async () => {
    await admitIssuer();
    const target = await work.write("real-target.txt", "do-not-clobber");
    await symlink(target, work.path("link.json"));
    const args = ["delegate", "issue", "--delegate-id", "worker", "--generate", "--out", "link.json", "--key", "issuer"];
    expect((await work.failure(args)).message).toContain("symlink");
    expect(await readFile(target, "utf8")).toBe("do-not-clobber");
    expect((await work.json<Listed>(["delegate", "list"])).delegations).toEqual([]);
  });
});

describe("revocation", () => {
  it("lets a steward revoke a key in an emergency, with every delegation that key issued", async () => {
    await admitIssuer("--roles", "contributor");
    await work.json(["policy", "admit", "steward-1", "--roles", "steward", "--generate"]);
    await work.json(["policy", "admit", "promoter-2", "--roles", "promoter", "--generate"]);
    await work.json(["policy", "set", "--emergency-k", "1", "--emergency-roles", "steward", "--kind-roles", "delegation=contributor"]);
    const issued = await work.json<Appended>(["delegate", "issue", "--delegate-id", "worker", "--generate", "--kinds", "record", "--key", "issuer"]);
    const note = ["record", "--topic", "note", "--key", "worker", "--delegation", issued.digest];
    await work.json(note);

    // An emergency quorum cannot remove a key that can change the policy.
    expect((await work.failure(["revoke", "--key-ids", "promoter-2", "--key", "steward-1"])).code).toBe("InsufficientRole");
    const revoked = await work.json<Appended>(["revocation", "--key-ids", "issuer", "--reason", "Leaked", "--key", "steward-1"]);
    expect(await work.json(["explain", revoked.digest])).toMatchObject({
      subject: { kind: "revocation" },
      details: { keyIds: ["issuer"], cascadedDelegations: [issued.digest] },
    });
    expect((await work.failure(note)).code).toBe("DelegationRevoked");
    expect((await work.json<Listed>(["delegate", "list"])).delegations[0]!.status).toBe("revoked");
    expect((await work.failure(["record", "--topic", "note", "--key", "issuer"])).code).toBe("KeyRevoked");
    await work.json(["export", "--out", "log.ndjson"]);
    await work.json(["verify", "log.ndjson"]);
  });

  it("refuses a revocation that would leave nobody to govern", async () => {
    await work.json(["policy", "admit", "steward-1", "--roles", "steward", "--generate"]);
    await work.json(["policy", "set", "--emergency-k", "1", "--emergency-roles", "steward"]);
    const lockout = await work.failure(["revoke", "--key-ids", "founder", "--key", "steward-1"]);
    expect(lockout).toMatchObject({ code: "QuorumNotMet", reason: "lockout" });
  });
});
