import { beforeEach, describe, expect, it } from "vitest";
import { Workspace, type Appended } from "./support/workspace.js";

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

interface Refs {
  readonly activePolicyDigest: string;
  readonly refs: readonly { readonly ref: string; readonly mode: string; readonly head?: string }[];
}
type ShownPolicy = { readonly activePolicyDigest: string; readonly policy: Readonly<Record<string, never>> };

describe("policy and refs", () => {
  it("changes the policy without moving any ref, and enforces a raised quorum on a stage that came before it", async () => {
    await work.write("seed/rules.json", '{"version":1}\n');
    await work.write("proposal/rules.json", '{"version":2}\n');
    const { digest: inception } = await work.json<Appended>(["init", "--key-id", "promoter-1", "--initial-dir", "seed"]);
    await work.json(["policy", "admit", "stager-1", "--roles", "stage", "--generate"]);
    await work.json(["policy", "admit", "promoter-2", "--roles", "promoter", "--generate"]);
    const stage = await work.json<Appended>(["stage", "--from", "proposal", "--key", "stager-1"]);
    const quorum = await work.json<Appended>(["policy", "set", "--k", "2", "--key", "promoter-1"]);
    const refs = await work.json<Refs>(["refs"]);
    expect(refs).toEqual({ activePolicyDigest: quorum.digest, refs: [{ ref: "main", mode: "tree", head: inception }] });

    const refused = await work.failure(["promote", stage.digest, "--key", "promoter-1"]);
    expect(refused).toMatchObject({ code: "QuorumNotMet", required: 2, achieved: 1, evaluatedPolicy: quorum.digest });
    const promote = await work.json<Appended>(["promote", stage.digest, "--key", "promoter-1", "--key", "promoter-2"]);
    const { manifest } = await work.json<{ manifest: object }>(["show", promote.digest]);
    expect(manifest).toMatchObject({ policyRef: quorum.digest, signers: [{ keyId: "promoter-1" }, { keyId: "promoter-2" }] });
    const files = await work.json<{ files: { path: string; bytes: string }[] }>(["files", "--ref", "main", "--inline", "1000"]);
    expect(files.files.map(({ path, bytes }) => [path, Buffer.from(bytes, "base64url").toString()])).toEqual([["rules.json", '{"version":2}\n']]);

    await work.json(["export", "--out", "log.ndjson"]);
    const local = await work.json<{ stateFingerprint: string }>(["inspect"]);
    const verified = await work.json<{ fingerprint: { stateFingerprint: string } }>(["verify", "log.ndjson"]);
    expect(verified.fingerprint.stateFingerprint).toBe(local.stateFingerprint);
  });

  it("requires the quorum of the active policy for the next policy", async () => {
    await work.json(["init"]);
    await work.json(["policy", "admit", "second", "--roles", "promoter", "--generate"]);
    await work.json(["policy", "set", "--policy-k", "2"]);
    expect((await work.failure(["policy", "set", "--k", "1"])).code).toBe("QuorumNotMet");
    await work.json(["policy", "set", "--k", "1", "--key", "founder", "--key", "second"]);
  });

  it("refuses a draft whose policy was replaced before it was submitted", async () => {
    await work.json(["init"]);
    await work.write("a.txt", "a\n");
    await work.json(["stage", "--file", "a.txt", "--prepare", "stage.json"]);
    await work.json(["policy", "set", "--distinct-from-author", "false"]);
    expect((await work.failure(["submit", "stage.json", "--key", "founder"])).code).toBe("PolicyRefStale");
  });

  it("branches a new ref from main and promotes onto it", async () => {
    const { digest: inception } = await work.json<Appended>(["init"]);
    await work.write("note.txt", "hello\n");
    const stage = await work.json<Appended>(["stage", "--file", "note.txt", "--ref", "feature/demo"]);
    const promote = await work.json<Appended>(["promote", stage.digest]);
    expect((await work.json<Refs>(["refs"])).refs).toEqual([
      { ref: "feature/demo", mode: "tree", head: promote.digest },
      { ref: "main", mode: "tree", head: inception },
    ]);
  });

  it("sets every policy member of v0.3, merges maps, and unsets members", async () => {
    await work.json(["init", "--rp-id", "example.com"]);
    await work.json(["policy", "admit", "second", "--roles", "promoter,steward", "--generate"]);
    await work.json([
      ...["policy", "set", "--allowed-key-types", "ml-dsa-65,webauthn-es256+ml-dsa-65", "--allowed-key-types-by-kind", "record=ml-dsa-65"],
      ...["--allowed-key-types-by-kind", "checkpoint=ml-dsa-65", "--allowed-origins", "https://example.com,https://app.example.com"],
      ...["--pin-roles", "promoter,steward", "--topic-roles", "receipt=steward", "--topic-roles", "note=", "--kind-roles", "record=contributor,steward"],
      ...["--ref-mode", "events=log", "--ref-mode", "docs=tree", "--commit-roles", "events=steward", "--path-rule", "src=promoter"],
      ...["--emergency-k", "1", "--emergency-roles", "steward", "--executor-roles", "steward,promoter", "--protected-refs", "main,release"],
      ...["--max-delegation-ttl-ms", "60000", "--checkpoint-keys", "second", "--checkpoint-k", "1"],
      ...["--policy-source", `bedstone:${"1".repeat(64)}/${"2".repeat(64)}`, "--policy-source-profile", "baseline"],
    ]);
    const first = await work.json<ShownPolicy>(["policy", "show"]);
    expect(first.policy).toMatchObject({
      allowedKeyTypes: ["ml-dsa-65", "webauthn-es256+ml-dsa-65"],
      allowedKeyTypesByKind: { record: ["ml-dsa-65"], checkpoint: ["ml-dsa-65"] },
      allowedOrigins: ["https://example.com", "https://app.example.com"],
      pinRoles: ["promoter", "steward"],
      topicRoles: { receipt: ["steward"], note: [] },
      kindRoles: { record: ["contributor", "steward"] },
      refModes: { events: "log", docs: "tree" },
      commitRolesByRef: { events: ["steward"] },
      pathRules: [{ prefix: "src", allowedRoles: ["promoter"] }],
      emergencyRevocation: { k: 1, roles: ["steward"] },
      approvalGateExecutorRoles: ["steward", "promoter"],
      protectedRefs: ["main", "release"],
      maxDelegationTtlMs: 60_000,
      checkpointPolicy: { keyIds: ["second"], k: 1 },
      policySource: { repoId: `bedstone:${"1".repeat(64)}`, artifactDigest: "2".repeat(64), profile: "baseline" },
    });

    await work.json(["policy", "set", "--topic-roles", "note=observer", "--unset", "pathRules,policySource,allowedKeyTypes"]);
    const { policy } = await work.json<ShownPolicy>(["policy", "show"]);
    expect(policy).toMatchObject({ topicRoles: { receipt: ["steward"], note: ["observer"] } });
    for (const member of ["pathRules", "policySource", "allowedKeyTypes"]) expect(policy).not.toHaveProperty(member);
    expect((await work.failure(["policy", "set", "--unset", "keys"])).code).toBe("CliError");
    expect((await work.failure(["policy", "set", "--roles", "king"])).message).toContain("king");
  });

  it("adds, replaces, and removes gates by scope, refs, and path prefixes", async () => {
    await work.json(["init"]);
    for (const id of ["first", "second"]) {
      await work.json(["policy", "admit", id, "--roles", "approver", "--approval-scopes", "legal", "--generate"]);
    }
    const gates = async (): Promise<unknown> => (await work.json<ShownPolicy>(["policy", "show"])).policy["approvalGates"];
    await work.json(["policy", "gate", "legal", "--path-prefixes", "terms", "--distinct-from-author", "true"]);
    await work.json(["policy", "gate", "legal", "--k", "2"]);
    expect(await gates()).toEqual([
      { scope: "legal", k: 1, pathPrefixes: ["terms"], distinctFromAuthor: true },
      { scope: "legal", k: 2 },
    ]);
    await work.json(["policy", "gate", "legal", "--k", "1"]);
    await work.json(["policy", "gate", "legal", "--path-prefixes", "terms", "--remove"]);
    expect(await gates()).toEqual([{ scope: "legal", k: 1 }]);
    expect((await work.failure(["policy", "gate", "legal", "--refs", "release", "--remove"])).code).toBe("CliError");
    await work.json(["policy", "gate", "legal", "--remove"]);
    expect(await gates()).toBeUndefined();
  });

  it("applies a policy from a file, and compares it with the repository it was copied from", async () => {
    const template = ["--dir", "template"];
    const source = await work.json<Appended>(["init", ...template]);
    const { policy } = await work.json<ShownPolicy>(["policy", "show", ...template]);
    await work.json(["export", "--out", "template.ndjson", ...template]);

    await work.json(["init", "--dir", "app", "--key", "template/.bedstone/keys/founder.json"]);
    const app = ["--dir", "app", "--key", "template/.bedstone/keys/founder.json"];
    await work.write("policy.json", JSON.stringify({ ...policy, policySource: { repoId: source.repoId, artifactDigest: source.digest } }));
    await work.json(["policy", "apply", "policy.json", ...app]);
    const check = ["template.ndjson", "--dir", "app"];
    expect(await work.json(["policy", "check-source", ...check])).toMatchObject({ matched: true, differences: [] });

    await work.json(["policy", "set", "--distinct-from-author", "true", ...app]);
    for (const name of [["policy", "check-source"], ["policy-match"]]) {
      const drifted = await work.run([...name, ...check, "--json"]);
      expect(drifted.exitCode).toBe(1);
      expect(drifted.json).toMatchObject({ matched: false, sourcePolicyDigest: source.digest, differences: [{ pointer: "/promotionQuorum/distinctFromAuthor", after: true }] });
    }
  });
});
