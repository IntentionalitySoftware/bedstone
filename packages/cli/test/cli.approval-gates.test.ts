import { beforeEach, describe, expect, it } from "vitest";
import { TestHost } from "./support/host.js";
import { Workspace, type Appended } from "./support/workspace.js";

interface Gates {
  readonly ready: boolean;
  readonly missingScopes: readonly string[];
  readonly gates: readonly { readonly scope: string; readonly achieved: number; readonly rejections: readonly { readonly keyId: string }[] }[];
}

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

async function buildGatedRepository(): Promise<string> {
  await work.write("seed/README.md", "# v0\n");
  await work.write("next/README.md", "# v1\n");
  await work.json(["init", "--initial-dir", "seed"]);
  await work.json(["policy", "admit", "stager", "--roles", "stage,contributor", "--generate"]);
  await work.json(["policy", "admit", "steward", "--roles", "steward", "--generate"]);
  await work.json(["policy", "admit", "sec-1", "--roles", "approver", "--approval-scopes", "security", "--generate"]);
  await work.json(["policy", "admit", "fin-1", "--roles", "approver", "--approval-scopes", "finance", "--generate"]);
  await work.json(["policy", "set", "--executor-roles", "steward"]);
  await work.json(["policy", "gate", "security", "--distinct-from-author", "true"]);
  await work.json(["policy", "gate", "finance"]);
  return (await work.json<Appended>(["stage", "--from", "next", "--key", "stager"])).digest;
}

describe("approval gates", () => {
  it("lands a stage once every scope approves, with the latest decision of each key counting", async () => {
    const stage = await buildGatedRepository();
    const gates = (): Promise<Gates> => work.json<Gates>(["gates", stage]);
    expect(await gates()).toMatchObject({ ready: false, missingScopes: ["security", "finance"] });
    const promote = ["promote", stage, "--key", "steward"];
    expect(await work.failure(promote)).toMatchObject({
      code: "QuorumNotMet",
      reason: "unmet_gates",
      stageDigest: stage,
      unmetGates: [
        { scope: "security", required: 1, achieved: 0, distinctFromAuthor: true },
        { scope: "finance", required: 1, achieved: 0, distinctFromAuthor: false },
      ],
      nextActions: [
        { kind: "request_approval", scope: "security" },
        { kind: "request_approval", scope: "finance" },
      ],
    });

    const security = ["--scope", "security", "--key", "sec-1"];
    const approval = await work.json<Appended>(["approve", stage, "--comment", "LGTM", ...security]);
    await work.json(["reject", stage, "--comment", "Hold on", ...security]);
    const held = await gates();
    expect(held.missingScopes).toEqual(["security", "finance"]);
    expect(held.gates[0]!.rejections.map(({ keyId }) => keyId)).toEqual(["sec-1"]);
    const again = await work.json<Appended>(["approve", stage, ...security]);
    expect((await gates()).missingScopes).toEqual(["finance"]);

    // The approver holds its key elsewhere: it signs a draft that someone else prepares and submits.
    await work.json(["approve", stage, "--scope", "finance", "--signer", "fin-1", "--prepare", "finance.json"]);
    await work.json(["sign", "finance.json", "--key", "fin-1", "--out", "finance.sig.json"]);
    const finance = await work.json<Appended>(["submit", "finance.json", "--signature-file", "finance.sig.json"]);
    expect(await gates()).toMatchObject({ ready: true, missingScopes: [] });

    const stale = await work.failure([...promote, "--approval", `${approval.digest},${finance.digest}`]);
    expect(stale.code).toBe("QuorumNotMet");
    const landed = await work.json<Appended>(promote);
    expect(landed["approvalDigests"]).toEqual([again.digest, finance.digest]);
    await work.json(["export", "--out", "gated.ndjson"]);
    await work.json(["verify", "gated.ndjson"]);
  });

  it("treats approve --reject as reject", async () => {
    await work.json(["init"]);
    await work.write("a.txt", "a\n");
    const stage = await work.json<Appended>(["stage", "--file", "a.txt"]);
    expect(await work.json(["approve", stage.digest, "--reject"])).toMatchObject({ decision: "rejected" });
    expect(await work.failure(["promote", stage.digest])).toMatchObject({ code: "QuorumNotMet", reason: "active_rejection" });
  });

  it("does not let a promotion dated before a rejection count the approval that the rejection replaced", async () => {
    const stage = await buildGatedRepository();
    await work.json(["approve", stage, "--scope", "finance", "--key", "fin-1"]);
    const approvedAt = work.now + 1000;
    const security = ["--scope", "security", "--key", "sec-1"];
    const approval = await work.json<Appended>(["approve", stage, "--signed-at", String(approvedAt), ...security]);
    await work.json(["reject", stage, "--signed-at", String(approvedAt + 1000), ...security]);
    const promote = ["promote", stage, "--key", "steward", "--signed-at", String(approvedAt + 500)];
    expect((await work.failure(promote)).code).toBe("QuorumNotMet");
    expect((await work.failure([...promote, "--approval", approval.digest])).code).toBe("QuorumNotMet");
  });

  it("asks a host for the gates of a stage, with the time and nothing else", async () => {
    const host = new TestHost({ now: () => work.now });
    work.fetch = host.fetch;
    const remote = ["--remote", host.url()];
    await work.json(["init", ...remote]);
    await work.write("a.txt", "a\n");
    const stage = await work.json<Appended>(["stage", "--file", "a.txt", ...remote]);
    host.forget();
    const evaluated = await work.json(["gates", stage.digest, "--as-of-ms", "1798700100000", ...remote]);
    expect(evaluated).toMatchObject({ stageDigest: stage.digest, asOfMs: 1_798_700_100_000, ready: true });
    expect(host.requests.map(({ url }) => url.href)).toEqual([`${host.url()}/stages/${stage.digest}/gates?asOfMs=1798700100000`]);
  });
});
