import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { runCli, type CliIo } from "../src/index.js";

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function createOfflineIo(cwd: string, nowMs = 1767000000000): Partial<CliIo> {
  let tick = nowMs;
  return {
    cwd,
    env: {},
    now: () => {
      tick += 1000;
      return tick;
    },
    fetch: (async () => {
      throw new Error("UNEXPECTED NETWORK CALL IN OFFLINE MODE");
    }) as typeof globalThis.fetch,
  };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("@bedstone/cli Phase 1 policy-ref consistency & authority lifecycle", () => {
  it("runs full authority-history lifecycle with default --ref policy, accurate policy show --ref main, quorum enforcement, and offline bundle parity", async () => {
    const root = await makeTempDir("bedstone-cli-phase1-lifecycle-");
    const repoDir = join(root, "repo");
    const seedDir = join(root, "seed");
    const proposalDir = join(root, "proposal");
    await mkdir(repoDir, { recursive: true });
    await mkdir(seedDir, { recursive: true });
    await mkdir(proposalDir, { recursive: true });

    await writeFile(join(seedDir, "rules.json"), '{"version":1}\n', "utf8");
    await writeFile(join(proposalDir, "rules.json"), '{"version":2}\n', "utf8");

    const io = createOfflineIo(root);

    // 1. init repo (k=1), admit a staging key and a second promoter using default flags (--ref policy)
    const initRes = await runCli(
      [
        "init",
        "--dir",
        repoDir,
        "--rp-id",
        "bedstone.dev",
        "--key-id",
        "promoter-1",
        "--initial-dir",
        seedDir,
        "--json",
      ],
      io,
    );
    expect(initRes.exitCode).toBe(0);
    const initJson = JSON.parse(initRes.stdout) as {
      bedstoneId: string;
      inceptionDigest: string;
    };
    const inceptionDigest = initJson.inceptionDigest;

    const admitStageRes = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "stager-1",
        "--roles",
        "stage",
        "--generate",
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(admitStageRes.exitCode).toBe(0);
    const admitStageJson = JSON.parse(admitStageRes.stdout) as { ref: string };
    expect(admitStageJson.ref).toBe("policy");

    const admitP2Res = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "promoter-2",
        "--roles",
        "promoter",
        "--generate",
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(admitP2Res.exitCode).toBe(0);
    const admitP2Json = JSON.parse(admitP2Res.stdout) as { ref: string };
    expect(admitP2Json.ref).toBe("policy");

    // Verify main head remained untouched at inceptionDigest
    const inspectPreStage = JSON.parse(
      (await runCli(["inspect", "--dir", repoDir, "--json"], io)).stdout,
    ) as { refs: Record<string, string> };
    expect(inspectPreStage.refs["main"]).toBe(inceptionDigest);

    // 2. Stage a proposal against main
    const stageRes = await runCli(
      [
        "stage",
        "--dir",
        repoDir,
        "--from",
        proposalDir,
        "--stage-id",
        "proposal-1",
        "--key",
        "stager-1",
        "--json",
      ],
      io,
    );
    expect(stageRes.exitCode).toBe(0);
    const stageJson = JSON.parse(stageRes.stdout) as {
      stageDigest: string;
      treeDigest: string;
    };
    const stageDigest = stageJson.stageDigest;

    // 3. Run default bedstone policy quorum --k 2 (writes to ref: "policy", leaves main head unchanged)
    const quorumRes = await runCli(
      [
        "policy",
        "quorum",
        "--dir",
        repoDir,
        "--k",
        "2",
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(quorumRes.exitCode).toBe(0);
    const quorumJson = JSON.parse(quorumRes.stdout) as {
      ref: string;
      digest: string;
      policy: { promotionQuorum: { k: number } };
    };
    expect(quorumJson.ref).toBe("policy");
    expect(quorumJson.policy.promotionQuorum.k).toBe(2);

    const inspectAfterQuorum = JSON.parse(
      (await runCli(["inspect", "--dir", repoDir, "--json"], io)).stdout,
    ) as { refs: Record<string, string>; activePolicyDigest: string };
    expect(inspectAfterQuorum.refs["main"]).toBe(inceptionDigest);
    expect(inspectAfterQuorum.refs["policy"]).toBe(quorumJson.digest);
    expect(inspectAfterQuorum.activePolicyDigest).toBe(quorumJson.digest);

    // 4. Assert bedstone policy show --ref main --json reports promotionQuorum.k === 2
    //    and governingPolicyDigest === activePolicyDigest alongside lastRecordedRefPolicyDigest
    const policyShowMainRes = await runCli(
      ["policy", "show", "--dir", repoDir, "--ref", "main", "--json"],
      io,
    );
    expect(policyShowMainRes.exitCode).toBe(0);
    const policyShowMainJson = JSON.parse(policyShowMainRes.stdout) as {
      ref: string;
      protectedRef: boolean;
      activePolicyDigest: string;
      governingPolicyDigest: string;
      lastRecordedRefPolicyDigest?: string;
      policy: { promotionQuorum: { k: number } };
    };
    expect(policyShowMainJson.ref).toBe("main");
    expect(policyShowMainJson.protectedRef).toBe(true);
    expect(policyShowMainJson.policy.promotionQuorum.k).toBe(2);
    expect(policyShowMainJson.governingPolicyDigest).toBe(quorumJson.digest);
    expect(policyShowMainJson.activePolicyDigest).toBe(quorumJson.digest);
    expect(policyShowMainJson.lastRecordedRefPolicyDigest).toBe(inceptionDigest);

    // 5. Attempt 1-signer bedstone promote <stage> -> fails with QuorumNotMet (NOT HeadMismatch or BindingMismatch)
    const singlePromoteRes = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--key",
        "promoter-1",
        "--json",
      ],
      io,
    );
    expect(singlePromoteRes.exitCode).toBe(1);
    const singlePromoteErr = JSON.parse(singlePromoteRes.stdout) as {
      ok: false;
      error: { code: string };
    };
    expect(singlePromoteErr.error.code).toBe("QuorumNotMet");

    // 6. Run 2-signer bedstone promote <stage> with default flags (no --policy-ref) -> succeeds, original stage survives intact
    const multiPromoteRes = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--key",
        "promoter-1",
        "--key",
        "promoter-2",
        "--json",
      ],
      io,
    );
    expect(multiPromoteRes.exitCode).toBe(0);
    const multiPromoteJson = JSON.parse(multiPromoteRes.stdout) as {
      promoteDigest: string;
      stageDigest: string;
      policyRef: string;
      ref: string;
      treeDigest: string;
      signers: string[];
    };
    expect(multiPromoteJson.ref).toBe("main");
    expect(multiPromoteJson.stageDigest).toBe(stageDigest);
    expect(multiPromoteJson.policyRef).toBe(quorumJson.digest);
    expect(multiPromoteJson.treeDigest).toBe(stageJson.treeDigest);
    expect(multiPromoteJson.signers).toEqual(["promoter-1", "promoter-2"]);

    // After promote updates main under activePolicyDigest, lastRecordedRefPolicyDigest is omitted
    const policyShowPostPromote = JSON.parse(
      (await runCli(["policy", "show", "--dir", repoDir, "--ref", "main", "--json"], io)).stdout,
    ) as {
      governingPolicyDigest: string;
      lastRecordedRefPolicyDigest?: string;
    };
    expect(policyShowPostPromote.governingPolicyDigest).toBe(quorumJson.digest);
    expect(policyShowPostPromote.lastRecordedRefPolicyDigest).toBeUndefined();

    // Verify original stage survived intact in log & files
    const stageLog = JSON.parse(
      (await runCli(["log", "--dir", repoDir, "--kind", "stage", "--json"], io)).stdout,
    ) as { entries: Array<{ digest: string; kind: string }> };
    expect(stageLog.entries.some((e) => e.digest === stageDigest)).toBe(true);

    const filesRes = JSON.parse(
      (await runCli(["files", "--dir", repoDir, "--inline", "--json"], io)).stdout,
    ) as { entries: Array<{ path: string; encoding?: string; content?: string }> };
    expect(filesRes.entries).toHaveLength(1);
    expect(filesRes.entries[0]?.path).toBe("rules.json");
    expect(filesRes.entries[0]?.encoding).toBe("utf8");
    expect(filesRes.entries[0]?.content).toBe('{"version":2}\n');

    // 7. Export bundle and run offline bedstone verify <bundle> --json -> passes with exact projection parity
    const bundlePath = join(root, "authority-lifecycle.ndjson");
    const exportRes = await runCli(
      ["export", "--dir", repoDir, "--out", bundlePath, "--json"],
      io,
    );
    expect(exportRes.exitCode).toBe(0);

    const localInspect = JSON.parse(
      (await runCli(["inspect", "--dir", repoDir, "--json"], io)).stdout,
    ) as { projectionDigest: string; bedstoneId: string };
    const verifyRes = await runCli(["verify", bundlePath, "--json"], io);
    expect(verifyRes.exitCode).toBe(0);
    const verifyJson = JSON.parse(verifyRes.stdout) as {
      verified: boolean;
      bedstoneId: string;
      projectionDigest: string;
    };
    expect(verifyJson.verified).toBe(true);
    expect(verifyJson.bedstoneId).toBe(localInspect.bedstoneId);
    expect(verifyJson.projectionDigest).toBe(localInspect.projectionDigest);
  });

  it("handles policy quorum stale-parent regression: policy admit --ref main followed by default policy quorum --k 2 succeeds cleanly", async () => {
    const root = await makeTempDir("bedstone-cli-phase1-quorum-parent-");
    const repoDir = join(root, "repo");
    await mkdir(repoDir, { recursive: true });
    const io = createOfflineIo(root);

    expect(
      (await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io)).exitCode,
    ).toBe(0);

    // Explicitly admit on ref "main" so activePolicyDigest moves off inception while ref "policy" does not exist yet
    const admitMain = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "promoter-2",
        "--roles",
        "promoter",
        "--generate",
        "--ref",
        "main",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(admitMain.exitCode).toBe(0);
    const admitMainJson = JSON.parse(admitMain.stdout) as {
      ref: string;
      digest: string;
    };
    expect(admitMainJson.ref).toBe("main");

    // Now run default policy quorum --k 2 (defaults to --ref policy); must parent off activePolicyDigest (admitMain), not inceptionDigest
    const quorumRes = await runCli(
      [
        "policy",
        "quorum",
        "--dir",
        repoDir,
        "--k",
        "2",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(quorumRes.exitCode).toBe(0);
    const quorumJson = JSON.parse(quorumRes.stdout) as {
      ref: string;
      policy: {
        activeSignerCount: number;
        promotionQuorum: { k: number };
        signers: Array<{ id: string }>;
      };
    };
    expect(quorumJson.ref).toBe("policy");
    expect(quorumJson.policy.promotionQuorum.k).toBe(2);
    expect(quorumJson.policy.activeSignerCount).toBe(2);
    expect(quorumJson.policy.signers.map((s) => s.id).sort()).toEqual([
      "founder",
      "promoter-2",
    ]);
  });

  it("preserves explicit --policy-ref override on promote and reports protectedRef=false on unprotected refs", async () => {
    const root = await makeTempDir("bedstone-cli-phase1-unprotected-");
    const repoDir = join(root, "repo");
    const workDir = join(root, "work");
    await mkdir(repoDir, { recursive: true });
    await mkdir(workDir, { recursive: true });
    await writeFile(join(workDir, "note.txt"), "hello\n", "utf8");
    const io = createOfflineIo(root);

    const initJson = JSON.parse(
      (await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io)).stdout,
    ) as { inceptionDigest: string };

    // Admit a staging key on default ref "policy" (advances activePolicyDigest off inception)
    const admitRes = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "stager",
        "--roles",
        "stage",
        "--generate",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(admitRes.exitCode).toBe(0);
    const admitDigest = (JSON.parse(admitRes.stdout) as { digest: string }).digest;

    const showSide = JSON.parse(
      (await runCli(["policy", "show", "--dir", repoDir, "--ref", "feature/demo", "--json"], io))
        .stdout,
    ) as {
      ref: string;
      protectedRef: boolean;
      governingPolicyDigest: string;
    };
    expect(showSide.ref).toBe("feature/demo");
    expect(showSide.protectedRef).toBe(false);
    expect(showSide.governingPolicyDigest).toBe(admitDigest);

    const stageDigest = (
      JSON.parse(
        (
          await runCli(
            [
              "stage",
              "--dir",
              repoDir,
              "--from",
              workDir,
              "--key",
              "stager",
              "--json",
            ],
            io,
          )
        ).stdout,
      ) as { stageDigest: string }
    ).stageDigest;

    // Explicit stale --policy-ref override is forwarded and rejected with BindingMismatch
    const staleOverride = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--ref",
        "feature/demo",
        "--policy-ref",
        initJson.inceptionDigest,
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(staleOverride.exitCode).toBe(1);
    expect(JSON.parse(staleOverride.stdout).error.code).toBe("BindingMismatch");

    // Default promote onto unprotected ref uses activePolicyDigest and succeeds cleanly (R3-H-1 compatible)
    const okSidePromote = await runCli(
      [
        "promote",
        stageDigest,
        "--dir",
        repoDir,
        "--ref",
        "feature/demo",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(okSidePromote.exitCode).toBe(0);
    expect(JSON.parse(okSidePromote.stdout).policyRef).toBe(admitDigest);
  });

  it("displays updated staging key help text in bedstone --help", async () => {
    const res = await runCli(["--help"], createOfflineIo(process.cwd()));
    expect(res.exitCode).toBe(0);
    expect(res.stdout).toContain("using a staging or delegated Ed25519 key");
    expect(res.stdout).not.toContain("using an agent Ed25519 key");
  });
});
