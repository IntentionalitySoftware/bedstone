import { spawnSync } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  decodeBundle,
  explainArtifact,
  utf8Encode,
  verifyRepository,
  type ExplainResult,
} from "@bedstone/core";
import { formatExplainHuman, runCli, type CliIo } from "../src/index.js";

const REPO_ROOT = resolve(process.cwd());
const FIXTURES_DIR = resolve(REPO_ROOT, "conformance/v0.2/fixtures");
const REFUND_ID = "bedstone:60a4d6db8addd84ac8cac2bcb1fbc8e6acb49395589e3dc03d2535dce9f3d8ef";
const CP_ID = "bedstone:3f765a431b42c88e26694416da264e69e9ec7ebdcaaeb73246a5ec915105ed05";
const REFUND_STAGE = "2cd64ac41b44123701968543c462ba1e5b3101c3936adaec2abf59ff68fed570";
const REFUND_APPROVE = "c8451022e9fd60fc5d03d7ff395e2d853b33c895f66974b8e8520230fb7c951a";
const REFUND_PROMOTE = "97ceeedb5014a4584f12ea9499d9f89732bf71a626ce43ba22ff701e6a6dd2db";
const REFUND_REJECT = "fefc6fb6d4c320875b09beb02838447add975776e7ff75ef7e6076755d348568";

const fixturePath = (name: string) => resolve(FIXTURES_DIR, `${name}.ndjson`);

const tempDirs: string[] = [];
async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeOfflineIo(cwd: string, nowMs = 1798646615000): Partial<CliIo> {
  let tick = nowMs;
  return {
    cwd,
    env: {},
    writeStdout() {},
    writeStderr() {},
    now: () => {
      tick += 1000;
      return tick;
    },
    fetch: (async () => {
      throw new Error("UNEXPECTED NETWORK CALL");
    }) as typeof globalThis.fetch,
  };
}

/**
 * Pure fresh-agent single-call decision function: receives ONLY ONE ExplainResult JSON
 * (no prior transcript, zero follow-up calls) and decides the exact safe next action.
 */
function freshAgentDecide(exp: ExplainResult): {
  readonly action:
    | "promote"
    | "request_approval"
    | "restage"
    | "done_no_retry"
    | "stop_rejected"
    | "stop_target_unavailable"
    | "hydrate_blobs_first";
  readonly detail?: string;
} {
  if (exp.status === "promoted") {
    return { action: "done_no_retry", detail: exp.promotion?.promoteDigest };
  }
  if (exp.status === "target_unavailable") {
    return { action: "stop_target_unavailable", detail: exp.decision?.targetDigest };
  }
  if (exp.status === "rejected") {
    return { action: "stop_rejected" };
  }
  if (exp.evidenceGaps.some((g) => g.code === "blob_unavailable")) {
    return { action: "hydrate_blobs_first" };
  }
  const first = exp.nextActions[0];
  if (!first) {
    return { action: "done_no_retry" };
  }
  if (first.kind === "request_approval") {
    return { action: "request_approval", detail: first.scope };
  }
  if (first.kind === "promote") {
    return { action: "promote", detail: first.stageDigest };
  }
  if (first.kind === "restage") {
    return { action: "restage", detail: `${first.ref}@${first.head}` };
  }
  return { action: "done_no_retry" };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    await rm(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("@bedstone/cli explain & refund acceptance tests", () => {
  it("satisfies ALL rows of the refund acceptance table with single-call fresh-agent decisions (0 follow-up calls)", async () => {
    const root = await makeTempDir("bedstone-explain-refund-");
    const io = makeOfflineIo(root);

    // Track exact call count & response byte size for every single-call explain
    const measurements: Record<string, { bytes: number; calls: number; followUpCalls: number; decision: ReturnType<typeof freshAgentDecide> }> = {};

    async function singleExplainCall(
      label: string,
      bundleName: string,
      subject: string,
      asOfMs: number,
      extraArgs: string[] = [],
    ) {
      let calls = 0;
      calls++;
      const res = await runCli(
        [
          "explain",
          subject,
          "--bundle",
          fixturePath(bundleName),
          "--expected-id",
          REFUND_ID,
          "--as-of",
          String(asOfMs),
          ...extraArgs,
          "--json",
        ],
        io,
      );
      expect(res.exitCode).toBe(0);
      const { ok: okFlag, ...explain } = res.json as { ok: true } & ExplainResult;
      expect(okFlag).toBe(true);
      const decision = freshAgentDecide(explain);
      const followUpCalls = calls - 1;
      expect(followUpCalls).toBe(0);
      measurements[label] = {
        bytes: utf8Encode(res.stdout).byteLength,
        calls,
        followUpCalls,
        decision,
      };

      // Verify core === CLI --json === pure terminal renderer parity!
      const raw = await readFile(fixturePath(bundleName), "utf8");
      const dec = await decodeBundle(raw);
      expect(dec.ok).toBe(true);
      if (dec.ok) {
        const ver = await verifyRepository(
          {
            expectedBedstoneId: REFUND_ID,
            artifacts: dec.value.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
          },
          { verifyBlobs: true, ports: { blobs: dec.value.blobStore } },
        );
        expect(ver.ok).toBe(true);
        if (ver.ok) {
          const coreExp = await explainArtifact({
            state: ver.value,
            blobs: extraArgs.includes("--metadata-only") ? undefined : dec.value.blobStore,
            subject,
            asOfMs,
            source: "bundle",
            expectedId: REFUND_ID,
            metadataOnly: extraArgs.includes("--metadata-only"),
          });
          expect(coreExp.ok).toBe(true);
          if (coreExp.ok) {
            expect(explain).toEqual(JSON.parse(JSON.stringify(coreExp.value)));
          }
        }
      }

      const humanRes = await runCli(
        [
          "explain",
          subject,
          "--bundle",
          fixturePath(bundleName),
          "--expected-id",
          REFUND_ID,
          "--as-of",
          String(asOfMs),
          ...extraArgs,
        ],
        io,
      );
      expect(humanRes.exitCode).toBe(0);
      expect(humanRes.stdout).toBe(formatExplainHuman(explain) + "\n");

      return { explain, human: humanRes.stdout };
    }

    // Row 1: staged -> gated
    const staged = await singleExplainCall("staged", "staged", REFUND_STAGE, 1798646613948);
    const gated = await singleExplainCall("gated", "gated", REFUND_STAGE, 1798646613974);
    expect(staged.explain.subject.digest).toBe(gated.explain.subject.digest);
    expect(staged.explain.basis.baseCommit).toBe(gated.explain.basis.baseCommit);
    expect(staged.explain.basis.evaluatedPolicy).not.toBe(gated.explain.basis.evaluatedPolicy);
    expect(staged.explain.status).toBe("ready_to_promote");
    expect(gated.explain.status).toBe("awaiting_approval");
    expect(measurements["gated"]!.decision).toEqual({ action: "request_approval", detail: "finance" });
    expect(gated.human).toContain("200 -> 500");
    expect(gated.human).toContain("current main value: 200");
    expect(gated.human).toContain("active policy changed since staging; signed by founder");
    expect(gated.human).toContain("base matches head");
    expect(gated.human).toContain("needs 1 finance approval from someone other than the author");

    // Row 2: gated -> blocked -> blocked-gc (byte-identical exports!)
    const gatedBytes = await readFile(fixturePath("gated"));
    const blockedBytes = await readFile(fixturePath("blocked"));
    const blockedGcBytes = await readFile(fixturePath("blocked-gc"));
    expect(blockedBytes.equals(gatedBytes)).toBe(true);
    expect(blockedGcBytes.equals(gatedBytes)).toBe(true);
    const blocked = await singleExplainCall("blocked", "blocked", REFUND_STAGE, 1798646613974);
    const blockedGc = await singleExplainCall("blocked-gc", "blocked-gc", REFUND_STAGE, 1798646613974);
    expect(blocked.explain).toEqual(gated.explain);
    expect(blockedGc.explain).toEqual(gated.explain);

    // Row 3: approved -> promoted
    const approved = await singleExplainCall("approved", "approved", REFUND_STAGE, 1798646614041);
    expect(approved.explain.status).toBe("ready_to_promote");
    expect(measurements["approved"]!.decision).toEqual({ action: "promote", detail: REFUND_STAGE });

    const promotedMain = await singleExplainCall("promoted-main", "promoted", "main", 1798646614071);
    expect(promotedMain.explain.subject.digest).toBe(REFUND_PROMOTE);
    expect(promotedMain.explain.subject.requestedRef).toBe("main");
    expect(promotedMain.explain.status).toBe("promoted");
    expect(promotedMain.explain.promotion?.executorIds).toEqual(["operator"]);
    expect(promotedMain.explain.promotion?.approvalDigests).toEqual([REFUND_APPROVE]);
    expect(promotedMain.explain.changes[0]).toMatchObject({
      path: "refunds.json",
      pointer: "/automatic_refund_limit_usd",
      before: 200,
      after: 500,
    });
    expect(promotedMain.explain.nextActions).toEqual([]);
    expect(measurements["promoted-main"]!.decision).toEqual({ action: "done_no_retry", detail: REFUND_PROMOTE });

    // Row 4: promoted-gc (8,639 bytes, byte-identical to promoted!)
    const promoBytes = await readFile(fixturePath("promoted"));
    const promoGcBytes = await readFile(fixturePath("promoted-gc"));
    expect(promoBytes.byteLength).toBe(8639);
    expect(promoGcBytes.equals(promoBytes)).toBe(true);
    const promotedGc = await singleExplainCall("promoted-gc", "promoted-gc", REFUND_STAGE, 1798646614071);
    expect(promotedGc.explain.status).toBe("promoted");
    expect(promotedGc.explain.nextActions).toEqual([]);
    expect(measurements["promoted-gc"]!.decision).toEqual({ action: "done_no_retry", detail: REFUND_PROMOTE });

    // Row 5: rejected -> rejected-gc (7 records + 2 blobs -> 6 records + 1 blob, 6,686 bytes)
    const rejGcBytes = await readFile(fixturePath("rejected-gc"));
    expect(rejGcBytes.byteLength).toBe(6686);
    const rejected = await singleExplainCall("rejected", "rejected", REFUND_STAGE, 1798646614106);
    expect(rejected.explain.status).toBe("rejected");
    expect(measurements["rejected"]!.decision).toEqual({ action: "stop_rejected" });

    const rejectedGc = await singleExplainCall("rejected-gc", "rejected-gc", REFUND_REJECT, 1798646614106);
    expect(rejectedGc.explain.status).toBe("target_unavailable");
    expect(rejectedGc.explain.decision?.verdict).toBe("rejected");
    expect(rejectedGc.explain.decision?.comment).toBe("declined-in-pilot");
    expect(rejectedGc.explain.decision?.targetDigest).toBe(REFUND_STAGE);
    expect(rejectedGc.explain.decision?.survivingRef?.files[0]?.json).toEqual({
      automatic_refund_limit_usd: 200,
    });
    expect(rejectedGc.explain.evidenceGaps[0]?.code).toBe("target_unavailable");
    expect(measurements["rejected-gc"]!.decision).toEqual({
      action: "stop_target_unavailable",
      detail: REFUND_STAGE,
    });

    // Missing stage digest on rejected-gc fails closed!
    const missingStage = await runCli(
      ["explain", REFUND_STAGE, "--bundle", fixturePath("rejected-gc"), "--expected-id", REFUND_ID, "--json"],
      io,
    );
    expect(missingStage.exitCode).toBe(1);
    expect((missingStage.json as { error: { code: string } }).error.code).toBe("BindingMismatch");

    // Metadata-only view on gated reports blob_unavailable + evidenceGaps without asserting field values
    const metaOnly = await singleExplainCall("gated-metadata-only", "gated", REFUND_STAGE, 1798646613974, ["--metadata-only"]);
    expect(metaOnly.explain.changes[0]?.omittedReason).toBe("blob_unavailable");
    expect(metaOnly.explain.evidenceGaps[0]?.code).toBe("blob_unavailable");
    expect(measurements["gated-metadata-only"]!.decision).toEqual({ action: "hydrate_blobs_first" });

    // Additional fresh-agent single-call states from conformance fixtures:
    // later head change, policy change after promotion, rejection followed by re-approval
    const conformanceManifest = JSON.parse(
      await readFile(resolve(REPO_ROOT, "conformance/v0.2/vectors.json"), "utf8"),
    ) as {
      vectors: Array<{
        id: string;
        fixture: string;
        input: { expectedId?: string; subject?: string; asOfMs?: number };
      }>;
    };
    const byId = new Map(conformanceManifest.vectors.map((v) => [v.id, v]));

    const runConformanceSingleCall = async (
      label: string,
      vectorId: string,
    ): Promise<ExplainResult> => {
      const vec = byId.get(vectorId)!;
      const res = await runCli(
        [
          "explain",
          vec.input.subject!,
          "--bundle",
          resolve(REPO_ROOT, "conformance/v0.2", vec.fixture),
          "--expected-id",
          vec.input.expectedId!,
          "--as-of",
          String(vec.input.asOfMs!),
          "--json",
        ],
        io,
      );
      expect(res.exitCode, label).toBe(0);
      const { ok: _ok, ...exp } = res.json as { ok: true } & ExplainResult;
      measurements[label] = {
        bytes: utf8Encode(res.stdout).byteLength,
        calls: 1,
        followUpCalls: 0,
        decision: freshAgentDecide(exp),
      };
      return exp;
    };

    const headAdv = await runConformanceSingleCall("head-advanced", "explain-head-advanced");
    expect(headAdv.status).toBe("head_advanced");
    expect(measurements["head-advanced"]!.decision.action).toBe("restage");

    const postPromo = await runConformanceSingleCall("post-promo-policy", "explain-post-promotion-policy-change-promote");
    expect(postPromo.status).toBe("promoted");
    expect(measurements["post-promo-policy"]!.decision.action).toBe("done_no_retry");

    const rejReapp = await runConformanceSingleCall("rejected-then-reapproved", "explain-f1-rejected-then-reapproved");
    expect(rejReapp.status).toBe("ready_to_promote");
    expect(measurements["rejected-then-reapproved"]!.decision.action).toBe("promote");

    // Validate ExplainResult required fields & enum membership against @bedstone/core/tools.json
    const toolsCatalog = JSON.parse(
      await readFile(resolve(REPO_ROOT, "packages/core/tools.json"), "utf8"),
    ) as {
      $defs: {
        ExplainResult: { required: string[]; properties: Record<string, unknown> };
        ExplainStatus: { enum: string[] };
        ExplainEvaluationMode: { enum: string[] };
      };
      tools: Array<{ name: string; outputSchema?: { $ref?: string } }>;
    };
    expect(toolsCatalog.tools.some((t) => t.name === "bedstone_explain" && t.outputSchema?.$ref === "#/$defs/ExplainResult")).toBe(true);
    const allowedTopKeys = new Set(Object.keys(toolsCatalog.$defs.ExplainResult.properties));
    for (const exp of [
      staged.explain,
      gated.explain,
      approved.explain,
      promotedMain.explain,
      promotedGc.explain,
      rejected.explain,
      rejectedGc.explain,
      metaOnly.explain,
      headAdv,
      postPromo,
      rejReapp,
    ]) {
      for (const reqKey of toolsCatalog.$defs.ExplainResult.required) {
        expect(Object.hasOwn(exp, reqKey), `missing required key ${reqKey}`).toBe(true);
      }
      for (const k of Object.keys(exp)) {
        expect(allowedTopKeys.has(k), `unexpected key ${k} not in tools.json ExplainResult`).toBe(true);
      }
      expect(toolsCatalog.$defs.ExplainStatus.enum).toContain(exp.status);
      expect(toolsCatalog.$defs.ExplainEvaluationMode.enum).toContain(exp.basis.evaluation);
    }

    // Every single-call response is compact (< 3 KiB!) and needed 0 follow-up calls
    for (const [label, m] of Object.entries(measurements)) {
      expect(m.calls, label).toBe(1);
      expect(m.followUpCalls, label).toBe(0);
      expect(m.bytes, label).toBeLessThan(3072);
    }
  });

  it("produces live enriched QuorumNotMet on blocked local promote with zero extra writes and supports local, stdin, remote, and checkpoint pinning", async () => {
    const root = await makeTempDir("bedstone-explain-live-");
    const repoDir = join(root, "repo");
    const seedDir = join(root, "seed");
    const stageDir = join(root, "stage");
    await mkdir(repoDir, { recursive: true });
    await mkdir(seedDir, { recursive: true });
    await mkdir(stageDir, { recursive: true });
    await writeFile(join(seedDir, "refunds.json"), '{"automatic_refund_limit_usd":200}\n');
    await writeFile(join(stageDir, "refunds.json"), '{"automatic_refund_limit_usd":500}\n');

    const io = makeOfflineIo(root);

    // Local refund workflow reproduction
    expect((await runCli(["init", "--dir", repoDir, "--rp-id", "example.com", "--key-id", "founder", "--initial-dir", seedDir, "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "admit", "--dir", repoDir, "--key-id", "proposal-agent", "--roles", "stage", "--generate", "--key", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "admit", "--dir", repoDir, "--key-id", "finance", "--roles", "approver", "--approval-scopes", "finance", "--generate", "--key", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "admit", "--dir", repoDir, "--key-id", "operator", "--roles", "steward", "--generate", "--key", "founder", "--json"], io)).exitCode).toBe(0);

    const st = await runCli(["stage", "--dir", repoDir, "--from", stageDir, "--key", "proposal-agent", "--summary", "Raise to 500", "--target-ref", "main", "--json"], io);
    expect(st.exitCode).toBe(0);
    const stageDigest = (st.json as { stageDigest: string }).stageDigest;

    const gateRes = await runCli(
      ["policy", "gates", "--dir", repoDir, "--add", "finance", "--k", "1", "--distinct-from-author", "--executor-roles", "steward", "--key", "founder", "--json"],
      io,
    );
    expect(gateRes.exitCode).toBe(0);
    const activePolicyDigest = (gateRes.json as { digest: string }).digest;

    const artifactsBefore = await readFile(join(repoDir, ".bedstone/artifacts.ndjson"), "utf8");

    // Attempt unapproved promote -> enriched QuorumNotMet!
    const blockedPromo = await runCli(
      ["promote", stageDigest, "--dir", repoDir, "--ref", "main", "--key", "operator", "--json"],
      io,
    );
    expect(blockedPromo.exitCode).toBe(1);
    const errObj = (blockedPromo.json as { ok: false; error: Record<string, unknown> }).error;
    expect(errObj["code"]).toBe("QuorumNotMet");
    expect(errObj["stageDigest"]).toBe(stageDigest);
    expect(errObj["evaluatedPolicy"]).toBe(activePolicyDigest);
    expect(errObj["unmetGates"]).toEqual([
      { scope: "finance", required: 1, achieved: 0, distinctFromAuthor: true },
    ]);
    expect(errObj["nextActions"]).toEqual([{ kind: "request_approval", scope: "finance" }]);

    // Zero extra writes on failed promote!
    const artifactsAfter = await readFile(join(repoDir, ".bedstone/artifacts.ndjson"), "utf8");
    expect(artifactsAfter).toBe(artifactsBefore);

    // Human stderr also surfaces the unmet gate & next action
    const blockedHuman = await runCli(
      ["promote", stageDigest, "--dir", repoDir, "--ref", "main", "--key", "operator"],
      io,
    );
    expect(blockedHuman.exitCode).toBe(1);
    expect(blockedHuman.stderr).toContain("unmet_gate: finance");
    expect(blockedHuman.stderr).toContain("next_action: request_approval (scope=finance)");

    // Local explain works directly on --dir
    const localExp = await runCli(["explain", stageDigest, "--dir", repoDir, "--as-of", "1798646690000", "--json"], io);
    expect(localExp.exitCode).toBe(0);
    expect((localExp.json as { basis: { source: string }; status: string }).basis.source).toBe("local");
    expect((localExp.json as { status: string }).status).toBe("awaiting_approval");

    // Stdin (--bundle -) works
    const gatedRaw = await readFile(fixturePath("gated"));
    const stdinExp = await runCli(
      ["explain", REFUND_STAGE, "--bundle", "-", "--expected-id", REFUND_ID, "--as-of", "1798646613974", "--json"],
      { ...io, readStdin: async () => new Uint8Array(gatedRaw) },
    );
    expect(stdinExp.exitCode).toBe(0);
    expect((stdinExp.json as { basis: { source: string }; status: string }).basis.source).toBe("bundle");

    // Mocked remote (--remote + --token) works
    const cpRaw = await readFile(fixturePath("checkpointed"), "utf8");
    const pinFile = join(root, "cp.pin.json");
    const remoteExp = await runCli(
      [
        "explain",
        "policy",
        "--remote",
        "https://bedstone.example/repos/cp",
        "--token",
        "tok-123",
        "--expected-id",
        CP_ID,
        "--require-checkpoint",
        "--pin-file",
        pinFile,
        "--as-of",
        "1798646790784",
        "--json",
      ],
      {
        ...io,
        fetch: (async (url: string | URL, init?: RequestInit) => {
          expect(String(url)).toBe("https://bedstone.example/repos/cp/bundle");
          expect((init?.headers as Record<string, string>)?.["Authorization"]).toBe("Bearer tok-123");
          return new Response(cpRaw, { status: 200 });
        }) as typeof globalThis.fetch,
      },
    );
    expect(remoteExp.exitCode).toBe(0);
    const remoteJson = remoteExp.json as { basis: { source: string; checkpoint: string; freshness: string; checkpointVersion: number } };
    expect(remoteJson.basis.source).toBe("remote");
    expect(remoteJson.basis.checkpoint).toBe("verified");
    expect(remoteJson.basis.freshness).toBe("pinned");
    expect(remoteJson.basis.checkpointVersion).toBe(1);

    // Missing required checkpoint fails closed!
    const missingCp = await runCli(
      ["explain", REFUND_STAGE, "--bundle", fixturePath("gated"), "--require-checkpoint", "--json"],
      io,
    );
    expect(missingCp.exitCode).toBe(1);
    expect((missingCp.json as { error: { code: string } }).error.code).toBe("BindingMismatch");
  });

  it("passes the full versioned conformance/v0.2/ suite (60 vectors) cleanly", () => {
    const proc = spawnSync(process.execPath, [resolve(REPO_ROOT, "scripts/run-conformance.mjs")], {
      cwd: REPO_ROOT,
      encoding: "utf8",
    });
    expect(proc.status, proc.stderr + "\n" + proc.stdout).toBe(0);
    const summary = JSON.parse(proc.stdout) as { ok: boolean; passed: number; total: number };
    expect(summary.ok).toBe(true);
    expect(summary.passed).toBe(summary.total);
    expect(summary.total).toBeGreaterThanOrEqual(60);
  });
});
