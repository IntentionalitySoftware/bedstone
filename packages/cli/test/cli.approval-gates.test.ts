import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { signEd25519 } from "@bedstone/core";
import { afterEach, describe, expect, it } from "vitest";
import { loadLocalEd25519Key, runCli, type CliIo } from "../src/index.js";

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "bedstone-cli-gates-"));
  tempDirs.push(dir);
  return dir;
}

function makeOfflineIo(cwd: string, now = () => 1_767_000_000_000): Partial<CliIo> {
  return {
    cwd,
    env: {},
    now,
    writeStdout: () => {},
    writeStderr: () => {},
    fetch: () => {
      throw new Error("Offline CLI command attempted unexpected network access");
    },
  };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("@bedstone/cli Phase 3 E2E: approve, stage status, inspect gates & promote --auto-approvals", () => {
  it("runs policy admit --approval-scopes -> policy gates -> stage -> approve (--prepare-unsigned + --signature-file) -> stage status -> inspect -> reject/re-approve -> promote --auto-approvals -> offline verify", async () => {
    const root = await makeTempDir();
    const repoDir = join(root, "repo");
    const seedDir = join(root, "seed");
    const stageDir = join(root, "stage-v1");
    await mkdir(repoDir, { recursive: true });
    await mkdir(seedDir, { recursive: true });
    await mkdir(stageDir, { recursive: true });
    await writeFile(join(seedDir, "README.md"), "# Gate CLI Repo v0\n", "utf8");
    await writeFile(join(stageDir, "README.md"), "# Gate CLI Repo v1\n", "utf8");

    let clock = 1_767_000_000_000;
    const nextNow = () => {
      clock += 1000;
      return clock;
    };
    const io = makeOfflineIo(root, nextNow);

    const initRes = await runCli(
      ["init", "--dir", repoDir, "--rp-id", "bedstone.dev", "--key-id", "founder", "--initial-dir", seedDir, "--json"],
      io,
    );
    expect(initRes.exitCode).toBe(0);

    // Admit staging key, steward executor, security approver, and finance approver
    expect(
      (await runCli(
        ["policy", "admit", "--dir", repoDir, "--key-id", "stager", "--roles", "stage,contributor", "--generate", "--key", "founder", "--json"],
        io,
      )).exitCode,
    ).toBe(0);
    expect(
      (await runCli(
        ["policy", "admit", "--dir", repoDir, "--key-id", "steward", "--roles", "steward", "--generate", "--key", "founder", "--json"],
        io,
      )).exitCode,
    ).toBe(0);
    expect(
      (await runCli(
        ["policy", "admit", "--dir", repoDir, "--key-id", "sec-1", "--roles", "approver", "--approval-scopes", "security", "--generate", "--key", "founder", "--json"],
        io,
      )).exitCode,
    ).toBe(0);
    expect(
      (await runCli(
        ["policy", "admit", "--dir", repoDir, "--key-id", "fin-1", "--roles", "approver", "--approval-scopes", "finance", "--generate", "--key", "founder", "--json"],
        io,
      )).exitCode,
    ).toBe(0);

    // Configure approval gates + steward executor
    const g1 = await runCli(
      ["policy", "gates", "--dir", repoDir, "--add", "security", "--k", "1", "--distinct-from-author", "--executor-roles", "steward", "--key", "founder", "--json"],
      io,
    );
    expect(g1.exitCode).toBe(0);
    const g2 = await runCli(
      ["policy", "gates", "--dir", repoDir, "--add", "finance", "--k", "1", "--key", "founder", "--json"],
      io,
    );
    expect(g2.exitCode).toBe(0);

    // Stage a proposal
    const stageRes = await runCli(
      ["stage", "--dir", repoDir, "--from", stageDir, "--stage-id", "cli-gate-1", "--target-ref", "main", "--key", "stager", "--json"],
      io,
    );
    expect(stageRes.exitCode).toBe(0);
    const stageDigest = (stageRes.json as { stageDigest: string }).stageDigest;

    // stage status before approvals
    const st0 = await runCli(["stage", "status", stageDigest, "--dir", repoDir, "--json"], io);
    expect(st0.exitCode).toBe(0);
    expect((st0.json as { ready: boolean; missingScopes: string[] })).toMatchObject({
      ready: false,
      missingScopes: ["security", "finance"],
    });

    // inspect surfaces satisfiedGates / missingGates
    const insp0 = await runCli(["inspect", "--dir", repoDir, "--json"], io);
    expect(insp0.exitCode).toBe(0);
    const stageGates0 = (insp0.json as { stageGates: Array<{ stageDigest: string; satisfiedGates: string[]; missingGates: string[] }> }).stageGates;
    expect(stageGates0).toHaveLength(1);
    expect(stageGates0[0]).toMatchObject({
      stageDigest,
      satisfiedGates: [],
      missingGates: ["security", "finance"],
    });

    // Steward premature promote -> QuorumNotMet
    const premRes = await runCli(
      ["promote", stageDigest, "--dir", repoDir, "--auto-approvals", "--key", "steward", "--json"],
      io,
    );
    expect(premRes.exitCode).toBe(1);
    expect((premRes.json as { error: { code: string } }).error.code).toBe("QuorumNotMet");

    // 1. Direct CLI approve for security
    const secApp = await runCli(
      ["approve", stageDigest, "--dir", repoDir, "--decision", "approved", "--scope", "security", "--comment", "LGTM", "--key", "sec-1", "--json"],
      io,
    );
    expect(secApp.exitCode).toBe(0);

    // Reject then re-approve security to verify latest-decision-wins in CLI
    const secRej = await runCli(
      ["approve", stageDigest, "--dir", repoDir, "--decision", "rejected", "--scope", "security", "--comment", "Hold on", "--key", "sec-1", "--json"],
      io,
    );
    expect(secRej.exitCode).toBe(0);
    const stRej = await runCli(["stage", "status", stageDigest, "--dir", repoDir, "--json"], io);
    expect(stRej.exitCode).toBe(0);
    expect((stRej.json as { missingScopes: string[]; gates: Array<{ rejectedBy: string[] }> }).missingScopes).toEqual(["security", "finance"]);
    expect((stRej.json as { gates: Array<{ rejectedBy: string[] }> }).gates[0]?.rejectedBy).toEqual(["sec-1"]);

    const secReapp = await runCli(
      ["approve", stageDigest, "--dir", repoDir, "--decision", "approved", "--scope", "security", "--comment", "Fixed, approved", "--key", "sec-1", "--json"],
      io,
    );
    expect(secReapp.exitCode).toBe(0);

    // Inspect now shows satisfiedGates: ["security"], missingGates: ["finance"]
    const insp1 = await runCli(["inspect", "--dir", repoDir, "--json"], io);
    expect(insp1.exitCode).toBe(0);
    const sg1 = (insp1.json as { stageGates: Array<{ satisfiedGates: string[]; missingGates: string[] }> }).stageGates[0]!;
    expect(sg1.satisfiedGates).toEqual(["security"]);
    expect(sg1.missingGates).toEqual(["finance"]);

    // 2. External signing flow: approve --prepare-unsigned + --signature-file for finance!
    const finSignedAt = nextNow();
    const prepRes = await runCli(
      [
        "approve",
        stageDigest,
        "--dir",
        repoDir,
        "--decision",
        "approved",
        "--scope",
        "finance",
        "--signed-at",
        String(finSignedAt),
        "--prepare-unsigned",
        "--json",
      ],
      io,
    );
    expect(prepRes.exitCode).toBe(0);
    const prepared = prepRes.json as { prepared: boolean; artifactDigest: string; webauthnChallenge: string };
    expect(prepared.prepared).toBe(true);
    expect(prepared.artifactDigest).toMatch(/^[0-9a-f]{64}$/);
    expect(prepared.webauthnChallenge.length).toBeGreaterThan(20);

    const finKeyRes = await loadLocalEd25519Key("fin-1", join(repoDir, ".bedstone/keys"), root);
    expect(finKeyRes.ok).toBe(true);
    if (!finKeyRes.ok) return;
    const rawSig = await signEd25519(finKeyRes.value.privateKey, prepared.artifactDigest);
    expect(rawSig.ok).toBe(true);
    if (!rawSig.ok) return;
    const sigFile = join(root, "fin-sig.json");
    await writeFile(
      sigFile,
      JSON.stringify({ algorithm: "ed25519", signer_id: "fin-1", signature: rawSig.value }),
      "utf8",
    );

    const finSubmit = await runCli(
      [
        "approve",
        stageDigest,
        "--dir",
        repoDir,
        "--decision",
        "approved",
        "--scope",
        "finance",
        "--signed-at",
        String(finSignedAt),
        "--signature-file",
        sigFile,
        "--json",
      ],
      io,
    );
    expect(finSubmit.exitCode).toBe(0);

    // stage status now ready: true!
    const stReady = await runCli(["stage", "status", stageDigest, "--dir", repoDir, "--json"], io);
    expect(stReady.exitCode).toBe(0);
    expect((stReady.json as { ready: boolean; missingScopes: string[] })).toMatchObject({
      ready: true,
      missingScopes: [],
    });

    // Steward promotes with --auto-approvals -> SUCCEEDS!
    const promoRes = await runCli(
      ["promote", stageDigest, "--dir", repoDir, "--auto-approvals", "--key", "steward", "--json"],
      io,
    );
    expect(promoRes.exitCode).toBe(0);
    const promoData = promoRes.json as { approvalDigests: string[]; signers: string[] };
    expect(promoData.approvalDigests).toHaveLength(2);
    expect(promoData.signers).toEqual(["steward"]);

    // Export bundle and offline verify
    const bundlePath = join(root, "gated.ndjson");
    expect((await runCli(["export", "--dir", repoDir, "--out", bundlePath, "--json"], io)).exitCode).toBe(0);
    const verifyRes = await runCli(["verify", bundlePath, "--json"], io);
    expect(verifyRes.exitCode).toBe(0);
    expect((verifyRes.json as { ok: boolean }).ok).toBe(true);
  });

  it("queries GET /stages/:digest/gates via bedstone stage status --remote (with optional --ref)", async () => {
    const root = await makeTempDir();
    const stageDigest = "a".repeat(64);
    const seenRequests: Array<{ url: string; auth: string | null }> = [];
    const mockEvaluation = {
      stageDigest,
      targetRef: "release",
      ready: false,
      missingScopes: ["security++"],
      gates: [
        {
          scope: "security++",
          required: 3,
          achieved: 1,
          satisfied: false,
          requireWebAuthn: true,
          deviceBoundOnly: true,
          distinctFromAuthor: true,
          approvals: [
            {
              digest: "b".repeat(64),
              signerId: "wa-1",
              signedAt: 1_767_000_005_000,
              algorithm: "webauthn-es256",
              deviceBound: true,
            },
          ],
          rejectedBy: [],
        },
      ],
    };

    const res = await runCli(
      [
        "stage",
        "status",
        stageDigest,
        "--remote",
        "https://bedstone.example/repo",
        "--token",
        "bst1.test-token",
        "--ref",
        "release",
        "--json",
      ],
      {
        cwd: root,
        env: {},
        writeStdout: () => {},
        writeStderr: () => {},
        fetch: async (input, init) => {
          const url = typeof input === "string" ? input : input.toString();
          const headers = new Headers(init?.headers);
          seenRequests.push({ url, auth: headers.get("authorization") });
          return new Response(JSON.stringify({ ok: true, value: mockEvaluation }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        },
      },
    );

    expect(res.exitCode).toBe(0);
    expect(seenRequests).toEqual([
      {
        url: `https://bedstone.example/repo/stages/${stageDigest}/gates?ref=release`,
        auth: "Bearer bst1.test-token",
      },
    ]);
    expect(res.json).toEqual({ ok: true, source: "remote", ...mockEvaluation });
  });
});

