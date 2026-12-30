import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildUnsignedCheckpoint,
  decodeBundle,
  encodeBundle,
  signCheckpoint,
  verifyRepository,
  type PinnedCheckpoint,
} from "@bedstone/core";
import { loadLocalEd25519Key, runCli, type CliIo } from "../src/index.js";

const tempDirs: string[] = [];

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

function createTestIo(cwd: string, clock: () => number): CliIo {
  return {
    cwd,
    env: {},
    now: clock,
    readStdin: async () => "",
  };
}

describe("Security Fix #5 (v0.2 Hardening Sweep — BEDS-23/24/25) CLI Regressions", () => {
  it("POC-CLI-1 (F-1 inverted): bedstone promote --signed-at <backdated> fails after rejection", async () => {
    const root = await mkdtemp(join(tmpdir(), "bedstone-cli-fix5-f1-"));
    tempDirs.push(root);
    const repoDir = join(root, "repo");
    const T0 = 1_767_000_000_000;
    let now = T0;
    const io = createTestIo(root, () => {
      now += 1000;
      return now;
    });

    expect((await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "admit", "--dir", repoDir, "--key-id", "stager", "--roles", "stage", "--generate", "--key", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "admit", "--dir", repoDir, "--key-id", "sec-1", "--roles", "approver", "--approval-scopes", "security", "--generate", "--key", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "admit", "--dir", repoDir, "--key-id", "ci-bot", "--roles", "steward", "--generate", "--key", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "gates", "--dir", repoDir, "--add", "security", "--k", "1", "--refs", "main", "--executor-roles", "steward", "--key", "founder", "--json"], io)).exitCode).toBe(0);

    await writeFile(join(repoDir, "backdoor.txt"), "pwn\n", "utf8");
    const stg = await runCli(["stage", "--dir", repoDir, "--file", join(repoDir, "backdoor.txt"), "--target-ref", "main", "--summary", "backdoor", "--key", "stager", "--json"], io);
    expect(stg.exitCode).toBe(0);
    const stageDigest = (stg.json as { stageDigest: string }).stageDigest;

    const appTime = now + 1000;
    const app = await runCli(["approve", stageDigest, "--dir", repoDir, "--decision", "approved", "--scope", "security", "--signed-at", String(appTime), "--key", "sec-1", "--json"], io);
    expect(app.exitCode).toBe(0);
    const appDigest = (app.json as { digest: string }).digest;

    const rejTime = appTime + 1000;
    const rej = await runCli(["approve", stageDigest, "--dir", repoDir, "--decision", "rejected", "--scope", "security", "--signed-at", String(rejTime), "--key", "sec-1", "--json"], io);
    expect(rej.exitCode).toBe(0);

    // Backdated promote at appTime + 500 (between approval and rejection) MUST FAIL!
    const backdated = await runCli(
      ["promote", stageDigest, "--dir", repoDir, "--ref", "main", "--approval", appDigest, "--signed-at", String(appTime + 500), "--key", "ci-bot", "--json"],
      io,
    );
    expect(backdated.exitCode).toBe(1);
    expect((backdated.json as { error: { code: string } }).error.code).toBe("QuorumNotMet");

    const backdatedAuto = await runCli(
      ["promote", stageDigest, "--dir", repoDir, "--ref", "main", "--auto-approvals", "--signed-at", String(appTime + 500), "--key", "ci-bot", "--json"],
      io,
    );
    expect(backdatedAuto.exitCode).toBe(1);
    expect((backdatedAuto.json as { error: { code: string } }).error.code).toBe("QuorumNotMet");
  });

  it("POC-CLI-2 / BEDS-25 M-1 / I-1 inverted: verify requires checkpoint when policy sets checkpointPolicy (unless --allow-missing-checkpoint), rejects reordered and note-omitted v2 bundles without advancing pin file", async () => {
    const root = await mkdtemp(join(tmpdir(), "bedstone-cli-fix5-cp-"));
    tempDirs.push(root);
    const repoDir = join(root, "repo");
    const T0 = 1_767_000_000_000;
    let now = T0;
    const io = createTestIo(root, () => {
      now += 1000;
      return now;
    });

    expect((await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "admit", "--dir", repoDir, "--key-id", "witness", "--roles", "observer", "--generate", "--key", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["policy", "checkpoint", "--dir", repoDir, "--signers", "witness", "--k", "1", "--key", "founder", "--json"], io)).exitCode).toBe(0);

    expect((await runCli(["notes", "add", "--dir", repoDir, "--body", "A: pinned permanent evidence", "--key", "founder", "--json"], io)).exitCode).toBe(0);
    expect((await runCli(["notes", "add", "--dir", repoDir, "--body", "B: retained permanent note", "--key", "founder", "--json"], io)).exitCode).toBe(0);

    const plainPath = join(root, "plain.ndjson");
    expect((await runCli(["export", "--dir", repoDir, "--out", plainPath, "--json"], io)).exitCode).toBe(0);

    // I-1: Plain verify without flags fails when checkpointPolicy is configured and checkpoint is missing
    const strippedVerify = await runCli(["verify", plainPath, "--json"], io);
    expect(strippedVerify.exitCode).toBe(1);
    expect((strippedVerify.json as { error: { code: string } }).error.code).toBe("BindingMismatch");

    // I-1: Explicit --allow-missing-checkpoint succeeds
    const allowMissing = await runCli(["verify", plainPath, "--allow-missing-checkpoint", "--json"], io);
    expect(allowMissing.exitCode).toBe(0);

    // Build signed v1 bundle & pin it via CLI
    const witnessKeyRes = await loadLocalEd25519Key("witness", join(repoDir, ".bedstone", "keys"), root);
    expect(witnessKeyRes.ok).toBe(true);
    if (!witnessKeyRes.ok) return;

    const decoded = await decodeBundle(await readFile(plainPath, "utf8"));
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    const stateV1 = await verifyRepository(
      { artifacts: decoded.value.artifacts },
      { verifyBlobs: true, ports: { blobs: decoded.value.blobStore } },
    );
    expect(stateV1.ok).toBe(true);
    if (!stateV1.ok) return;

    const cp1U = await buildUnsignedCheckpoint(stateV1.value, { checkpointVersion: 1, signedAt: now + 100 });
    expect(cp1U.ok).toBe(true);
    if (!cp1U.ok) return;
    const cp1 = await signCheckpoint(cp1U.value, "witness", witnessKeyRes.value.privateKey);
    expect(cp1.ok).toBe(true);
    if (!cp1.ok) return;

    const v1Path = join(root, "v1.ndjson");
    const v1Enc = await encodeBundle({
      artifacts: decoded.value.artifacts,
      blobs: decoded.value.blobStore,
      checkpoint: cp1.value,
    });
    expect(v1Enc.ok).toBe(true);
    if (!v1Enc.ok) return;
    await writeFile(v1Path, v1Enc.value, "utf8");

    const pinFile = join(root, "repo.pin.json");
    const verV1 = await runCli(["verify", v1Path, "--pin-file", pinFile, "--json"], io);
    expect(verV1.exitCode).toBe(0);
    const savedPinV1 = JSON.parse(await readFile(pinFile, "utf8")) as PinnedCheckpoint;
    expect(savedPinV1.checkpointVersion).toBe(1);
    expect(savedPinV1.permanentNonBranchCount).toBe(2);
    expect(savedPinV1.activePolicyDigest).toBe(stateV1.value.activePolicyDigest);

    // F-3: Reordering note A and note B under same cp1 MUST FAIL with DigestMismatch!
    const arts = [...decoded.value.artifacts];
    const reorderedArts = [...arts.slice(0, arts.length - 2), arts[arts.length - 1]!, arts[arts.length - 2]!];
    const reorderedPath = join(root, "reordered.ndjson");
    const reordEnc = await encodeBundle({
      artifacts: reorderedArts,
      blobs: decoded.value.blobStore,
      checkpoint: cp1.value,
    });
    expect(reordEnc.ok).toBe(true);
    if (!reordEnc.ok) return;
    await writeFile(reorderedPath, reordEnc.value, "utf8");

    const verReord = await runCli(["verify", reorderedPath, "--pin-file", pinFile, "--json"], io);
    expect(verReord.exitCode).toBe(1);
    expect((verReord.json as { error: { code: string } }).error.code).toBe("DigestMismatch");

    // M-1 / F-2: Host drops Note A and signs v2 chained to pinV1 -> MUST FAIL and NOT advance pinFile!
    const omittedArts = arts.filter((a) => !(a.kind === "note" && a.body.startsWith("A:")));
    const omittedState = await verifyRepository(
      { artifacts: omittedArts },
      { verifyBlobs: true, ports: { blobs: decoded.value.blobStore } },
    );
    expect(omittedState.ok).toBe(true);
    if (!omittedState.ok) return;
    const cp2U = await buildUnsignedCheckpoint(omittedState.value, {
      checkpointVersion: 2,
      prevCheckpointDigest: savedPinV1.checkpointDigest,
      signedAt: now + 200,
    });
    expect(cp2U.ok).toBe(true);
    if (!cp2U.ok) return;
    const cp2 = await signCheckpoint(cp2U.value, "witness", witnessKeyRes.value.privateKey);
    expect(cp2.ok).toBe(true);
    if (!cp2.ok) return;
    const omittedPath = join(root, "omitted-v2.ndjson");
    const omitEnc = await encodeBundle({
      artifacts: omittedArts,
      blobs: decoded.value.blobStore,
      checkpoint: cp2.value,
    });
    expect(omitEnc.ok).toBe(true);
    if (!omitEnc.ok) return;
    await writeFile(omittedPath, omitEnc.value, "utf8");

    const verOmit = await runCli(["verify", omittedPath, "--pin-file", pinFile, "--json"], io);
    expect(verOmit.exitCode).toBe(1);
    expect((verOmit.json as { error: { code: string } }).error.code).toBe("HeadMismatch");

    // Pin file must remain unchanged at v1!
    const pinAfter = JSON.parse(await readFile(pinFile, "utf8")) as PinnedCheckpoint;
    expect(pinAfter).toEqual(savedPinV1);
  });

  it("Kimi L-1 inverted: CLI remote-write precheck enforces live clock window and rejects not-yet-live signer before POSTing", async () => {
    const root = await mkdtemp(join(tmpdir(), "bedstone-cli-fix5-l1-"));
    tempDirs.push(root);
    const repoDir = join(root, "repo");
    const T0 = 1_767_000_000_000;
    const io = createTestIo(root, () => T0);

    expect((await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io)).exitCode).toBe(0);
    // Admit a signer whose notBefore is T0 + 2000 (not yet valid at liveNow = T0 + 1000)
    expect(
      (
        await runCli(
          [
            "policy",
            "admit",
            "--dir",
            repoDir,
            "--key-id",
            "future-writer",
            "--roles",
            "contributor",
            "--not-before",
            String(T0 + 2000),
            "--not-after",
            String(T0 + 10_000),
            "--generate",
            "--key",
            "founder",
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);

    const bundlePath = join(root, "bundle.ndjson");
    expect((await runCli(["export", "--dir", repoDir, "--out", bundlePath, "--json"], io)).exitCode).toBe(0);
    const rawBundle = await readFile(bundlePath, "utf8");

    let postCount = 0;
    const remoteIo: CliIo = {
      ...io,
      now: () => T0 + 1000, // live clock BEFORE future-writer.notBefore (T0 + 2000)
      fetch: async (url) => {
        if (String(url).endsWith("/bundle")) {
          return new Response(rawBundle, { status: 200 });
        }
        postCount++;
        return new Response(JSON.stringify({ ok: true }), { status: 201 });
      },
    };

    const res = await runCli(
      [
        "notes",
        "add",
        "--remote",
        "https://example.invalid/repos/test",
        "--token",
        "test-token",
        "--body",
        "Should fail live precheck",
        "--signed-at",
        String(T0 + 3000), // within signer window AND within future skew, but live clock < notBefore!
        "--key",
        join(repoDir, ".bedstone", "keys", "future-writer.json"),
        "--json",
      ],
      remoteIo,
    );
    expect(res.exitCode).toBe(1);
    expect((res.json as { error: { code: string } }).error.code).toBe("KeyExpired");
    expect(postCount).toBe(0);
  });

  it("Fix 8 CLI delegation hardening: --delegate-base-commits, --delegate-max-stage-ttl-ms, no delegate_id impersonation, and no issuer-window widening", async () => {
    const root = await mkdtemp(join(tmpdir(), "bedstone-cli-fix5-del-"));
    tempDirs.push(root);
    const repoDir = join(root, "repo");
    const T0 = 1_767_000_000_000;
    let now = T0;
    const io = createTestIo(root, () => {
      now += 1000;
      return now;
    });

    const init = await runCli(["init", "--dir", repoDir, "--key-id", "founder", "--json"], io);
    expect(init.exitCode).toBe(0);
    const incDigest = (init.json as { inceptionDigest: string }).inceptionDigest;

    const admitIssuer = await runCli(
      [
        "policy",
        "admit",
        "--dir",
        repoDir,
        "--key-id",
        "issuer",
        "--roles",
        "observer",
        "--not-before",
        String(T0),
        "--not-after",
        String(T0 + 50_000),
        "--delegate-kinds",
        "stage,note",
        "--delegate-max-ttl-ms",
        "100000",
        "--delegate-base-commits",
        incDigest,
        "--delegate-max-stage-ttl-ms",
        "30000",
        "--generate",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(admitIssuer.exitCode).toBe(0);

    // Reject delegate-id matching registered signer ("founder")
    const imp = await runCli(
      [
        "delegate",
        "issue",
        "--dir",
        repoDir,
        "--issuer",
        "issuer",
        "--delegate-id",
        "founder",
        "--delegate-key",
        "keygen",
        "--kinds",
        "stage",
        "--ttl-ms",
        "10000",
        "--base-commits",
        incDigest,
        "--max-stage-ttl-ms",
        "15000",
        "--json",
      ],
      io,
    );
    expect(imp.exitCode).toBe(1);
    expect((imp.json as { error: { code: string } }).error.code).toBe("BindingMismatch");

    // Reject issuer-window widening (ttl-ms pushes notAfter past issuer.notAfter = T0 + 50_000)
    const wide = await runCli(
      [
        "delegate",
        "issue",
        "--dir",
        repoDir,
        "--issuer",
        "issuer",
        "--delegate-id",
        "worker-wide",
        "--delegate-key",
        "keygen",
        "--kinds",
        "stage",
        "--ttl-ms",
        "80000",
        "--base-commits",
        incDigest,
        "--max-stage-ttl-ms",
        "15000",
        "--json",
      ],
      io,
    );
    expect(wide.exitCode).toBe(1);
    expect((wide.json as { error: { code: string } }).error.code).toBe("KeyExpired");

    // Valid attenuated certificate with --base-commits and --max-stage-ttl-ms succeeds!
    const certPath = join(root, "worker.cert.json");
    const okCert = await runCli(
      [
        "delegate",
        "issue",
        "--dir",
        repoDir,
        "--issuer",
        "issuer",
        "--delegate-id",
        "worker-ok",
        "--delegate-key",
        "keygen",
        "--kinds",
        "stage",
        "--ttl-ms",
        "10000",
        "--base-commits",
        incDigest.slice(0, 12),
        "--max-stage-ttl-ms",
        "15000",
        "--out",
        certPath,
        "--json",
      ],
      io,
    );
    expect(okCert.exitCode).toBe(0);
    const certJson = okCert.json as {
      allowedBaseCommits: string[];
      maxStageTtlMs: number;
    };
    expect(certJson.allowedBaseCommits).toEqual([incDigest]);
    expect(certJson.maxStageTtlMs).toBe(15000);
  });
});
