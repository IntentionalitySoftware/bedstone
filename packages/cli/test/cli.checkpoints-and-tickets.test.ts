import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildUnsignedCheckpoint,
  decodeBundle,
  encodeBundle,
  signCheckpoint,
  verifyRepository,
  type CheckpointUnsigned,
  type SignedCheckpoint,
} from "@bedstone/core";
import { afterEach, describe, expect, it } from "vitest";
import { loadLocalEd25519Key, runCli, type CliIo } from "../src/index.js";

const tempDirs: string[] = [];

async function makeTempDir(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "bedstone-cli-phase4-"));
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

describe("@bedstone/cli Phase 4: checkpoint verification (--pin-file, --require-checkpoint), policy checkpoint & ticket auto-chaining", () => {
  it("supports policy checkpoint, auto-populates prev_ticket_delta in tickets update, and enforces --pin-file rollback/equivocation/symlink safety on bedstone verify", async () => {
    const root = await makeTempDir();
    const repoDir = join(root, "repo");
    const seedDir = join(root, "seed");
    await mkdir(repoDir, { recursive: true });
    await mkdir(seedDir, { recursive: true });
    await writeFile(join(seedDir, "README.md"), "# Phase 4 CLI Repo\n", "utf8");

    let clock = 1_767_000_000_000;
    const nextNow = () => {
      clock += 1000;
      return clock;
    };
    const io = makeOfflineIo(root, nextNow);

    // 1. Init repo and admit checkpoint signer + configure policy checkpoint
    expect(
      (
        await runCli(
          [
            "init",
            "--dir",
            repoDir,
            "--rp-id",
            "bedstone.dev",
            "--key-id",
            "founder",
            "--initial-dir",
            seedDir,
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);

    expect(
      (
        await runCli(
          [
            "policy",
            "admit",
            "--dir",
            repoDir,
            "--key-id",
            "cp-witness",
            "--roles",
            "observer",
            "--generate",
            "--key",
            "founder",
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);

    const setCpRes = await runCli(
      [
        "policy",
        "checkpoint",
        "--dir",
        repoDir,
        "--signers",
        "cp-witness",
        "--k",
        "1",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(setCpRes.exitCode).toBe(0);
    const setCpJson = setCpRes.json as {
      ok: true;
      policy: { checkpointPolicy?: { signerIds: string[]; k?: number } };
    };
    expect(setCpJson.policy.checkpointPolicy).toEqual({
      signerIds: ["cp-witness"],
      k: 1,
    });

    // 2. Tickets auto-chaining: add -> update -> update
    const tAdd = await runCli(
      [
        "tickets",
        "add",
        "ISSUE-42",
        "--dir",
        repoDir,
        "--title",
        "Verify checkpoints",
        "--status",
        "open",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(tAdd.exitCode).toBe(0);
    const tAddDigest = (tAdd.json as { digest: string }).digest;

    const tUpd1 = await runCli(
      [
        "tickets",
        "update",
        "ISSUE-42",
        "--dir",
        repoDir,
        "--status",
        "in_progress",
        "--comment",
        "Working on it",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(tUpd1.exitCode).toBe(0);
    const tUpd1Digest = (tUpd1.json as { digest: string }).digest;

    const tUpd2 = await runCli(
      [
        "tickets",
        "update",
        "ISSUE-42",
        "--dir",
        repoDir,
        "--status",
        "resolved",
        "--key",
        "founder",
        "--json",
      ],
      io,
    );
    expect(tUpd2.exitCode).toBe(0);
    const tUpd2Json = tUpd2.json as {
      digest: string;
      ticket: { deltas: string[]; lastDeltaDigest?: string };
    };
    expect(tUpd2Json.ticket.deltas).toEqual([
      tAddDigest,
      tUpd1Digest,
      tUpd2Json.digest,
    ]);
    expect(tUpd2Json.ticket.lastDeltaDigest).toBe(tUpd2Json.digest);

    // Inspect raw artifacts.ndjson to confirm prev_ticket_delta was automatically populated on updates
    const rawLog = await readFile(
      join(repoDir, ".bedstone", "artifacts.ndjson"),
      "utf8",
    );
    const parsedArtifacts = rawLog
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as Record<string, unknown>);
    const ticketDeltas = parsedArtifacts.filter((a) => a["kind"] === "ticket_delta");
    expect(ticketDeltas).toHaveLength(3);
    expect(ticketDeltas[0]!["prev_ticket_delta"]).toBeUndefined();
    expect(ticketDeltas[1]!["prev_ticket_delta"]).toBe(tAddDigest);
    expect(ticketDeltas[2]!["prev_ticket_delta"]).toBe(tUpd1Digest);

    // 3. Export bundle without checkpoint -> verify --require-checkpoint fails with BindingMismatch
    const plainBundlePath = join(root, "plain.ndjson");
    expect(
      (
        await runCli(
          ["export", "--dir", repoDir, "--out", plainBundlePath, "--json"],
          io,
        )
      ).exitCode,
    ).toBe(0);

    const noCpVerify = await runCli(
      ["verify", plainBundlePath, "--require-checkpoint", "--json"],
      io,
    );
    expect(noCpVerify.exitCode).toBe(1);
    expect(
      (noCpVerify.json as { ok: false; error: { code: string } }).error.code,
    ).toBe("BindingMismatch");

    // 4. Build bundles with signed checkpoints v1, v2, and equivocating forked v2
    const witnessKeyRes = await loadLocalEd25519Key(
      "cp-witness",
      join(repoDir, ".bedstone", "keys"),
      root,
    );
    expect(witnessKeyRes.ok).toBe(true);
    if (!witnessKeyRes.ok) return;

    const plainDecoded = await decodeBundle(await readFile(plainBundlePath, "utf8"));
    expect(plainDecoded.ok).toBe(true);
    if (!plainDecoded.ok) return;
    const stateV1 = (
      (await verifyRepository(
        {
          artifacts: plainDecoded.value.records.map((r) => ({
            rawJson: r.rawJson,
            expectedDigest: r.digest,
          })),
        },
        { verifyBlobs: true, ports: { blobs: plainDecoded.value.blobStore } },
      )) as { ok: true; value: import("@bedstone/core").VerifiedRepoState }
    ).value;

    const cpV1Unsigned = (
      (await buildUnsignedCheckpoint(stateV1, {
        checkpointVersion: 1,
        signedAt: nextNow(),
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const cpV1 = (
      (await signCheckpoint(
        cpV1Unsigned,
        "cp-witness",
        witnessKeyRes.value.privateKey,
      )) as { ok: true; value: SignedCheckpoint }
    ).value;
    const bundleV1Path = join(root, "bundle-v1.ndjson");
    const bundleV1Encoded = (
      (await encodeBundle({
        artifacts: plainDecoded.value.artifacts,
        blobs: plainDecoded.value.blobStore,
        checkpoint: cpV1,
      })) as { ok: true; value: string }
    ).value;
    await writeFile(bundleV1Path, bundleV1Encoded, "utf8");

    // Verify v1 with --pin-file -> creates pin file at v1
    const pinFilePath = join(root, "repo.pin.json");
    const ver1 = await runCli(
      [
        "verify",
        bundleV1Path,
        "--pin-file",
        pinFilePath,
        "--require-checkpoint",
        "--json",
      ],
      io,
    );
    expect(ver1.exitCode).toBe(0);
    const pinAfterV1 = JSON.parse(await readFile(pinFilePath, "utf8")) as {
      bedstoneId: string;
      checkpointVersion: number;
      checkpointDigest: string;
    };
    expect(pinAfterV1.checkpointVersion).toBe(1);
    expect(pinAfterV1.bedstoneId).toBe(stateV1.bedstoneId);

    // Append a note and build v2 bundle chained from v1
    expect(
      (
        await runCli(
          [
            "notes",
            "add",
            "--dir",
            repoDir,
            "--body",
            "Note for v2",
            "--key",
            "founder",
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);
    const plainV2Path = join(root, "plain-v2.ndjson");
    expect(
      (
        await runCli(
          ["export", "--dir", repoDir, "--out", plainV2Path, "--json"],
          io,
        )
      ).exitCode,
    ).toBe(0);
    const decPlainV2 = (
      (await decodeBundle(await readFile(plainV2Path, "utf8"))) as {
        ok: true;
        value: import("@bedstone/core").DecodedBundle;
      }
    ).value;
    const stateV2 = (
      (await verifyRepository(
        {
          artifacts: decPlainV2.records.map((r) => ({
            rawJson: r.rawJson,
            expectedDigest: r.digest,
          })),
        },
        { verifyBlobs: true, ports: { blobs: decPlainV2.blobStore } },
      )) as { ok: true; value: import("@bedstone/core").VerifiedRepoState }
    ).value;

    const cpV2Unsigned = (
      (await buildUnsignedCheckpoint(stateV2, {
        checkpointVersion: 2,
        prevCheckpointDigest: pinAfterV1.checkpointDigest,
        signedAt: nextNow(),
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const cpV2 = (
      (await signCheckpoint(
        cpV2Unsigned,
        "cp-witness",
        witnessKeyRes.value.privateKey,
      )) as { ok: true; value: SignedCheckpoint }
    ).value;
    const bundleV2Path = join(root, "bundle-v2.ndjson");
    await writeFile(
      bundleV2Path,
      (
        (await encodeBundle({
          artifacts: decPlainV2.artifacts,
          blobs: decPlainV2.blobStore,
          checkpoint: cpV2,
        })) as { ok: true; value: string }
      ).value,
      "utf8",
    );

    // Verify v2 -> advances pin file to v2
    const ver2 = await runCli(
      [
        "verify",
        bundleV2Path,
        "--pin-file",
        pinFilePath,
        "--require-checkpoint",
        "--json",
      ],
      io,
    );
    expect(ver2.exitCode).toBe(0);
    const pinAfterV2 = JSON.parse(await readFile(pinFilePath, "utf8")) as {
      checkpointVersion: number;
      checkpointDigest: string;
    };
    expect(pinAfterV2.checkpointVersion).toBe(2);

    // Rollback to v1 against v2 pin -> rejected with HeadMismatch, pin untouched
    const rollbackRes = await runCli(
      [
        "verify",
        bundleV1Path,
        "--pin-file",
        pinFilePath,
        "--require-checkpoint",
        "--json",
      ],
      io,
    );
    expect(rollbackRes.exitCode).toBe(1);
    expect(
      (rollbackRes.json as { ok: false; error: { code: string } }).error.code,
    ).toBe("HeadMismatch");
    expect(
      (JSON.parse(await readFile(pinFilePath, "utf8")) as { checkpointVersion: number })
        .checkpointVersion,
    ).toBe(2);

    // Equivocation (forked v2 with different timestamp/digest) -> rejected with BindingMismatch
    const forkedV2Unsigned = (
      (await buildUnsignedCheckpoint(stateV2, {
        checkpointVersion: 2,
        prevCheckpointDigest: pinAfterV1.checkpointDigest,
        signedAt: nextNow() + 5000,
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const forkedV2 = (
      (await signCheckpoint(
        forkedV2Unsigned,
        "cp-witness",
        witnessKeyRes.value.privateKey,
      )) as { ok: true; value: SignedCheckpoint }
    ).value;
    const forkedV2Path = join(root, "bundle-v2-forked.ndjson");
    await writeFile(
      forkedV2Path,
      (
        (await encodeBundle({
          artifacts: decPlainV2.artifacts,
          blobs: decPlainV2.blobStore,
          checkpoint: forkedV2,
        })) as { ok: true; value: string }
      ).value,
      "utf8",
    );
    const equivRes = await runCli(
      [
        "verify",
        forkedV2Path,
        "--pin-file",
        pinFilePath,
        "--require-checkpoint",
        "--json",
      ],
      io,
    );
    expect(equivRes.exitCode).toBe(1);
    expect(
      (equivRes.json as { ok: false; error: { code: string } }).error.code,
    ).toBe("BindingMismatch");

    // Symlink-safe --pin-file: refuses to read or overwrite a symlink target!
    const victimPath = join(root, "victim.txt");
    await writeFile(victimPath, "DO NOT OVERWRITE\n", "utf8");
    const symlinkPinPath = join(root, "evil-pin.json");
    await symlink(victimPath, symlinkPinPath);
    const symlinkRes = await runCli(
      [
        "verify",
        bundleV1Path,
        "--pin-file",
        symlinkPinPath,
        "--require-checkpoint",
        "--json",
      ],
      io,
    );
    expect(symlinkRes.exitCode).toBe(1);
    expect(
      (symlinkRes.json as { ok: false; error: { code: string } }).error.code,
    ).toBe("InvalidManifest");
    expect(await readFile(victimPath, "utf8")).toBe("DO NOT OVERWRITE\n");
  });

  it("Finding #1 regression: preserves verified signed checkpoints across --bundle and --remote export (stdout and --out), never mints checkpoints, and rejects tampered checkpoints", async () => {
    const root = await makeTempDir();
    const repoDir = join(root, "repo");
    const plainRepoDir = join(root, "plain-repo");
    await mkdir(repoDir, { recursive: true });
    await mkdir(plainRepoDir, { recursive: true });

    let clock = 1_767_100_000_000;
    const nextNow = () => {
      clock += 1000;
      return clock;
    };
    const offlineIo = makeOfflineIo(root, nextNow);

    // 1. Plain repo WITHOUT checkpointPolicy
    expect(
      (
        await runCli(
          ["init", "--dir", plainRepoDir, "--rp-id", "bedstone.dev", "--key-id", "founder", "--json"],
          offlineIo,
        )
      ).exitCode,
    ).toBe(0);
    const plainOut = join(root, "plain-src.ndjson");
    const plainExp = await runCli(
      ["export", "--dir", plainRepoDir, "--out", plainOut, "--json"],
      offlineIo,
    );
    expect(plainExp.exitCode).toBe(0);
    expect((plainExp.json as { checkpointDigest?: string }).checkpointDigest).toBeUndefined();

    // Re-export plain bundle via --bundle to --out and stdout -> still no checkpoint, verifies cleanly
    const plainReExpOut = join(root, "plain-reexport.ndjson");
    const plainReExp = await runCli(
      ["export", "--bundle", plainOut, "--out", plainReExpOut, "--json"],
      offlineIo,
    );
    expect(plainReExp.exitCode).toBe(0);
    expect((plainReExp.json as { checkpointDigest?: string }).checkpointDigest).toBeUndefined();
    const plainReExpDecoded = await decodeBundle(await readFile(plainReExpOut, "utf8"));
    expect(plainReExpDecoded.ok).toBe(true);
    if (plainReExpDecoded.ok) {
      expect(plainReExpDecoded.value.checkpoint).toBeUndefined();
    }
    const plainVerify = await runCli(["verify", plainReExpOut, "--json"], offlineIo);
    expect(plainVerify.exitCode).toBe(0);

    // 2. Repo WITH activePolicy.checkpointPolicy configured
    expect(
      (
        await runCli(
          ["init", "--dir", repoDir, "--rp-id", "bedstone.dev", "--key-id", "founder", "--json"],
          offlineIo,
        )
      ).exitCode,
    ).toBe(0);
    expect(
      (
        await runCli(
          [
            "policy",
            "admit",
            "--dir",
            repoDir,
            "--key-id",
            "cp-witness",
            "--roles",
            "observer",
            "--generate",
            "--key",
            "founder",
            "--json",
          ],
          offlineIo,
        )
      ).exitCode,
    ).toBe(0);
    expect(
      (
        await runCli(
          [
            "policy",
            "checkpoint",
            "--dir",
            repoDir,
            "--signers",
            "cp-witness",
            "--k",
            "1",
            "--key",
            "founder",
            "--json",
          ],
          offlineIo,
        )
      ).exitCode,
    ).toBe(0);

    // Exporting directly from local uncheckpointed repo MUST NOT mint a checkpoint
    const uncpBundlePath = join(root, "policy-no-cp.ndjson");
    const localExp = await runCli(
      ["export", "--dir", repoDir, "--out", uncpBundlePath, "--json"],
      offlineIo,
    );
    expect(localExp.exitCode).toBe(0);
    expect((localExp.json as { checkpointDigest?: string }).checkpointDigest).toBeUndefined();
    const uncpVerifyStrict = await runCli(["verify", uncpBundlePath, "--json"], offlineIo);
    expect(uncpVerifyStrict.exitCode).toBe(1);
    expect(
      (uncpVerifyStrict.json as { error: { code: string } }).error.code,
    ).toBe("BindingMismatch");
    const uncpVerifyOverride = await runCli(
      ["verify", uncpBundlePath, "--allow-missing-checkpoint", "--json"],
      offlineIo,
    );
    expect(uncpVerifyOverride.exitCode).toBe(0);

    // Now build an externally signed checkpointed bundle for this checkpointPolicy repo
    const uncpDecoded = (
      (await decodeBundle(await readFile(uncpBundlePath, "utf8"))) as {
        ok: true;
        value: import("@bedstone/core").DecodedBundle;
      }
    ).value;
    const repoState = (
      (await verifyRepository(
        {
          artifacts: uncpDecoded.records.map((r) => ({
            rawJson: r.rawJson,
            expectedDigest: r.digest,
          })),
        },
        { verifyBlobs: true, ports: { blobs: uncpDecoded.blobStore } },
      )) as { ok: true; value: import("@bedstone/core").VerifiedRepoState }
    ).value;
    const witnessKeyRes = await loadLocalEd25519Key(
      "cp-witness",
      join(repoDir, ".bedstone", "keys"),
      root,
    );
    expect(witnessKeyRes.ok).toBe(true);
    if (!witnessKeyRes.ok) return;
    const cpUnsigned = (
      (await buildUnsignedCheckpoint(repoState, {
        checkpointVersion: 1,
        signedAt: nextNow(),
      })) as { ok: true; value: CheckpointUnsigned }
    ).value;
    const signedCp = (
      (await signCheckpoint(cpUnsigned, "cp-witness", witnessKeyRes.value.privateKey)) as {
        ok: true;
        value: SignedCheckpoint;
      }
    ).value;
    const sourceBundle = (
      (await encodeBundle({
        artifacts: uncpDecoded.artifacts,
        blobs: uncpDecoded.blobStore,
        checkpoint: signedCp,
      })) as { ok: true; value: string }
    ).value;
    const sourceBundlePath = join(root, "checkpointed-source.ndjson");
    await writeFile(sourceBundlePath, sourceBundle, "utf8");

    // Establish pin from original source bundle
    const pinPath = join(root, "source.pin.json");
    const srcVer = await runCli(
      [
        "verify",
        sourceBundlePath,
        "--expected-id",
        repoState.bedstoneId,
        "--require-checkpoint",
        "--pin-file",
        pinPath,
        "--json",
      ],
      offlineIo,
    );
    expect(srcVer.exitCode).toBe(0);
    const expectedCpDigest = (srcVer.json as { checkpoint: { digest: string } }).checkpoint.digest;

    const remoteUrl = "https://bedstone.example/repos/cp-export";
    const remoteIo: Partial<CliIo> = {
      ...offlineIo,
      fetch: async (url, init) => {
        if (String(url) === `${remoteUrl}/bundle` && init?.method === "GET") {
          return new Response(sourceBundle, {
            status: 200,
            headers: { "content-type": "application/x-ndjson" },
          });
        }
        throw new Error(`Unexpected fetch: ${String(url)}`);
      },
    };

    // 3. Test --bundle and --remote export to --out, raw stdout, and --json stdout
    for (const [label, srcFlags, ioForSrc] of [
      ["bundle", ["--bundle", sourceBundlePath], offlineIo],
      ["remote", ["--remote", remoteUrl], remoteIo],
    ] as const) {
      // 3a. --out file export
      const outFile = join(root, `reexported-${label}.ndjson`);
      const outRes = await runCli(
        ["export", ...srcFlags, "--expected-id", repoState.bedstoneId, "--out", outFile, "--json"],
        ioForSrc,
      );
      expect(outRes.exitCode, `${label} --out`).toBe(0);
      expect((outRes.json as { checkpointDigest?: string }).checkpointDigest).toBe(expectedCpDigest);
      expect((outRes.json as { checkpointVersion?: number }).checkpointVersion).toBe(1);
      expect(await readFile(outFile, "utf8")).toBe(sourceBundle);

      const verOut = await runCli(
        [
          "verify",
          outFile,
          "--expected-id",
          repoState.bedstoneId,
          "--require-checkpoint",
          "--pin-file",
          pinPath,
          "--json",
        ],
        offlineIo,
      );
      expect(verOut.exitCode, `${label} verify --out`).toBe(0);
      expect((verOut.json as { checkpoint: { digest: string } }).checkpoint.digest).toBe(
        expectedCpDigest,
      );

      // 3b. Raw stdout export (non-JSON mode)
      const rawStdoutRes = await runCli(
        ["export", ...srcFlags, "--expected-id", repoState.bedstoneId],
        ioForSrc,
      );
      expect(rawStdoutRes.exitCode, `${label} raw stdout`).toBe(0);
      expect(rawStdoutRes.stdout).toBe(sourceBundle);
      const verStdin = await runCli(
        [
          "verify",
          "-",
          "--expected-id",
          repoState.bedstoneId,
          "--require-checkpoint",
          "--pin-file",
          pinPath,
          "--json",
        ],
        {
          ...offlineIo,
          readStdin: async () => new TextEncoder().encode(rawStdoutRes.stdout),
        },
      );
      expect(verStdin.exitCode, `${label} verify raw stdout`).toBe(0);
      expect((verStdin.json as { checkpoint: { digest: string } }).checkpoint.digest).toBe(
        expectedCpDigest,
      );

      // 3c. --json stdout export
      const jsonStdoutRes = await runCli(
        ["export", ...srcFlags, "--expected-id", repoState.bedstoneId, "--json"],
        ioForSrc,
      );
      expect(jsonStdoutRes.exitCode, `${label} --json stdout`).toBe(0);
      const jsonPayload = jsonStdoutRes.json as {
        checkpointDigest?: string;
        checkpointVersion?: number;
        bundle: string;
      };
      expect(jsonPayload.checkpointDigest).toBe(expectedCpDigest);
      expect(jsonPayload.checkpointVersion).toBe(1);
      expect(jsonPayload.bundle).toBe(sourceBundle);
    }

    // 4. Tampered checkpoint signature fails closed during export (both --bundle and --remote)
    const tamperedCp: SignedCheckpoint = {
      ...signedCp,
      signatures: [
        {
          ...signedCp.signatures[0]!,
          signature: "A".repeat(86),
        },
      ],
    };
    const tamperedBundle = (
      (await encodeBundle({
        artifacts: uncpDecoded.artifacts,
        blobs: uncpDecoded.blobStore,
        checkpoint: tamperedCp,
      })) as { ok: true; value: string }
    ).value;
    const tamperedPath = join(root, "tampered-cp.ndjson");
    await writeFile(tamperedPath, tamperedBundle, "utf8");

    const badBundleExport = await runCli(
      ["export", "--bundle", tamperedPath, "--out", join(root, "should-not-exist.ndjson"), "--json"],
      offlineIo,
    );
    expect(badBundleExport.exitCode).toBe(1);
    expect(
      (badBundleExport.json as { error: { code: string; message: string } }).error.code,
    ).toBe("BindingMismatch");
    expect(
      (badBundleExport.json as { error: { message: string } }).error.message,
    ).toContain("signature verification failed");

    const badRemoteExport = await runCli(
      ["export", "--remote", remoteUrl, "--json"],
      {
        ...offlineIo,
        fetch: async () => new Response(tamperedBundle, { status: 200 }),
      },
    );
    expect(badRemoteExport.exitCode).toBe(1);
    expect(
      (badRemoteExport.json as { error: { code: string; message: string } }).error.code,
    ).toBe("BindingMismatch");
    expect(
      (badRemoteExport.json as { error: { message: string } }).error.message,
    ).toContain("signature verification failed");
  });
});
