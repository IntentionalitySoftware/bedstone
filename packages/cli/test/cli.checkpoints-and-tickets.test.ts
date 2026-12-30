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
});
