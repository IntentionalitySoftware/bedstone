#!/usr/bin/env node
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  decodeBundle,
  evaluateStageGates,
  explainArtifact,
  verifyArtifact,
  verifyCheckpoint,
  verifyRepository,
} from "../packages/core/dist/index.js";
import { formatExplainHuman, runCli } from "../packages/cli/dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..");
const CONFORMANCE_DIR = resolve(REPO_ROOT, "conformance/v0.2");
const VECTORS_PATH = resolve(CONFORMANCE_DIR, "vectors.json");

const manifest = JSON.parse(readFileSync(VECTORS_PATH, "utf8"));
assert.equal(manifest.schemaVersion, 1, "vectors.json schemaVersion must be 1");
assert.equal(manifest.protocolVersion, "0.2", "vectors.json protocolVersion must be 0.2");
assert.ok(Array.isArray(manifest.vectors) && manifest.vectors.length > 0, "vectors.json must contain vectors");

const runtimeLabel = typeof globalThis.Bun !== "undefined" ? `Bun ${globalThis.Bun.version}` : `Node ${process.version}`;
const tempDir = mkdtempSync(join(tmpdir(), "bedstone-conformance-"));

function makeOfflineIo() {
  return {
    cwd: tempDir,
    env: {},
    writeStdout() {},
    writeStderr() {},
    async fetch() {
      throw new Error("Conformance suite must never perform live network calls");
    },
  };
}

async function decodeAndVerifyFixture(fixturePath, expectedId, mode = "offline") {
  const raw = readFileSync(fixturePath, "utf8");
  const dec = await decodeBundle(raw);
  if (!dec.ok) {
    return { ok: false, error: dec.error };
  }
  const ver = await verifyRepository(
    {
      expectedBedstoneId: expectedId ?? dec.value.bedstoneId,
      artifacts: dec.value.records.map((r) => ({
        rawJson: r.rawJson,
        expectedDigest: r.digest,
      })),
    },
    {
      mode,
      verifyBlobs: true,
      ports: { blobs: dec.value.blobStore },
    },
  );
  if (!ver.ok) {
    return { ok: false, error: ver.error };
  }
  return { ok: true, decoded: dec.value, state: ver.value };
}

let passed = 0;
const byCategory = {};

try {
  for (const vec of manifest.vectors) {
    const fixturePath = resolve(CONFORMANCE_DIR, vec.fixture);
    const io = makeOfflineIo();
    byCategory[vec.category] = (byCategory[vec.category] || 0) + 1;

    switch (vec.category) {
      case "verify": {
        const coreRes = await decodeAndVerifyFixture(
          fixturePath,
          vec.input.expectedId,
          vec.input.mode ?? "offline",
        );
        const cliArgs = ["verify", fixturePath, "--json"];
        if (vec.input.expectedId) {
          cliArgs.push("--expected-id", vec.input.expectedId);
        }
        if (vec.input.requireCheckpoint) {
          cliArgs.push("--require-checkpoint");
        }
        const cliRes = await runCli(cliArgs, io);

        if (!vec.expected.ok) {
          assert.equal(coreRes.ok, false, `[${vec.id}] core verify unexpectedly succeeded`);
          assert.equal(coreRes.error.code, vec.expected.errorCode, `[${vec.id}] core errorCode mismatch`);
          assert.notEqual(cliRes.exitCode, 0, `[${vec.id}] CLI verify unexpectedly succeeded`);
          assert.equal(cliRes.json?.ok, false, `[${vec.id}] CLI json.ok must be false`);
          assert.equal(cliRes.json?.error?.code, vec.expected.errorCode, `[${vec.id}] CLI errorCode mismatch`);
        } else {
          assert.equal(coreRes.ok, true, `[${vec.id}] core verify failed: ${coreRes.ok ? "" : coreRes.error.message}`);
          assert.equal(coreRes.state.bedstoneId, vec.expected.bedstoneId, `[${vec.id}] bedstoneId mismatch`);
          assert.equal(coreRes.state.artifacts.length, vec.expected.artifactCount, `[${vec.id}] artifactCount mismatch`);
          assert.equal(coreRes.decoded.blobs.size, vec.expected.blobCount, `[${vec.id}] blobCount mismatch`);
          assert.equal(coreRes.state.activePolicyDigest, vec.expected.activePolicyDigest, `[${vec.id}] activePolicyDigest mismatch`);
          assert.deepEqual(coreRes.state.refs, vec.expected.refs, `[${vec.id}] refs mismatch`);

          assert.equal(cliRes.exitCode, 0, `[${vec.id}] CLI verify failed: ${JSON.stringify(cliRes.json)}`);
          assert.equal(cliRes.json?.bedstoneId, vec.expected.bedstoneId, `[${vec.id}] CLI bedstoneId mismatch`);
          assert.equal(cliRes.json?.artifactCount, vec.expected.artifactCount, `[${vec.id}] CLI artifactCount mismatch`);
          assert.equal(cliRes.json?.blobCount, vec.expected.blobCount, `[${vec.id}] CLI blobCount mismatch`);
          assert.equal(cliRes.json?.activePolicyDigest, vec.expected.activePolicyDigest, `[${vec.id}] CLI activePolicyDigest mismatch`);
          assert.deepEqual(cliRes.json?.refs, vec.expected.refs, `[${vec.id}] CLI refs mismatch`);

          if (vec.expected.checkpointDigest) {
            assert.ok(coreRes.decoded.checkpoint, `[${vec.id}] expected checkpoint in bundle`);
            const cpRes = await verifyCheckpoint(
              { state: coreRes.state, checkpoint: coreRes.decoded.checkpoint },
              { mode: vec.input.mode ?? "offline" },
            );
            assert.equal(cpRes.ok, true, `[${vec.id}] core checkpoint verify failed`);
            assert.equal(cpRes.value.checkpointDigest, vec.expected.checkpointDigest, `[${vec.id}] core checkpointDigest mismatch`);
            assert.equal(cliRes.json?.checkpoint?.digest, vec.expected.checkpointDigest, `[${vec.id}] CLI checkpointDigest mismatch`);
          }
        }
        break;
      }

      case "gates": {
        const coreRes = await decodeAndVerifyFixture(
          fixturePath,
          vec.input.expectedId,
          vec.input.mode ?? "offline",
        );
        assert.equal(coreRes.ok, true, `[${vec.id}] fixture verify failed`);
        const gRes = evaluateStageGates(
          coreRes.state,
          vec.input.subject,
          vec.input.targetRef,
          vec.input.asOfMs,
        );
        assert.equal(gRes.ok, true, `[${vec.id}] core evaluateStageGates failed`);
        const actualGates = {
          ready: gRes.value.ready,
          rejected: gRes.value.rejected,
          missingScopes: gRes.value.missingScopes,
          gates: gRes.value.gates.map((g) => ({
            scope: g.scope,
            required: g.required,
            achieved: g.achieved,
            satisfied: g.satisfied,
            distinctFromAuthor: g.distinctFromAuthor,
            requireWebAuthn: g.requireWebAuthn,
            deviceBoundOnly: g.deviceBoundOnly,
            approvalDigests: g.approvals.map((a) => a.digest),
            rejectedBy: g.rejectedBy,
          })),
          ungatedRejectionDigests: gRes.value.ungatedRejectionDigests,
        };
        assert.deepEqual(
          actualGates,
          {
            ready: vec.expected.ready,
            rejected: vec.expected.rejected,
            missingScopes: vec.expected.missingScopes,
            gates: vec.expected.gates,
            ungatedRejectionDigests: vec.expected.ungatedRejectionDigests,
          },
          `[${vec.id}] core gates mismatch`,
        );

        const cliRes = await runCli(
          [
            "stage",
            "status",
            vec.input.subject,
            "--bundle",
            fixturePath,
            "--expected-id",
            vec.input.expectedId,
            "--ref",
            vec.input.targetRef,
            "--now",
            String(vec.input.asOfMs),
            "--json",
          ],
          io,
        );
        assert.equal(cliRes.exitCode, 0, `[${vec.id}] CLI stage status failed: ${JSON.stringify(cliRes.json)}`);
        assert.equal(cliRes.json?.ready, vec.expected.ready, `[${vec.id}] CLI ready mismatch`);
        assert.deepEqual(cliRes.json?.missingScopes, vec.expected.missingScopes, `[${vec.id}] CLI missingScopes mismatch`);
        break;
      }

      case "checkpoint": {
        const coreRes = await decodeAndVerifyFixture(
          fixturePath,
          vec.input.expectedId,
          vec.input.mode ?? "offline",
        );
        assert.equal(coreRes.ok, true, `[${vec.id}] checkpoint fixture artifact verify failed`);
        assert.ok(coreRes.decoded.checkpoint, `[${vec.id}] missing checkpoint record in fixture`);

        const cpRes = await verifyCheckpoint(
          {
            state: coreRes.state,
            checkpoint: coreRes.decoded.checkpoint,
            ...(vec.input.pinnedCheckpoint
              ? { pinnedCheckpoint: vec.input.pinnedCheckpoint }
              : {}),
          },
          { mode: vec.input.mode ?? "offline" },
        );

        const cliArgs = ["verify", fixturePath, "--expected-id", vec.input.expectedId, "--require-checkpoint", "--json"];
        if (vec.input.pinnedCheckpoint) {
          const pinPath = join(tempDir, `${vec.id}.pin.json`);
          writeFileSync(pinPath, JSON.stringify(vec.input.pinnedCheckpoint, null, 2) + "\n", "utf8");
          cliArgs.push("--pin-file", pinPath);
        }
        const cliRes = await runCli(cliArgs, io);

        if (!vec.expected.ok) {
          assert.equal(cpRes.ok, false, `[${vec.id}] core checkpoint verify unexpectedly succeeded`);
          assert.equal(cpRes.error.code, vec.expected.errorCode, `[${vec.id}] core checkpoint errorCode mismatch`);
          assert.notEqual(cliRes.exitCode, 0, `[${vec.id}] CLI checkpoint verify unexpectedly succeeded`);
          assert.equal(cliRes.json?.error?.code, vec.expected.errorCode, `[${vec.id}] CLI checkpoint errorCode mismatch`);
        } else {
          assert.equal(cpRes.ok, true, `[${vec.id}] core checkpoint verify failed: ${cpRes.ok ? "" : cpRes.error.message}`);
          assert.equal(cpRes.value.checkpointDigest, vec.expected.checkpointDigest, `[${vec.id}] checkpointDigest mismatch`);
          assert.equal(cpRes.value.checkpoint.checkpoint_version, vec.expected.checkpointVersion, `[${vec.id}] checkpointVersion mismatch`);
          assert.deepEqual(cpRes.value.verifiedSigners, vec.expected.verifiedSigners, `[${vec.id}] verifiedSigners mismatch`);
          assert.deepEqual(cpRes.value.nextPin, vec.expected.nextPin, `[${vec.id}] nextPin mismatch`);

          assert.equal(cliRes.exitCode, 0, `[${vec.id}] CLI checkpoint verify failed: ${JSON.stringify(cliRes.json)}`);
          assert.equal(cliRes.json?.checkpoint?.digest, vec.expected.checkpointDigest, `[${vec.id}] CLI checkpoint digest mismatch`);
          assert.deepEqual(cliRes.json?.checkpoint?.nextPin, vec.expected.nextPin, `[${vec.id}] CLI checkpoint nextPin mismatch`);
        }
        break;
      }

      case "explain": {
        const coreLoad = await decodeAndVerifyFixture(
          fixturePath,
          undefined,
          vec.input.mode ?? "offline",
        );
        assert.equal(coreLoad.ok, true, `[${vec.id}] fixture verify failed`);

        let cpStatus = "absent";
        let cpDigest;
        let cpVersion;
        let freshness = "unknown";
        if (coreLoad.decoded.checkpoint) {
          const cpVer = await verifyCheckpoint(
            {
              state: coreLoad.state,
              checkpoint: coreLoad.decoded.checkpoint,
              ...(vec.input.pinnedCheckpoint
                ? { pinnedCheckpoint: vec.input.pinnedCheckpoint }
                : {}),
            },
            { mode: vec.input.mode ?? "offline" },
          );
          assert.equal(cpVer.ok, true, `[${vec.id}] checkpoint verify failed`);
          cpStatus = "verified";
          cpDigest = cpVer.value.checkpointDigest;
          cpVersion = cpVer.value.checkpoint.checkpoint_version;
          freshness = vec.input.pinnedCheckpoint ? "pinned" : "unpinned";
        }

        const coreExp = await explainArtifact({
          state: coreLoad.state,
          blobs: vec.input.metadataOnly ? undefined : coreLoad.decoded.blobStore,
          subject: vec.input.subject,
          asOfMs: vec.input.asOfMs,
          source: vec.input.source ?? "bundle",
          ...(vec.input.expectedId ? { expectedId: vec.input.expectedId } : {}),
          checkpoint: cpStatus,
          ...(cpDigest ? { checkpointDigest: cpDigest } : {}),
          ...(cpVersion ? { checkpointVersion: cpVersion } : {}),
          freshness,
          metadataOnly: vec.input.metadataOnly === true,
          ...(vec.input.bounds ? { bounds: vec.input.bounds } : {}),
        });

        const baseCliArgs = [
          "explain",
          vec.input.subject,
          "--bundle",
          fixturePath,
          "--as-of",
          String(vec.input.asOfMs),
        ];
        if (vec.input.expectedId) baseCliArgs.push("--expected-id", vec.input.expectedId);
        if (vec.input.metadataOnly) baseCliArgs.push("--metadata-only");
        if (vec.input.requireCheckpoint) baseCliArgs.push("--require-checkpoint");
        if (vec.input.bounds?.maxChanges !== undefined) {
          baseCliArgs.push("--max-changes", String(vec.input.bounds.maxChanges));
        }
        if (vec.input.bounds?.maxJsonBytes !== undefined) {
          baseCliArgs.push("--max-json-bytes", String(vec.input.bounds.maxJsonBytes));
        }
        if (vec.input.bounds?.maxTextPatchBytes !== undefined) {
          baseCliArgs.push("--max-text-patch-bytes", String(vec.input.bounds.maxTextPatchBytes));
        }
        if (vec.input.pinnedCheckpoint) {
          const pinPath = join(tempDir, `${vec.id}.explain.pin.json`);
          writeFileSync(pinPath, JSON.stringify(vec.input.pinnedCheckpoint, null, 2) + "\n", "utf8");
          baseCliArgs.push("--pin-file", pinPath);
        }

        const cliJsonRes = await runCli([...baseCliArgs, "--json"], io);

        if (!vec.expected.ok) {
          assert.equal(coreExp.ok, false, `[${vec.id}] core explain unexpectedly succeeded`);
          assert.equal(coreExp.error.code, vec.expected.errorCode, `[${vec.id}] core explain errorCode mismatch`);
          assert.notEqual(cliJsonRes.exitCode, 0, `[${vec.id}] CLI explain unexpectedly succeeded`);
          assert.equal(cliJsonRes.json?.error?.code, vec.expected.errorCode, `[${vec.id}] CLI explain errorCode mismatch`);
        } else {
          assert.equal(coreExp.ok, true, `[${vec.id}] core explain failed: ${coreExp.ok ? "" : coreExp.error.message}`);
          // Exact deep equality on core ExplainResult
          assert.deepEqual(
            JSON.parse(JSON.stringify(coreExp.value)),
            vec.expected.explain,
            `[${vec.id}] core ExplainResult mismatch`,
          );

          // Exact parity between core ExplainResult and CLI --json output (minus top-level ok: true)
          assert.equal(cliJsonRes.exitCode, 0, `[${vec.id}] CLI explain --json failed: ${JSON.stringify(cliJsonRes.json)}`);
          assert.equal(cliJsonRes.json?.ok, true, `[${vec.id}] CLI explain json.ok must be true`);
          const { ok: _ok, ...cliExplain } = cliJsonRes.json;
          assert.deepEqual(cliExplain, vec.expected.explain, `[${vec.id}] CLI explain --json parity mismatch`);

          // Terminal view parity: rendered strictly from the JSON result object!
          const cliHumanRes = await runCli(baseCliArgs, makeOfflineIo());
          assert.equal(cliHumanRes.exitCode, 0, `[${vec.id}] CLI explain terminal failed`);
          const expectedHuman = formatExplainHuman(cliExplain) + "\n";
          assert.equal(
            cliHumanRes.stdout,
            expectedHuman,
            `[${vec.id}] CLI terminal view does not match pure formatExplainHuman(json)`,
          );
          for (const snippet of vec.expected.terminalMustContain ?? []) {
            assert.ok(
              cliHumanRes.stdout.includes(snippet),
              `[${vec.id}] terminal view missing required factual snippet ${JSON.stringify(snippet)}\nActual:\n${cliHumanRes.stdout}`,
            );
          }
        }
        break;
      }

      case "promote_error": {
        const coreLoad = await decodeAndVerifyFixture(
          fixturePath,
          vec.input.expectedId,
          vec.input.mode ?? "offline",
        );
        assert.equal(coreLoad.ok, true, `[${vec.id}] promote_error base fixture failed`);
        const stepRes = await verifyArtifact(
          { artifact: vec.input.candidateArtifact, state: coreLoad.state },
          {
            mode: vec.input.mode ?? "offline",
            verifyBlobs: true,
            ports: { blobs: coreLoad.decoded.blobStore },
          },
        );
        assert.equal(stepRes.ok, false, `[${vec.id}] candidate promote unexpectedly succeeded`);
        assert.equal(stepRes.error.code, vec.expected.errorCode, `[${vec.id}] errorCode mismatch`);
        assert.equal(stepRes.error.stageDigest, vec.expected.stageDigest, `[${vec.id}] stageDigest mismatch`);
        assert.equal(stepRes.error.evaluatedPolicy, vec.expected.evaluatedPolicy, `[${vec.id}] evaluatedPolicy mismatch`);
        assert.deepEqual(stepRes.error.unmetGates, vec.expected.unmetGates, `[${vec.id}] unmetGates mismatch`);
        assert.deepEqual(stepRes.error.nextActions, vec.expected.nextActions, `[${vec.id}] nextActions mismatch`);
        break;
      }

      default:
        throw new Error(`Unknown conformance vector category "${vec.category}" in ${vec.id}`);
    }

    passed++;
  }

  console.log(
    JSON.stringify(
      {
        ok: true,
        runtime: runtimeLabel,
        protocolVersion: manifest.protocolVersion,
        schemaVersion: manifest.schemaVersion,
        passed,
        total: manifest.vectors.length,
        byCategory,
      },
      null,
      2,
    ),
  );
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
