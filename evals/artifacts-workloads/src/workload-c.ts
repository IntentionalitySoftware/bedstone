import { mkdtemp, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalizeJcs,
  decodeBundle,
  diffTrees,
  sha256Hex,
  verifyRepository,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type FileEntry,
  type FileTree,
  type NoteManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "../../../packages/core/dist/index.js";
import type { RepoStateResponse } from "../../../packages/cloudflare/dist/types.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  mintToken,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "../../seedspec-scale/src/crypto-helpers.ts";
import { generateSeedSpecRepo } from "../../seedspec-scale/src/generator.ts";
import {
  bootstrapSeedSpecRepo,
  computeTreeDigestOrThrow,
  round2,
  runCliJson,
  startBedstoneWorker,
  TEXT_ENCODER,
  type WorkerHandle,
} from "./helpers.ts";

export interface WorkloadCResult {
  readonly name: "workload_c_governance_time_travel_rollback";
  readonly passed: boolean;
  readonly repoSummary: {
    readonly bedstoneId: string;
    readonly promotedVersionsBeforeRollback: number;
    readonly totalArtifacts: number;
    readonly ticketDeltas: number;
    readonly notes: number;
    readonly alerts: number;
    readonly alertResolved: boolean;
    readonly standaloneApprovals: number;
  };
  readonly timingsMs: {
    readonly lifecycle10VersionsMs: number;
    readonly governanceAppendMs: number;
    readonly historicalV2InspectMs: number;
    readonly diffTreesV2ToV10Ms: number;
    readonly rollbackV6ToV11Ms: number;
    readonly verifyAndRebuildMs: number;
    readonly streamBundleExportMs: number;
    readonly offlineCliVerifyNodeMs: number;
    readonly offlineCliVerifyBunMs: number;
  };
  readonly timeTravelDiffV2ToV10: {
    readonly addedCount: number;
    readonly modifiedCount: number;
    readonly removedCount: number;
    readonly addedPaths: readonly string[];
    readonly removedPaths: readonly string[];
  };
  readonly rollbackProof: {
    readonly v6TreeDigest: string;
    readonly v10TreeDigest: string;
    readonly v11TreeDigest: string;
    readonly v11MatchesV6TreeDigest: boolean;
    readonly diffV6ToV11Changes: number;
    readonly historyPreservedArtifactCount: number;
    readonly verifyDivergenceDetected: boolean;
  };
  readonly handoffBundle: {
    readonly bundleBytes: number;
    readonly sha256HeaderMatched: boolean;
    readonly nodeVerifyOk: boolean;
    readonly bunVerifyOk: boolean;
    readonly nodeBunParityMatched: boolean;
    readonly offlineCliChecks: {
      readonly inspectOk: boolean;
      readonly ticketsOk: boolean;
      readonly notesOk: boolean;
      readonly alertsOk: boolean;
    };
  };
  readonly collectedManifestCount: number;
}

export interface WorkloadCOutput {
  readonly result: WorkloadCResult;
  readonly sampleTreeV2: FileTree;
  readonly sampleTreeV10: FileTree;
  readonly bundleNdjson: string;
}

export async function runWorkloadC(opts: {
  readonly seed: number;
  readonly manifestsOut: SignedArtifact[];
}): Promise<WorkloadCOutput> {
  const persistDir = await mkdtemp(join(tmpdir(), "bedstone-workload-c-"));
  const beforeCount = opts.manifestsOut.length;
  let worker: WorkerHandle | null = null;

  try {
    worker = await startBedstoneWorker({ persistDir, requireTokens: true });
    const repo = generateSeedSpecRepo("m", opts.seed);
    const agentBuilder = await generateEd25519KeyPair();
    const secObserver = await generateEd25519KeyPair();
    const releaseApprover = await generateP256KeyPair();
    const nowApprox = Date.now();

    const bootstrapped = await bootstrapSeedSpecRepo({
      worker,
      repo,
      extraSigners: {
        "agent-builder": {
          id: "agent-builder",
          algorithm: "ed25519",
          public_key: agentBuilder.publicKeyJwk,
          roles: ["stage", "contributor"],
          notBefore: nowApprox - 300_000,
          notAfter: nowApprox + 86_400_000,
        },
        "sec-observer": {
          id: "sec-observer",
          algorithm: "ed25519",
          public_key: secObserver.publicKeyJwk,
          roles: ["observer", "steward", "contributor"],
          notBefore: nowApprox - 300_000,
          notAfter: nowApprox + 86_400_000,
        },
        "release-approver": {
          id: "release-approver",
          algorithm: "webauthn-es256",
          public_key: releaseApprover.publicKeyJwk,
          roles: ["approver", "promoter"],
        },
      },
      policyReason: "Unified governance roles for agent-builder, sec-observer, and release-approver",
    });
    for (const a of bootstrapped.artifacts) {
      opts.manifestsOut.push(a);
    }

    const { bedstoneId, repoPath, activePolicyDigest, t0 } = bootstrapped;
    const baseUrl = "http://bedstone.local/repos/" + repoPath;
    const tokenNow = Date.now();
    const agentToken = await mintToken(bedstoneId, ["read", "stage", "append"], {
      keyId: "agent-builder",
      ttlMs: 3_600_000,
      nowMs: tokenNow,
    });
    const observerToken = await mintToken(bedstoneId, ["read", "append"], {
      keyId: "sec-observer",
      ttlMs: 3_600_000,
      nowMs: tokenNow,
    });
    const approverToken = await mintToken(bedstoneId, ["read", "append", "promote"], {
      keyId: "release-approver",
      ttlMs: 3_600_000,
      nowMs: tokenNow,
    });

    let approverSignCount = 1;
    let mainHead = bootstrapped.initialCommitDigest;
    let currentTree: Record<string, FileEntry> = { ...bootstrapped.tree };
    let tsCursor = t0 + 100;

    const versionHeads = new Map<number, string>();
    const versionTrees = new Map<number, FileTree>();
    const versionTreeDigests = new Map<number, string>();
    const stageDigests = new Map<number, string>();
    versionHeads.set(0, mainHead);
    versionTrees.set(0, { ...currentTree });
    versionTreeDigests.set(0, await computeTreeDigestOrThrow(currentTree));

    const postArtifact = async (
      token: string,
      artifact: SignedArtifact,
    ): Promise<string> => {
      const res = await worker!.fetch(baseUrl + "/artifacts", {
        method: "POST",
        headers: {
          authorization: "Bearer " + token,
          "content-type": "application/json",
        },
        body: JSON.stringify({ artifact }),
      });
      const json = (await res.json()) as
        | { ok: true; value: { digest: string } }
        | { ok: false; error: { code: string; message: string } };
      if (res.status !== 201 || !json.ok) {
        throw new Error(
          "POST /artifacts (" +
            artifact.kind +
            ") failed (" +
            res.status +
            "): " +
            JSON.stringify(json),
        );
      }
      opts.manifestsOut.push(artifact);
      return json.value.digest;
    };

    const putBlob = async (token: string, bytes: Uint8Array): Promise<{ sha: string; size: number }> => {
      const sha = await sha256Hex(bytes);
      const res = await worker!.fetch(baseUrl + "/blobs?sha256=" + sha, {
        method: "PUT",
        headers: { authorization: "Bearer " + token },
        body: new Uint8Array(bytes),
      });
      if (res.status !== 201) {
        throw new Error("PUT /blobs failed (" + res.status + "): " + (await res.text()));
      }
      return { sha, size: bytes.byteLength };
    };

    let governanceAppendMs = 0;
    let securityAlertDigest = "";

    const tLifecycleStart = performance.now();
    for (let v = 1; v <= 10; v++) {
      const nextTree: Record<string, FileEntry> = { ...currentTree };
      // Mutate SPEC.md on every version
      const specBytes = TEXT_ENCODER.encode(
        "# Unified Governance SeedSpec v" +
          v +
          "\n\n- version: v" +
          v +
          "\n- marker: governance_release_v" +
          v +
          "\n- invariant: validity lives in the signed DAG\n",
      );
      const specBlob = await putBlob(agentToken, specBytes);
      nextTree["SPEC.md"] = {
        sha256: specBlob.sha,
        size: specBlob.size,
        mode: "100644",
      };

      // Add a temporary file in v1 (present at v2), add golden baseline in v6, remove temporary file in v9
      if (v === 1) {
        const added = await putBlob(
          agentToken,
          TEXT_ENCODER.encode("# Runbook v1\nTemporary migration checklist (present at v2, retired at v9).\n"),
        );
        nextTree["docs/temp-migration-v1.md"] = {
          sha256: added.sha,
          size: added.size,
          mode: "100644",
        };
      }
      if (v === 6) {
        const canon = await putBlob(
          agentToken,
          TEXT_ENCODER.encode("# Golden Baseline v6\nVerified known-good policy snapshot.\n"),
        );
        nextTree["docs/golden-v6.md"] = {
          sha256: canon.sha,
          size: canon.size,
          mode: "100644",
        };
      }
      if (v === 9) {
        delete nextTree["docs/temp-migration-v1.md"];
        const rel = await putBlob(
          agentToken,
          TEXT_ENCODER.encode("# Release Candidate v9\nSecurity alert remediated.\n"),
        );
        nextTree["docs/release-v9.md"] = {
          sha256: rel.sha,
          size: rel.size,
          mode: "100644",
        };
      }

      const nextTreeDigest = await computeTreeDigestOrThrow(nextTree);
      tsCursor += 10;
      const stageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        stage_id: "gov-release-v" + v,
        base_commit: mainHead,
        parents: [mainHead],
        signed_at: tsCursor,
        tree: nextTree,
        tree_digest: nextTreeDigest,
        summary: "Stage release iteration v" + v,
        ttl_ms: 600_000,
        target_ref: "main",
      };
      const stageArtifact: SignedArtifact = {
        ...stageUnsigned,
        signatures: [
          await mustSignEd25519(agentBuilder, "agent-builder", stageUnsigned),
        ],
      };
      const stageDigest = await postArtifact(agentToken, stageArtifact);
      stageDigests.set(v, stageDigest);

      tsCursor += 10;
      const promoteUnsigned: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [mainHead],
        signed_at: tsCursor,
        stage_digest: stageDigest,
        tree_digest: nextTreeDigest,
        message: "Promote v" + v + " onto main",
      };
      const promoteArtifact: SignedArtifact = {
        ...promoteUnsigned,
        signatures: [
          await signArtifactWebAuthn(
            bootstrapped.founder.privateKey,
            promoteUnsigned,
            {
              rpId: "bedstone.dev",
              signerId: "founder-passkey",
              signCount: bootstrapped.signCount++,
            },
          ),
        ],
      };
      mainHead = await postArtifact(bootstrapped.promoteToken, promoteArtifact);
      currentTree = nextTree;
      versionHeads.set(v, mainHead);
      versionTrees.set(v, { ...currentTree });
      versionTreeDigests.set(v, nextTreeDigest);

      // Interleaved unified governance artifacts inside the same BedstoneDO
      const tGov = performance.now();
      if (v === 2) {
        tsCursor += 5;
        const tkt: TicketDeltaManifestUnsigned = {
          format: 1,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          ticket_id: "REV-2026-042",
          title: "Release v10 governance readiness audit",
          status: "open",
          fields: { owner: "sec-observer", severity: "high" },
          linked_digests: [mainHead],
          comment: "Opened review thread against v2 baseline.",
        };
        await postArtifact(observerToken, {
          ...tkt,
          signatures: [await mustSignEd25519(secObserver, "sec-observer", tkt)],
        });
      }

      if (v === 3 || v === 6 || v === 10) {
        tsCursor += 5;
        const note: NoteManifestUnsigned = {
          format: 1,
          kind: "note",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          title: "Architecture checkpoint v" + v,
          body: "Tech note pinned directly to v" + v + " (" + mainHead + ") without sidecar DO.",
          target_digests: [mainHead],
          tags: ["architecture", "v" + v],
        };
        await postArtifact(agentToken, {
          ...note,
          signatures: [await mustSignEd25519(agentBuilder, "agent-builder", note)],
        });
      }

      if (v === 4) {
        tsCursor += 5;
        const tkt: TicketDeltaManifestUnsigned = {
          format: 1,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          ticket_id: "REV-2026-042",
          status: "in_progress",
          linked_digests: [stageDigest, mainHead],
          comment: "Agent builder landed v4 policy updates.",
        };
        await postArtifact(agentToken, {
          ...tkt,
          signatures: [await mustSignEd25519(agentBuilder, "agent-builder", tkt)],
        });
      }

      if (v === 7) {
        tsCursor += 5;
        const alert: AlertManifestUnsigned = {
          format: 1,
          kind: "alert",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          severity: "high",
          code: "SEC-POLICY-DRIFT-007",
          message: "Detected drift in v7 policy constraint; blocking release until remediated.",
          target_digests: [mainHead],
          evidence_ref: "audit://bedstone/wave3/sec-drift-007",
        };
        securityAlertDigest = await postArtifact(observerToken, {
          ...alert,
          signatures: [await mustSignEd25519(secObserver, "sec-observer", alert)],
        });

        tsCursor += 5;
        const tkt: TicketDeltaManifestUnsigned = {
          format: 1,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          ticket_id: "REV-2026-042",
          status: "blocked",
          linked_digests: [securityAlertDigest],
          comment: "Blocked on security alert " + securityAlertDigest,
        };
        await postArtifact(observerToken, {
          ...tkt,
          signatures: [await mustSignEd25519(secObserver, "sec-observer", tkt)],
        });
      }

      if (v === 8) {
        tsCursor += 5;
        const resolveAlert: AlertManifestUnsigned = {
          format: 1,
          kind: "alert",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          severity: "info",
          code: "SEC-POLICY-DRIFT-007-RESOLVED",
          message: "v8 remediated policy drift; clearing SEC-POLICY-DRIFT-007.",
          target_digests: [mainHead],
          resolves_alert: securityAlertDigest,
        };
        await postArtifact(observerToken, {
          ...resolveAlert,
          signatures: [
            await mustSignEd25519(secObserver, "sec-observer", resolveAlert),
          ],
        });

        tsCursor += 5;
        const tkt: TicketDeltaManifestUnsigned = {
          format: 1,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          ticket_id: "REV-2026-042",
          status: "resolved",
          linked_digests: [mainHead],
          comment: "Security alert resolved in v8.",
        };
        await postArtifact(observerToken, {
          ...tkt,
          signatures: [await mustSignEd25519(secObserver, "sec-observer", tkt)],
        });
      }

      if (v === 10) {
        tsCursor += 5;
        const tkt: TicketDeltaManifestUnsigned = {
          format: 1,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          ticket_id: "REV-2026-042",
          status: "closed",
          linked_digests: [mainHead],
          comment: "Closed review thread for v10 release.",
        };
        await postArtifact(observerToken, {
          ...tkt,
          signatures: [await mustSignEd25519(secObserver, "sec-observer", tkt)],
        });

        // Standalone WebAuthn HITL approval over v10 release digest (no file mutation)
        tsCursor += 5;
        const approval: ApprovalManifestUnsigned = {
          format: 1,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [mainHead],
          signed_at: tsCursor,
          target_digest: mainHead,
          decision: "approved",
          scope: "release:v10",
          comment: "Human WebAuthn HITL sign-off for v10 release digest.",
        };
        await postArtifact(approverToken, {
          ...approval,
          signatures: [
            await signArtifactWebAuthn(releaseApprover.privateKey, approval, {
              rpId: "bedstone.dev",
              signerId: "release-approver",
              signCount: approverSignCount++,
            }),
          ],
        });
      }
      governanceAppendMs += performance.now() - tGov;
    }
    const lifecycle10VersionsMs = performance.now() - tLifecycleStart;

    // 1. Point-in-time historical inspection (v2 vs v10) & diffTrees
    const v2Head = versionHeads.get(2)!;
    const v10Head = versionHeads.get(10)!;
    const preRollbackBundleRes = await worker.fetch(baseUrl + "/bundle", {
      headers: { authorization: "Bearer " + bootstrapped.readToken },
    });
    const preRollbackBundleText = await preRollbackBundleRes.text();
    const preDecoded = await decodeBundle(preRollbackBundleText);
    if (!preDecoded.ok) {
      throw new Error("decodeBundle (pre-rollback) failed: " + preDecoded.error.message);
    }

    const tHist = performance.now();
    // Slice historical DAG strictly up to v2Head and cryptographically verify point-in-time state
    const v2Idx = preDecoded.value.records.findIndex(
      (r) => r.digest === v2Head,
    );
    if (v2Idx < 0) {
      throw new Error("Could not locate v2Head in decoded bundle");
    }
    const v2PrefixArtifacts = preDecoded.value.records
      .slice(0, v2Idx + 1)
      .map((r) => r.artifact);
    const v2Verified = await verifyRepository(
      {
        artifacts: v2PrefixArtifacts,
        expectedBedstoneId: bedstoneId,
      },
      {
        mode: "offline",
        verifyBlobs: true,
        ports: { blobs: preDecoded.value.blobStore },
      },
    );
    if (!v2Verified.ok) {
      throw new Error("v2 historical verify failed: " + v2Verified.error.message);
    }
    const historicalV2InspectMs = performance.now() - tHist;

    const treeV2Historical = v2Verified.value.trees["main"]!;
    const treeV10 = versionTrees.get(10)!;
    const tDiff = performance.now();
    const diffV2ToV10 = diffTrees(treeV2Historical, treeV10);
    const diffTreesV2ToV10Ms = performance.now() - tDiff;

    // 2. Clean cryptographic rollback: stage & promote v6's exact verified tree onto main as v11
    const v6Head = versionHeads.get(6)!;
    const v6Idx = preDecoded.value.records.findIndex((r) => r.digest === v6Head);
    const v6Verified = await verifyRepository(
      {
        artifacts: preDecoded.value.records.slice(0, v6Idx + 1).map((r) => r.artifact),
        expectedBedstoneId: bedstoneId,
      },
      {
        mode: "offline",
        verifyBlobs: true,
        ports: { blobs: preDecoded.value.blobStore },
      },
    );
    if (!v6Verified.ok) {
      throw new Error("v6 historical verify failed: " + v6Verified.error.message);
    }
    const verifiedV6Tree = v6Verified.value.trees["main"]!;
    const verifiedV6TreeDigest = await computeTreeDigestOrThrow(verifiedV6Tree);

    const tRollback = performance.now();
    tsCursor += 10;
    const rollbackStageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: activePolicyDigest,
      stage_id: "rollback-to-v6",
      base_commit: v10Head,
      parents: [v10Head],
      signed_at: tsCursor,
      tree: verifiedV6Tree,
      tree_digest: verifiedV6TreeDigest,
      summary: "Cryptographic rollback from v10 to verified v6 tree",
      ttl_ms: 600_000,
      target_ref: "main",
    };
    const rollbackStageDigest = await postArtifact(agentToken, {
      ...rollbackStageUnsigned,
      signatures: [
        await mustSignEd25519(agentBuilder, "agent-builder", rollbackStageUnsigned),
      ],
    });

    tsCursor += 10;
    const rollbackPromoteUnsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [v10Head],
      signed_at: tsCursor,
      stage_digest: rollbackStageDigest,
      tree_digest: verifiedV6TreeDigest,
      message: "Rollback main to verified v6 tree (v11)",
    };
    const v11Head = await postArtifact(bootstrapped.promoteToken, {
      ...rollbackPromoteUnsigned,
      signatures: [
        await signArtifactWebAuthn(
          bootstrapped.founder.privateKey,
          rollbackPromoteUnsigned,
          {
            rpId: "bedstone.dev",
            signerId: "founder-passkey",
            signCount: bootstrapped.signCount++,
          },
        ),
      ],
    });
    const rollbackV6ToV11Ms = performance.now() - tRollback;

    // Verify DO state after rollback + verifyAndRebuild
    const stateRes = await worker.fetch(baseUrl + "/state", {
      headers: { authorization: "Bearer " + bootstrapped.readToken },
    });
    const stateJson = (await stateRes.json()) as {
      ok: true;
      value: RepoStateResponse;
    };
    const liveV11Tree = stateJson.value.trees["main"]!;
    const v11TreeDigest = await computeTreeDigestOrThrow(liveV11Tree);
    const diffV6ToV11 = diffTrees(verifiedV6Tree, liveV11Tree);
    const alertResolved =
      stateJson.value.alerts[securityAlertDigest]?.resolved === true;

    const tVerify = performance.now();
    const rebuildRes = await worker.fetch(baseUrl + "/verify-and-rebuild", {
      method: "POST",
      headers: { authorization: "Bearer " + bootstrapped.promoteToken },
    });
    const verifyAndRebuildMs = performance.now() - tVerify;
    const rebuildJson = (await rebuildRes.json()) as {
      ok: true;
      value: { divergenceDetected: boolean; rebuilt: boolean; artifactCount: number };
    };

    // 3. Stream GET /bundle + offline verification via bedstone CLI in Node 24 AND Bun 1.4.4
    const tBundle = performance.now();
    const bundleRes = await worker.fetch(baseUrl + "/bundle", {
      headers: { authorization: "Bearer " + bootstrapped.readToken },
    });
    if (bundleRes.status !== 200) {
      throw new Error("GET /bundle failed: " + bundleRes.status);
    }
    const headerBundleSha = bundleRes.headers.get("x-bedstone-bundle-sha256");
    const bundleNdjson = await bundleRes.text();
    const streamBundleExportMs = performance.now() - tBundle;
    const actualBundleSha = await sha256Hex(bundleNdjson);
    const sha256HeaderMatched =
      headerBundleSha !== null && headerBundleSha === actualBundleSha;

    const bundlePath = join(persistDir, "unified-governance-handoff.ndjson");
    await writeFile(bundlePath, bundleNdjson, "utf8");
    const bundleStat = await stat(bundlePath);

    const nodeVerify = await runCliJson("node", ["verify", bundlePath, "--json"]);
    const bunVerify = await runCliJson("bun", ["verify", bundlePath, "--json"]);

    const nodeCanon = canonicalizeJcs(nodeVerify.json);
    const bunCanon = canonicalizeJcs(bunVerify.json);
    const nodeBunParityMatched =
      nodeCanon.ok && bunCanon.ok && nodeCanon.value === bunCanon.value;

    const nodeObj = nodeVerify.json as { ok: boolean };
    const bunObj = bunVerify.json as { ok: boolean };

    // Also run offline inspect, tickets, notes, alerts commands on the portable bundle
    const [inspectCli, ticketsCli, notesCli, alertsCli] = await Promise.all([
      runCliJson("node", ["inspect", bundlePath, "--json"]),
      runCliJson("node", ["tickets", "--bundle", bundlePath, "--json"]),
      runCliJson("node", ["notes", "--bundle", bundlePath, "--json"]),
      runCliJson("node", ["alerts", "--bundle", bundlePath, "--json"]),
    ]);

    const passed =
      v11Head !== v10Head &&
      v11TreeDigest === verifiedV6TreeDigest &&
      diffV6ToV11.added.length === 0 &&
      diffV6ToV11.modified.length === 0 &&
      diffV6ToV11.removed.length === 0 &&
      diffV2ToV10.added.length > 0 &&
      diffV2ToV10.modified.length > 0 &&
      diffV2ToV10.removed.length > 0 &&
      alertResolved &&
      stateJson.value.tickets["REV-2026-042"]?.status === "closed" &&
      stateJson.value.tickets["REV-2026-042"]?.deltas.length === 5 &&
      stateJson.value.notes.length === 3 &&
      stateJson.value.approvals.length === 1 &&
      !rebuildJson.value.divergenceDetected &&
      rebuildJson.value.rebuilt &&
      sha256HeaderMatched &&
      nodeObj.ok &&
      bunObj.ok &&
      nodeBunParityMatched &&
      (inspectCli.json as { ok: boolean }).ok &&
      (ticketsCli.json as { ok: boolean }).ok &&
      (notesCli.json as { ok: boolean }).ok &&
      (alertsCli.json as { ok: boolean }).ok;

    return {
      result: {
        name: "workload_c_governance_time_travel_rollback",
        passed,
        repoSummary: {
          bedstoneId,
          promotedVersionsBeforeRollback: 10,
          totalArtifacts: rebuildJson.value.artifactCount,
          ticketDeltas: stateJson.value.tickets["REV-2026-042"]?.deltas.length ?? 0,
          notes: stateJson.value.notes.length,
          alerts: Object.keys(stateJson.value.alerts).length,
          alertResolved,
          standaloneApprovals: stateJson.value.approvals.length,
        },
        timingsMs: {
          lifecycle10VersionsMs: round2(lifecycle10VersionsMs),
          governanceAppendMs: round2(governanceAppendMs),
          historicalV2InspectMs: round2(historicalV2InspectMs),
          diffTreesV2ToV10Ms: round2(diffTreesV2ToV10Ms),
          rollbackV6ToV11Ms: round2(rollbackV6ToV11Ms),
          verifyAndRebuildMs: round2(verifyAndRebuildMs),
          streamBundleExportMs: round2(streamBundleExportMs),
          offlineCliVerifyNodeMs: nodeVerify.elapsedMs,
          offlineCliVerifyBunMs: bunVerify.elapsedMs,
        },
        timeTravelDiffV2ToV10: {
          addedCount: diffV2ToV10.added.length,
          modifiedCount: diffV2ToV10.modified.length,
          removedCount: diffV2ToV10.removed.length,
          addedPaths: diffV2ToV10.added.map((e) => e.path),
          removedPaths: diffV2ToV10.removed.map((e) => e.path),
        },
        rollbackProof: {
          v6TreeDigest: verifiedV6TreeDigest,
          v10TreeDigest: versionTreeDigests.get(10)!,
          v11TreeDigest,
          v11MatchesV6TreeDigest: v11TreeDigest === verifiedV6TreeDigest,
          diffV6ToV11Changes:
            diffV6ToV11.added.length +
            diffV6ToV11.modified.length +
            diffV6ToV11.removed.length,
          historyPreservedArtifactCount: rebuildJson.value.artifactCount,
          verifyDivergenceDetected: rebuildJson.value.divergenceDetected,
        },
        handoffBundle: {
          bundleBytes: bundleStat.size,
          sha256HeaderMatched,
          nodeVerifyOk: nodeObj.ok,
          bunVerifyOk: bunObj.ok,
          nodeBunParityMatched,
          offlineCliChecks: {
            inspectOk: (inspectCli.json as { ok: boolean }).ok,
            ticketsOk: (ticketsCli.json as { ok: boolean }).ok,
            notesOk: (notesCli.json as { ok: boolean }).ok,
            alertsOk: (alertsCli.json as { ok: boolean }).ok,
          },
        },
        collectedManifestCount: opts.manifestsOut.length - beforeCount,
      },
      sampleTreeV2: treeV2Historical,
      sampleTreeV10: treeV10,
      bundleNdjson,
    };
  } finally {
    if (worker) await worker.dispose();
    await rm(persistDir, { recursive: true, force: true });
  }
}
