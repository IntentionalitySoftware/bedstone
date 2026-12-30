import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  decodeBundle,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  verifyCheckpoint,
  verifyRepository,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type SignedCheckpoint,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

describe("Phase 4 (@bedstone/cloudflare workerd): GC-safe TUF checkpoints, GET /checkpoint, bundle inclusion & per-ticket chaining", () => {
  it("emits monotonic checkpoints across permanent writes, survives gcStages() with zero drift, rejects omitted non-branch artifacts, serves GET /checkpoint with ETag/304, and preserves checkpoint state in verifyAndRebuild()", async () => {
    const founder = await generateEd25519KeyPair();
    const contrib = await generateEd25519KeyPair();
    const stager = await generateEd25519KeyPair();
    const approver = await generateEd25519KeyPair();
    const hostCp = await generateEd25519KeyPair();

    const pkcs8Bytes = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", hostCp.privateKey),
    );
    const hostCpPkcs8B64u = bytesToBase64Url(pkcs8Bytes);

    const baseNow = Date.now() - 60_000;
    const init = await makeTreeWithBlobs({ "README.md": "# Phase 4 DO Repo\n" });

    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "steward", "contributor", "approver"],
        },
        contrib: {
          id: "contrib",
          algorithm: "ed25519",
          public_key: contrib.publicKeyBase64Url,
          roles: ["contributor", "observer"],
        },
        stager: {
          id: "stager",
          algorithm: "ed25519",
          public_key: stager.publicKeyBase64Url,
          roles: ["stage"],
        },
        approver: {
          id: "approver",
          algorithm: "ed25519",
          public_key: approver.publicKeyBase64Url,
          roles: ["approver"],
        },
        "host-cp": {
          id: "host-cp",
          algorithm: "ed25519",
          public_key: hostCp.publicKeyBase64Url,
          roles: ["observer"],
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"] },
      policyQuorum: { k: 1, roles: ["promoter"] },
      checkpointPolicy: {
        signerIds: ["host-cp"],
        k: 1,
      },
    };

    const incUnsigned: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: baseNow,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy,
      initial_tree: init.tree,
      tree_digest: init.treeDigest,
    };
    const incSigned = {
      ...incUnsigned,
      signatures: [await mustSignEd25519(founder, "founder", incUnsigned)],
    };
    const incDigest = (
      (await digestManifest(incSigned as unknown as Record<string, unknown>)) as {
        ok: true;
        value: string;
      }
    ).value;
    const bedstoneId = formatBedstoneId(incDigest);

    const repoKey = `phase4-cp-${crypto.randomUUID()}`;
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));

    const promoteTok = await mintTestToken(bedstoneId, ["promote", "append", "stage", "read"]);
    const readTok = await mintTestToken(bedstoneId, ["read"]);

    await runInDurableObject(stub, async (instance) => {
      instance.setCheckpointSigner({
        signerId: "host-cp",
        privateKey: hostCpPkcs8B64u,
      });

      // Before inception -> GET /checkpoint returns 404
      const preRes = await instance.fetch(
        new Request("https://bedstone.local/checkpoint", {
          headers: { Authorization: `Bearer ${readTok}` },
        }),
      );
      expect(preRes.status).toBe(404);

      // 1. Inception -> checkpoint v1
      const incRes = await instance.inception({
        artifact: incSigned,
        blobs: init.blobs,
        token: promoteTok,
        nowMs: baseNow,
      });
      expect(incRes.ok).toBe(true);

      const cp1Http = await instance.fetch(
        new Request("https://bedstone.local/checkpoint", {
          headers: { Authorization: `Bearer ${readTok}` },
        }),
      );
      expect(cp1Http.status).toBe(200);
      const cp1Etag = cp1Http.headers.get("etag");
      expect(cp1Etag).toBeTruthy();
      const cp1Json = (await cp1Http.json()) as {
        ok: true;
        value: { bedstoneId: string; digest: string; checkpoint: SignedCheckpoint };
      };
      expect(cp1Json.ok).toBe(true);
      expect(cp1Json.value.checkpoint.checkpoint_version).toBe(1);
      expect(cp1Json.value.checkpoint.prev_checkpoint_digest).toBeUndefined();

      // ETag 304 support
      const cp1NotMod = await instance.fetch(
        new Request("https://bedstone.local/checkpoint", {
          headers: {
            Authorization: `Bearer ${readTok}`,
            "If-None-Match": cp1Etag!,
          },
        }),
      );
      expect(cp1NotMod.status).toBe(304);

      // Unauthorized GET /checkpoint without token -> 403
      const cpUnauth = await instance.fetch(
        new Request("https://bedstone.local/checkpoint"),
      );
      expect(cpUnauth.status).toBe(403);

      // 2. Stage write -> MUST NOT increment checkpoint_version!
      const staged = await makeTreeWithBlobs({
        "README.md": "# Phase 4 DO Repo\n",
        "draft.txt": "ephemeral stage\n",
      });
      const stageUnsigned: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        stage_id: "s-expire-1",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: baseNow + 1000,
        tree: staged.tree,
        tree_digest: staged.treeDigest,
        summary: "Stage to be GC'd",
        ttl_ms: 5_000,
      };
      const stageSigned = {
        ...stageUnsigned,
        signatures: [await mustSignEd25519(stager, "stager", stageUnsigned)],
      };
      const stageRes = await instance.submitArtifact({
        artifact: stageSigned,
        blobs: staged.blobs,
        token: promoteTok,
        nowMs: baseNow + 1000,
      });
      expect(stageRes.ok).toBe(true);

      const cpAfterStage = await instance.getCheckpoint({ token: readTok });
      expect(cpAfterStage.ok).toBe(true);
      if (!cpAfterStage.ok) return;
      expect(cpAfterStage.value.checkpoint.checkpoint_version).toBe(1);
      expect(cpAfterStage.value.digest).toBe(cp1Json.value.digest);

      // 3. Permanent non-branch writes (ticket_delta, note, alert, approval) -> v2, v3, v4, v5
      const t1Unsigned: TicketDeltaManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: baseNow + 2000,
        ticket_id: "T-DO-1",
        title: "DO Ticket",
        status: "open",
      };
      const t1Res = await instance.submitArtifact({
        artifact: {
          ...t1Unsigned,
          signatures: [await mustSignEd25519(contrib, "contrib", t1Unsigned)],
        },
        token: promoteTok,
        nowMs: baseNow + 2000,
      });
      expect(t1Res.ok).toBe(true);

      const noteUnsigned: NoteManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: baseNow + 3000,
        body: "Important note",
      };
      const noteRes = await instance.submitArtifact({
        artifact: {
          ...noteUnsigned,
          signatures: [await mustSignEd25519(contrib, "contrib", noteUnsigned)],
        },
        token: promoteTok,
        nowMs: baseNow + 3000,
      });
      expect(noteRes.ok).toBe(true);

      const alertUnsigned: AlertManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "alert",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: baseNow + 4000,
        severity: "medium",
        code: "SYNC_LAG",
        message: "Lag detected",
        target_digests: [incDigest],
      };
      const alertRes = await instance.submitArtifact({
        artifact: {
          ...alertUnsigned,
          signatures: [await mustSignEd25519(contrib, "contrib", alertUnsigned)],
        },
        token: promoteTok,
        nowMs: baseNow + 4000,
      });
      expect(alertRes.ok).toBe(true);

      const approvalUnsigned: ApprovalManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "approval",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: baseNow + 5000,
        target_digest: incDigest,
        decision: "approved",
        comment: "Signed off",
      };
      const approvalRes = await instance.submitArtifact({
        artifact: {
          ...approvalUnsigned,
          signatures: [await mustSignEd25519(approver, "approver", approvalUnsigned)],
        },
        token: promoteTok,
        nowMs: baseNow + 5000,
      });
      expect(approvalRes.ok).toBe(true);

      const cp5Res = await instance.getCheckpoint({ token: readTok });
      expect(cp5Res.ok).toBe(true);
      if (!cp5Res.ok) return;
      expect(cp5Res.value.checkpoint.checkpoint_version).toBe(5);
      expect(cp5Res.value.checkpoint.permanent_non_branch_count).toBe(4);
      const cp5Digest = cp5Res.value.digest;

      // 4. Run gcStages() deleting the expired stage AFTER checkpoint v5!
      const gcRes = await instance.gcStages({
        token: promoteTok,
        nowMs: baseNow + 20_000,
      });
      expect(gcRes.ok).toBe(true);
      if (!gcRes.ok) return;
      expect(gcRes.value.deletedStages).toHaveLength(1);

      // Export bundle (both RPC and HTTP GET /bundle) -> verifyCheckpoint v5 MUST PASS with zero drift!
      const bundleRes = await instance.exportBundle({ token: readTok });
      expect(bundleRes.ok).toBe(true);
      if (!bundleRes.ok) return;
      expect(bundleRes.value.checkpointVersion).toBe(5);
      expect(bundleRes.value.checkpointDigest).toBe(cp5Digest);

      const httpBundle = await instance.fetch(
        new Request("https://bedstone.local/bundle", {
          headers: { Authorization: `Bearer ${readTok}` },
        }),
      );
      expect(httpBundle.status).toBe(200);
      const httpNdjson = await httpBundle.text();
      expect(httpNdjson).toBe(bundleRes.value.ndjson);

      const decoded = await decodeBundle(bundleRes.value.ndjson);
      expect(decoded.ok).toBe(true);
      if (!decoded.ok) return;
      expect(decoded.value.checkpoint).toBeDefined();

      const verifiedRepo = await verifyRepository(
        {
          expectedBedstoneId: bedstoneId,
          artifacts: decoded.value.records.map((r) => ({
            rawJson: r.rawJson,
            expectedDigest: r.digest,
          })),
        },
        { verifyBlobs: true, ports: { blobs: decoded.value.blobStore } },
      );
      expect(verifiedRepo.ok).toBe(true);
      if (!verifiedRepo.ok) return;

      const cp5Verified = await verifyCheckpoint({
        state: verifiedRepo.value,
        checkpoint: decoded.value.checkpoint!,
      });
      expect(cp5Verified.ok).toBe(true);
      if (!cp5Verified.ok) return;
      const pinV5 = cp5Verified.value.nextPin;

      // Omitting any permanent non-branch artifact line from exported bundle -> DigestMismatch
      const bundleLines = bundleRes.value.ndjson.trim().split("\n");
      const noteLineIdx = bundleLines.findIndex((l) => l.includes('"kind":"note"'));
      expect(noteLineIdx).toBeGreaterThan(0);
      const strippedNdjson =
        bundleLines.filter((_, i) => i !== noteLineIdx).join("\n") + "\n";
      const strippedDecoded = await decodeBundle(strippedNdjson);
      expect(strippedDecoded.ok).toBe(true);
      if (!strippedDecoded.ok) return;
      const strippedRepo = await verifyRepository(
        {
          expectedBedstoneId: bedstoneId,
          artifacts: strippedDecoded.value.records.map((r) => ({
            rawJson: r.rawJson,
            expectedDigest: r.digest,
          })),
        },
        { verifyBlobs: true, ports: { blobs: strippedDecoded.value.blobStore } },
      );
      expect(strippedRepo.ok).toBe(true);
      if (!strippedRepo.ok) return;
      const strippedCpCheck = await verifyCheckpoint({
        state: strippedRepo.value,
        checkpoint: strippedDecoded.value.checkpoint!,
      });
      expect(strippedCpCheck.ok).toBe(false);
      if (!strippedCpCheck.ok) {
        expect(strippedCpCheck.error.code).toBe("DigestMismatch");
      }

      // 5. verifyAndRebuild() preserves checkpoint_version=5 and valid checkpoint cleanly (zero divergence)
      const rebuildRes = await instance.verifyAndRebuild({ token: promoteTok });
      expect(rebuildRes.ok).toBe(true);
      if (!rebuildRes.ok) return;
      expect(rebuildRes.value.divergenceDetected).toBe(false);

      // 6. Next permanent write after gcStages() + verifyAndRebuild() emits v6 with prev_checkpoint_digest === cp5Digest!
      const t2Unsigned: TicketDeltaManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: baseNow + 25_000,
        ticket_id: "T-DO-1",
        prev_ticket_delta: t1Res.ok ? t1Res.value.digest : "",
        status: "resolved",
        comment: "Chained update after GC",
      };
      const t2Res = await instance.submitArtifact({
        artifact: {
          ...t2Unsigned,
          signatures: [await mustSignEd25519(contrib, "contrib", t2Unsigned)],
        },
        token: promoteTok,
        nowMs: baseNow + 25_000,
      });
      expect(t2Res.ok).toBe(true);

      const cp6Res = await instance.getCheckpoint({ token: readTok });
      expect(cp6Res.ok).toBe(true);
      if (!cp6Res.ok) return;
      expect(cp6Res.value.checkpoint.checkpoint_version).toBe(6);
      expect(cp6Res.value.checkpoint.prev_checkpoint_digest).toBe(cp5Digest);

      // Verify v6 bundle against pinV5 -> succeeds & advances to v6!
      const bundleV6 = await instance.exportBundle({ token: readTok });
      expect(bundleV6.ok).toBe(true);
      if (!bundleV6.ok) return;
      const decV6 = await decodeBundle(bundleV6.value.ndjson);
      expect(decV6.ok).toBe(true);
      if (!decV6.ok) return;
      const repV6 = await verifyRepository(
        {
          expectedBedstoneId: bedstoneId,
          artifacts: decV6.value.records.map((r) => ({
            rawJson: r.rawJson,
            expectedDigest: r.digest,
          })),
        },
        { verifyBlobs: true, ports: { blobs: decV6.value.blobStore } },
      );
      expect(repV6.ok).toBe(true);
      if (!repV6.ok) return;
      const v6Check = await verifyCheckpoint({
        state: repV6.value,
        checkpoint: decV6.value.checkpoint!,
        pinnedCheckpoint: pinV5,
      });
      expect(v6Check.ok).toBe(true);

      // Live-mode ticket_delta fork (pointing back to t1 when head is t2) -> HeadMismatch!
      const forkTicketUnsigned: TicketDeltaManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: baseNow + 26_000,
        ticket_id: "T-DO-1",
        prev_ticket_delta: t1Res.ok ? t1Res.value.digest : "",
        comment: "Fork attempt",
      };
      const forkTicketRes = await instance.submitArtifact({
        artifact: {
          ...forkTicketUnsigned,
          signatures: [
            await mustSignEd25519(contrib, "contrib", forkTicketUnsigned),
          ],
        },
        token: promoteTok,
        nowMs: baseNow + 26_000,
      });
      expect(forkTicketRes.ok).toBe(false);
      if (!forkTicketRes.ok) {
        expect(forkTicketRes.error.code).toBe("HeadMismatch");
      }
    });
  });
});
