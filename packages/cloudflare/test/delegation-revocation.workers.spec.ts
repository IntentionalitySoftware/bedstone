import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  computeDelegationCertDigest,
  decodeBundle,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  signArtifactWithDelegation,
  signDelegationCertificate,
  verifyRepository,
  type AlertManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

describe("Phase 2 (@bedstone/cloudflare workerd): artifact_delegations, verifyAndRebuild, distinctFromAuthor & emergencyRevocation", () => {
  it("persists artifact_delegations, enforces distinctFromAuthor, heals corruption on verifyAndRebuild, enforces live emergencyRevocation, and cleans up on gcStages", async () => {
    const promoter1 = await generateEd25519KeyPair();
    const promoter2 = await generateEd25519KeyPair();
    const steward = await generateEd25519KeyPair();
    const issuer = await generateEd25519KeyPair();
    const delegate = await generateEd25519KeyPair();
    const p1Delegate = await generateEd25519KeyPair();

    const baseNow = 1_750_000_000_000;
    const { tree: initTree, treeDigest: initTd, blobs: initBlobs } =
      await makeTreeWithBlobs({
        "docs/readme.md": "# Bedstone DO Delegation Test\n",
        "src/index.ts": "export const version = 1;\n",
      });

    const initialPolicy: Policy = {
      signers: {
        "promoter-1": {
          id: "promoter-1",
          algorithm: "ed25519",
          public_key: promoter1.publicKeyBase64Url,
          roles: ["promoter"],
          delegation: {
            allowedKinds: ["stage"],
            maxTtlMs: 3_600_000,
          },
        },
        "promoter-2": {
          id: "promoter-2",
          algorithm: "ed25519",
          public_key: promoter2.publicKeyBase64Url,
          roles: ["promoter"],
        },
        "steward-1": {
          id: "steward-1",
          algorithm: "ed25519",
          public_key: steward.publicKeyBase64Url,
          roles: ["steward"],
        },
        "issuer-1": {
          id: "issuer-1",
          algorithm: "ed25519",
          public_key: issuer.publicKeyBase64Url,
          roles: ["stage"],
          delegation: {
            allowedKinds: ["stage", "ticket_delta", "note", "alert"],
            maxTtlMs: 3_600_000,
            allowedPathPrefixes: ["src/"],
            allowedTargetRefs: ["main"],
          },
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
      policyQuorum: { k: 1, roles: ["promoter"] },
      emergencyRevocation: { k: 1, roles: ["steward"] },
    };

    const incUnsigned: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: baseNow,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: initialPolicy,
      initial_tree: initTree,
      tree_digest: initTd,
    };
    const incSig = await mustSignEd25519(promoter1, "promoter-1", incUnsigned);
    const incArtifact = { ...incUnsigned, signatures: [incSig] };
    const incDigestRes = await digestManifest(
      incArtifact as unknown as Record<string, unknown>,
    );
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName("phase2-delegation-revocation"),
    );
    const token = await mintTestToken(bedstoneId, [
      "read",
      "stage",
      "append",
      "promote",
    ]);

    const incRes = await stub.inception({
      artifact: incArtifact,
      blobs: initBlobs,
      token,
      nowMs: baseNow,
    });
    expect(incRes.ok).toBe(true);

    // Issue delegation cert from issuer-1 -> delegate
    const certRes = await signDelegationCertificate(issuer.privateKey, {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: bedstoneId,
      issuer_id: "issuer-1",
      policy_ref: incDigest,
      delegate_id: "worker-del-1",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyBase64Url,
      allowed_kinds: ["stage", "ticket_delta", "note", "alert"],
      allowed_path_prefixes: ["src/"],
      allowed_target_refs: ["main"],
      issued_at: baseNow + 10,
      not_before: baseNow + 10,
      not_after: baseNow + 600_000,
      claims: { run: "job-7", zone: "edge" },
    });
    if (!certRes.ok) throw new Error(certRes.error.message);
    const cert = certRes.value;
    const certDigestRes = await computeDelegationCertDigest(cert);
    if (!certDigestRes.ok) throw new Error(certDigestRes.error.message);

    // Submit delegated stage (with short TTL so we can also test GC cleanup later on a second stage)
    const { tree: stageTree, treeDigest: stageTd, blobs: stageBlobs } =
      await makeTreeWithBlobs({
        "docs/readme.md": "# Bedstone DO Delegation Test\n",
        "src/index.ts": "export const version = 2;\n",
      });
    const stageUnsigned: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "del-stage-1",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 20,
      tree: stageTree,
      tree_digest: stageTd,
      summary: "Delegated stage in DO",
      target_ref: "main",
      ttl_ms: 1_000,
    };
    const stageSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      stageUnsigned,
    );
    if (!stageSig.ok) throw new Error(stageSig.error.message);
    const stageSubmit = await stub.submitArtifact({
      artifact: { ...stageUnsigned, signatures: [stageSig.value] },
      blobs: stageBlobs,
      token,
      nowMs: baseNow + 25,
    });
    expect(stageSubmit.ok).toBe(true);
    if (!stageSubmit.ok) return;
    expect(stageSubmit.value.delegation).toEqual({
      issuerId: "issuer-1",
      delegateId: "worker-del-1",
      certDigest: certDigestRes.value,
      claims: { run: "job-7", zone: "edge" },
    });
    const expiredStageDigest = stageSubmit.value.digest;

    // Submit delegated note, ticket_delta, alert
    const noteUnsigned: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 30,
      title: "Edge note",
      body: "Recorded by delegated worker",
      tags: ["delegated"],
    };
    const noteSig = await signArtifactWithDelegation(delegate.privateKey, cert, noteUnsigned);
    if (!noteSig.ok) throw new Error(noteSig.error.message);
    const noteSubmit = await stub.submitArtifact({
      artifact: { ...noteUnsigned, signatures: [noteSig.value] },
      token,
      nowMs: baseNow + 35,
    });
    expect(noteSubmit.ok).toBe(true);

    const ticketUnsigned: TicketDeltaManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "ticket_delta",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 40,
      ticket_id: "DO-1",
      title: "Delegated DO ticket",
      status: "open",
      comment: "Tracked via delegate",
    };
    const ticketSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      ticketUnsigned,
    );
    if (!ticketSig.ok) throw new Error(ticketSig.error.message);
    const ticketSubmit = await stub.submitArtifact({
      artifact: { ...ticketUnsigned, signatures: [ticketSig.value] },
      token,
      nowMs: baseNow + 45,
    });
    expect(ticketSubmit.ok).toBe(true);

    const alertUnsigned: AlertManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "alert",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 50,
      severity: "low",
      code: "EDGE_OK",
      message: "Delegated alert",
      target_digests: [incDigest],
    };
    const alertSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      alertUnsigned,
    );
    if (!alertSig.ok) throw new Error(alertSig.error.message);
    const alertSubmit = await stub.submitArtifact({
      artifact: { ...alertUnsigned, signatures: [alertSig.value] },
      token,
      nowMs: baseNow + 55,
    });
    expect(alertSubmit.ok).toBe(true);

    // Check getState & getHistory surface delegation attribution
    const stateRes = await stub.getState({ token, nowMs: baseNow + 60 });
    expect(stateRes.ok).toBe(true);
    if (!stateRes.ok) return;
    expect(stateRes.value.stages[expiredStageDigest]?.delegation?.issuerId).toBe("issuer-1");
    expect(stateRes.value.notes[0]?.delegation?.claims?.["run"]).toBe("job-7");
    expect(stateRes.value.tickets["DO-1"]?.delegation?.delegateId).toBe("worker-del-1");
    expect(
      stateRes.value.alerts[alertSubmit.ok ? alertSubmit.value.digest : ""]?.delegation?.issuerId,
    ).toBe("issuer-1");

    const histRes = await stub.getHistory({ token, nowMs: baseNow + 60 });
    expect(histRes.ok).toBe(true);
    if (!histRes.ok) return;
    const delegatedHist = histRes.value.entries.filter((e) => e.delegation !== undefined);
    expect(delegatedHist).toHaveLength(4);

    // Test distinctFromAuthor in DO: promoter-1 issues delegation cert -> stages -> promoter-1 CANNOT promote!
    const p1CertRes = await signDelegationCertificate(promoter1.privateKey, {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: bedstoneId,
      issuer_id: "promoter-1",
      policy_ref: incDigest,
      delegate_id: "p1-del",
      delegate_algorithm: "ed25519",
      delegate_public_key: p1Delegate.publicKeyBase64Url,
      allowed_kinds: ["stage"],
      issued_at: baseNow + 70,
      not_before: baseNow + 70,
      not_after: baseNow + 600_000,
    });
    if (!p1CertRes.ok) throw new Error(p1CertRes.error.message);

    const p1StageUnsigned: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "p1-del-stage",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 80,
      tree: stageTree,
      tree_digest: stageTd,
      summary: "Promoter-1 delegated stage",
      target_ref: "main",
    };
    const p1StageSig = await signArtifactWithDelegation(
      p1Delegate.privateKey,
      p1CertRes.value,
      p1StageUnsigned,
    );
    if (!p1StageSig.ok) throw new Error(p1StageSig.error.message);
    const p1StageSubmit = await stub.submitArtifact({
      artifact: { ...p1StageUnsigned, signatures: [p1StageSig.value] },
      blobs: stageBlobs,
      token,
      nowMs: baseNow + 85,
    });
    expect(p1StageSubmit.ok).toBe(true);
    if (!p1StageSubmit.ok) return;

    const promoteUnsigned: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: baseNow + 90,
      stage_digest: p1StageSubmit.value.digest,
      tree_digest: stageTd,
    };
    const selfPromoteSig = await mustSignEd25519(
      promoter1,
      "promoter-1",
      promoteUnsigned,
    );
    const selfPromoteRes = await stub.submitArtifact({
      artifact: { ...promoteUnsigned, signatures: [selfPromoteSig] },
      token,
      nowMs: baseNow + 95,
    });
    expect(selfPromoteRes.ok).toBe(false);
    if (!selfPromoteRes.ok) {
      expect(selfPromoteRes.error.code).toBe("QuorumNotMet");
      expect(selfPromoteRes.error.reason).toBe("distinctFromAuthor");
    }

    // Promoter-2 promotes cleanly
    const p2PromoteSig = await mustSignEd25519(
      promoter2,
      "promoter-2",
      promoteUnsigned,
    );
    const p2PromoteRes = await stub.submitArtifact({
      artifact: { ...promoteUnsigned, signatures: [p2PromoteSig] },
      token,
      nowMs: baseNow + 100,
    });
    expect(p2PromoteRes.ok).toBe(true);

    // Corrupt artifact_delegations directly in DO SQLite and confirm verifyAndRebuild detects & heals it!
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE artifact_delegations SET claims_json = ? WHERE artifact_digest = ?",
        JSON.stringify({ run: "TAMPERED" }),
        noteSubmit.ok ? noteSubmit.value.digest : "",
      );
    });

    const rebuildRes = await stub.verifyAndRebuild({ token, nowMs: baseNow + 110 });
    expect(rebuildRes.ok).toBe(true);
    if (!rebuildRes.ok) return;
    expect(rebuildRes.value.divergenceDetected).toBe(true);
    expect(rebuildRes.value.divergentFields).toContain("artifact_delegations");
    expect(rebuildRes.value.rebuilt).toBe(true);

    // Second verifyAndRebuild should be 100% clean
    const cleanRebuild = await stub.verifyAndRebuild({ token, nowMs: baseNow + 115 });
    expect(cleanRebuild.ok).toBe(true);
    if (!cleanRebuild.ok) return;
    expect(cleanRebuild.value.divergenceDetected).toBe(false);

    // GC the superseded/expired delegated stage -> artifact_delegations row removed cleanly!
    const gcRes = await stub.gcStages({ token, nowMs: baseNow + 5_000 });
    expect(gcRes.ok).toBe(true);
    if (!gcRes.ok) return;
    expect(gcRes.value.deletedStages).toContain(expiredStageDigest);

    const postGcRebuild = await stub.verifyAndRebuild({ token, nowMs: baseNow + 5_010 });
    expect(postGcRebuild.ok).toBe(true);
    if (!postGcRebuild.ok) return;
    expect(postGcRebuild.value.divergenceDetected).toBe(false);

    // Steward submits monotonic emergency revocation of issuer-1 on ref: "policy"
    const revokedPolicy: Policy = {
      ...initialPolicy,
      signers: {
        ...initialPolicy.signers,
        "issuer-1": {
          ...initialPolicy.signers["issuer-1"]!,
          revoked: true,
          revokedAt: baseNow + 5_100,
        },
      },
    };
    const revokeUnsigned: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "policy",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: baseNow + 5_100,
      policy: revokedPolicy,
      reason: "Emergency revoke issuer-1",
    };
    const stewardSig = await mustSignEd25519(
      steward,
      "steward-1",
      revokeUnsigned,
    );
    const revokeSubmit = await stub.submitArtifact({
      artifact: { ...revokeUnsigned, signatures: [stewardSig] },
      token,
      nowMs: baseNow + 5_110,
    });
    expect(revokeSubmit.ok).toBe(true);
    if (!revokeSubmit.ok) return;

    // Live submission from revoked issuer-1's delegate immediately fails with KeyRevoked
    const postRevNote: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: bedstoneId,
      policy_ref: revokeSubmit.value.digest,
      parents: [incDigest],
      signed_at: baseNow + 5_200,
      body: "Should fail",
    };
    const postRevSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      postRevNote,
    );
    if (!postRevSig.ok) throw new Error(postRevSig.error.message);
    const postRevSubmit = await stub.submitArtifact({
      artifact: { ...postRevNote, signatures: [postRevSig.value] },
      token,
      nowMs: baseNow + 5_210,
    });
    expect(postRevSubmit.ok).toBe(false);
    if (!postRevSubmit.ok) expect(postRevSubmit.error.code).toBe("KeyRevoked");

    // Export bundle and verify completely offline -> pre-revocation delegated artifacts still verify!
    const exported = await stub.exportBundle({ token, nowMs: baseNow + 5_300 });
    expect(exported.ok).toBe(true);
    if (!exported.ok) return;
    const decoded = await decodeBundle(exported.value.ndjson);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    const offline = await verifyRepository(
      { artifacts: decoded.value.artifacts },
      { mode: "offline", verifyBlobs: true, ports: { blobs: decoded.value.blobs } },
    );
    expect(offline.ok).toBe(true);
  });
});
