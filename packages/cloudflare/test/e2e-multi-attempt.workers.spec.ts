import { env, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  createFixedClock,
  decodeBundle,
  digestManifest,
  formatBedstoneId,
  verifyRepository,
  type ApprovalManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  createCallbackOutboxEmitter,
  formatR2BlobKey,
  type ClaimCheckEvent,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "./helpers.js";

describe("Section 7.3 End-to-End Multi-Attempt Cloudflare Workflow", () => {
  it("runs WebAuthn inception -> policy -> competing stages (>256 KiB R2 spillover) -> promote CAS -> gcStages (preserving promoted stage past ttl_ms) -> outbox drain -> exportBundle", async () => {
    const founder = await generateP256KeyPair();
    const attempt1 = await generateEd25519KeyPair();
    const attempt2 = await generateEd25519KeyPair();
    const t0 = Date.now();

    // 1. Inception (ES256 WebAuthn passkey)
    const baseFiles = await makeTreeWithBlobs({
      "seedspec/manifest.json": JSON.stringify({ version: 1, name: "seedspec-v0" }),
    });
    const incUnsigned: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          "founder-passkey": {
            id: "founder-passkey",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyJwk,
            roles: ["promoter", "steward", "contributor"],
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
        deviceBoundOnly: true,
      },
      initial_tree: baseFiles.tree,
      tree_digest: baseFiles.treeDigest,
    };
    const incSig = await signArtifactWebAuthn(founder.privateKey, incUnsigned, {
      rpId: "bedstone.dev",
      signerId: "founder-passkey",
      signCount: 1,
    });
    const incArtifact = { ...incUnsigned, signatures: [incSig] };
    const incDigest = (
      await digestManifest(incArtifact as unknown as Record<string, unknown>)
    );
    if (!incDigest.ok) throw new Error(incDigest.error.message);
    const bedstoneId = formatBedstoneId(incDigest.value);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("e2e-multi-attempt"));
    const promoteToken = await mintTestToken(bedstoneId, ["read", "promote"], {
      keyId: "founder-passkey",
      ttlMs: 30_000,
      nowMs: t0,
    });

    const incRes = await stub.inception({
      artifact: incArtifact,
      blobs: baseFiles.blobs,
      token: promoteToken,
      nowMs: t0,
    });
    expect(incRes.ok).toBe(true);
    if (!incRes.ok) return;

    // 2. Policy admitting ephemeral agent Ed25519 keys (attempt-1, attempt-2)
    const policyUnsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest.value],
      signed_at: t0 + 100,
      reason: "Admit ephemeral agent keys attempt-1 and attempt-2",
      policy: {
        signers: {
          "founder-passkey": {
            id: "founder-passkey",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyRawBase64Url,
            roles: ["promoter", "steward", "contributor"],
          },
          "attempt-1": {
            id: "attempt-1",
            algorithm: "ed25519",
            public_key: attempt1.publicKeyBase64Url,
            roles: ["stage", "contributor"],
            notBefore: t0,
            notAfter: t0 + 120_000,
          },
          "attempt-2": {
            id: "attempt-2",
            algorithm: "ed25519",
            public_key: attempt2.publicKeyBase64Url,
            roles: ["stage", "contributor"],
            notBefore: t0,
            notAfter: t0 + 120_000,
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
        deviceBoundOnly: true,
      },
    };
    const policyArtifact = {
      ...policyUnsigned,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, policyUnsigned, {
          rpId: "bedstone.dev",
          signerId: "founder-passkey",
          signCount: 2,
        }),
      ],
    };
    const policyRes = await stub.submitArtifact({
      artifact: policyArtifact,
      token: promoteToken,
      nowMs: t0 + 100,
    });
    expect(policyRes.ok).toBe(true);
    if (!policyRes.ok) return;
    const mainHeadAfterPolicy = policyRes.value.digest;

    // 3. Both attempt-1 and attempt-2 stage competing SeedSpec updates with >256 KiB R2 spillover blobs
    const attempt1Large = makeLargeTextBlob("attempt-1-seedspec", 270_000);
    const attempt2Large = makeLargeTextBlob("attempt-2-seedspec", 272_000);

    const tree1 = await makeTreeWithBlobs({
      "seedspec/manifest.json": JSON.stringify({ version: 2, author: "attempt-1" }),
      "seedspec/spec-body.md": attempt1Large,
    });
    const tree2 = await makeTreeWithBlobs({
      "seedspec/manifest.json": JSON.stringify({ version: 2, author: "attempt-2" }),
      "seedspec/spec-body.md": attempt2Large,
    });

    const a1LargeSha = tree1.tree["seedspec/spec-body.md"]!.sha256;
    const a2LargeSha = tree2.tree["seedspec/spec-body.md"]!.sha256;
    const a2InlineSha = tree2.tree["seedspec/manifest.json"]!.sha256;
    expect(attempt1Large.byteLength).toBeGreaterThan(262_144);
    expect(attempt2Large.byteLength).toBeGreaterThan(262_144);

    const agent1Token = await mintTestToken(bedstoneId, ["stage", "append"], {
      keyId: "attempt-1",
      ttlMs: 30_000,
      nowMs: t0 + 200,
    });
    const agent2Token = await mintTestToken(bedstoneId, ["stage", "append"], {
      keyId: "attempt-2",
      ttlMs: 30_000,
      nowMs: t0 + 200,
    });

    // Give attempt-1 a finite ttl_ms (5_000 ms) so we can verify later that promoted stages NEVER get GC'd even past ttl_ms!
    const stage1Unsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      stage_id: "seedspec-attempt-1",
      base_commit: mainHeadAfterPolicy,
      parents: [mainHeadAfterPolicy],
      policy_ref: mainHeadAfterPolicy,
      signed_at: t0 + 200,
      tree: tree1.tree,
      tree_digest: tree1.treeDigest,
      summary: "Attempt 1 SeedSpec proposal with large R2 body",
      ttl_ms: 5_000,
      target_ref: "main",
    };
    const stage1Artifact = {
      ...stage1Unsigned,
      signatures: [await mustSignEd25519(attempt1, "attempt-1", stage1Unsigned)],
    };
    const s1Res = await stub.submitArtifact({
      artifact: stage1Artifact,
      blobs: tree1.blobs,
      token: agent1Token,
      nowMs: t0 + 200,
    });
    expect(s1Res.ok).toBe(true);
    if (!s1Res.ok) return;

    const stage2Unsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      stage_id: "seedspec-attempt-2",
      base_commit: mainHeadAfterPolicy,
      parents: [mainHeadAfterPolicy],
      policy_ref: mainHeadAfterPolicy,
      signed_at: t0 + 210,
      tree: tree2.tree,
      tree_digest: tree2.treeDigest,
      summary: "Attempt 2 competing SeedSpec proposal with large R2 body",
      ttl_ms: 5_000,
      target_ref: "main",
    };
    const stage2Artifact = {
      ...stage2Unsigned,
      signatures: [await mustSignEd25519(attempt2, "attempt-2", stage2Unsigned)],
    };
    const s2Res = await stub.submitArtifact({
      artifact: stage2Artifact,
      blobs: tree2.blobs,
      token: agent2Token,
      nowMs: t0 + 210,
    });
    expect(s2Res.ok).toBe(true);
    if (!s2Res.ok) return;

    // Confirm >256 KiB blobs spilled to R2 at blobs/<bedstone_id>/<sha256>
    expect(await env.BEDSTONE_BLOBS.head(formatR2BlobKey(bedstoneId, a1LargeSha))).not.toBeNull();
    expect(await env.BEDSTONE_BLOBS.head(formatR2BlobKey(bedstoneId, a2LargeSha))).not.toBeNull();

    // 4. Append ticket_delta and note
    const ticketUnsigned: TicketDeltaManifestUnsigned = {
      format: 1,
      kind: "ticket_delta",
      bedstone_id: bedstoneId,
      parents: [mainHeadAfterPolicy],
      policy_ref: mainHeadAfterPolicy,
      signed_at: t0 + 300,
      ticket_id: "REV-42",
      title: "Review competing SeedSpec attempts",
      status: "in_progress",
      linked_digests: [s1Res.value.digest, s2Res.value.digest],
      comment: "Comparing attempt-1 vs attempt-2 SeedSpec updates",
    };
    const ticketRes = await stub.submitArtifact({
      artifact: {
        ...ticketUnsigned,
        signatures: [await mustSignEd25519(attempt1, "attempt-1", ticketUnsigned)],
      },
      token: agent1Token,
      nowMs: t0 + 300,
    });
    expect(ticketRes.ok).toBe(true);

    const noteUnsigned: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      parents: [mainHeadAfterPolicy],
      policy_ref: mainHeadAfterPolicy,
      signed_at: t0 + 310,
      title: "Benchmark telemetry",
      body: "Attempt 1 SeedSpec passed all deterministic invariants cleanly.",
      target_digests: [s1Res.value.digest],
      tags: ["seedspec", "review"],
    };
    const noteRes = await stub.submitArtifact({
      artifact: {
        ...noteUnsigned,
        signatures: [await mustSignEd25519(attempt2, "attempt-2", noteUnsigned)],
      },
      token: agent2Token,
      nowMs: t0 + 310,
    });
    expect(noteRes.ok).toBe(true);

    // 5. Promoter signs promote for attempt-1 (WebAuthn ES256)
    const promote1Unsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [mainHeadAfterPolicy],
      signed_at: t0 + 400,
      stage_digest: s1Res.value.digest,
      tree_digest: tree1.treeDigest,
      message: "Promote attempt-1 SeedSpec to main",
    };
    const promote1Res = await stub.submitArtifact({
      artifact: {
        ...promote1Unsigned,
        signatures: [
          await signArtifactWebAuthn(founder.privateKey, promote1Unsigned, {
            rpId: "bedstone.dev",
            signerId: "founder-passkey",
            signCount: 3,
          }),
        ],
      },
      token: promoteToken,
      nowMs: t0 + 400,
    });
    expect(promote1Res.ok).toBe(true);

    // 6. Attempt-2 promote against stale head fails CAS with HeadMismatch
    const promote2Unsigned: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [mainHeadAfterPolicy],
      signed_at: t0 + 410,
      stage_digest: s2Res.value.digest,
      tree_digest: tree2.treeDigest,
      message: "Attempt-2 racing promote",
    };
    const promote2Res = await stub.submitArtifact({
      artifact: {
        ...promote2Unsigned,
        signatures: [
          await signArtifactWebAuthn(founder.privateKey, promote2Unsigned, {
            rpId: "bedstone.dev",
            signerId: "founder-passkey",
            signCount: 4,
          }),
        ],
      },
      token: promoteToken,
      nowMs: t0 + 410,
    });
    expect(promote2Res.ok).toBe(false);
    if (!promote2Res.ok) {
      expect(promote2Res.error.code).toBe("HeadMismatch");
    }

    // 7. Advance clock WAY PAST attempt-1's ttl_ms (t0 + 60_000 > t0 + 200 + 5_000) and run gcStages()!
    // MUST delete superseded attempt-2 stage + its unreferenced R2 & inline blobs,
    // while NEVER deleting promoted attempt-1 stage or its committed blobs!
    const futureToken = await mintTestToken(bedstoneId, ["read", "promote"], {
      keyId: "founder-passkey",
      ttlMs: 30_000,
      nowMs: t0 + 60_000,
    });
    const gcRes = await stub.gcStages({
      nowMs: t0 + 60_000,
      token: futureToken,
    });
    expect(gcRes.ok).toBe(true);
    if (!gcRes.ok) return;

    expect(gcRes.value.deletedStages).toEqual([s2Res.value.digest]);
    expect(gcRes.value.deletedInlineBlobs).toContain(a2InlineSha);
    expect(gcRes.value.deletedR2Blobs).toContain(a2LargeSha);

    // Confirm attempt-2's unreferenced R2 blob was deleted, while attempt-1's committed R2 blob remains intact!
    expect(await env.BEDSTONE_BLOBS.head(formatR2BlobKey(bedstoneId, a2LargeSha))).toBeNull();
    expect(await env.BEDSTONE_BLOBS.head(formatR2BlobKey(bedstoneId, a1LargeSha))).not.toBeNull();

    // Confirm verifyAndRebuild() stays 100% green after GC past promoted stage's ttl_ms!
    const rebuildAfterGc = await stub.verifyAndRebuild({
      nowMs: t0 + 60_000,
      token: futureToken,
    });
    expect(rebuildAfterGc.ok).toBe(true);
    if (rebuildAfterGc.ok) {
      expect(rebuildAfterGc.value.divergenceDetected).toBe(false);
      expect(rebuildAfterGc.value.state.stages[s1Res.value.digest]?.status).toBe("promoted");
      expect(rebuildAfterGc.value.state.stages[s2Res.value.digest]).toBeUndefined();
    }

    // 8. Drain Claim-Check outbox via Queue binding and verify idempotency
    const pendingBefore = await stub.getPendingOutbox({
      nowMs: t0 + 60_000,
      token: futureToken,
    });
    expect(pendingBefore.ok).toBe(true);
    if (!pendingBefore.ok) return;
    // 7 committed artifacts: inception, policy, stage1, stage2, ticket_delta, note, promote1
    expect(pendingBefore.value.length).toBe(7);

    const drainRes = await stub.drainOutbox({
      nowMs: t0 + 60_000,
      token: futureToken,
    });
    expect(drainRes.ok).toBe(true);
    if (!drainRes.ok) return;
    expect(drainRes.value.deliveredCount).toBe(7);
    expect(drainRes.value.remainingCount).toBe(0);
    expect(drainRes.value.events.map((e) => e.kind)).toEqual([
      "inception",
      "policy",
      "stage",
      "stage",
      "ticket_delta",
      "note",
      "promote",
    ]);

    // Idempotent second drain emits 0 events
    const drainAgain = await stub.drainOutbox({
      nowMs: t0 + 60_000,
      token: futureToken,
    });
    expect(drainAgain.ok).toBe(true);
    if (drainAgain.ok) {
      expect(drainAgain.value.deliveredCount).toBe(0);
      expect(drainAgain.value.remainingCount).toBe(0);
    }

    // 9. Export deterministic bundle and verify via @bedstone/core decodeBundle + verifyRepository
    const bundleRes = await stub.exportBundle({
      nowMs: t0 + 60_000,
      token: futureToken,
    });
    expect(bundleRes.ok).toBe(true);
    if (!bundleRes.ok) return;
    expect(bundleRes.value.bedstoneId).toBe(bedstoneId);
    // 6 surviving artifacts (attempt-2 stage was GC'd)
    expect(bundleRes.value.artifactCount).toBe(6);

    const decoded = await decodeBundle(bundleRes.value.ndjson);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;

    const verified = await verifyRepository(
      {
        expectedBedstoneId: decoded.value.bedstoneId,
        artifacts: decoded.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      { ports: { blobs: decoded.value.blobStore }, verifyBlobs: true },
    );
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;
    expect(verified.value.trees["main"]?.["seedspec/spec-body.md"]?.sha256).toBe(
      a1LargeSha,
    );
    expect(verified.value.tickets["REV-42"]?.status).toBe("in_progress");
    expect(verified.value.notes.length).toBe(1);
    expect(decoded.value.blobs.get(a1LargeSha)?.byteLength).toBe(
      attempt1Large.byteLength,
    );
    expect(decoded.value.blobs.has(a2LargeSha)).toBe(false);
  });

  it("cleans up expired and rejected stages via DO alarm and drains outbox via pluggable host callback", async () => {
    const founder = await generateP256KeyPair();
    const agent = await generateEd25519KeyPair();
    const t0 = Date.now();

    const base = await makeTreeWithBlobs({ "canon/a.txt": "hello" });
    const incUnsigned: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyRawBase64Url,
            roles: ["promoter", "approver", "steward"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyBase64Url,
            roles: ["stage"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: base.tree,
      tree_digest: base.treeDigest,
    };
    const incArtifact = {
      ...incUnsigned,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, incUnsigned, {
          rpId: "bedstone.dev",
          signerId: "founder",
        }),
      ],
    };
    const incDigest = (
      await digestManifest(incArtifact as unknown as Record<string, unknown>)
    );
    if (!incDigest.ok) throw new Error(incDigest.error.message);
    const bedstoneId = formatBedstoneId(incDigest.value);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("e2e-alarm-and-callback"));
    const token = await mintTestToken(bedstoneId, [
      "read",
      "stage",
      "append",
      "promote",
    ]);

    expect((await stub.inception({ artifact: incArtifact, blobs: base.blobs, token })).ok).toBe(true);

    // Stage 1: short TTL (expired when alarm runs with advanced clock)
    const expTree = await makeTreeWithBlobs({
      "canon/a.txt": "hello",
      "tmp/expired-large.bin": makeLargeTextBlob("expired-stage", 270_000),
    });
    const expSha = expTree.tree["tmp/expired-large.bin"]!.sha256;
    const expStageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      stage_id: "expiring-stage",
      base_commit: incDigest.value,
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: t0,
      tree: expTree.tree,
      tree_digest: expTree.treeDigest,
      summary: "Short-lived stage",
      ttl_ms: 1_000,
    };
    const expStageRes = await stub.submitArtifact({
      artifact: {
        ...expStageU,
        signatures: [await mustSignEd25519(agent, "agent", expStageU)],
      },
      blobs: expTree.blobs,
      token,
    });
    expect(expStageRes.ok).toBe(true);

    // Stage 2: explicitly rejected via approval(decision: "rejected")
    const rejTree = await makeTreeWithBlobs({
      "canon/a.txt": "hello",
      "tmp/rejected.txt": "bad proposal content",
    });
    const rejStageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      stage_id: "rejected-stage",
      base_commit: incDigest.value,
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: t0 + 10,
      tree: rejTree.tree,
      tree_digest: rejTree.treeDigest,
      summary: "Rejected stage",
    };
    const rejStageRes = await stub.submitArtifact({
      artifact: {
        ...rejStageU,
        signatures: [await mustSignEd25519(agent, "agent", rejStageU)],
      },
      blobs: rejTree.blobs,
      token,
    });
    expect(rejStageRes.ok).toBe(true);
    if (!rejStageRes.ok) return;

    const rejectApprovalU: ApprovalManifestUnsigned = {
      format: 1,
      kind: "approval",
      bedstone_id: bedstoneId,
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: t0 + 20,
      target_digest: rejStageRes.value.digest,
      decision: "rejected",
      comment: "Does not meet spec",
    };
    const rejAppRes = await stub.submitArtifact({
      artifact: {
        ...rejectApprovalU,
        signatures: [
          await signArtifactWebAuthn(founder.privateKey, rejectApprovalU, {
            rpId: "bedstone.dev",
            signerId: "founder",
          }),
        ],
      },
      token,
    });
    expect(rejAppRes.ok).toBe(true);

    // Advance DO clock past ttl_ms and trigger real Durable Object alarm!
    await runInDurableObject(stub, (instance) => {
      instance.setClock(createFixedClock(t0 + 10_000));
    });
    const alarmRan = await runDurableObjectAlarm(stub);
    expect(alarmRan).toBe(true);

    // Both expired and rejected stages should be gone, and expired R2 blob deleted
    expect(await env.BEDSTONE_BLOBS.head(formatR2BlobKey(bedstoneId, expSha))).toBeNull();
    const stateAfterAlarm = await stub.getState({ token, nowMs: t0 + 100 });
    expect(stateAfterAlarm.ok).toBe(true);
    if (stateAfterAlarm.ok) {
      expect(Object.keys(stateAfterAlarm.value.stages)).toEqual([]);
    }

    // Drain outbox via pluggable host callback (zero CF_API_TOKEN)
    const received: ClaimCheckEvent[] = [];
    await runInDurableObject(stub, async (instance) => {
      instance.setClock(createFixedClock(t0 + 100));
      const res = await instance.drainOutboxWithEmitter(
        createCallbackOutboxEmitter((ev) => {
          received.push(ev);
        }),
        { token },
      );
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.value.deliveredCount).toBe(4);
        expect(res.value.remainingCount).toBe(0);
      }
    });
    expect(received.length).toBe(4);
    expect(received[0]?.bedstoneId).toBe(bedstoneId);
  });
});
