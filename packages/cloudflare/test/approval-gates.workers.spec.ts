import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  decodeBundle,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  verifyRepository,
  type ApprovalManifestUnsigned,
  type InceptionManifestUnsigned,
  type Policy,
  type PromoteManifestUnsigned,
  type StageGateEvaluation,
  type StageManifestUnsigned,
} from "@bedstone/core";
import { initializeSchema } from "../src/schema.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "./helpers.js";

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

describe("Phase 3 (@bedstone/cloudflare workerd): scoped approval gates, GET /stages/:digest/gates, gcStages & verifyAndRebuild", () => {
  it("enforces security + finance on main and security++ (k=3, WebAuthn BE=0) on release, serves GET /stages/:digest/gates, preserves re-approved stages in gcStages, heals corrupted approvals in verifyAndRebuild, and verifies offline", async () => {
    const founder = await generateEd25519KeyPair();
    const steward = await generateEd25519KeyPair();
    const stager = await generateEd25519KeyPair();
    const secEd = await generateEd25519KeyPair();
    const finEd = await generateEd25519KeyPair();
    const wa1 = await generateP256KeyPair();
    const wa2 = await generateP256KeyPair();
    const wa3 = await generateP256KeyPair();
    const waSynced = await generateP256KeyPair();

    const baseNow = Date.now() - 20_000;
    const init = await makeTreeWithBlobs({ "README.md": "# Phase 3 DO Repo\n" });

    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter"],
        },
        steward: {
          id: "steward",
          algorithm: "ed25519",
          public_key: steward.publicKeyBase64Url,
          roles: ["steward"],
        },
        stager: {
          id: "stager",
          algorithm: "ed25519",
          public_key: stager.publicKeyBase64Url,
          roles: ["stage", "contributor"],
        },
        "sec-ed": {
          id: "sec-ed",
          algorithm: "ed25519",
          public_key: secEd.publicKeyBase64Url,
          roles: ["approver"],
          approvalScopes: ["security", "security++"],
        },
        "fin-1": {
          id: "fin-1",
          algorithm: "ed25519",
          public_key: finEd.publicKeyBase64Url,
          roles: ["approver"],
          approvalScopes: ["finance"],
        },
        "wa-1": {
          id: "wa-1",
          algorithm: "webauthn-es256",
          public_key: wa1.publicKeyJwk,
          roles: ["approver"],
          approvalScopes: ["security", "security++"],
        },
        "wa-2": {
          id: "wa-2",
          algorithm: "webauthn-es256",
          public_key: wa2.publicKeyJwk,
          roles: ["approver"],
          approvalScopes: ["security++"],
        },
        "wa-3": {
          id: "wa-3",
          algorithm: "webauthn-es256",
          public_key: wa3.publicKeyJwk,
          roles: ["approver"],
          approvalScopes: ["security++"],
        },
        "wa-synced": {
          id: "wa-synced",
          algorithm: "webauthn-es256",
          public_key: waSynced.publicKeyJwk,
          roles: ["approver"],
          approvalScopes: ["security++"],
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
      policyQuorum: { k: 1, roles: ["promoter"] },
      emergencyRevocation: { k: 1, roles: ["steward"] },
      protectedRefs: ["main", "policy", "release"],
      deviceBoundOnly: false,
      approvalGateExecutorRoles: ["steward"],
      approvalGates: [
        { scope: "security", k: 1, refs: ["main"], distinctFromAuthor: true },
        { scope: "finance", k: 1, refs: ["main"] },
        {
          scope: "security++",
          k: 3,
          refs: ["release"],
          requireWebAuthn: true,
          deviceBoundOnly: true,
          distinctFromAuthor: true,
        },
      ],
      policySource: {
        bedstoneId: `bedstone:${"a".repeat(64)}`,
        artifactDigest: "b".repeat(64),
        profile: "workers-gated-v1",
      },
    };

    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: baseNow,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy,
      initial_tree: init.tree,
      tree_digest: init.treeDigest,
    };
    const incArtifact = {
      ...incU,
      signatures: [await mustSignEd25519(founder, "founder", incU)],
    };
    const incDigestRes = await digestManifest(
      incArtifact as unknown as Record<string, unknown>,
    );
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName("phase3-approval-gates"),
    );
    const fullToken = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { ttlMs: 300_000, nowMs: baseNow },
    );
    const readOnlyToken = await mintTestToken(bedstoneId, ["read"], {
      ttlMs: 300_000,
      nowMs: baseNow,
    });
    const stageOnlyToken = await mintTestToken(bedstoneId, ["stage"], {
      ttlMs: 300_000,
      nowMs: baseNow,
    });

    const incRes = await stub.inception({
      artifact: incArtifact,
      blobs: init.blobs,
      token: fullToken,
      nowMs: baseNow,
    });
    expect(incRes.ok).toBe(true);

    // 1. Stage for main (requires security + finance)
    const v1 = await makeTreeWithBlobs({ "README.md": "# Phase 3 DO Repo v1\n" });
    const mainStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "do-main-1",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 100,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      summary: "Main update",
      target_ref: "main",
    };
    const mainStageRes = await stub.submitArtifact({
      artifact: {
        ...mainStageU,
        signatures: [await mustSignEd25519(stager, "stager", mainStageU)],
      },
      blobs: v1.blobs,
      token: fullToken,
      nowMs: baseNow + 105,
    });
    expect(mainStageRes.ok).toBe(true);
    if (!mainStageRes.ok) return;
    const mainStageDigest = mainStageRes.value.digest;

    // HTTP auth checks on GET /stages/:digest/gates
    const noAuth = await stub.fetch(
      new Request(`https://bedstone.do/stages/${mainStageDigest}/gates`),
    );
    const noAuthBody = (await noAuth.json()) as { error: { code: string } };
    expect(noAuth.status).toBe(403);
    expect(noAuthBody.error.code).toBe("InsufficientRole");

    const wrongScope = await stub.fetch(
      new Request(`https://bedstone.do/stages/${mainStageDigest}/gates`, {
        headers: { authorization: `Bearer ${stageOnlyToken}` },
      }),
    );
    const wrongScopeBody = (await wrongScope.json()) as { error: { code: string } };
    expect(wrongScope.status).toBe(403);
    expect(wrongScopeBody.error.code).toBe("InsufficientRole");

    const missingStageHttp = await stub.fetch(
      new Request(`https://bedstone.do/stages/${"0".repeat(64)}/gates`, {
        headers: { authorization: `Bearer ${readOnlyToken}` },
      }),
    );
    await missingStageHttp.text();
    expect(missingStageHttp.status).toBe(404);

    // GET /stages/:digest/gates before any approvals
    const gatesHttp0 = await stub.fetch(
      new Request(`https://bedstone.do/stages/${mainStageDigest}/gates`, {
        headers: { authorization: `Bearer ${readOnlyToken}` },
      }),
    );
    const gatesHttp0Body = (await gatesHttp0.json()) as { ok: true; value: StageGateEvaluation };
    expect(gatesHttp0.status).toBe(200);
    const ev0 = gatesHttp0Body.value;
    expect(ev0.ready).toBe(false);
    expect(ev0.targetRef).toBe("main");
    expect(ev0.missingScopes).toEqual(["security", "finance"]);

    // ?ref=release on a stage pinned to target_ref="main" fails closed with 403 BindingMismatch
    const gatesHttpMismatch = await stub.fetch(
      new Request(
        `https://bedstone.do/stages/${mainStageDigest}/gates?ref=release`,
        { headers: { authorization: `Bearer ${readOnlyToken}` } },
      ),
    );
    const gatesHttpMismatchBody = (await gatesHttpMismatch.json()) as { error: { code: string } };
    expect(gatesHttpMismatch.status).toBe(403);
    expect(gatesHttpMismatchBody.error.code).toBe("BindingMismatch");

    // Untargeted stage supports ?ref=release override cleanly
    const untargetedStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "do-untargeted-1",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 120,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      summary: "Untargeted proposal",
    };
    const untargetedStageRes = await stub.submitArtifact({
      artifact: {
        ...untargetedStageU,
        signatures: [await mustSignEd25519(stager, "stager", untargetedStageU)],
      },
      blobs: v1.blobs,
      token: fullToken,
      nowMs: baseNow + 125,
    });
    expect(untargetedStageRes.ok).toBe(true);
    if (!untargetedStageRes.ok) return;

    const gatesHttpOverride = await stub.fetch(
      new Request(
        `https://bedstone.do/stages/${untargetedStageRes.value.digest}/gates?ref=release`,
        { headers: { authorization: `Bearer ${readOnlyToken}` } },
      ),
    );
    const gatesHttpOverrideBody = (await gatesHttpOverride.json()) as { ok: true; value: StageGateEvaluation };
    expect(gatesHttpOverride.status).toBe(200);
    const evOverride = gatesHttpOverrideBody.value;
    expect(evOverride.targetRef).toBe("release");
    expect(evOverride.missingScopes).toEqual(["security++"]);
    expect(evOverride.gates[0]?.required).toBe(3);

    // Approve security, reject security, then re-approve security -> tests latest-decision-wins AND gcStages safety!
    const secApp1U: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 200,
      target_digest: mainStageDigest,
      decision: "approved",
      scope: "security",
    };
    const secApp1Res = await stub.submitArtifact({
      artifact: {
        ...secApp1U,
        signatures: [await mustSignEd25519(secEd, "sec-ed", secApp1U)],
      },
      token: fullToken,
      nowMs: baseNow + 205,
    });
    expect(secApp1Res.ok).toBe(true);

    const secRejU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 250,
      target_digest: mainStageDigest,
      decision: "rejected",
      scope: "security",
    };
    const secRejRes = await stub.submitArtifact({
      artifact: {
        ...secRejU,
        signatures: [await mustSignEd25519(secEd, "sec-ed", secRejU)],
      },
      token: fullToken,
      nowMs: baseNow + 255,
    });
    expect(secRejRes.ok).toBe(true);

    const secApp2U: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 300,
      target_digest: mainStageDigest,
      decision: "approved",
      scope: "security",
    };
    const secApp2Res = await stub.submitArtifact({
      artifact: {
        ...secApp2U,
        signatures: [await mustSignEd25519(secEd, "sec-ed", secApp2U)],
      },
      token: fullToken,
      nowMs: baseNow + 305,
    });
    expect(secApp2Res.ok).toBe(true);
    if (!secApp2Res.ok) return;
    const secApp2Digest = secApp2Res.value.digest;

    // Also create a second stage that stays rejected to verify gcStages collects ONLY truly rejected stages
    const rejStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "do-rej-only",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 310,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      summary: "Will stay rejected",
      target_ref: "main",
    };
    const rejStageRes = await stub.submitArtifact({
      artifact: {
        ...rejStageU,
        signatures: [await mustSignEd25519(stager, "stager", rejStageU)],
      },
      blobs: v1.blobs,
      token: fullToken,
      nowMs: baseNow + 315,
    });
    expect(rejStageRes.ok).toBe(true);
    if (!rejStageRes.ok) return;
    const rejStageDigest = rejStageRes.value.digest;

    const stayRejU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 320,
      target_digest: rejStageDigest,
      decision: "rejected",
    };
    const stayRejRes = await stub.submitArtifact({
      artifact: {
        ...stayRejU,
        signatures: [await mustSignEd25519(secEd, "sec-ed", stayRejU)],
      },
      token: fullToken,
      nowMs: baseNow + 325,
    });
    expect(stayRejRes.ok).toBe(true);

    // Run gcStages: must delete rejStageDigest and MUST NOT delete mainStageDigest (which was re-approved)
    const gcRes = await stub.gcStages({ token: fullToken, nowMs: baseNow + 330 });
    expect(gcRes.ok).toBe(true);
    if (!gcRes.ok) return;
    expect(gcRes.value.deletedStages).toContain(rejStageDigest);
    expect(gcRes.value.deletedStages).not.toContain(mainStageDigest);

    // Approve finance and steward-promote mainStageDigest
    const finAppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 350,
      target_digest: mainStageDigest,
      decision: "approved",
      scope: "finance",
    };
    const finAppRes = await stub.submitArtifact({
      artifact: {
        ...finAppU,
        signatures: [await mustSignEd25519(finEd, "fin-1", finAppU)],
      },
      token: fullToken,
      nowMs: baseNow + 355,
    });
    expect(finAppRes.ok).toBe(true);
    if (!finAppRes.ok) return;

    const mainGatesRpc = await stub.getStageGates({
      stageDigest: mainStageDigest,
      token: readOnlyToken,
      nowMs: baseNow + 360,
    });
    expect(mainGatesRpc.ok).toBe(true);
    if (!mainGatesRpc.ok) return;
    expect(mainGatesRpc.value.ready).toBe(true);
    expect(mainGatesRpc.value.missingScopes).toEqual([]);

    const mainPromoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: baseNow + 400,
      stage_digest: mainStageDigest,
      approval_digests: [secApp2Digest, finAppRes.value.digest],
      tree_digest: v1.treeDigest,
      message: "Steward main promote",
    };
    const mainPromoRes = await stub.submitArtifact({
      artifact: {
        ...mainPromoU,
        signatures: [await mustSignEd25519(steward, "steward", mainPromoU)],
      },
      token: fullToken,
      nowMs: baseNow + 405,
    });
    expect(mainPromoRes.ok).toBe(true);
    if (!mainPromoRes.ok) return;
    const mainHead = mainPromoRes.value.digest;

    // 2. Stage for release (requires security++ k=3, requireWebAuthn, deviceBoundOnly BE=0)
    const relTree = await makeTreeWithBlobs({ "README.md": "# Release 1.0\n" });
    const relStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "do-rel-1",
      base_commit: mainHead,
      parents: [mainHead],
      signed_at: baseNow + 500,
      tree: relTree.tree,
      tree_digest: relTree.treeDigest,
      summary: "Cut release 1.0",
      target_ref: "release",
    };
    const relStageRes = await stub.submitArtifact({
      artifact: {
        ...relStageU,
        signatures: [await mustSignEd25519(stager, "stager", relStageU)],
      },
      blobs: relTree.blobs,
      token: fullToken,
      nowMs: baseNow + 505,
    });
    expect(relStageRes.ok).toBe(true);
    if (!relStageRes.ok) return;
    const relStageDigest = relStageRes.value.digest;

    const mkRelApp = (signedAt: number): ApprovalManifestUnsigned => ({
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [mainHead],
      signed_at: signedAt,
      target_digest: relStageDigest,
      decision: "approved",
      scope: "security++",
    });

    // Submit 1 Ed25519, 1 synced WebAuthn (BE=1), and 2 device-bound WebAuthn (BE=0) approvals
    const edRelU = mkRelApp(baseNow + 510);
    const edRelRes = await stub.submitArtifact({
      artifact: { ...edRelU, signatures: [await mustSignEd25519(secEd, "sec-ed", edRelU)] },
      token: fullToken,
      nowMs: baseNow + 512,
    });
    expect(edRelRes.ok).toBe(true);

    const wa1U = mkRelApp(baseNow + 520);
    const wa1Res = await stub.submitArtifact({
      artifact: {
        ...wa1U,
        signatures: [
          await signArtifactWebAuthn(wa1.privateKey, wa1U, {
            rpId: RP_ID,
            origin: ORIGIN,
            signerId: "wa-1",
            be: false,
          }),
        ],
      },
      token: fullToken,
      nowMs: baseNow + 522,
    });
    expect(wa1Res.ok).toBe(true);

    const wa2U = mkRelApp(baseNow + 530);
    const wa2Res = await stub.submitArtifact({
      artifact: {
        ...wa2U,
        signatures: [
          await signArtifactWebAuthn(wa2.privateKey, wa2U, {
            rpId: RP_ID,
            origin: ORIGIN,
            signerId: "wa-2",
            be: false,
          }),
        ],
      },
      token: fullToken,
      nowMs: baseNow + 532,
    });
    expect(wa2Res.ok).toBe(true);

    const waSyncedU = mkRelApp(baseNow + 540);
    const waSyncedRes = await stub.submitArtifact({
      artifact: {
        ...waSyncedU,
        signatures: [
          await signArtifactWebAuthn(waSynced.privateKey, waSyncedU, {
            rpId: RP_ID,
            origin: ORIGIN,
            signerId: "wa-synced",
            be: true,
          }),
        ],
      },
      token: fullToken,
      nowMs: baseNow + 542,
    });
    expect(waSyncedRes.ok).toBe(true);
    if (!wa1Res.ok || !wa2Res.ok || !waSyncedRes.ok || !edRelRes.ok) return;

    // GET /stages/:digest/gates must report achieved = 2 / required = 3
    const relHttpBefore = await stub.fetch(
      new Request(`https://bedstone.do/stages/${relStageDigest}/gates`, {
        headers: { authorization: `Bearer ${readOnlyToken}` },
      }),
    );
    const relHttpBeforeBody = (await relHttpBefore.json()) as { ok: true; value: StageGateEvaluation };
    expect(relHttpBefore.status).toBe(200);
    const relEvBefore = relHttpBeforeBody.value;
    expect(relEvBefore.ready).toBe(false);
    expect(relEvBefore.missingScopes).toEqual(["security++"]);
    expect(relEvBefore.gates[0]?.achieved).toBe(2);
    expect(relEvBefore.gates[0]?.required).toBe(3);

    // Promote using synced WebAuthn fails with DeviceBoundKeyRequired
    const badRelPromoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "release",
      parents: [mainHead],
      policy_ref: incDigest,
      signed_at: baseNow + 550,
      stage_digest: relStageDigest,
      approval_digests: [wa1Res.value.digest, wa2Res.value.digest, waSyncedRes.value.digest],
      tree_digest: relTree.treeDigest,
    };
    const badRelPromoRes = await stub.submitArtifact({
      artifact: {
        ...badRelPromoU,
        signatures: [await mustSignEd25519(steward, "steward", badRelPromoU)],
      },
      token: fullToken,
      nowMs: baseNow + 552,
    });
    expect(badRelPromoRes.ok).toBe(false);
    if (!badRelPromoRes.ok) expect(badRelPromoRes.error.code).toBe("DeviceBoundKeyRequired");

    // 3rd device-bound WebAuthn approval satisfies security++
    const wa3U = mkRelApp(baseNow + 560);
    const wa3Res = await stub.submitArtifact({
      artifact: {
        ...wa3U,
        signatures: [
          await signArtifactWebAuthn(wa3.privateKey, wa3U, {
            rpId: RP_ID,
            origin: ORIGIN,
            signerId: "wa-3",
            be: false,
          }),
        ],
      },
      token: fullToken,
      nowMs: baseNow + 562,
    });
    expect(wa3Res.ok).toBe(true);
    if (!wa3Res.ok) return;

    const okRelPromoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "release",
      parents: [mainHead],
      policy_ref: incDigest,
      signed_at: baseNow + 570,
      stage_digest: relStageDigest,
      approval_digests: [wa1Res.value.digest, wa2Res.value.digest, wa3Res.value.digest],
      tree_digest: relTree.treeDigest,
    };
    const okRelPromoRes = await stub.submitArtifact({
      artifact: {
        ...okRelPromoU,
        signatures: [await mustSignEd25519(steward, "steward", okRelPromoU)],
      },
      token: fullToken,
      nowMs: baseNow + 572,
    });
    expect(okRelPromoRes.ok).toBe(true);

    // 3. Corrupt approvals.algorithm & approvals.device_bound directly in DO SQLite -> verifyAndRebuild detects & heals!
    await runInDurableObject(stub, async (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE approvals SET algorithm = 'ed25519', device_bound = 0 WHERE digest = ?",
        wa1Res.value.digest,
      );
    });

    const rebuild1 = await stub.verifyAndRebuild({
      token: fullToken,
      nowMs: baseNow + 600,
    });
    expect(rebuild1.ok).toBe(true);
    if (!rebuild1.ok) return;
    expect(rebuild1.value.divergenceDetected).toBe(true);
    expect(rebuild1.value.divergentFields).toContain("approvals");
    expect(rebuild1.value.rebuilt).toBe(true);

    const rebuild2 = await stub.verifyAndRebuild({
      token: fullToken,
      nowMs: baseNow + 605,
    });
    expect(rebuild2.ok).toBe(true);
    if (!rebuild2.ok) return;
    expect(rebuild2.value.divergenceDetected).toBe(false);

    // 4. Export bundle and verify completely offline
    const exported = await stub.exportBundle({
      token: fullToken,
      nowMs: baseNow + 610,
    });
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

  it("idempotently migrates legacy approvals table missing algorithm/device_bound columns and backfills from artifacts.raw_json", async () => {
    const waKey = await generateP256KeyPair();
    const baseNow = Date.now() - 10_000;
    const stub = env.BEDSTONE_DO.get(
      env.BEDSTONE_DO.idFromName("phase3-legacy-migration"),
    );

    const appU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: `bedstone:${"a".repeat(64)}`,
      policy_ref: "b".repeat(64),
      parents: ["b".repeat(64)],
      signed_at: baseNow,
      target_digest: "c".repeat(64),
      decision: "approved",
      scope: "security++",
    };
    const waSig = await signArtifactWebAuthn(waKey.privateKey, appU, {
      rpId: RP_ID,
      origin: ORIGIN,
      signerId: "wa-1",
      be: false,
    });
    const appArt = { ...appU, signatures: [waSig] };
    const appDigestRes = await digestManifest(
      appArt as unknown as Record<string, unknown>,
    );
    if (!appDigestRes.ok) throw new Error(appDigestRes.error.message);
    const appDigest = appDigestRes.value;

    const backfilled = await runInDurableObject(stub, async (_instance, state) => {
      const sql = state.storage.sql;
      sql.exec("DROP TABLE IF EXISTS approvals;");
      sql.exec(`CREATE TABLE IF NOT EXISTS approvals (
        digest TEXT PRIMARY KEY,
        target_digest TEXT NOT NULL,
        signer_id TEXT NOT NULL,
        decision TEXT NOT NULL,
        scope TEXT,
        comment TEXT,
        signed_at INTEGER NOT NULL
      );`);
      sql.exec(
        `INSERT INTO artifacts (seq, digest, kind, parent_digests, raw_json, created_at)
         VALUES (1, ?, 'approval', ?, ?, ?)`,
        appDigest,
        JSON.stringify(["b".repeat(64)]),
        JSON.stringify(appArt),
        baseNow,
      );
      sql.exec(
        `INSERT INTO approvals (digest, target_digest, signer_id, decision, scope, comment, signed_at)
         VALUES (?, ?, 'wa-1', 'approved', 'security++', NULL, ?)`,
        appDigest,
        "c".repeat(64),
        baseNow,
      );

      // Run migration twice to confirm idempotency
      initializeSchema(sql);
      initializeSchema(sql);

      const rows = sql
        .exec("SELECT algorithm, device_bound FROM approvals WHERE digest = ?", appDigest)
        .toArray() as Array<{ algorithm: string | null; device_bound: number }>;
      return rows[0];
    });

    expect(backfilled).toEqual({
      algorithm: "webauthn-es256",
      device_bound: 1,
    });
  });
});
