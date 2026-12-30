import { describe, expect, it } from "vitest";
import {
  APPROVAL_SCOPE_RE,
  computeTreeDigest,
  createMemoryBlobStore,
  evaluateStageGates,
  extractWebAuthnAuthenticatorFlags,
  FORMAT_VERSION,
  generateEd25519KeyPair,
  isValidApprovalScope,
  isWebAuthnSignatureDeviceBound,
  signArtifactWithDelegation,
  signDelegationCertificate,
  validatePolicy,
  validateUnsignedArtifact,
  verifyArtifact,
  verifyRepository,
  type ApprovalArtifact,
  type ApprovalManifestUnsigned,
  type CommitManifestUnsigned,
  type DelegationCertificateUnsigned,
  type InceptionManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
  type VerifiedRepoState,
} from "../src/index.js";
import {
  generateP256KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "./helpers.js";

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";
const T0 = 1_767_000_000_000;

async function setupGatedRepo() {
  const founder = await generateEd25519KeyPair();
  const steward = await generateEd25519KeyPair();
  const stager = await generateEd25519KeyPair();
  const secEd = await generateEd25519KeyPair();
  const finEd = await generateEd25519KeyPair();
  const finEd2 = await generateEd25519KeyPair();
  const wa1 = await generateP256KeyPair();
  const wa2 = await generateP256KeyPair();
  const wa3 = await generateP256KeyPair();
  const waSynced = await generateP256KeyPair();

  const initial = await makeTreeWithBlobs({ "README.md": "# Gated Repo\n" });
  const blobStore = createMemoryBlobStore();
  for (const [sha, bytes] of initial.blobs) {
    await blobStore.put(sha, bytes);
  }

  const policy: Policy = {
    signers: {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: founder.publicKeyBase64Url,
        roles: ["promoter"],
        delegation: {
          allowedKinds: ["stage", "note", "ticket_delta", "alert"],
          maxTtlMs: 3600_000,
        },
        approvalScopes: ["security"],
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
        approvalScopes: ["security"],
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
      "fin-2": {
        id: "fin-2",
        algorithm: "ed25519",
        public_key: finEd2.publicKeyBase64Url,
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
      {
        scope: "security",
        k: 1,
        refs: ["main"],
        distinctFromAuthor: true,
      },
      {
        scope: "finance",
        k: 1,
        refs: ["main"],
      },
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
      profile: "high-assurance-v1",
    },
  };

  const inceptionUnsigned: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: T0,
    rp_id: RP_ID,
    allowed_origins: [ORIGIN],
    policy,
    initial_tree: initial.tree,
    tree_digest: initial.treeDigest,
  };
  const inceptionSig = await mustSignEd25519(founder, "founder", inceptionUnsigned);
  const inception: SignedArtifact = { ...inceptionUnsigned, signatures: [inceptionSig] };

  const res = await verifyArtifact(
    { artifact: inception },
    { verifyBlobs: true, ports: { blobs: blobStore } },
  );
  if (!res.ok) throw new Error(`Setup failed: ${res.error.code}: ${res.error.message}`);

  return {
    state: res.value.state,
    blobStore,
    keys: {
      founder,
      steward,
      stager,
      secEd,
      finEd,
      finEd2,
      wa1,
      wa2,
      wa3,
      waSynced,
    },
    initial,
  };
}

describe("Phase 3: Per-repo scoped approval gates, approval-backed promote & gate-status tooling", () => {
  it("validates canonical approval scope symbols, policySource, and rejects typos/overlapping duplicate scopes", async () => {
    expect(APPROVAL_SCOPE_RE.test("security")).toBe(true);
    expect(APPROVAL_SCOPE_RE.test("security++")).toBe(true);
    expect(APPROVAL_SCOPE_RE.test("org.fin:tier-1_ok")).toBe(true);
    expect(isValidApprovalScope("")).toBe(false);
    expect(isValidApprovalScope("Security")).toBe(false);
    expect(isValidApprovalScope("-leading-dash")).toBe(false);
    expect(isValidApprovalScope("has space")).toBe(false);
    expect(isValidApprovalScope("a".repeat(65))).toBe(false);

    const k1 = await generateEd25519KeyPair();
    const k2 = await generateEd25519KeyPair();
    const baseSigners: Policy["signers"] = {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: k1.publicKeyBase64Url,
        roles: ["promoter"],
        approvalScopes: ["security"],
      },
      app2: {
        id: "app2",
        algorithm: "ed25519",
        public_key: k2.publicKeyBase64Url,
        roles: ["approver"],
        approvalScopes: ["security"],
      },
    };

    const typoRes = validatePolicy({
      signers: baseSigners,
      promotionQuorum: { k: 1 },
      approvalGates: [{ scope: "secruity", k: 1 }],
    });
    expect(typoRes.ok).toBe(false);
    if (!typoRes.ok) expect(typoRes.error.code).toBe("InvalidManifest");

    const waUnsat = validatePolicy({
      signers: baseSigners,
      promotionQuorum: { k: 1 },
      approvalGates: [{ scope: "security", k: 1, requireWebAuthn: true }],
    });
    expect(waUnsat.ok).toBe(false);
    if (!waUnsat.ok) expect(waUnsat.error.code).toBe("InvalidManifest");

    const dupBothOmitted = validatePolicy({
      signers: baseSigners,
      promotionQuorum: { k: 1 },
      approvalGates: [
        { scope: "security", k: 1 },
        { scope: "security", k: 2 },
      ],
    });
    expect(dupBothOmitted.ok).toBe(false);
    if (!dupBothOmitted.ok) expect(dupBothOmitted.error.code).toBe("InvalidManifest");

    const dupOmittedAndMain = validatePolicy({
      signers: baseSigners,
      promotionQuorum: { k: 1 },
      approvalGates: [
        { scope: "security", k: 1 },
        { scope: "security", k: 1, refs: ["main"] },
      ],
    });
    expect(dupOmittedAndMain.ok).toBe(false);
    if (!dupOmittedAndMain.ok) expect(dupOmittedAndMain.error.code).toBe("InvalidManifest");

    const dupProtectedRef = validatePolicy({
      signers: baseSigners,
      promotionQuorum: { k: 1 },
      protectedRefs: ["main", "policy", "release"],
      approvalGates: [
        { scope: "security", k: 1 },
        { scope: "security", k: 1, refs: ["release"] },
      ],
    });
    expect(dupProtectedRef.ok).toBe(false);
    if (!dupProtectedRef.ok) expect(dupProtectedRef.error.code).toBe("InvalidManifest");

    const disjointOk = validatePolicy({
      signers: baseSigners,
      promotionQuorum: { k: 1 },
      approvalGates: [
        { scope: "security", k: 1 },
        { scope: "security", k: 2, refs: ["staging"] },
        { scope: "security", k: 1, refs: ["canary"] },
      ],
    });
    expect(disjointOk.ok).toBe(true);

    const badPolicySource = validatePolicy({
      signers: baseSigners,
      promotionQuorum: { k: 1 },
      policySource: {
        bedstoneId: "not-a-bedstone-id",
        artifactDigest: "a".repeat(64),
      },
    });
    expect(badPolicySource.ok).toBe(false);
    if (!badPolicySource.ok) expect(badPolicySource.error.code).toBe("InvalidManifest");

    const badApprovalScope = validateUnsignedArtifact({
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: `bedstone:${"a".repeat(64)}`,
      policy_ref: "b".repeat(64),
      parents: ["b".repeat(64)],
      signed_at: T0,
      target_digest: "c".repeat(64),
      decision: "approved",
      scope: "INVALID_SCOPE!",
    });
    expect(badApprovalScope.ok).toBe(false);
    if (!badApprovalScope.ok) expect(badApprovalScope.error.code).toBe("InvalidManifest");
  });

  it("tracks security + finance gates via evaluateStageGates and allows steward executor once satisfied", async () => {
    const ctx = await setupGatedRepo();
    let state: VerifiedRepoState = ctx.state;

    expect(state.activePolicy.policySource?.profile).toBe("high-assurance-v1");

    const v1 = await makeTreeWithBlobs({ "README.md": "# Gated Repo v1\n" });
    for (const [sha, bytes] of v1.blobs) await ctx.blobStore.put(sha, bytes);

    const stageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "s-1",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: T0 + 1000,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      summary: "Update README",
      target_ref: "main",
    };
    const stageArt: SignedArtifact = {
      ...stageU,
      signatures: [await mustSignEd25519(ctx.keys.stager, "stager", stageU)],
    };
    const stageRes = await verifyArtifact(
      { artifact: stageArt, state },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;
    state = stageRes.value.state;
    const stageDigest = stageRes.value.entry.digest;

    const ev0 = evaluateStageGates(state, stageDigest);
    expect(ev0.ok).toBe(true);
    if (!ev0.ok) return;
    expect(ev0.value.ready).toBe(false);
    expect(ev0.value.missingScopes).toEqual(["security", "finance"]);

    const promoMissingU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 1500,
      stage_digest: stageDigest,
      tree_digest: v1.treeDigest,
      message: "Premature steward promote",
    };
    const promoMissingArt: SignedArtifact = {
      ...promoMissingU,
      signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoMissingU)],
    };
    const promoMissingRes = await verifyArtifact(
      { artifact: promoMissingArt, state },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoMissingRes.ok).toBe(false);
    if (!promoMissingRes.ok) {
      expect(promoMissingRes.error.code).toBe("QuorumNotMet");
      expect(promoMissingRes.error.message).toContain("security");
    }

    const secAppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 2000,
      target_digest: stageDigest,
      decision: "approved",
      scope: "security",
    };
    const secWaSig = await signArtifactWebAuthn(ctx.keys.wa1.privateKey, secAppU, {
      rpId: RP_ID,
      origin: ORIGIN,
      signerId: "wa-1",
      be: true,
    });
    expect(isWebAuthnSignatureDeviceBound(secWaSig)).toEqual({ ok: true, value: false });
    const secAppArt: ApprovalArtifact = { ...secAppU, signatures: [secWaSig] };
    const secAppRes = await verifyArtifact({ artifact: secAppArt, state });
    expect(secAppRes.ok).toBe(true);
    if (!secAppRes.ok) return;
    state = secAppRes.value.state;
    const secAppDigest = secAppRes.value.entry.digest;
    expect(state.approvals[0]?.algorithm).toBe("webauthn-es256");
    expect(state.approvals[0]?.deviceBound).toBe(false);

    const ev1 = evaluateStageGates(state, stageDigest);
    expect(ev1.ok).toBe(true);
    if (!ev1.ok) return;
    expect(ev1.value.ready).toBe(false);
    expect(ev1.value.missingScopes).toEqual(["finance"]);
    expect(ev1.value.gates[0]?.approvals[0]).toMatchObject({
      digest: secAppDigest,
      signerId: "wa-1",
      algorithm: "webauthn-es256",
      deviceBound: false,
    });

    const finAppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 2500,
      target_digest: stageDigest,
      decision: "approved",
      scope: "finance",
    };
    const finAppArt: ApprovalArtifact = {
      ...finAppU,
      signatures: [await mustSignEd25519(ctx.keys.finEd, "fin-1", finAppU)],
    };
    const finAppRes = await verifyArtifact({ artifact: finAppArt, state });
    expect(finAppRes.ok).toBe(true);
    if (!finAppRes.ok) return;
    state = finAppRes.value.state;
    const finAppDigest = finAppRes.value.entry.digest;
    expect(state.approvals[1]?.algorithm).toBe("ed25519");
    expect(state.approvals[1]?.deviceBound).toBe(false);

    const ev2 = evaluateStageGates(state, stageDigest);
    expect(ev2.ok).toBe(true);
    if (!ev2.ok) return;
    expect(ev2.value.ready).toBe(true);
    expect(ev2.value.missingScopes).toEqual([]);

    const promoOkU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 3000,
      stage_digest: stageDigest,
      approval_digests: [secAppDigest, finAppDigest],
      tree_digest: v1.treeDigest,
      message: "Steward approval-backed promote",
    };
    const promoOkArt: SignedArtifact = {
      ...promoOkU,
      signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoOkU)],
    };
    const promoOkRes = await verifyArtifact(
      { artifact: promoOkArt, state },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoOkRes.ok).toBe(true);
    if (!promoOkRes.ok) return;
    expect(promoOkRes.value.state.refs["main"]).toBe(promoOkRes.value.entry.digest);

    const replay = await verifyRepository(
      { artifacts: promoOkRes.value.state.artifacts.map((e) => e.artifact) },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(replay.ok).toBe(true);
  });

  it("enforces security++ (k=3, requireWebAuthn, deviceBoundOnly BE=0) on release ref even when repo-wide deviceBoundOnly is false", async () => {
    const ctx = await setupGatedRepo();
    let state = ctx.state;

    const relTree = await makeTreeWithBlobs({ "README.md": "# Release 1.0\n" });
    for (const [sha, bytes] of relTree.blobs) await ctx.blobStore.put(sha, bytes);

    const stageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "rel-1",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: T0 + 1000,
      tree: relTree.tree,
      tree_digest: relTree.treeDigest,
      summary: "Cut release 1.0",
      target_ref: "release",
    };
    const stageRes = await verifyArtifact(
      {
        artifact: {
          ...stageU,
          signatures: [await mustSignEd25519(ctx.keys.stager, "stager", stageU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;
    state = stageRes.value.state;
    const stageDigest = stageRes.value.entry.digest;

    const makeAppBase = (signedAt: number): ApprovalManifestUnsigned => ({
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: signedAt,
      target_digest: stageDigest,
      decision: "approved",
      scope: "security++",
    });

    const edAppU = makeAppBase(T0 + 2000);
    const edAppRes = await verifyArtifact({
      artifact: {
        ...edAppU,
        signatures: [await mustSignEd25519(ctx.keys.secEd, "sec-ed", edAppU)],
      },
      state,
    });
    expect(edAppRes.ok).toBe(true);
    if (!edAppRes.ok) return;
    state = edAppRes.value.state;
    const edAppDigest = edAppRes.value.entry.digest;

    const wa1U = makeAppBase(T0 + 2100);
    const wa1Sig = await signArtifactWebAuthn(ctx.keys.wa1.privateKey, wa1U, {
      rpId: RP_ID,
      origin: ORIGIN,
      signerId: "wa-1",
      be: false,
    });
    const flags1 = extractWebAuthnAuthenticatorFlags(wa1Sig.authenticator_data);
    expect(flags1.ok && flags1.value.deviceBound).toBe(true);
    const wa1Res = await verifyArtifact({
      artifact: { ...wa1U, signatures: [wa1Sig] },
      state,
    });
    expect(wa1Res.ok).toBe(true);
    if (!wa1Res.ok) return;
    state = wa1Res.value.state;
    const wa1Digest = wa1Res.value.entry.digest;

    const wa2U = makeAppBase(T0 + 2200);
    const wa2Sig = await signArtifactWebAuthn(ctx.keys.wa2.privateKey, wa2U, {
      rpId: RP_ID,
      origin: ORIGIN,
      signerId: "wa-2",
      be: false,
    });
    const wa2Res = await verifyArtifact({
      artifact: { ...wa2U, signatures: [wa2Sig] },
      state,
    });
    expect(wa2Res.ok).toBe(true);
    if (!wa2Res.ok) return;
    state = wa2Res.value.state;
    const wa2Digest = wa2Res.value.entry.digest;

    const waSyncedU = makeAppBase(T0 + 2300);
    const waSyncedSig = await signArtifactWebAuthn(
      ctx.keys.waSynced.privateKey,
      waSyncedU,
      {
        rpId: RP_ID,
        origin: ORIGIN,
        signerId: "wa-synced",
        be: true,
      },
    );
    const waSyncedRes = await verifyArtifact({
      artifact: { ...waSyncedU, signatures: [waSyncedSig] },
      state,
    });
    expect(waSyncedRes.ok).toBe(true);
    if (!waSyncedRes.ok) return;
    state = waSyncedRes.value.state;
    const waSyncedDigest = waSyncedRes.value.entry.digest;

    const evBefore = evaluateStageGates(state, stageDigest, "release");
    expect(evBefore.ok).toBe(true);
    if (!evBefore.ok) return;
    expect(evBefore.value.ready).toBe(false);
    expect(evBefore.value.missingScopes).toEqual(["security++"]);
    expect(evBefore.value.gates[0]?.achieved).toBe(2);
    expect(evBefore.value.gates[0]?.required).toBe(3);

    const promoWithEdU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "release",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 2400,
      stage_digest: stageDigest,
      approval_digests: [wa1Digest, wa2Digest, edAppDigest],
      tree_digest: relTree.treeDigest,
    };
    const promoWithEdRes = await verifyArtifact(
      {
        artifact: {
          ...promoWithEdU,
          signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoWithEdU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoWithEdRes.ok).toBe(false);
    if (!promoWithEdRes.ok) expect(promoWithEdRes.error.code).toBe("QuorumNotMet");

    const promoWithSyncedU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "release",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 2450,
      stage_digest: stageDigest,
      approval_digests: [wa1Digest, wa2Digest, waSyncedDigest],
      tree_digest: relTree.treeDigest,
    };
    const promoWithSyncedRes = await verifyArtifact(
      {
        artifact: {
          ...promoWithSyncedU,
          signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoWithSyncedU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoWithSyncedRes.ok).toBe(false);
    if (!promoWithSyncedRes.ok) {
      expect(promoWithSyncedRes.error.code).toBe("DeviceBoundKeyRequired");
    }

    const wa3U = makeAppBase(T0 + 2500);
    const wa3Sig = await signArtifactWebAuthn(ctx.keys.wa3.privateKey, wa3U, {
      rpId: RP_ID,
      origin: ORIGIN,
      signerId: "wa-3",
      be: false,
    });
    const wa3Res = await verifyArtifact({
      artifact: { ...wa3U, signatures: [wa3Sig] },
      state,
    });
    expect(wa3Res.ok).toBe(true);
    if (!wa3Res.ok) return;
    state = wa3Res.value.state;
    const wa3Digest = wa3Res.value.entry.digest;

    const evReady = evaluateStageGates(state, stageDigest, "release");
    expect(evReady.ok).toBe(true);
    if (!evReady.ok) return;
    expect(evReady.value.ready).toBe(true);
    expect(evReady.value.gates[0]?.achieved).toBe(3);

    const promoOkU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "release",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 2600,
      stage_digest: stageDigest,
      approval_digests: [wa1Digest, wa2Digest, wa3Digest],
      tree_digest: relTree.treeDigest,
    };
    const promoOkRes = await verifyArtifact(
      {
        artifact: {
          ...promoOkU,
          signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoOkU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoOkRes.ok).toBe(true);
  });

  it("blocks direct commit on gated ref, multi-parent merge promote on gated ref, revocation between approval & promote, rejection overriding approval (and re-approval succeeding)", async () => {
    const ctx = await setupGatedRepo();
    let state = ctx.state;

    const v1 = await makeTreeWithBlobs({ "README.md": "# Direct Commit Attempt\n" });
    for (const [sha, bytes] of v1.blobs) await ctx.blobStore.put(sha, bytes);

    const commitU: CommitManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "commit",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 500,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      message: "Bypass gates",
    };
    const commitRes = await verifyArtifact(
      {
        artifact: {
          ...commitU,
          signatures: [await mustSignEd25519(ctx.keys.founder, "founder", commitU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(commitRes.ok).toBe(false);
    if (!commitRes.ok) expect(commitRes.error.code).toBe("InsufficientRole");

    const stageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "s-adv",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: T0 + 1000,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      summary: "Adversarial stage",
      target_ref: "main",
    };
    const stageRes = await verifyArtifact(
      {
        artifact: {
          ...stageU,
          signatures: [await mustSignEd25519(ctx.keys.stager, "stager", stageU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;
    state = stageRes.value.state;
    const stageDigest = stageRes.value.entry.digest;

    const sideU: CommitManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "commit",
      bedstone_id: state.bedstoneId,
      ref: "side",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 1100,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      message: "Side branch commit",
    };
    const sideRes = await verifyArtifact(
      {
        artifact: {
          ...sideU,
          signatures: [await mustSignEd25519(ctx.keys.founder, "founder", sideU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(sideRes.ok).toBe(true);
    if (!sideRes.ok) return;
    state = sideRes.value.state;
    const sideDigest = sideRes.value.entry.digest;

    const mergePromoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!, sideDigest],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 1200,
      stage_digest: stageDigest,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
    };
    const mergePromoRes = await verifyArtifact(
      {
        artifact: {
          ...mergePromoU,
          signatures: [await mustSignEd25519(ctx.keys.founder, "founder", mergePromoU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(mergePromoRes.ok).toBe(false);
    if (!mergePromoRes.ok) expect(mergePromoRes.error.code).toBe("BindingMismatch");

    const secAppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 2000,
      target_digest: stageDigest,
      decision: "approved",
      scope: "security",
    };
    const secAppRes = await verifyArtifact({
      artifact: {
        ...secAppU,
        signatures: [await mustSignEd25519(ctx.keys.secEd, "sec-ed", secAppU)],
      },
      state,
    });
    expect(secAppRes.ok).toBe(true);
    if (!secAppRes.ok) return;
    state = secAppRes.value.state;
    const secApp1Digest = secAppRes.value.entry.digest;

    const finAppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 2100,
      target_digest: stageDigest,
      decision: "approved",
      scope: "finance",
    };
    const finAppRes = await verifyArtifact({
      artifact: {
        ...finAppU,
        signatures: [await mustSignEd25519(ctx.keys.finEd, "fin-1", finAppU)],
      },
      state,
    });
    expect(finAppRes.ok).toBe(true);
    if (!finAppRes.ok) return;
    state = finAppRes.value.state;
    const finAppDigest = finAppRes.value.entry.digest;

    const secRejU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 2200,
      target_digest: stageDigest,
      decision: "rejected",
    };
    const secRejRes = await verifyArtifact({
      artifact: {
        ...secRejU,
        signatures: [await mustSignEd25519(ctx.keys.secEd, "sec-ed", secRejU)],
      },
      state,
    });
    expect(secRejRes.ok).toBe(true);
    if (!secRejRes.ok) return;
    state = secRejRes.value.state;

    const evRej = evaluateStageGates(state, stageDigest);
    expect(evRej.ok).toBe(true);
    if (!evRej.ok) return;
    expect(evRej.value.ready).toBe(false);
    expect(evRej.value.missingScopes).toEqual(["security"]);
    expect(evRej.value.gates[0]?.rejectedBy).toEqual(["sec-ed"]);

    const promoRejU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 2300,
      stage_digest: stageDigest,
      approval_digests: [secApp1Digest, finAppDigest],
      tree_digest: v1.treeDigest,
    };
    const promoRejRes = await verifyArtifact(
      {
        artifact: {
          ...promoRejU,
          signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoRejU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoRejRes.ok).toBe(false);
    if (!promoRejRes.ok) expect(promoRejRes.error.code).toBe("QuorumNotMet");

    const secApp2U: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 2400,
      target_digest: stageDigest,
      decision: "approved",
      scope: "security",
    };
    const secApp2Res = await verifyArtifact({
      artifact: {
        ...secApp2U,
        signatures: [await mustSignEd25519(ctx.keys.secEd, "sec-ed", secApp2U)],
      },
      state,
    });
    expect(secApp2Res.ok).toBe(true);
    if (!secApp2Res.ok) return;
    state = secApp2Res.value.state;
    const secApp2Digest = secApp2Res.value.entry.digest;

    const evReapproved = evaluateStageGates(state, stageDigest);
    expect(evReapproved.ok && evReapproved.value.ready).toBe(true);
    if (evReapproved.ok) {
      expect(evReapproved.value.gates[0]?.rejectedBy).toEqual([]);
    }

    const revokeFin1Policy: Policy = {
      ...state.activePolicy,
      signers: {
        ...state.activePolicy.signers,
        "fin-1": {
          ...state.activePolicy.signers["fin-1"]!,
          revoked: true,
          revokedAt: T0 + 2500,
        },
      },
    };
    const revokeU: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: state.bedstoneId,
      ref: "policy",
      parents: [state.activePolicyDigest],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 2500,
      policy: revokeFin1Policy,
      reason: "Emergency revoke fin-1",
    };
    const revokeRes = await verifyArtifact({
      artifact: {
        ...revokeU,
        signatures: [await mustSignEd25519(ctx.keys.steward, "steward", revokeU)],
      },
      state,
    });
    expect(revokeRes.ok).toBe(true);
    if (!revokeRes.ok) return;
    state = revokeRes.value.state;

    const evAfterRevoke = evaluateStageGates(state, stageDigest);
    expect(evAfterRevoke.ok).toBe(true);
    if (evAfterRevoke.ok) {
      expect(evAfterRevoke.value.ready).toBe(false);
      expect(evAfterRevoke.value.missingScopes).toEqual(["finance"]);
    }

    const promoRevokedU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 2600,
      stage_digest: stageDigest,
      approval_digests: [secApp2Digest, finAppDigest],
      tree_digest: v1.treeDigest,
    };
    const promoRevokedRes = await verifyArtifact(
      {
        artifact: {
          ...promoRevokedU,
          signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoRevokedU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoRevokedRes.ok).toBe(false);
    if (!promoRevokedRes.ok) expect(promoRevokedRes.error.code).toBe("QuorumNotMet");

    const fin2AppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 2650,
      target_digest: stageDigest,
      decision: "approved",
      scope: "finance",
    };
    const fin2AppRes = await verifyArtifact({
      artifact: {
        ...fin2AppU,
        signatures: [await mustSignEd25519(ctx.keys.finEd2, "fin-2", fin2AppU)],
      },
      state,
    });
    expect(fin2AppRes.ok).toBe(true);
    if (!fin2AppRes.ok) return;
    state = fin2AppRes.value.state;

    const promoFinalU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 2700,
      stage_digest: stageDigest,
      approval_digests: [secApp2Digest, fin2AppRes.value.entry.digest],
      tree_digest: v1.treeDigest,
    };
    const promoFinalRes = await verifyArtifact(
      {
        artifact: {
          ...promoFinalU,
          signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoFinalU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoFinalRes.ok).toBe(true);
  });

  it("enforces distinctFromAuthor for BOTH direct stage author AND delegated stage issuer", async () => {
    const ctx = await setupGatedRepo();
    let state = ctx.state;

    const v1 = await makeTreeWithBlobs({ "README.md": "# Delegated Stage\n" });
    for (const [sha, bytes] of v1.blobs) await ctx.blobStore.put(sha, bytes);

    const delegateKey = await generateEd25519KeyPair();
    const certU: DelegationCertificateUnsigned = {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: state.bedstoneId,
      issuer_id: "founder",
      policy_ref: state.activePolicyDigest,
      delegate_id: "ephemeral-worker-1",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegateKey.publicKeyBase64Url,
      allowed_kinds: ["stage"],
      issued_at: T0 + 500,
      not_before: T0 + 500,
      not_after: T0 + 5000,
    };
    const signedCert = await signDelegationCertificate(ctx.keys.founder.privateKey, certU);
    expect(signedCert.ok).toBe(true);
    if (!signedCert.ok) return;

    const delStageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "del-s1",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: T0 + 1000,
      tree: v1.tree,
      tree_digest: v1.treeDigest,
      summary: "Delegated proposal",
      target_ref: "main",
    };
    const delSig = await signArtifactWithDelegation(
      delegateKey.privateKey,
      signedCert.value,
      delStageU,
    );
    expect(delSig.ok).toBe(true);
    if (!delSig.ok) return;

    const delStageRes = await verifyArtifact(
      { artifact: { ...delStageU, signatures: [delSig.value] }, state },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(delStageRes.ok).toBe(true);
    if (!delStageRes.ok) return;
    state = delStageRes.value.state;
    const delStageDigest = delStageRes.value.entry.digest;

    const founderAppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 1500,
      target_digest: delStageDigest,
      decision: "approved",
      scope: "security",
    };
    const founderAppRes = await verifyArtifact({
      artifact: {
        ...founderAppU,
        signatures: [await mustSignEd25519(ctx.keys.founder, "founder", founderAppU)],
      },
      state,
    });
    expect(founderAppRes.ok).toBe(true);
    if (!founderAppRes.ok) return;
    state = founderAppRes.value.state;

    const finAppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 1600,
      target_digest: delStageDigest,
      decision: "approved",
      scope: "finance",
    };
    const finAppRes = await verifyArtifact({
      artifact: {
        ...finAppU,
        signatures: [await mustSignEd25519(ctx.keys.finEd, "fin-1", finAppU)],
      },
      state,
    });
    expect(finAppRes.ok).toBe(true);
    if (!finAppRes.ok) return;
    state = finAppRes.value.state;

    const ev = evaluateStageGates(state, delStageDigest);
    expect(ev.ok).toBe(true);
    if (!ev.ok) return;
    expect(ev.value.ready).toBe(false);
    expect(ev.value.missingScopes).toEqual(["security"]);

    const promoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 1700,
      stage_digest: delStageDigest,
      approval_digests: [founderAppRes.value.entry.digest, finAppRes.value.entry.digest],
      tree_digest: v1.treeDigest,
    };
    const promoRes = await verifyArtifact(
      {
        artifact: {
          ...promoU,
          signatures: [await mustSignEd25519(ctx.keys.steward, "steward", promoU)],
        },
        state,
      },
      { verifyBlobs: true, ports: { blobs: ctx.blobStore } },
    );
    expect(promoRes.ok).toBe(false);
    if (!promoRes.ok) expect(promoRes.error.code).toBe("QuorumNotMet");
  });

  it("blocks emergency revocation anti-lockout on approvalGates, self-authorization of approvalGateExecutorRoles, and steward promote on ungated repos", async () => {
    const founder = await generateEd25519KeyPair();
    const steward = await generateEd25519KeyPair();
    const finActive = await generateEd25519KeyPair();
    const finExpired = await generateEd25519KeyPair();

    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: T0,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy: {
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
          "fin-active": {
            id: "fin-active",
            algorithm: "ed25519",
            public_key: finActive.publicKeyBase64Url,
            roles: ["approver"],
            approvalScopes: ["finance"],
          },
          "fin-expired": {
            id: "fin-expired",
            algorithm: "ed25519",
            public_key: finExpired.publicKeyBase64Url,
            roles: ["approver"],
            approvalScopes: ["finance"],
            notAfter: T0 + 500,
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
        emergencyRevocation: { k: 1, roles: ["steward"] },
        approvalGates: [{ scope: "finance", k: 1 }],
      },
    };
    const incRes = await verifyArtifact({
      artifact: { ...incU, signatures: [await mustSignEd25519(founder, "founder", incU)] },
    });
    expect(incRes.ok).toBe(true);
    if (!incRes.ok) return;
    const stateA = incRes.value.state;

    const lockoutPolicy: Policy = {
      ...stateA.activePolicy,
      signers: {
        ...stateA.activePolicy.signers,
        "fin-active": {
          ...stateA.activePolicy.signers["fin-active"]!,
          revoked: true,
          revokedAt: T0 + 1000,
        },
      },
    };
    const lockoutU: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: stateA.bedstoneId,
      ref: "policy",
      parents: [stateA.activePolicyDigest],
      policy_ref: stateA.activePolicyDigest,
      signed_at: T0 + 1000,
      policy: lockoutPolicy,
      reason: "Attempt lockout",
    };
    // V02-05: Temporal satisfiability at policy.signed_at rejects policies whose gate has 0 active signers
    const stewardLockoutRes = await verifyArtifact({
      artifact: { ...lockoutU, signatures: [await mustSignEd25519(steward, "steward", lockoutU)] },
      state: stateA,
    });
    expect(stewardLockoutRes.ok).toBe(false);
    if (!stewardLockoutRes.ok) {
      expect(stewardLockoutRes.error.code).toBe("InvalidManifest");
    }

    const founderUnsatRes = await verifyArtifact({
      artifact: { ...lockoutU, signatures: [await mustSignEd25519(founder, "founder", lockoutU)] },
      state: stateA,
    });
    expect(founderUnsatRes.ok).toBe(false);
    if (!founderUnsatRes.ok) {
      expect(founderUnsatRes.error.code).toBe("InvalidManifest");
    }

    // Revoking fin-active while removing the gate (non-monotonic policy change) is blocked for steward (InsufficientRole) but allowed for founder
    const founderRepairU: PolicyManifestUnsigned = {
      ...lockoutU,
      policy: {
        ...lockoutPolicy,
        approvalGates: [],
      },
    };
    const stewardNonMonotonicRes = await verifyArtifact({
      artifact: { ...founderRepairU, signatures: [await mustSignEd25519(steward, "steward", founderRepairU)] },
      state: stateA,
    });
    expect(stewardNonMonotonicRes.ok).toBe(false);
    if (!stewardNonMonotonicRes.ok) {
      expect(stewardNonMonotonicRes.error.code).toBe("InsufficientRole");
    }

    const founderPolicyRes = await verifyArtifact({
      artifact: { ...founderRepairU, signatures: [await mustSignEd25519(founder, "founder", founderRepairU)] },
      state: stateA,
    });
    expect(founderPolicyRes.ok).toBe(true);

    const selfExecPolicy: Policy = {
      ...stateA.activePolicy,
      approvalGateExecutorRoles: ["steward"],
    };
    const selfExecU: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: stateA.bedstoneId,
      ref: "policy",
      parents: [stateA.activePolicyDigest],
      policy_ref: stateA.activePolicyDigest,
      signed_at: T0 + 1100,
      policy: selfExecPolicy,
    };
    const selfExecRes = await verifyArtifact({
      artifact: { ...selfExecU, signatures: [await mustSignEd25519(steward, "steward", selfExecU)] },
      state: stateA,
    });
    expect(selfExecRes.ok).toBe(false);
    if (!selfExecRes.ok) expect(selfExecRes.error.code).toBe("SelfAuthorization");

    const promoter2 = await generateEd25519KeyPair();
    const ungatedIncU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: T0,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter"],
          },
          promoter2: {
            id: "promoter2",
            algorithm: "ed25519",
            public_key: promoter2.publicKeyBase64Url,
            roles: ["promoter"],
          },
          steward: {
            id: "steward",
            algorithm: "ed25519",
            public_key: steward.publicKeyBase64Url,
            roles: ["steward", "stage"],
          },
        },
        promotionQuorum: { k: 2, roles: ["promoter"], distinctFromAuthor: true },
        policyQuorum: { k: 1, roles: ["promoter"] },
        approvalGateExecutorRoles: ["steward"],
      },
    };
    const ungatedRes = await verifyArtifact({
      artifact: { ...ungatedIncU, signatures: [await mustSignEd25519(founder, "founder", ungatedIncU)] },
    });
    expect(ungatedRes.ok).toBe(true);
    if (!ungatedRes.ok) return;
    let stateU = ungatedRes.value.state;

    const emptyTd = await computeTreeDigest({});
    if (!emptyTd.ok) throw new Error(emptyTd.error.message);
    const stgU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: stateU.bedstoneId,
      policy_ref: stateU.activePolicyDigest,
      stage_id: "u1",
      base_commit: stateU.refs["main"]!,
      parents: [stateU.refs["main"]!],
      signed_at: T0 + 100,
      tree: {},
      tree_digest: emptyTd.value,
      summary: "Ungated stage",
    };
    const stgRes = await verifyArtifact({
      artifact: { ...stgU, signatures: [await mustSignEd25519(steward, "steward", stgU)] },
      state: stateU,
    });
    expect(stgRes.ok).toBe(true);
    if (!stgRes.ok) return;
    stateU = stgRes.value.state;
    const stgDigest = stgRes.value.entry.digest;

    const stewardPromoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: stateU.bedstoneId,
      ref: "main",
      parents: [stateU.refs["main"]!],
      policy_ref: stateU.activePolicyDigest,
      signed_at: T0 + 200,
      stage_digest: stgDigest,
      tree_digest: emptyTd.value,
    };
    const stewardPromoRes = await verifyArtifact({
      artifact: {
        ...stewardPromoU,
        signatures: [await mustSignEd25519(steward, "steward", stewardPromoU)],
      },
      state: stateU,
    });
    expect(stewardPromoRes.ok).toBe(false);
    if (!stewardPromoRes.ok) expect(stewardPromoRes.error.code).toBe("InsufficientRole");

    const p2AppU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: stateU.bedstoneId,
      policy_ref: stateU.activePolicyDigest,
      parents: [stateU.refs["main"]!],
      signed_at: T0 + 250,
      target_digest: stgDigest,
      decision: "approved",
    };
    const p2AppRes = await verifyArtifact({
      artifact: {
        ...p2AppU,
        signatures: [await mustSignEd25519(promoter2, "promoter2", p2AppU)],
      },
      state: stateU,
    });
    expect(p2AppRes.ok).toBe(true);
    if (!p2AppRes.ok) return;
    stateU = p2AppRes.value.state;

    const k2PromoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: stateU.bedstoneId,
      ref: "main",
      parents: [stateU.refs["main"]!],
      policy_ref: stateU.activePolicyDigest,
      signed_at: T0 + 300,
      stage_digest: stgDigest,
      approval_digests: [p2AppRes.value.entry.digest],
      tree_digest: emptyTd.value,
    };
    const k2PromoRes = await verifyArtifact({
      artifact: {
        ...k2PromoU,
        signatures: [await mustSignEd25519(founder, "founder", k2PromoU)],
      },
      state: stateU,
    });
    expect(k2PromoRes.ok).toBe(true);
  });
});
