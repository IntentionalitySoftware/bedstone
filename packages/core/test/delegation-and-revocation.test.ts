import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  computeDelegationCertDigest,
  computeTreeDigest,
  createFixedClock,
  createMemoryBlobStore,
  decodeBundle,
  DELEGATABLE_ARTIFACT_KINDS,
  encodeBundle,
  FORMAT_VERSION,
  generateEd25519KeyPair,
  hexToBytes,
  isPathPrefixWithin,
  matchesPathPrefix,
  normalizePathPrefix,
  signArtifactEd25519,
  signArtifactWithDelegation,
  signDelegationCertificate,
  verifyArtifact,
  verifyRepository,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type CommitManifestUnsigned,
  type DelegationCertificate,
  type DelegationCertificateUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
  type VerifiedRepoState,
} from "../src/index.js";
import {
  buildWebAuthnAssertionForDigest,
  generateP256KeyPair,
  makeTreeWithBlobs,
} from "./helpers.js";
import type { BlobStorePort, UnsignedArtifact } from "../src/index.js";

async function buildFileTree(
  files: Record<string, string | Uint8Array>,
  blobStore: BlobStorePort,
) {
  const { tree, treeDigest, blobs } = await makeTreeWithBlobs(files);
  for (const [sha, bytes] of blobs) {
    await blobStore.put(sha, bytes);
  }
  return { tree, treeDigest };
}

async function makeSigned<T extends UnsignedArtifact>(
  unsigned: T,
  signers: ReadonlyArray<{ id: string; privateKey: CryptoKey }>,
): Promise<SignedArtifact> {
  const signatures = [];
  for (const s of signers) {
    const sigRes = await signArtifactEd25519(s.privateKey, s.id, unsigned);
    if (!sigRes.ok) throw new Error(sigRes.error.message);
    signatures.push(sigRes.value);
  }
  return { ...unsigned, signatures } as SignedArtifact;
}

const RP_ID = "bedstone.example";
const ALLOWED_ORIGINS = ["https://bedstone.example"];

const LOW_ORDER_ED25519_HEX = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];

async function setupBaseRepo(opts?: {
  distinctFromAuthor?: boolean;
  issuerIsPromoter?: boolean;
  emergencyRevocation?: { k: number; roles: readonly ("steward" | "promoter")[] };
  deviceBoundOnly?: boolean;
}) {
  const promoter1 = await generateEd25519KeyPair();
  const promoter2 = await generateEd25519KeyPair();
  const issuer = await generateEd25519KeyPair();
  const steward1 = await generateEd25519KeyPair();
  const steward2 = await generateEd25519KeyPair();
  const webauthnIssuer = await generateP256KeyPair();
  const plainPromoter = await generateEd25519KeyPair();

  const blobs = createMemoryBlobStore();
  const { tree: initialTree, treeDigest: initialTreeDigest } = await buildFileTree(
    {
      "docs/readme.md": "# Bedstone\n",
      "src/app.ts": "export const v = 1;\n",
      "src2/other.ts": "export const other = true;\n",
    },
    blobs,
  );

  const policy: Policy = {
    signers: {
      "promoter-1": {
        id: "promoter-1",
        algorithm: "ed25519",
        public_key: promoter1.publicKeyBase64Url,
        roles: ["promoter"],
        ...(opts?.issuerIsPromoter
          ? {
              delegation: {
                allowedKinds: ["stage", "note", "ticket_delta", "alert"],
                maxTtlMs: 3_600_000,
              },
            }
          : {}),
      },
      "promoter-2": {
        id: "promoter-2",
        algorithm: "ed25519",
        public_key: promoter2.publicKeyBase64Url,
        roles: ["promoter"],
      },
      "plain-promoter": {
        id: "plain-promoter",
        algorithm: "ed25519",
        public_key: plainPromoter.publicKeyBase64Url,
        roles: ["promoter", "steward", "stage", "contributor", "observer"],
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
          allowedTargetRefs: ["main", "release"],
        },
      },
      "wa-issuer": {
        id: "wa-issuer",
        algorithm: "webauthn-es256",
        public_key: webauthnIssuer.publicKeyJwk,
        credential_id: "cred-wa-issuer",
        roles: ["steward"],
        delegation: {
          allowedKinds: ["stage", "note"],
          maxTtlMs: 1_800_000,
        },
      },
      "steward-1": {
        id: "steward-1",
        algorithm: "ed25519",
        public_key: steward1.publicKeyBase64Url,
        roles: ["steward"],
      },
      "steward-2": {
        id: "steward-2",
        algorithm: "ed25519",
        public_key: steward2.publicKeyBase64Url,
        roles: ["steward"],
      },
    },
    promotionQuorum: {
      k: 1,
      roles: ["promoter"],
      ...(opts?.distinctFromAuthor ? { distinctFromAuthor: true } : {}),
    },
    policyQuorum: {
      k: 1,
      roles: ["promoter"],
    },
    ...(opts?.emergencyRevocation
      ? { emergencyRevocation: opts.emergencyRevocation }
      : { emergencyRevocation: { k: 1, roles: ["steward"] } }),
    ...(opts?.deviceBoundOnly ? { deviceBoundOnly: true } : {}),
  };

  const inceptionUnsigned: InceptionManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "inception",
    signed_at: 1_000,
    rp_id: RP_ID,
    allowed_origins: ALLOWED_ORIGINS,
    policy,
    initial_tree: initialTree,
    tree_digest: initialTreeDigest,
  };
  const inception = await makeSigned(inceptionUnsigned, [
    { id: "promoter-1", privateKey: promoter1.privateKey },
  ]);

  const res = await verifyArtifact(
    { artifact: inception },
    { verifyBlobs: true, ports: { blobs } },
  );
  if (!res.ok) throw new Error(res.error.message);

  return {
    promoter1,
    promoter2,
    plainPromoter,
    issuer,
    webauthnIssuer,
    steward1,
    steward2,
    blobs,
    initialTree,
    inception,
    state: res.value.state,
  };
}

describe("Phase 2A: Delegated Issuers", () => {
  it("normalizes and matches path prefixes along segment boundaries only", () => {
    expect(normalizePathPrefix("src/")).toBe("src");
    expect(normalizePathPrefix("src")).toBe("src");
    expect(matchesPathPrefix("src", "src")).toBe(true);
    expect(matchesPathPrefix("src/foo.ts", "src")).toBe(true);
    expect(matchesPathPrefix("src", "src/")).toBe(true);
    expect(matchesPathPrefix("src/foo.ts", "src/")).toBe(true);
    expect(matchesPathPrefix("src2/foo.ts", "src")).toBe(false);
    expect(matchesPathPrefix("src2/foo.ts", "src/")).toBe(false);
    expect(matchesPathPrefix("src_evil/a.ts", "src")).toBe(false);

    expect(isPathPrefixWithin("src/api", "src")).toBe(true);
    expect(isPathPrefixWithin("src/api/", "src/")).toBe(true);
    expect(isPathPrefixWithin("src", "src/")).toBe(true);
    expect(isPathPrefixWithin("src2", "src")).toBe(false);
    expect(isPathPrefixWithin("src2/api", "src/")).toBe(false);
  });

  it("verifies valid 1-hop delegated stage, ticket_delta, note, and alert with claims (live + offline post-expiry)", async () => {
    const { issuer, blobs, initialTree, inception, state: initState } =
      await setupBaseRepo();
    const delegate = await generateEd25519KeyPair();

    const unsignedCert: DelegationCertificateUnsigned = {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: initState.bedstoneId,
      issuer_id: "issuer-1",
      policy_ref: initState.activePolicyDigest,
      delegate_id: "delegate-run-1",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyBase64Url,
      allowed_kinds: ["stage", "ticket_delta", "note", "alert"],
      allowed_path_prefixes: ["src/api", "src/app.ts"],
      allowed_target_refs: ["main"],
      issued_at: 1_100,
      not_before: 1_100,
      not_after: 2_000,
      claims: { job: "build-99", runner: "ephemeral-a" },
    };
    const certRes = await signDelegationCertificate(issuer.privateKey, unsignedCert);
    expect(certRes.ok).toBe(true);
    if (!certRes.ok) return;
    const cert = certRes.value;
    const certDigestRes = await computeDelegationCertDigest(cert);
    expect(certDigestRes.ok).toBe(true);
    if (!certDigestRes.ok) return;

    const liveClock = createFixedClock(1_500);
    const liveOpts = {
      mode: "live" as const,
      verifyBlobs: true,
      ports: { blobs, clock: liveClock },
    };

    // 1. Delegated stage
    const { tree: stageTree, treeDigest: stageTreeDigest } = await buildFileTree(
      {
        "docs/readme.md": "# Bedstone\n",
        "src/app.ts": "export const v = 2;\n",
        "src/api/handler.ts": "export const ok = true;\n",
        "src2/other.ts": "export const other = true;\n",
      },
      blobs,
    );
    const stageUnsigned: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: initState.bedstoneId,
      policy_ref: initState.activePolicyDigest,
      stage_id: "del-stage-1",
      base_commit: initState.refs["main"]!,
      parents: [initState.refs["main"]!],
      signed_at: 1_200,
      tree: stageTree,
      tree_digest: stageTreeDigest,
      summary: "Delegated stage update",
      target_ref: "main",
    };
    const stageSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      stageUnsigned,
    );
    expect(stageSig.ok).toBe(true);
    if (!stageSig.ok) return;
    const stageArt: SignedArtifact = { ...stageUnsigned, signatures: [stageSig.value] };
    const r1 = await verifyArtifact({ artifact: stageArt, state: initState }, liveOpts);
    expect(r1.ok).toBe(true);
    if (!r1.ok) return;
    expect(r1.value.entry.delegation).toEqual({
      issuerId: "issuer-1",
      delegateId: "delegate-run-1",
      certDigest: certDigestRes.value,
      claims: { job: "build-99", runner: "ephemeral-a" },
    });
    expect(r1.value.state.stages[r1.value.entry.digest]?.delegation).toEqual(
      r1.value.entry.delegation,
    );

    // 2. Delegated ticket_delta
    const ticketUnsigned: TicketDeltaManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "ticket_delta",
      bedstone_id: initState.bedstoneId,
      policy_ref: initState.activePolicyDigest,
      parents: [initState.refs["main"]!],
      signed_at: 1_300,
      ticket_id: "T-100",
      title: "Delegated ticket",
      status: "open",
      comment: "Opened by delegate",
    };
    const ticketSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      ticketUnsigned,
    );
    if (!ticketSig.ok) throw new Error(ticketSig.error.message);
    const ticketArt: SignedArtifact = { ...ticketUnsigned, signatures: [ticketSig.value] };
    const r2 = await verifyArtifact({ artifact: ticketArt, state: r1.value.state }, liveOpts);
    expect(r2.ok).toBe(true);
    if (!r2.ok) return;
    expect(r2.value.state.tickets["T-100"]?.delegation?.issuerId).toBe("issuer-1");
    expect(r2.value.state.tickets["T-100"]?.comments[0]?.delegation?.delegateId).toBe(
      "delegate-run-1",
    );

    // 3. Delegated note
    const noteUnsigned: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: initState.bedstoneId,
      policy_ref: initState.activePolicyDigest,
      parents: [initState.refs["main"]!],
      signed_at: 1_400,
      title: "Build summary",
      body: "All checks passed",
      tags: ["ci"],
    };
    const noteSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      noteUnsigned,
    );
    if (!noteSig.ok) throw new Error(noteSig.error.message);
    const noteArt: SignedArtifact = { ...noteUnsigned, signatures: [noteSig.value] };
    const r3 = await verifyArtifact({ artifact: noteArt, state: r2.value.state }, liveOpts);
    expect(r3.ok).toBe(true);
    if (!r3.ok) return;
    expect(r3.value.state.notes[0]?.delegation?.claims?.["job"]).toBe("build-99");

    // 4. Delegated alert
    const alertUnsigned: AlertManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "alert",
      bedstone_id: initState.bedstoneId,
      policy_ref: initState.activePolicyDigest,
      parents: [initState.refs["main"]!],
      signed_at: 1_450,
      severity: "low",
      code: "LINT_WARN",
      message: "Minor lint note",
      target_digests: [r1.value.entry.digest],
    };
    const alertSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      alertUnsigned,
    );
    if (!alertSig.ok) throw new Error(alertSig.error.message);
    const alertArt: SignedArtifact = { ...alertUnsigned, signatures: [alertSig.value] };
    const r4 = await verifyArtifact({ artifact: alertArt, state: r3.value.state }, liveOpts);
    expect(r4.ok).toBe(true);
    if (!r4.ok) return;
    expect(r4.value.state.alerts[r4.value.entry.digest]?.delegation?.issuerId).toBe(
      "issuer-1",
    );

    // 5. Offline verification long AFTER cert expiry (not_after=2_000, clock=999_999_999) still passes!
    const bundleRes = await encodeBundle({
      artifacts: [inception, stageArt, ticketArt, noteArt, alertArt],
      blobs,
    });
    expect(bundleRes.ok).toBe(true);
    if (!bundleRes.ok) return;
    const decoded = await decodeBundle(bundleRes.value);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;

    const offlineVerify = await verifyRepository(
      { artifacts: decoded.value.artifacts },
      {
        mode: "offline",
        verifyBlobs: true,
        ports: { blobs: decoded.value.blobs, clock: createFixedClock(999_999_999) },
      },
    );
    expect(offlineVerify.ok).toBe(true);
    if (!offlineVerify.ok) return;
    expect(offlineVerify.value.artifacts.filter((a) => a.delegation !== undefined)).toHaveLength(4);
    expect(initialTree).toBeTruthy();
  });

  it("supports WebAuthn ES256-issued delegation certificates and enforces V5 UP/UV/BE/origin checks", async () => {
    const { webauthnIssuer, blobs, state } = await setupBaseRepo({
      deviceBoundOnly: true,
    });
    const delegate = await generateEd25519KeyPair();

    const unsignedCert: DelegationCertificateUnsigned = {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: state.bedstoneId,
      issuer_id: "wa-issuer",
      policy_ref: state.activePolicyDigest,
      delegate_id: "wa-delegate-1",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyJwk,
      allowed_kinds: ["note"],
      issued_at: 1_100,
      not_before: 1_100,
      not_after: 2_000,
    };
    const certDigestRes = await computeDelegationCertDigest(unsignedCert);
    if (!certDigestRes.ok) throw new Error(certDigestRes.error.message);

    // Valid device-bound WebAuthn issuer signature (BE=0, UP=1, UV=1)
    const validIssuerSig = await buildWebAuthnAssertionForDigest(
      webauthnIssuer.privateKey,
      certDigestRes.value,
      {
        rpId: RP_ID,
        signerId: "wa-issuer",
        credentialId: "cred-wa-issuer",
        origin: ALLOWED_ORIGINS[0],
        up: true,
        uv: true,
        be: false,
      },
    );
    const validCert: DelegationCertificate = {
      ...unsignedCert,
      issuer_signature: validIssuerSig,
    };
    const noteUnsigned: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: 1_200,
      body: "WebAuthn-delegated note",
    };
    const validSig = await signArtifactWithDelegation(
      delegate.privateKey,
      validCert,
      noteUnsigned,
    );
    if (!validSig.ok) throw new Error(validSig.error.message);
    const okRes = await verifyArtifact(
      { artifact: { ...noteUnsigned, signatures: [validSig.value] }, state },
      { ports: { blobs } },
    );
    expect(okRes.ok).toBe(true);

    // Backup-eligible WebAuthn issuer signature (BE=1) rejected under deviceBoundOnly
    const syncedIssuerSig = await buildWebAuthnAssertionForDigest(
      webauthnIssuer.privateKey,
      certDigestRes.value,
      {
        rpId: RP_ID,
        signerId: "wa-issuer",
        credentialId: "cred-wa-issuer",
        origin: ALLOWED_ORIGINS[0],
        up: true,
        uv: true,
        be: true,
      },
    );
    const syncedCert: DelegationCertificate = {
      ...unsignedCert,
      issuer_signature: syncedIssuerSig,
    };
    const syncedSig = await signArtifactWithDelegation(
      delegate.privateKey,
      syncedCert,
      noteUnsigned,
    );
    if (!syncedSig.ok) throw new Error(syncedSig.error.message);
    const beFail = await verifyArtifact(
      { artifact: { ...noteUnsigned, signatures: [syncedSig.value] }, state },
      { ports: { blobs } },
    );
    expect(beFail.ok).toBe(false);
    if (!beFail.ok) expect(beFail.error.code).toBe("DeviceBoundKeyRequired");
  });

  it("rejects delegated promote, policy, commit (even on unprotected ref), approval, nested delegation, and roles-without-delegation", async () => {
    const { issuer, plainPromoter, blobs, initialTree, state } = await setupBaseRepo();
    const delegate = await generateEd25519KeyPair();
    const subDelegate = await generateEd25519KeyPair();

    const baseCertRes = await signDelegationCertificate(issuer.privateKey, {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: state.bedstoneId,
      issuer_id: "issuer-1",
      policy_ref: state.activePolicyDigest,
      delegate_id: "del-1",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyBase64Url,
      allowed_kinds: ["stage", "note"],
      allowed_path_prefixes: ["src/"],
      allowed_target_refs: ["main"],
      issued_at: 1_100,
      not_before: 1_100,
      not_after: 2_000,
    });
    if (!baseCertRes.ok) throw new Error(baseCertRes.error.message);
    const cert = baseCertRes.value;

    // Stage first so promote has a valid target
    const { tree: stageTree, treeDigest: stageTd } = await buildFileTree(
      {
        "docs/readme.md": "# Bedstone\n",
        "src/app.ts": "export const v = 2;\n",
        "src2/other.ts": "export const other = true;\n",
      },
      blobs,
    );
    const stageUnsigned: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "s1",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: 1_200,
      tree: stageTree,
      tree_digest: stageTd,
      summary: "s1",
      target_ref: "main",
    };
    const sSig = await signArtifactWithDelegation(delegate.privateKey, cert, stageUnsigned);
    if (!sSig.ok) throw new Error(sSig.error.message);
    const stageRes = await verifyArtifact(
      { artifact: { ...stageUnsigned, signatures: [sSig.value] }, state },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;
    const stateWithStage = stageRes.value.state;

    // 1. Delegated promote -> InsufficientRole
    const promoteUnsigned: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: 1_300,
      stage_digest: stageRes.value.entry.digest,
      tree_digest: stageTd,
    };
    const pSig = await signArtifactWithDelegation(delegate.privateKey, cert, promoteUnsigned);
    if (!pSig.ok) throw new Error(pSig.error.message);
    const promoteRes = await verifyArtifact(
      { artifact: { ...promoteUnsigned, signatures: [pSig.value] }, state: stateWithStage },
      { ports: { blobs } },
    );
    expect(promoteRes.ok).toBe(false);
    if (!promoteRes.ok) expect(promoteRes.error.code).toBe("InsufficientRole");

    // 2. Delegated policy -> InsufficientRole
    const policyUnsigned: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: state.bedstoneId,
      ref: "policy",
      parents: [state.activePolicyDigest],
      policy_ref: state.activePolicyDigest,
      signed_at: 1_300,
      policy: state.activePolicy,
    };
    const polSig = await signArtifactWithDelegation(delegate.privateKey, cert, policyUnsigned);
    if (!polSig.ok) throw new Error(polSig.error.message);
    const polRes = await verifyArtifact(
      { artifact: { ...policyUnsigned, signatures: [polSig.value] }, state: stateWithStage },
      { ports: { blobs } },
    );
    expect(polRes.ok).toBe(false);
    if (!polRes.ok) expect(polRes.error.code).toBe("InsufficientRole");

    // 3. Delegated commit even on UNPROTECTED ref -> InsufficientRole
    const commitTd = await computeTreeDigest(initialTree);
    if (!commitTd.ok) throw new Error(commitTd.error.message);
    const commitUnsigned: CommitManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "commit",
      bedstone_id: state.bedstoneId,
      ref: "feature/unprotected",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: 1_300,
      tree: initialTree,
      tree_digest: commitTd.value,
      message: "attempt delegated commit",
    };
    const cSig = await signArtifactWithDelegation(delegate.privateKey, cert, commitUnsigned);
    if (!cSig.ok) throw new Error(cSig.error.message);
    const commitRes = await verifyArtifact(
      { artifact: { ...commitUnsigned, signatures: [cSig.value] }, state: stateWithStage },
      { ports: { blobs } },
    );
    expect(commitRes.ok).toBe(false);
    if (!commitRes.ok) expect(commitRes.error.code).toBe("InsufficientRole");

    // 4. Delegated approval -> InsufficientRole
    const approvalUnsigned: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: 1_300,
      target_digest: stageRes.value.entry.digest,
      decision: "approved",
    };
    const aSig = await signArtifactWithDelegation(delegate.privateKey, cert, approvalUnsigned);
    if (!aSig.ok) throw new Error(aSig.error.message);
    const approvalRes = await verifyArtifact(
      { artifact: { ...approvalUnsigned, signatures: [aSig.value] }, state: stateWithStage },
      { ports: { blobs } },
    );
    expect(approvalRes.ok).toBe(false);
    if (!approvalRes.ok) expect(approvalRes.error.code).toBe("InsufficientRole");

    // 5. Nested delegation (issuer_signature uses delegated-ed25519) -> rejected
    const nestedCertUnsigned: DelegationCertificateUnsigned = {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: state.bedstoneId,
      issuer_id: "del-1",
      policy_ref: state.activePolicyDigest,
      delegate_id: "sub-del-2",
      delegate_algorithm: "ed25519",
      delegate_public_key: subDelegate.publicKeyBase64Url,
      allowed_kinds: ["note"],
      issued_at: 1_200,
      not_before: 1_200,
      not_after: 1_800,
    };
    const nestedIssuerSig = await signArtifactWithDelegation(
      delegate.privateKey,
      cert,
      nestedCertUnsigned as unknown as Record<string, unknown>,
    );
    if (!nestedIssuerSig.ok) throw new Error(nestedIssuerSig.error.message);
    const noteUnsigned: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: 1_300,
      body: "nested attempt",
    };
    const subArtSig = await signArtifactEd25519(
      subDelegate.privateKey,
      "sub-del-2",
      noteUnsigned,
    );
    if (!subArtSig.ok) throw new Error(subArtSig.error.message);
    const nestedRes = await verifyArtifact(
      {
        artifact: {
          ...noteUnsigned,
          signatures: [
            {
              algorithm: "delegated-ed25519",
              signer_id: "sub-del-2",
              delegation: {
                ...nestedCertUnsigned,
                issuer_signature: nestedIssuerSig.value,
              },
              signature: subArtSig.value.signature,
            },
          ],
        },
        state,
      },
      { ports: { blobs } },
    );
    expect(nestedRes.ok).toBe(false);
    if (!nestedRes.ok) expect(nestedRes.error.code).toBe("InvalidManifest");

    // 6. Holding promoter/steward/stage roles NEVER implies delegation authority
    const unauthorizedIssuerCert = await signDelegationCertificate(
      plainPromoter.privateKey,
      {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: state.bedstoneId,
        issuer_id: "plain-promoter",
        policy_ref: state.activePolicyDigest,
        delegate_id: "del-unauth",
        delegate_algorithm: "ed25519",
        delegate_public_key: delegate.publicKeyBase64Url,
        allowed_kinds: ["note"],
        issued_at: 1_100,
        not_before: 1_100,
        not_after: 2_000,
      },
    );
    if (!unauthorizedIssuerCert.ok) throw new Error(unauthorizedIssuerCert.error.message);
    const unauthSig = await signArtifactWithDelegation(
      delegate.privateKey,
      unauthorizedIssuerCert.value,
      noteUnsigned,
    );
    if (!unauthSig.ok) throw new Error(unauthSig.error.message);
    const unauthRes = await verifyArtifact(
      { artifact: { ...noteUnsigned, signatures: [unauthSig.value] }, state },
      { ports: { blobs } },
    );
    expect(unauthRes.ok).toBe(false);
    if (!unauthRes.ok) expect(unauthRes.error.code).toBe("InsufficientRole");
  });

  it("enforces TTL, window, causal monotonicity, kind/path/ref attenuation, claims integrity, cross-repo binding, and small-order Ed25519 keys", async () => {
    const { issuer, blobs, state } = await setupBaseRepo();
    const { state: otherRepoState } = await setupBaseRepo();
    const delegate = await generateEd25519KeyPair();

    const makeCert = async (overrides: Partial<DelegationCertificateUnsigned>) => {
      const res = await signDelegationCertificate(issuer.privateKey, {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: state.bedstoneId,
        issuer_id: "issuer-1",
        policy_ref: state.activePolicyDigest,
        delegate_id: "del-x",
        delegate_algorithm: "ed25519",
        delegate_public_key: delegate.publicKeyBase64Url,
        allowed_kinds: ["stage", "note"],
        allowed_path_prefixes: ["src/"],
        allowed_target_refs: ["main"],
        issued_at: 1_100,
        not_before: 1_100,
        not_after: 2_000,
        ...overrides,
      });
      if (!res.ok) throw new Error(res.error.message);
      return res.value;
    };

    const noteAt = async (cert: DelegationCertificate, signedAt: number, opts?: { mode?: "live" | "offline"; now?: number }) => {
      const u: NoteManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: state.bedstoneId,
        policy_ref: state.activePolicyDigest,
        parents: [state.refs["main"]!],
        signed_at: signedAt,
        body: "test",
      };
      const sig = await signArtifactWithDelegation(delegate.privateKey, cert, u);
      if (!sig.ok) throw new Error(sig.error.message);
      return verifyArtifact(
        { artifact: { ...u, signatures: [sig.value] }, state },
        {
          mode: opts?.mode ?? "offline",
          ports: { blobs, ...(opts?.now !== undefined ? { clock: createFixedClock(opts.now) } : {}) },
        },
      );
    };

    // TTL exceedance (> 3_600_000)
    const longCert = await makeCert({ not_before: 1_100, not_after: 1_100 + 3_600_001 });
    const ttlFail = await noteAt(longCert, 1_500);
    expect(ttlFail.ok).toBe(false);
    if (!ttlFail.ok) expect(ttlFail.error.code).toBe("InsufficientRole");

    // Expired cert in live mode (signed_at in window, clockNow past not_after)
    const normalCert = await makeCert({});
    const liveExpired = await noteAt(normalCert, 1_500, { mode: "live", now: 2_500 });
    expect(liveExpired.ok).toBe(false);
    if (!liveExpired.ok) expect(liveExpired.error.code).toBe("KeyExpired");

    // Pre-valid cert (signed_at < not_before)
    const futureCert = await makeCert({ issued_at: 1_100, not_before: 1_500, not_after: 2_000 });
    const preValid = await noteAt(futureCert, 1_200);
    expect(preValid.ok).toBe(false);
    if (!preValid.ok) expect(preValid.error.code).toBe("KeyExpired");

    // issued_at > signed_at (causal monotonicity)
    const lateIssuedCert = await makeCert({ issued_at: 1_600, not_before: 1_100, not_after: 2_000 });
    const causalFail = await noteAt(lateIssuedCert, 1_400);
    expect(causalFail.ok).toBe(false);
    if (!causalFail.ok) expect(causalFail.error.code).toBe("BindingMismatch");

    // Kind ceiling exceedance (cert only allows stage, artifact is note)
    const stageOnlyCert = await makeCert({ allowed_kinds: ["stage"] });
    const kindFail = await noteAt(stageOnlyCert, 1_500);
    expect(kindFail.ok).toBe(false);
    if (!kindFail.ok) expect(kindFail.error.code).toBe("InsufficientRole");

    // Sibling path prefix trap ("src/" vs "src2/evil.ts")
    const { tree: siblingTree, treeDigest: siblingTd } = await buildFileTree(
      {
        "docs/readme.md": "# Bedstone\n",
        "src/app.ts": "export const v = 1;\n",
        "src2/other.ts": "export const other = true;\n",
        "src2/evil.ts": "export const evil = 1;\n",
      },
      blobs,
    );
    const siblingStage: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "sibling-escape",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: 1_500,
      tree: siblingTree,
      tree_digest: siblingTd,
      summary: "sibling escape",
      target_ref: "main",
    };
    const siblingSig = await signArtifactWithDelegation(delegate.privateKey, normalCert, siblingStage);
    if (!siblingSig.ok) throw new Error(siblingSig.error.message);
    const siblingRes = await verifyArtifact(
      { artifact: { ...siblingStage, signatures: [siblingSig.value] }, state },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(siblingRes.ok).toBe(false);
    if (!siblingRes.ok) expect(siblingRes.error.code).toBe("InsufficientRole");

    // Deletion outside allowed path prefix (deleting "docs/readme.md")
    const { tree: delTree, treeDigest: delTd } = await buildFileTree(
      {
        "src/app.ts": "export const v = 1;\n",
        "src2/other.ts": "export const other = true;\n",
      },
      blobs,
    );
    const delStage: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "delete-escape",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: 1_500,
      tree: delTree,
      tree_digest: delTd,
      summary: "delete outside prefix",
      target_ref: "main",
    };
    const delSig = await signArtifactWithDelegation(delegate.privateKey, normalCert, delStage);
    if (!delSig.ok) throw new Error(delSig.error.message);
    const delRes = await verifyArtifact(
      { artifact: { ...delStage, signatures: [delSig.value] }, state },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(delRes.ok).toBe(false);
    if (!delRes.ok) expect(delRes.error.code).toBe("InsufficientRole");

    // Target ref exceedance (wrong ref & missing target_ref)
    const { tree: okTree, treeDigest: okTd } = await buildFileTree(
      {
        "docs/readme.md": "# Bedstone\n",
        "src/app.ts": "export const v = 9;\n",
        "src2/other.ts": "export const other = true;\n",
      },
      blobs,
    );
    const badRefStage: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "bad-ref",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: 1_500,
      tree: okTree,
      tree_digest: okTd,
      summary: "wrong ref",
      target_ref: "release",
    };
    const badRefSig = await signArtifactWithDelegation(delegate.privateKey, normalCert, badRefStage);
    if (!badRefSig.ok) throw new Error(badRefSig.error.message);
    const badRefRes = await verifyArtifact(
      { artifact: { ...badRefStage, signatures: [badRefSig.value] }, state },
      { ports: { blobs } },
    );
    expect(badRefRes.ok).toBe(false);
    if (!badRefRes.ok) expect(badRefRes.error.code).toBe("InsufficientRole");

    const missingRefStage: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "missing-ref",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: 1_500,
      tree: okTree,
      tree_digest: okTd,
      summary: "missing ref",
    };
    const missingRefSig = await signArtifactWithDelegation(
      delegate.privateKey,
      normalCert,
      missingRefStage,
    );
    if (!missingRefSig.ok) throw new Error(missingRefSig.error.message);
    const missingRefRes = await verifyArtifact(
      { artifact: { ...missingRefStage, signatures: [missingRefSig.value] }, state },
      { ports: { blobs } },
    );
    expect(missingRefRes.ok).toBe(false);
    if (!missingRefRes.ok) expect(missingRefRes.error.code).toBe("InsufficientRole");

    // Claims tampering after issuer signs cert -> BindingMismatch
    const claimedCert = await makeCert({ claims: { env: "staging" } });
    const tamperedCert: DelegationCertificate = {
      ...claimedCert,
      claims: { env: "production" },
    };
    const tamperedRes = await noteAt(tamperedCert, 1_500);
    expect(tamperedRes.ok).toBe(false);
    if (!tamperedRes.ok) expect(tamperedRes.error.code).toBe("BindingMismatch");

    // Cross-repo cert replay -> BindingMismatch
    const crossRepoCert = await makeCert({ bedstone_id: otherRepoState.bedstoneId });
    const crossRes = await noteAt(crossRepoCert, 1_500);
    expect(crossRes.ok).toBe(false);
    if (!crossRes.ok) expect(crossRes.error.code).toBe("BindingMismatch");

    // All 8 RFC 8032 small-order Ed25519 torsion delegate_public_key values -> InvalidManifest
    for (const hex of LOW_ORDER_ED25519_HEX) {
      const bytesRes = hexToBytes(hex);
      if (!bytesRes.ok) throw new Error(bytesRes.error.message);
      const b64u = bytesToBase64Url(bytesRes.value);
      const badCertRes = await signDelegationCertificate(issuer.privateKey, {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: state.bedstoneId,
        issuer_id: "issuer-1",
        policy_ref: state.activePolicyDigest,
        delegate_id: "bad-key",
        delegate_algorithm: "ed25519",
        delegate_public_key: b64u,
        allowed_kinds: ["note"],
        allowed_path_prefixes: ["src/"],
        allowed_target_refs: ["main"],
        issued_at: 1_100,
        not_before: 1_100,
        not_after: 2_000,
      });
      expect(badCertRes.ok).toBe(false);
      if (!badCertRes.ok) expect(badCertRes.error.code).toBe("InvalidManifest");
    }
  });

  it("hardens distinctFromAuthor so a promoter-issuer cannot promote their own delegate's stage", async () => {
    const { promoter1, promoter2, blobs, state } = await setupBaseRepo({
      distinctFromAuthor: true,
      issuerIsPromoter: true,
    });
    const delegate = await generateEd25519KeyPair();

    const certRes = await signDelegationCertificate(promoter1.privateKey, {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: state.bedstoneId,
      issuer_id: "promoter-1",
      policy_ref: state.activePolicyDigest,
      delegate_id: "p1-ephemeral",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyBase64Url,
      allowed_kinds: ["stage"],
      issued_at: 1_100,
      not_before: 1_100,
      not_after: 2_000,
    });
    if (!certRes.ok) throw new Error(certRes.error.message);

    const { tree: stageTree, treeDigest: stageTd } = await buildFileTree(
      {
        "docs/readme.md": "# Bedstone\n",
        "src/app.ts": "export const v = 42;\n",
        "src2/other.ts": "export const other = true;\n",
      },
      blobs,
    );
    const stageUnsigned: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "p1-del-stage",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: 1_200,
      tree: stageTree,
      tree_digest: stageTd,
      summary: "delegated by promoter-1",
      target_ref: "main",
    };
    const sSig = await signArtifactWithDelegation(
      delegate.privateKey,
      certRes.value,
      stageUnsigned,
    );
    if (!sSig.ok) throw new Error(sSig.error.message);
    const sRes = await verifyArtifact(
      { artifact: { ...stageUnsigned, signatures: [sSig.value] }, state },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(sRes.ok).toBe(true);
    if (!sRes.ok) return;

    const promoteUnsigned: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: 1_300,
      stage_digest: sRes.value.entry.digest,
      tree_digest: stageTd,
    };

    // Promoter-1 (the issuer!) trying to self-promote -> QuorumNotMet (distinctFromAuthor)
    const selfPromote = await makeSigned(promoteUnsigned, [
      { id: "promoter-1", privateKey: promoter1.privateKey },
    ]);
    const selfRes = await verifyArtifact(
      { artifact: selfPromote, state: sRes.value.state },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(selfRes.ok).toBe(false);
    if (!selfRes.ok) {
      expect(selfRes.error.code).toBe("QuorumNotMet");
      expect(selfRes.error.reason).toBe("distinctFromAuthor");
    }

    // Independent Promoter-2 promoting -> succeeds!
    const otherPromote = await makeSigned(promoteUnsigned, [
      { id: "promoter-2", privateKey: promoter2.privateKey },
    ]);
    const otherRes = await verifyArtifact(
      { artifact: otherPromote, state: sRes.value.state },
      { verifyBlobs: true, ports: { blobs } },
    );
    expect(otherRes.ok).toBe(true);
  });
});

describe("Phase 2B: Low-Ceremony Monotonic Emergency Revocation", () => {
  it("allows steward to emergency-revoke a delegated issuer, blocks live delegate submissions, and preserves offline historical verification", async () => {
    const { issuer, promoter1, steward1, blobs, inception, state: initState } =
      await setupBaseRepo();
    const delegate = await generateEd25519KeyPair();

    const certRes = await signDelegationCertificate(issuer.privateKey, {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: initState.bedstoneId,
      issuer_id: "issuer-1",
      policy_ref: initState.activePolicyDigest,
      delegate_id: "del-hist",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyBase64Url,
      allowed_kinds: ["note"],
      allowed_path_prefixes: ["src/"],
      allowed_target_refs: ["main"],
      issued_at: 1_100,
      not_before: 1_100,
      not_after: 5_000,
    });
    if (!certRes.ok) throw new Error(certRes.error.message);

    // Pre-revocation delegated note at t=1_200
    const preNoteUnsigned: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: initState.bedstoneId,
      policy_ref: initState.activePolicyDigest,
      parents: [initState.refs["main"]!],
      signed_at: 1_200,
      body: "Signed before revocation",
    };
    const preSig = await signArtifactWithDelegation(
      delegate.privateKey,
      certRes.value,
      preNoteUnsigned,
    );
    if (!preSig.ok) throw new Error(preSig.error.message);
    const preNote: SignedArtifact = { ...preNoteUnsigned, signatures: [preSig.value] };
    const rPre = await verifyArtifact(
      { artifact: preNote, state: initState },
      { mode: "live", ports: { blobs, clock: createFixedClock(1_250) } },
    );
    expect(rPre.ok).toBe(true);
    if (!rPre.ok) return;

    // Steward emergency-revokes issuer-1 on ref: "policy" at t=1_500
    const revokedPolicy: Policy = {
      ...rPre.value.state.activePolicy,
      signers: {
        ...rPre.value.state.activePolicy.signers,
        "issuer-1": {
          ...rPre.value.state.activePolicy.signers["issuer-1"]!,
          revoked: true,
          revokedAt: 1_500,
        },
      },
    };
    const revokeArt = await makeSigned(
      {
        format: FORMAT_VERSION,
        kind: "policy",
        bedstone_id: initState.bedstoneId,
        ref: "policy",
        parents: [rPre.value.state.activePolicyDigest],
        policy_ref: rPre.value.state.activePolicyDigest,
        signed_at: 1_500,
        policy: revokedPolicy,
        reason: "Emergency revoke compromised issuer-1",
      },
      [{ id: "steward-1", privateKey: steward1.privateKey }],
    );
    const rRevoke = await verifyArtifact(
      { artifact: revokeArt, state: rPre.value.state },
      { mode: "live", ports: { blobs, clock: createFixedClock(1_550) } },
    );
    expect(rRevoke.ok).toBe(true);
    if (!rRevoke.ok) return;
    expect(rRevoke.value.state.activePolicy.signers["issuer-1"]?.revoked).toBe(true);

    // Live submission from the revoked issuer's delegate immediately fails with KeyRevoked!
    const postNoteUnsigned: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: initState.bedstoneId,
      policy_ref: rRevoke.value.state.activePolicyDigest,
      parents: [initState.refs["main"]!],
      signed_at: 1_600,
      body: "Post-revocation attempt",
    };
    const postSig = await signArtifactWithDelegation(
      delegate.privateKey,
      certRes.value,
      postNoteUnsigned,
    );
    if (!postSig.ok) throw new Error(postSig.error.message);
    const rPost = await verifyArtifact(
      { artifact: { ...postNoteUnsigned, signatures: [postSig.value] }, state: rRevoke.value.state },
      { mode: "live", ports: { blobs, clock: createFixedClock(1_650) } },
    );
    expect(rPost.ok).toBe(false);
    if (!rPost.ok) expect(rPost.error.code).toBe("KeyRevoked");

    // Promoter can ALSO still revoke another non-promoter signer via policyQuorum
    const promoterRevokeArt = await makeSigned(
      {
        format: FORMAT_VERSION,
        kind: "policy",
        bedstone_id: initState.bedstoneId,
        ref: "policy",
        parents: [rRevoke.value.state.activePolicyDigest],
        policy_ref: rRevoke.value.state.activePolicyDigest,
        signed_at: 1_700,
        policy: {
          ...rRevoke.value.state.activePolicy,
          signers: {
            ...rRevoke.value.state.activePolicy.signers,
            "wa-issuer": {
              ...rRevoke.value.state.activePolicy.signers["wa-issuer"]!,
              revoked: true,
              revokedAt: 1_700,
            },
          },
        },
        reason: "Promoter revokes wa-issuer",
      },
      [{ id: "promoter-1", privateKey: promoter1.privateKey }],
    );
    const rPromRevoke = await verifyArtifact(
      { artifact: promoterRevokeArt, state: rRevoke.value.state },
      { ports: { blobs } },
    );
    expect(rPromRevoke.ok).toBe(true);

    // Offline bundle verification of full history including pre-revocation delegated artifact still passes!
    const bundleRes = await encodeBundle({
      artifacts: [inception, preNote, revokeArt],
      blobs,
    });
    expect(bundleRes.ok).toBe(true);
    if (!bundleRes.ok) return;
    const decoded = await decodeBundle(bundleRes.value);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    const offline = await verifyRepository(
      { artifacts: decoded.value.artifacts },
      { mode: "offline", verifyBlobs: true, ports: { blobs: decoded.value.blobs } },
    );
    expect(offline.ok).toBe(true);
  });

  it("blocks anti-lockout violations and all non-monotonic policy mutations by stewards", async () => {
    const { steward1, blobs, state } = await setupBaseRepo({
      issuerIsPromoter: true,
    });
    const extraKey = await generateEd25519KeyPair();

    const submitAsSteward = async (
      nextPolicy: Policy,
      baseState: VerifiedRepoState = state,
      signedAt = 1_500,
    ) => {
      const art = await makeSigned(
        {
          format: FORMAT_VERSION,
          kind: "policy",
          bedstone_id: baseState.bedstoneId,
          ref: "policy",
          parents: [baseState.activePolicyDigest],
          policy_ref: baseState.activePolicyDigest,
          signed_at: signedAt,
          policy: nextPolicy,
        },
        [{ id: "steward-1", privateKey: steward1.privateKey }],
      );
      return verifyArtifact({ artifact: art, state: baseState }, { ports: { blobs } });
    };

    // 1. Steward attempting to revoke a promoter (even one with delegation!) -> InsufficientRole
    const revProm = await submitAsSteward({
      ...state.activePolicy,
      signers: {
        ...state.activePolicy.signers,
        "promoter-1": {
          ...state.activePolicy.signers["promoter-1"]!,
          revoked: true,
          revokedAt: 1_500,
        },
      },
    });
    expect(revProm.ok).toBe(false);
    if (!revProm.ok) expect(revProm.error.code).toBe("InsufficientRole");

    // 2. Steward attempting to add a signer alongside revoking issuer-1 -> InsufficientRole
    const addSigner = await submitAsSteward({
      ...state.activePolicy,
      signers: {
        ...state.activePolicy.signers,
        "issuer-1": {
          ...state.activePolicy.signers["issuer-1"]!,
          revoked: true,
          revokedAt: 1_500,
        },
        "rogue-signer": {
          id: "rogue-signer",
          algorithm: "ed25519",
          public_key: extraKey.publicKeyBase64Url,
          roles: ["stage"],
        },
      },
    });
    expect(addSigner.ok).toBe(false);
    if (!addSigner.ok) expect(addSigner.error.code).toBe("InsufficientRole");

    // 3. Steward attempting to delete a signer -> InsufficientRole
    const { "issuer-1": _dropped, ...remainingSigners } = state.activePolicy.signers;
    const delSigner = await submitAsSteward({
      ...state.activePolicy,
      signers: remainingSigners,
    });
    expect(delSigner.ok).toBe(false);
    if (!delSigner.ok) expect(delSigner.error.code).toBe("InsufficientRole");

    // 4. Steward attempting to change roles / delegation / quorum / protectedRefs alongside revocation -> InsufficientRole
    const changeQuorum = await submitAsSteward({
      ...state.activePolicy,
      promotionQuorum: { k: 2, roles: ["promoter"] },
      signers: {
        ...state.activePolicy.signers,
        "issuer-1": {
          ...state.activePolicy.signers["issuer-1"]!,
          revoked: true,
          revokedAt: 1_500,
        },
      },
    });
    expect(changeQuorum.ok).toBe(false);
    if (!changeQuorum.ok) expect(changeQuorum.error.code).toBe("InsufficientRole");

    const changeRoles = await submitAsSteward({
      ...state.activePolicy,
      signers: {
        ...state.activePolicy.signers,
        "issuer-1": {
          ...state.activePolicy.signers["issuer-1"]!,
          roles: ["stage", "contributor"],
          revoked: true,
          revokedAt: 1_500,
        },
      },
    });
    expect(changeRoles.ok).toBe(false);
    if (!changeRoles.ok) expect(changeRoles.error.code).toBe("InsufficientRole");

    const futureRevokedAt = await submitAsSteward({
      ...state.activePolicy,
      signers: {
        ...state.activePolicy.signers,
        "issuer-1": {
          ...state.activePolicy.signers["issuer-1"]!,
          revoked: true,
          revokedAt: 9_999,
        },
      },
    });
    expect(futureRevokedAt.ok).toBe(false);
    if (!futureRevokedAt.ok) expect(futureRevokedAt.error.code).toBe("InsufficientRole");

    // First perform valid emergency revocation of issuer-1
    const validRev = await submitAsSteward({
      ...state.activePolicy,
      signers: {
        ...state.activePolicy.signers,
        "issuer-1": {
          ...state.activePolicy.signers["issuer-1"]!,
          revoked: true,
          revokedAt: 1_500,
        },
      },
    });
    expect(validRev.ok).toBe(true);
    if (!validRev.ok) return;

    // 5. Steward attempting to unrevoke issuer-1 -> InsufficientRole
    const unrevoke = await submitAsSteward(
      {
        ...validRev.value.state.activePolicy,
        signers: {
          ...validRev.value.state.activePolicy.signers,
          "issuer-1": {
            ...state.activePolicy.signers["issuer-1"]!,
          },
        },
      },
      validRev.value.state,
      1_600,
    );
    expect(unrevoke.ok).toBe(false);
    if (!unrevoke.ok) expect(unrevoke.error.code).toBe("InsufficientRole");

    // 6. Steward attempting to move revokedAt later (1_500 -> 1_600) while revoking wa-issuer -> InsufficientRole
    const moveLater = await submitAsSteward(
      {
        ...validRev.value.state.activePolicy,
        signers: {
          ...validRev.value.state.activePolicy.signers,
          "issuer-1": {
            ...validRev.value.state.activePolicy.signers["issuer-1"]!,
            revoked: true,
            revokedAt: 1_600,
          },
          "wa-issuer": {
            ...validRev.value.state.activePolicy.signers["wa-issuer"]!,
            revoked: true,
            revokedAt: 1_600,
          },
        },
      },
      validRev.value.state,
      1_650,
    );
    expect(moveLater.ok).toBe(false);
    if (!moveLater.ok) expect(moveLater.error.code).toBe("InsufficientRole");
  });

  it("enforces k-of-n quorum on emergencyRevocation when k > 1", async () => {
    const { steward1, steward2, blobs, state } = await setupBaseRepo({
      emergencyRevocation: { k: 2, roles: ["steward"] },
    });

    const revokedPolicy: Policy = {
      ...state.activePolicy,
      signers: {
        ...state.activePolicy.signers,
        "issuer-1": {
          ...state.activePolicy.signers["issuer-1"]!,
          revoked: true,
          revokedAt: 1_500,
        },
      },
    };
    const unsigned: PolicyManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "policy",
      bedstone_id: state.bedstoneId,
      ref: "policy",
      parents: [state.activePolicyDigest],
      policy_ref: state.activePolicyDigest,
      signed_at: 1_500,
      policy: revokedPolicy,
    };

    const oneSig = await makeSigned(unsigned, [
      { id: "steward-1", privateKey: steward1.privateKey },
    ]);
    const rOne = await verifyArtifact({ artifact: oneSig, state }, { ports: { blobs } });
    expect(rOne.ok).toBe(false);
    if (!rOne.ok) {
      expect(rOne.error.code).toBe("QuorumNotMet");
      expect(rOne.error.required).toBe(2);
      expect(rOne.error.achieved).toBe(1);
    }

    const twoSig = await makeSigned(unsigned, [
      { id: "steward-1", privateKey: steward1.privateKey },
      { id: "steward-2", privateKey: steward2.privateKey },
    ]);
    const rTwo = await verifyArtifact({ artifact: twoSig, state }, { ports: { blobs } });
    expect(rTwo.ok).toBe(true);
  });

  it("keeps tools.json synchronized with all Phase 2 schema definitions", () => {
    const raw = readFileSync(new URL("../tools.json", import.meta.url), "utf8");
    const catalog = JSON.parse(raw) as {
      $defs: Record<string, Record<string, unknown>>;
    };
    expect(catalog.$defs["DelegatableArtifactKind"]?.["enum"]).toEqual([
      ...DELEGATABLE_ARTIFACT_KINDS,
    ]);
    expect(catalog.$defs["DelegationAuthority"]).toBeTruthy();
    expect(catalog.$defs["EmergencyRevocationRule"]).toBeTruthy();
    expect(catalog.$defs["DirectArtifactSignature"]).toBeTruthy();
    expect(catalog.$defs["DelegationCertificateUnsigned"]).toBeTruthy();
    expect(catalog.$defs["DelegationCertificate"]).toBeTruthy();
    expect(catalog.$defs["DelegatedEd25519Signature"]).toBeTruthy();
    expect(catalog.$defs["VerifiedDelegationAttribution"]).toBeTruthy();
    expect(
      (catalog.$defs["SignerEntry"]?.["properties"] as Record<string, unknown>)?.[
        "delegation"
      ],
    ).toBeTruthy();
    expect(
      (catalog.$defs["Policy"]?.["properties"] as Record<string, unknown>)?.[
        "emergencyRevocation"
      ],
    ).toBeTruthy();
    const sigOneOf = catalog.$defs["ArtifactSignature"]?.["oneOf"] as Array<{
      $ref?: string;
    }>;
    expect(sigOneOf.map((b) => b.$ref)).toEqual([
      "#/$defs/DirectArtifactSignature",
      "#/$defs/DelegatedEd25519Signature",
    ]);
  });
});
