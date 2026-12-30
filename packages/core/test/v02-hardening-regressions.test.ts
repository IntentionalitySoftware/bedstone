import { describe, expect, it } from "vitest";
import {
  buildUnsignedCheckpoint,
  computeTreeDigest,
  createMemoryBlobStore,
  digestManifest,
  evaluateStageGates,
  FORMAT_VERSION,
  formatBedstoneId,
  generateEd25519KeyPair,
  signArtifactEd25519,
  signArtifactWithDelegation,
  signCheckpoint,
  signDelegationCertificate,
  utf8Encode,
  validatePolicy,
  verifyArtifact,
  verifyCheckpoint,
  verifyRepository,
  verifyStateExtendsPin,
  type AlertManifestUnsigned,
  type ApprovalManifestUnsigned,
  type CommitManifestUnsigned,
  type DelegationCertificateUnsigned,
  type FileTree,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
  type UnsignedArtifact,
  type VerifiedRepoState,
} from "../src/index.js";
import {
  generateP256KeyPair,
  makeBlobEntry,
  signArtifactWebAuthn,
} from "./helpers.js";

const T0 = 1_767_000_000_000;
const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

async function signEd(
  unsigned: UnsignedArtifact,
  key: Awaited<ReturnType<typeof generateEd25519KeyPair>>,
  signerId: string,
): Promise<SignedArtifact> {
  const sig = await signArtifactEd25519(key.privateKey, signerId, unsigned);
  if (!sig.ok) throw new Error(sig.error.message);
  return { ...unsigned, signatures: [sig.value] } as SignedArtifact;
}

async function digestOf(art: SignedArtifact): Promise<string> {
  const r = await digestManifest(art as unknown as Record<string, unknown>);
  if (!r.ok) throw new Error(r.error.message);
  return r.value;
}

async function makeTree(
  files: Record<string, string>,
  blobs: ReturnType<typeof createMemoryBlobStore>,
): Promise<{ tree: FileTree; treeDigest: string }> {
  const tree: Record<string, { sha256: string; size: number; mode: string }> = {};
  for (const [p, content] of Object.entries(files)) {
    const { entry, bytes } = await makeBlobEntry(content);
    await blobs.put(entry.sha256, bytes);
    tree[p] = entry;
  }
  const td = await computeTreeDigest(tree);
  if (!td.ok) throw new Error(td.error.message);
  return { tree, treeDigest: td.value };
}

describe("Security Fix #5 (v0.2 Hardening Sweep — BEDS-23/24/25) Core Regressions", () => {
  describe("F-1 (HIGH): Log-order (seq) latest-decision-wins for approvals & rejections", () => {
    it("POC-A / POC-A2 / POC-A3 inverted: blocks backdated promote, future-skewed rejection bypass, and lower-timestamp rejection bypass while allowing higher-seq re-approval", async () => {
      const founder = await generateEd25519KeyPair();
      const stager = await generateEd25519KeyPair();
      const sec1 = await generateEd25519KeyPair();
      const ciBot = await generateEd25519KeyPair();
      const blobs = createMemoryBlobStore();
      const init = await makeTree({ "README.md": "# Repo\n" }, blobs);
      const backdoor = await makeTree(
        { "README.md": "# Repo\n", "src/backdoor.ts": "export const pwn = true;\n" },
        blobs,
      );

      const policy: Policy = {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
          stager: { id: "stager", algorithm: "ed25519", public_key: stager.publicKeyBase64Url, roles: ["stage"] },
          "sec-1": { id: "sec-1", algorithm: "ed25519", public_key: sec1.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["security"] },
          "ci-bot": { id: "ci-bot", algorithm: "ed25519", public_key: ciBot.publicKeyBase64Url, roles: ["steward"] },
        },
        promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
        policyQuorum: { k: 1, roles: ["promoter"] },
        approvalGates: [{ scope: "security", k: 1, refs: ["main"] }],
        approvalGateExecutorRoles: ["steward"],
      };

      const incU: InceptionManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "inception",
        signed_at: T0,
        rp_id: RP_ID,
        allowed_origins: [ORIGIN],
        policy,
        initial_tree: init.tree,
        tree_digest: init.treeDigest,
      };
      const inc = await signEd(incU, founder, "founder");
      const incDigest = await digestOf(inc);
      const bedstoneId = formatBedstoneId(incDigest);

      const stageU: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        stage_id: "s-backdoor",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + 1000,
        tree: backdoor.tree,
        tree_digest: backdoor.treeDigest,
        summary: "Stage backdoor",
        target_ref: "main",
      };
      const stage = await signEd(stageU, stager, "stager");
      const stageDigest = await digestOf(stage);

      // POC-A: approve at T0+2000, reject at T0+3000, backdated promote at T0+2500 -> REJECTED!
      const app1 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 2000,
          target_digest: stageDigest,
          decision: "approved",
          scope: "security",
        } satisfies ApprovalManifestUnsigned,
        sec1,
        "sec-1",
      );
      const app1Digest = await digestOf(app1);
      const rej1 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 3000,
          target_digest: stageDigest,
          decision: "rejected",
          scope: "security",
        } satisfies ApprovalManifestUnsigned,
        sec1,
        "sec-1",
      );

      const stateA = await verifyRepository(
        { artifacts: [inc, stage, app1, rej1] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(stateA.ok).toBe(true);
      if (!stateA.ok) return;

      const gatesA = evaluateStageGates(stateA.value, stageDigest, "main", T0 + 2500);
      expect(gatesA.ok).toBe(true);
      if (gatesA.ok) {
        expect(gatesA.value.ready).toBe(false);
        expect(gatesA.value.gates[0]?.rejectedBy).toEqual(["sec-1"]);
      }

      const backdatedPromote = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 2500,
          stage_digest: stageDigest,
          tree_digest: backdoor.treeDigest,
          approval_digests: [app1Digest],
        } satisfies PromoteManifestUnsigned,
        ciBot,
        "ci-bot",
      );

      const backdatedLive = await verifyArtifact(
        { artifact: backdatedPromote, state: stateA.value },
        { mode: "live", verifyBlobs: true, ports: { blobs } },
      );
      expect(backdatedLive.ok).toBe(false);
      if (!backdatedLive.ok) {
        expect(backdatedLive.error.code).toBe("QuorumNotMet");
      }

      const backdatedOffline = await verifyRepository(
        { artifacts: [inc, stage, app1, rej1, backdatedPromote] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(backdatedOffline.ok).toBe(false);
      if (!backdatedOffline.ok) {
        expect(backdatedOffline.error.code).toBe("QuorumNotMet");
      }

      // POC-A2: future-skewed rejection (+120s) still blocks gate status and honest promote 1s later
      const rejFuture = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 120_000,
          target_digest: stageDigest,
          decision: "rejected",
          scope: "security",
        } satisfies ApprovalManifestUnsigned,
        sec1,
        "sec-1",
      );
      const stateA2 = await verifyRepository(
        { artifacts: [inc, stage, app1, rejFuture] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(stateA2.ok).toBe(true);
      if (!stateA2.ok) return;

      const gatesA2 = evaluateStageGates(stateA2.value, stageDigest, "main", T0 + 2500);
      expect(gatesA2.ok).toBe(true);
      if (gatesA2.ok) {
        expect(gatesA2.value.ready).toBe(false);
        expect(gatesA2.value.gates[0]?.rejectedBy).toEqual(["sec-1"]);
      }

      const honestPromoteA2 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 2500,
          stage_digest: stageDigest,
          tree_digest: backdoor.treeDigest,
          approval_digests: [app1Digest],
        } satisfies PromoteManifestUnsigned,
        ciBot,
        "ci-bot",
      );
      const resA2 = await verifyArtifact(
        { artifact: honestPromoteA2, state: stateA2.value },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(resA2.ok).toBe(false);
      if (!resA2.ok) expect(resA2.error.code).toBe("QuorumNotMet");

      // POC-A3: approval stamped +180s fast, followed by rejection stamped +60s (lower signed_at, higher seq) -> rejection wins!
      const appFast = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 180_000,
          target_digest: stageDigest,
          decision: "approved",
          scope: "security",
        } satisfies ApprovalManifestUnsigned,
        sec1,
        "sec-1",
      );
      const appFastDigest = await digestOf(appFast);
      const rejSlowerClock = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 60_000,
          target_digest: stageDigest,
          decision: "rejected",
          scope: "security",
        } satisfies ApprovalManifestUnsigned,
        sec1,
        "sec-1",
      );
      const stateA3 = await verifyRepository(
        { artifacts: [inc, stage, appFast, rejSlowerClock] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(stateA3.ok).toBe(true);
      if (!stateA3.ok) return;

      const gatesA3 = evaluateStageGates(stateA3.value, stageDigest, "main", T0 + 86_400_000);
      expect(gatesA3.ok).toBe(true);
      if (gatesA3.ok) {
        expect(gatesA3.value.ready).toBe(false);
        expect(gatesA3.value.gates[0]?.rejectedBy).toEqual(["sec-1"]);
      }

      const promoteA3 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 86_400_000,
          stage_digest: stageDigest,
          tree_digest: backdoor.treeDigest,
          approval_digests: [appFastDigest],
        } satisfies PromoteManifestUnsigned,
        ciBot,
        "ci-bot",
      );
      const resA3 = await verifyArtifact(
        { artifact: promoteA3, state: stateA3.value },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(resA3.ok).toBe(false);
      if (!resA3.ok) expect(resA3.error.code).toBe("QuorumNotMet");

      // Re-approval recorded at higher seq supersedes the earlier rejection
      const reApp = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 50_000,
          target_digest: stageDigest,
          decision: "approved",
          scope: "security",
        } satisfies ApprovalManifestUnsigned,
        sec1,
        "sec-1",
      );
      const reAppDigest = await digestOf(reApp);
      const stateReApp = await verifyRepository(
        { artifacts: [inc, stage, appFast, rejSlowerClock, reApp] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(stateReApp.ok).toBe(true);
      if (!stateReApp.ok) return;
      const gatesReApp = evaluateStageGates(stateReApp.value, stageDigest, "main", T0 + 86_400_000);
      expect(gatesReApp.ok && gatesReApp.value.ready).toBe(true);
      if (gatesReApp.ok) expect(gatesReApp.value.gates[0]?.rejectedBy).toEqual([]);

      const promoteReApp = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 86_400_000,
          stage_digest: stageDigest,
          tree_digest: backdoor.treeDigest,
          approval_digests: [reAppDigest],
        } satisfies PromoteManifestUnsigned,
        ciBot,
        "ci-bot",
      );
      const resReApp = await verifyArtifact(
        { artifact: promoteReApp, state: stateReApp.value },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(resReApp.ok).toBe(true);
    });
  });

  describe("F-2 (HIGH), F-3 (MEDIUM), M-1, V02-04, V02-06, I-3, I-4: Ordered permanent commitment & extension-proof TUF pin", () => {
    it("POC-B / POC-B2 / BEDS-25 M-1 inverted: blocks rollback by current or revoked checkpoint key and permanent-log omission across version jumps", async () => {
      const founder = await generateEd25519KeyPair();
      const host1 = await generateEd25519KeyPair();
      const host2 = await generateEd25519KeyPair();
      const blobs = createMemoryBlobStore();
      const init = await makeTree({ "README.md": "v0\n" }, blobs);
      const secFix = await makeTree({ "README.md": "v1-sec-fix\n" }, blobs);

      const policy1: Policy = {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter", "contributor"] },
          host: { id: "host", algorithm: "ed25519", public_key: host1.publicKeyBase64Url, roles: ["observer"] },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
        checkpointPolicy: { signerIds: ["host"], k: 1 },
      };

      const inc = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: T0,
          rp_id: RP_ID,
          allowed_origins: [ORIGIN],
          policy: policy1,
          initial_tree: init.tree,
          tree_digest: init.treeDigest,
        } satisfies InceptionManifestUnsigned,
        founder,
        "founder",
      );
      const incDigest = await digestOf(inc);
      const bedstoneId = formatBedstoneId(incDigest);

      const commit1 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "commit",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 100,
          tree: secFix.tree,
          tree_digest: secFix.treeDigest,
          message: "Security fix",
        } satisfies CommitManifestUnsigned,
        founder,
        "founder",
      );
      const noteA = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "note",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 200,
          body: "Note A: permanent evidence",
        } satisfies NoteManifestUnsigned,
        founder,
        "founder",
      );
      const noteB = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "note",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 300,
          body: "Note B: preserved evidence",
        } satisfies NoteManifestUnsigned,
        founder,
        "founder",
      );
      const noteC = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "note",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 350,
          body: "Note C: new evidence",
        } satisfies NoteManifestUnsigned,
        founder,
        "founder",
      );

      const verifyToState = async (artifacts: SignedArtifact[]): Promise<VerifiedRepoState> => {
        const r = await verifyRepository({ artifacts }, { verifyBlobs: true, ports: { blobs } });
        if (!r.ok) throw new Error(`${r.error.code}: ${r.error.message}`);
        return r.value;
      };
      const signCp = async (
        state: VerifiedRepoState,
        version: number,
        signedAt: number,
        signerId: string,
        key: Awaited<ReturnType<typeof generateEd25519KeyPair>>,
        prev?: string,
      ) => {
        const u = await buildUnsignedCheckpoint(state, {
          checkpointVersion: version,
          signedAt,
          ...(prev !== undefined ? { prevCheckpointDigest: prev } : {}),
        });
        if (!u.ok) throw new Error(u.error.message);
        const s = await signCheckpoint(u.value, signerId, key.privateKey);
        if (!s.ok) throw new Error(s.error.message);
        return s.value;
      };

      // Pin v1 over [inc, commit1, noteA, noteB]
      const stateV1 = await verifyToState([inc, commit1, noteA, noteB]);
      const cpV1 = await signCp(stateV1, 1, T0 + 400, "host", host1);
      const verV1 = await verifyCheckpoint({ state: stateV1, checkpoint: cpV1 });
      expect(verV1.ok).toBe(true);
      if (!verV1.ok) return;
      const pinV1 = verV1.value.nextPin;
      expect(pinV1.permanentNonBranchCount).toBe(2);
      expect(pinV1.activePolicyDigest).toBe(incDigest);
      expect(pinV1.refs["main"]).toBe(await digestOf(commit1));

      // POC-B: current host key signs v2 (and v20) over truncated inception-only state -> REJECTED!
      const truncatedState = await verifyToState([inc]);
      const cpV2Rollback = await signCp(truncatedState, 2, T0 + 500, "host", host1, pinV1.checkpointDigest);
      const rollbackRes = await verifyCheckpoint({
        state: truncatedState,
        checkpoint: cpV2Rollback,
        pinnedCheckpoint: pinV1,
      });
      expect(rollbackRes.ok).toBe(false);
      if (!rollbackRes.ok) expect(rollbackRes.error.code).toBe("HeadMismatch");

      const cpV20Jump = await signCp(truncatedState, 20, T0 + 600, "host", host1, "a".repeat(64));
      const jumpRes = await verifyCheckpoint({
        state: truncatedState,
        checkpoint: cpV20Jump,
        pinnedCheckpoint: pinV1,
      });
      expect(jumpRes.ok).toBe(false);
      if (!jumpRes.ok) expect(jumpRes.error.code).toBe("HeadMismatch");

      // BEDS-25 M-1: drop noteA, add noteC (same count=2!) under v2 chained and v3 jump -> REJECTED (DigestMismatch)!
      const omittedState = await verifyToState([inc, commit1, noteB, noteC]);
      const cpV2Omit = await signCp(omittedState, 2, T0 + 700, "host", host1, pinV1.checkpointDigest);
      const omitV2Res = await verifyCheckpoint({
        state: omittedState,
        checkpoint: cpV2Omit,
        pinnedCheckpoint: pinV1,
      });
      expect(omitV2Res.ok).toBe(false);
      if (!omitV2Res.ok) expect(omitV2Res.error.code).toBe("DigestMismatch");

      const cpV3Omit = await signCp(omittedState, 3, T0 + 800, "host", host1, "f".repeat(64));
      const omitV3Res = await verifyCheckpoint({
        state: omittedState,
        checkpoint: cpV3Omit,
        pinnedCheckpoint: pinV1,
      });
      expect(omitV3Res.ok).toBe(false);
      if (!omitV3Res.ok) expect(omitV3Res.error.code).toBe("DigestMismatch");

      // POC-B2: rotate checkpoint key from host -> host2 (revoking host), pin v2, then revoked host signs v3 over pre-rotation state -> REJECTED!
      const policy2: Policy = {
        ...policy1,
        signers: {
          ...policy1.signers,
          host: { ...policy1.signers["host"]!, revoked: true, revokedAt: T0 + 900 },
          host2: { id: "host2", algorithm: "ed25519", public_key: host2.publicKeyBase64Url, roles: ["observer"] },
        },
        checkpointPolicy: { signerIds: ["host2"], k: 1 },
      };
      const pol2Art = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "policy",
          bedstone_id: bedstoneId,
          ref: "policy",
          parents: [incDigest],
          policy_ref: incDigest,
          signed_at: T0 + 900,
          policy: policy2,
          reason: "Rotate compromised checkpoint key",
        } satisfies PolicyManifestUnsigned,
        founder,
        "founder",
      );
      const stateV2 = await verifyToState([inc, commit1, noteA, noteB, pol2Art]);
      const cpV2Honest = await signCp(stateV2, 2, T0 + 1000, "host2", host2, pinV1.checkpointDigest);
      const verV2 = await verifyCheckpoint({
        state: stateV2,
        checkpoint: cpV2Honest,
        pinnedCheckpoint: pinV1,
      });
      expect(verV2.ok).toBe(true);
      if (!verV2.ok) return;
      const pinV2 = verV2.value.nextPin;

      // Revoked host key signs v3 over pre-rotation stateV1 (where host was still unrevoked!) -> BLOCKED by activePolicyDigest ancestry check!
      const cpV3RevokedRollback = await signCp(stateV1, 3, T0 + 1100, "host", host1, pinV2.checkpointDigest);
      const revokedRollbackRes = await verifyCheckpoint({
        state: stateV1,
        checkpoint: cpV3RevokedRollback,
        pinnedCheckpoint: pinV2,
      });
      expect(revokedRollbackRes.ok).toBe(false);
      if (!revokedRollbackRes.ok) {
        expect(revokedRollbackRes.error.code).toBe("HeadMismatch");
      }

      // Direct pure witness check: verifyStateExtendsPin accepts valid extension and rejects rollback
      const stateV3 = await verifyToState([inc, commit1, noteA, noteB, pol2Art, noteC]);
      expect((await verifyStateExtendsPin(stateV3, pinV2)).ok).toBe(true);
      expect((await verifyStateExtendsPin(stateV1, pinV2)).ok).toBe(false);
    });

    it("POC-C / V02-04 / I-3 / I-4 inverted: blocks keyless reordering of ticket_deltas & alerts, blocks dangling or cross-author delegated resolves_alert, and enforces requireTimestampProof", async () => {
      const founder = await generateEd25519KeyPair();
      const host = await generateEd25519KeyPair();
      const issuer = await generateEd25519KeyPair();
      const delKey = await generateEd25519KeyPair();
      const blobs = createMemoryBlobStore();

      const policy: Policy = {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter", "contributor"] },
          host: { id: "host", algorithm: "ed25519", public_key: host.publicKeyBase64Url, roles: ["observer"] },
          issuer: {
            id: "issuer",
            algorithm: "ed25519",
            public_key: issuer.publicKeyBase64Url,
            roles: ["observer"],
            delegation: { allowedKinds: ["alert"], maxTtlMs: 300_000 },
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        checkpointPolicy: { signerIds: ["host"], k: 1 },
      };

      const inc = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: T0,
          rp_id: RP_ID,
          allowed_origins: [ORIGIN],
          policy,
        } satisfies InceptionManifestUnsigned,
        founder,
        "founder",
      );
      const incDigest = await digestOf(inc);
      const bedstoneId = formatBedstoneId(incDigest);

      const d1 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 100,
          ticket_id: "SEC-1",
          title: "v1",
          status: "open",
        } satisfies TicketDeltaManifestUnsigned,
        founder,
        "founder",
      );
      const d1Digest = await digestOf(d1);
      const d2 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 200,
          ticket_id: "SEC-1",
          prev_ticket_delta: d1Digest,
          title: "v2",
          status: "in_progress",
        } satisfies TicketDeltaManifestUnsigned,
        founder,
        "founder",
      );
      const d3 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 300,
          ticket_id: "SEC-1",
          title: "v3",
          status: "resolved",
        } satisfies TicketDeltaManifestUnsigned,
        founder,
        "founder",
      );
      const a1 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "alert",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 400,
          severity: "critical",
          code: "BREACH",
          message: "Founder critical alert",
          target_digests: [incDigest],
        } satisfies AlertManifestUnsigned,
        founder,
        "founder",
      );
      const a1Digest = await digestOf(a1);
      const a2 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "alert",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 500,
          severity: "info",
          code: "RESOLVED",
          message: "Resolved by founder",
          target_digests: [incDigest],
          resolves_alert: a1Digest,
        } satisfies AlertManifestUnsigned,
        founder,
        "founder",
      );

      const honest = await verifyRepository({ artifacts: [inc, d1, d2, d3, a1, a2] }, { ports: { blobs } });
      expect(honest.ok).toBe(true);
      if (!honest.ok) return;

      const cpU = await buildUnsignedCheckpoint(honest.value, { checkpointVersion: 1, signedAt: T0 + 600 });
      expect(cpU.ok).toBe(true);
      if (!cpU.ok) return;
      const cp = await signCheckpoint(cpU.value, "host", host.privateKey);
      expect(cp.ok).toBe(true);
      if (!cp.ok) return;
      const verHonest = await verifyCheckpoint({ state: honest.value, checkpoint: cp.value });
      expect(verHonest.ok).toBe(true);
      if (!verHonest.ok) return;

      // V02-04 / F-3: Reorder [d1, d3, d2] -> checkpoint MUST fail with DigestMismatch!
      const reorderedTickets = await verifyRepository({ artifacts: [inc, d1, d3, d2, a1, a2] }, { ports: { blobs } });
      expect(reorderedTickets.ok).toBe(true);
      if (!reorderedTickets.ok) return;
      const verReordered = await verifyCheckpoint({
        state: reorderedTickets.value,
        checkpoint: cp.value,
        pinnedCheckpoint: verHonest.value.nextPin,
      });
      expect(verReordered.ok).toBe(false);
      if (!verReordered.ok) expect(verReordered.error.code).toBe("DigestMismatch");

      // F-3: Reorder [a2, a1] -> fails verifyRepository immediately because resolves_alert doesn't exist yet!
      const reorderedAlerts = await verifyRepository({ artifacts: [inc, d1, d2, d3, a2, a1] }, { ports: { blobs } });
      expect(reorderedAlerts.ok).toBe(false);
      if (!reorderedAlerts.ok) expect(reorderedAlerts.error.code).toBe("BindingMismatch");

      // resolves_alert pointing at non-alert artifact (d1) -> BindingMismatch
      const badResolves = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "alert",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 550,
          severity: "info",
          code: "BAD",
          message: "Bad target",
          target_digests: [incDigest],
          resolves_alert: d1Digest,
        } satisfies AlertManifestUnsigned,
        founder,
        "founder",
      );
      const badResolvesRes = await verifyArtifact({ artifact: badResolves, state: honest.value });
      expect(badResolvesRes.ok).toBe(false);
      if (!badResolvesRes.ok) expect(badResolvesRes.error.code).toBe("BindingMismatch");

      // I-3: Delegated alert cannot resolve founder's alert, CAN resolve its own alert
      const certU: DelegationCertificateUnsigned = {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: bedstoneId,
        issuer_id: "issuer",
        policy_ref: incDigest,
        delegate_id: "bot-alert",
        delegate_algorithm: "ed25519",
        delegate_public_key: delKey.publicKeyBase64Url,
        allowed_kinds: ["alert"],
        issued_at: T0 + 100,
        not_before: T0 + 100,
        not_after: T0 + 100_000,
      };
      const cert = await signDelegationCertificate(issuer.privateKey, certU);
      expect(cert.ok).toBe(true);
      if (!cert.ok) return;

      const delResolveFounderU: AlertManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "alert",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: T0 + 560,
        severity: "info",
        code: "SILENCE",
        message: "Delegate tries to silence founder alert",
        target_digests: [incDigest],
        resolves_alert: a1Digest,
      };
      const delSig1 = await signArtifactWithDelegation(delKey.privateKey, cert.value, delResolveFounderU as unknown as Record<string, unknown>);
      expect(delSig1.ok).toBe(true);
      if (!delSig1.ok) return;
      const silenceRes = await verifyArtifact({
        artifact: { ...delResolveFounderU, signatures: [delSig1.value] },
        state: honest.value,
      });
      expect(silenceRes.ok).toBe(false);
      if (!silenceRes.ok) expect(silenceRes.error.code).toBe("InsufficientRole");

      // Delegate raises own alert then resolves own alert -> ACCEPTED
      const delOwnU: AlertManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "alert",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: T0 + 570,
        severity: "low",
        code: "BOT_WARN",
        message: "Delegate own alert",
        target_digests: [incDigest],
      };
      const delSig2 = await signArtifactWithDelegation(delKey.privateKey, cert.value, delOwnU as unknown as Record<string, unknown>);
      expect(delSig2.ok).toBe(true);
      if (!delSig2.ok) return;
      const ownRes = await verifyArtifact({
        artifact: { ...delOwnU, signatures: [delSig2.value] },
        state: honest.value,
      });
      expect(ownRes.ok).toBe(true);
      if (!ownRes.ok) return;

      const delResolveOwnU: AlertManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "alert",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: T0 + 580,
        severity: "info",
        code: "BOT_OK",
        message: "Delegate resolves own alert",
        target_digests: [incDigest],
        resolves_alert: ownRes.value.entry.digest,
      };
      const delSig3 = await signArtifactWithDelegation(delKey.privateKey, cert.value, delResolveOwnU as unknown as Record<string, unknown>);
      expect(delSig3.ok).toBe(true);
      if (!delSig3.ok) return;
      const ownResolvedRes = await verifyArtifact({
        artifact: { ...delResolveOwnU, signatures: [delSig3.value] },
        state: ownRes.value.state,
      });
      expect(ownResolvedRes.ok).toBe(true);

      // I-4: requireTimestampProof: true rejects checkpoint omitting timestamp_proof
      const reqTsRes = await verifyCheckpoint(
        { state: honest.value, checkpoint: cp.value },
        { requireTimestampProof: true },
      );
      expect(reqTsRes.ok).toBe(false);
      if (!reqTsRes.ok) {
        expect(reqTsRes.error.code).toBe("BindingMismatch");
        expect(reqTsRes.error.field).toBe("timestamp_proof");
      }
    });
  });

  describe("V02-01, V02-02, V02-05 (DeepSeek): deviceBoundOnly floor, kindRoles.approval gate eligibility, temporal satisfiability", () => {
    it("V02-01 (DBO-GATE-BYPASS inverted): repo-wide policy.deviceBoundOnly=true blocks BE=1 synced WebAuthn gate approvals even when gate.deviceBoundOnly is unset", async () => {
      const founder = await generateEd25519KeyPair();
      const stager = await generateEd25519KeyPair();
      const waApprover = await generateP256KeyPair();
      const blobs = createMemoryBlobStore();
      const init = await makeTree({ "README.md": "init\n" }, blobs);
      const next = await makeTree({ "README.md": "next\n" }, blobs);

      const policy1: Policy = {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
          stager: { id: "stager", algorithm: "ed25519", public_key: stager.publicKeyBase64Url, roles: ["stage"] },
          "wa-approver": {
            id: "wa-approver",
            algorithm: "webauthn-es256",
            public_key: waApprover.publicKeyJwk,
            roles: ["approver"],
            approvalScopes: ["release"],
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
        deviceBoundOnly: false,
        approvalGates: [{ scope: "release", k: 1, requireWebAuthn: true, refs: ["main"] }],
      };

      const inc = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: T0,
          rp_id: RP_ID,
          allowed_origins: [ORIGIN],
          policy: policy1,
          initial_tree: init.tree,
          tree_digest: init.treeDigest,
        } satisfies InceptionManifestUnsigned,
        founder,
        "founder",
      );
      const incDigest = await digestOf(inc);
      const bedstoneId = formatBedstoneId(incDigest);

      const stage = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "stage",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          stage_id: "s-1",
          base_commit: incDigest,
          parents: [incDigest],
          signed_at: T0 + 100,
          tree: next.tree,
          tree_digest: next.treeDigest,
          summary: "Release change",
          target_ref: "main",
        } satisfies StageManifestUnsigned,
        stager,
        "stager",
      );
      const stageDigest = await digestOf(stage);

      // Synced passkey (BE=1) approval created under P1 (deviceBoundOnly: false)
      const appU: ApprovalManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "approval",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: T0 + 200,
        target_digest: stageDigest,
        decision: "approved",
        scope: "release",
      };
      const syncedSig = await signArtifactWebAuthn(waApprover.privateKey, appU, {
        rpId: RP_ID,
        origin: ORIGIN,
        signerId: "wa-approver",
        be: true,
        bs: true,
      });
      const syncedApp: SignedArtifact = { ...appU, signatures: [syncedSig] };
      const syncedAppDigest = await digestOf(syncedApp);

      // Policy P2 turns on repo-wide deviceBoundOnly: true (gate.deviceBoundOnly still omitted)
      const pol2 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "policy",
          bedstone_id: bedstoneId,
          ref: "policy",
          parents: [incDigest],
          policy_ref: incDigest,
          signed_at: T0 + 300,
          policy: { ...policy1, deviceBoundOnly: true },
        } satisfies PolicyManifestUnsigned,
        founder,
        "founder",
      );

      const stateRes = await verifyRepository(
        { artifacts: [inc, stage, syncedApp, pol2] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(stateRes.ok).toBe(true);
      if (!stateRes.ok) return;

      const gates = evaluateStageGates(stateRes.value, stageDigest, "main");
      expect(gates.ok).toBe(true);
      if (gates.ok) {
        expect(gates.value.ready).toBe(false);
        expect(gates.value.gates[0]?.deviceBoundOnly).toBe(true);
        expect(gates.value.gates[0]?.requireWebAuthn).toBe(true);
      }

      const promo = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 400,
          stage_digest: stageDigest,
          tree_digest: next.treeDigest,
          approval_digests: [syncedAppDigest],
        } satisfies PromoteManifestUnsigned,
        founder,
        "founder",
      );
      const promoRes = await verifyArtifact(
        { artifact: promo, state: stateRes.value },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(promoRes.ok).toBe(false);
      if (!promoRes.ok) {
        expect(promoRes.error.code).toBe("DeviceBoundKeyRequired");
      }
    });

    it("V02-02 & V02-05 inverted: intersects gate.roles with kindRoles.approval and checks temporal satisfiability at signed_at", async () => {
      const founder = await generateEd25519KeyPair();
      const appA = await generateEd25519KeyPair();
      const stewS = await generateEd25519KeyPair();
      const watchW = await generateEd25519KeyPair();
      const cp1 = await generateEd25519KeyPair();

      // V02-02 Case 1: steward cannot sign approval under default kindRoles.approval -> k=2 is unsatisfiable!
      const unsatGatePolicy: Policy = {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
          "app-a": { id: "app-a", algorithm: "ed25519", public_key: appA.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["x"] },
          "stew-s": { id: "stew-s", algorithm: "ed25519", public_key: stewS.publicKeyBase64Url, roles: ["steward"], approvalScopes: ["x"] },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        approvalGates: [{ scope: "x", k: 2, roles: ["approver", "steward"], refs: ["main"] }],
      };
      expect(validatePolicy(unsatGatePolicy).ok).toBe(false);

      // V02-02 Case 2: emergency revocation cannot revoke sole runtime-capable approver even if steward has scope
      const basePolicy: Policy = {
        ...unsatGatePolicy,
        signers: {
          ...unsatGatePolicy.signers,
          "watch-w": { id: "watch-w", algorithm: "ed25519", public_key: watchW.publicKeyBase64Url, roles: ["observer"] },
        },
        emergencyRevocation: { k: 1, roles: ["observer"] },
        approvalGates: [{ scope: "x", k: 1, roles: ["approver", "steward"], refs: ["main"] }],
      };
      const inc = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: T0,
          rp_id: RP_ID,
          allowed_origins: [ORIGIN],
          policy: basePolicy,
        } satisfies InceptionManifestUnsigned,
        founder,
        "founder",
      );
      const incDigest = await digestOf(inc);
      const state0 = await verifyRepository({ artifacts: [inc] });
      expect(state0.ok).toBe(true);
      if (!state0.ok) return;

      const emergRevoke = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "policy",
          bedstone_id: formatBedstoneId(incDigest),
          ref: "policy",
          parents: [incDigest],
          policy_ref: incDigest,
          signed_at: T0 + 100,
          policy: {
            ...basePolicy,
            signers: {
              ...basePolicy.signers,
              "app-a": { ...basePolicy.signers["app-a"]!, revoked: true, revokedAt: T0 + 100 },
            },
          },
        } satisfies PolicyManifestUnsigned,
        watchW,
        "watch-w",
      );
      const emergRes = await verifyArtifact({ artifact: emergRevoke, state: state0.value });
      expect(emergRes.ok).toBe(false);

      // V02-05: policy with revokedAt <= signed_at on gate approver or notAfter < signed_at on checkpoint signer -> InvalidManifest
      const expiredGatePolicy: Policy = {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
          "app-a": { id: "app-a", algorithm: "ed25519", public_key: appA.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["release"], revokedAt: 1 },
          "cp-1": { id: "cp-1", algorithm: "ed25519", public_key: cp1.publicKeyBase64Url, roles: ["observer"], notAfter: 5 },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        approvalGates: [{ scope: "release", k: 1, refs: ["main"] }],
        checkpointPolicy: { signerIds: ["cp-1"], k: 1 },
      };
      expect(validatePolicy(expiredGatePolicy, "$.policy", T0).ok).toBe(false);
      const badInc = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: T0,
          rp_id: RP_ID,
          allowed_origins: [ORIGIN],
          policy: expiredGatePolicy,
        } satisfies InceptionManifestUnsigned,
        founder,
        "founder",
      );
      const badIncRes = await verifyRepository({ artifacts: [badInc] });
      expect(badIncRes.ok).toBe(false);
      if (!badIncRes.ok) expect(badIncRes.error.code).toBe("InvalidManifest");
    });
  });

  describe("F-5 (MEDIUM): Ungated approval-backed promotionQuorum (Rule 8) enforces pathRules & unscoped-only", () => {
    it("POC-E inverted: rejects co-signer approval violating pathRules or carrying a scope", async () => {
      const sKey = await generateEd25519KeyPair();
      const pKey = await generateEd25519KeyPair();
      const stager = await generateEd25519KeyPair();
      const blobs = createMemoryBlobStore();
      const init = await makeTree({ "README.md": "init\n" }, blobs);
      const infraTree = await makeTree(
        { "README.md": "init\n", "infra/deploy.yml": "env: prod\n" },
        blobs,
      );

      const policy: Policy = {
        signers: {
          S: { id: "S", algorithm: "ed25519", public_key: sKey.publicKeyBase64Url, roles: ["promoter", "steward"] },
          P: { id: "P", algorithm: "ed25519", public_key: pKey.publicKeyBase64Url, roles: ["promoter"] },
          stager: { id: "stager", algorithm: "ed25519", public_key: stager.publicKeyBase64Url, roles: ["stage"] },
        },
        promotionQuorum: { k: 2, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
        pathRules: [{ prefix: "infra/", allowedRoles: ["steward"] }],
      };

      const inc = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: T0,
          rp_id: RP_ID,
          allowed_origins: [ORIGIN],
          policy,
          initial_tree: init.tree,
          tree_digest: init.treeDigest,
        } satisfies InceptionManifestUnsigned,
        sKey,
        "S",
      );
      const incDigest = await digestOf(inc);
      const bedstoneId = formatBedstoneId(incDigest);

      const stage = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "stage",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          stage_id: "infra-1",
          base_commit: incDigest,
          parents: [incDigest],
          signed_at: T0 + 100,
          tree: infraTree.tree,
          tree_digest: infraTree.treeDigest,
          summary: "Infra change",
          target_ref: "main",
        } satisfies StageManifestUnsigned,
        stager,
        "stager",
      );
      const stageDigest = await digestOf(stage);

      // P lacks "steward" role for infra/ — both scoped AND unscoped approvals from P must NOT satisfy Rule 8!
      const pScopedApp = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 200,
          target_digest: stageDigest,
          decision: "approved",
          scope: "docs-only",
        } satisfies ApprovalManifestUnsigned,
        pKey,
        "P",
      );
      const pUnscopedApp = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "approval",
          bedstone_id: bedstoneId,
          policy_ref: incDigest,
          parents: [incDigest],
          signed_at: T0 + 210,
          target_digest: stageDigest,
          decision: "approved",
        } satisfies ApprovalManifestUnsigned,
        pKey,
        "P",
      );

      const state = await verifyRepository(
        { artifacts: [inc, stage, pScopedApp, pUnscopedApp] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(state.ok).toBe(true);
      if (!state.ok) return;

      const promoScoped = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 300,
          stage_digest: stageDigest,
          tree_digest: infraTree.treeDigest,
          approval_digests: [await digestOf(pScopedApp)],
        } satisfies PromoteManifestUnsigned,
        sKey,
        "S",
      );
      const r1 = await verifyArtifact({ artifact: promoScoped, state: state.value }, { verifyBlobs: true, ports: { blobs } });
      expect(r1.ok).toBe(false);
      if (!r1.ok) expect(r1.error.code).toBe("QuorumNotMet");

      const promoUnscoped = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "promote",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 310,
          stage_digest: stageDigest,
          tree_digest: infraTree.treeDigest,
          approval_digests: [await digestOf(pUnscopedApp)],
        } satisfies PromoteManifestUnsigned,
        sKey,
        "S",
      );
      const r2 = await verifyArtifact({ artifact: promoUnscoped, state: state.value }, { verifyBlobs: true, ports: { blobs } });
      expect(r2.ok).toBe(false);
      if (!r2.ok) expect(r2.error.code).toBe("QuorumNotMet");
    });
  });

  describe("F-6 + Delegation Hardening: no delegate_id impersonation, no issuer-window widening, stage pinning attenuation", () => {
    it("rejects delegate_id matching registered signer, issuer-window widening, and base_commit/max_stage_ttl_ms escapes", async () => {
      const founder = await generateEd25519KeyPair();
      const secLead = await generateEd25519KeyPair();
      const issuer = await generateEd25519KeyPair();
      const delegate = await generateEd25519KeyPair();
      const blobs = createMemoryBlobStore();
      const init = await makeTree({ "src/a.ts": "export const a = 1;\n" }, blobs);
      const next = await makeTree({ "src/a.ts": "export const a = 2;\n" }, blobs);

      const basePolicy: Policy = {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
          "sec-lead": { id: "sec-lead", algorithm: "ed25519", public_key: secLead.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["security"] },
          issuer: {
            id: "issuer",
            algorithm: "ed25519",
            public_key: issuer.publicKeyBase64Url,
            roles: ["observer"],
            notBefore: T0,
            notAfter: T0 + 100_000,
            delegation: {
              allowedKinds: ["stage", "note"],
              maxTtlMs: 200_000,
              maxStageTtlMs: 30_000,
            },
          },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
      };

      const inc = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "inception",
          signed_at: T0,
          rp_id: RP_ID,
          allowed_origins: [ORIGIN],
          policy: basePolicy,
          initial_tree: init.tree,
          tree_digest: init.treeDigest,
        } satisfies InceptionManifestUnsigned,
        founder,
        "founder",
      );
      const incDigest = await digestOf(inc);
      const bedstoneId = formatBedstoneId(incDigest);

      const c2 = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "commit",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [incDigest],
          signed_at: T0 + 50,
          tree: next.tree,
          tree_digest: next.treeDigest,
          message: "second commit",
        } satisfies CommitManifestUnsigned,
        founder,
        "founder",
      );
      const c2Digest = await digestOf(c2);

      // Pin issuer allowedBaseCommits to [c2Digest]
      const polPinned = await signEd(
        {
          format: FORMAT_VERSION,
          kind: "policy",
          bedstone_id: bedstoneId,
          ref: "policy",
          parents: [incDigest],
          policy_ref: incDigest,
          signed_at: T0 + 100,
          policy: {
            ...basePolicy,
            signers: {
              ...basePolicy.signers,
              issuer: {
                ...basePolicy.signers["issuer"]!,
                delegation: {
                  allowedKinds: ["stage", "note"],
                  maxTtlMs: 200_000,
                  allowedBaseCommits: [c2Digest],
                  maxStageTtlMs: 30_000,
                },
              },
            },
          },
        } satisfies PolicyManifestUnsigned,
        founder,
        "founder",
      );
      const polPinnedDigest = await digestOf(polPinned);

      const stateRes = await verifyRepository(
        { artifacts: [inc, c2, polPinned] },
        { verifyBlobs: true, ports: { blobs } },
      );
      expect(stateRes.ok).toBe(true);
      if (!stateRes.ok) return;
      const state = stateRes.value;

      // 1. F-6: delegate_id = "sec-lead" (registered signer!) -> BindingMismatch
      const impCert = await signDelegationCertificate(issuer.privateKey, {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: bedstoneId,
        issuer_id: "issuer",
        policy_ref: polPinnedDigest,
        delegate_id: "sec-lead",
        delegate_algorithm: "ed25519",
        delegate_public_key: delegate.publicKeyBase64Url,
        allowed_kinds: ["note"],
        allowed_base_commits: [c2Digest],
        max_stage_ttl_ms: 30_000,
        issued_at: T0 + 200,
        not_before: T0 + 200,
        not_after: T0 + 50_000,
      });
      expect(impCert.ok).toBe(true);
      if (!impCert.ok) return;
      const noteU: NoteManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: bedstoneId,
        policy_ref: polPinnedDigest,
        parents: [polPinnedDigest],
        signed_at: T0 + 300,
        body: "Impersonated note",
      };
      const impSig = await signArtifactWithDelegation(delegate.privateKey, impCert.value, noteU as unknown as Record<string, unknown>);
      expect(impSig.ok).toBe(true);
      if (!impSig.ok) return;
      const impRes = await verifyArtifact({ artifact: { ...noteU, signatures: [impSig.value] }, state });
      expect(impRes.ok).toBe(false);
      if (!impRes.ok) expect(impRes.error.code).toBe("BindingMismatch");

      // 2. Issuer-window widening: cert.not_after (T0 + 150_000) > issuer.notAfter (T0 + 100_000) -> KeyExpired
      const wideCert = await signDelegationCertificate(issuer.privateKey, {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: bedstoneId,
        issuer_id: "issuer",
        policy_ref: polPinnedDigest,
        delegate_id: "worker-wide",
        delegate_algorithm: "ed25519",
        delegate_public_key: delegate.publicKeyBase64Url,
        allowed_kinds: ["note"],
        allowed_base_commits: [c2Digest],
        max_stage_ttl_ms: 30_000,
        issued_at: T0 + 200,
        not_before: T0 + 200,
        not_after: T0 + 150_000,
      });
      expect(wideCert.ok).toBe(true);
      if (!wideCert.ok) return;
      const wideSig = await signArtifactWithDelegation(delegate.privateKey, wideCert.value, noteU as unknown as Record<string, unknown>);
      expect(wideSig.ok).toBe(true);
      if (!wideSig.ok) return;
      const wideRes = await verifyArtifact({ artifact: { ...noteU, signatures: [wideSig.value] }, state });
      expect(wideRes.ok).toBe(false);
      if (!wideRes.ok) expect(wideRes.error.code).toBe("KeyExpired");

      // 3. Stage pinning attenuation: valid cert with allowed_base_commits=[c2Digest], max_stage_ttl_ms=20_000
      const pinnedCert = await signDelegationCertificate(issuer.privateKey, {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: bedstoneId,
        issuer_id: "issuer",
        policy_ref: polPinnedDigest,
        delegate_id: "worker-pinned",
        delegate_algorithm: "ed25519",
        delegate_public_key: delegate.publicKeyBase64Url,
        allowed_kinds: ["stage"],
        allowed_base_commits: [c2Digest],
        max_stage_ttl_ms: 20_000,
        issued_at: T0 + 200,
        not_before: T0 + 200,
        not_after: T0 + 50_000,
      });
      expect(pinnedCert.ok).toBe(true);
      if (!pinnedCert.ok) return;

      // Wrong base_commit (incDigest instead of c2Digest) -> InsufficientRole
      const wrongBaseU: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: polPinnedDigest,
        stage_id: "s-wrong-base",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + 300,
        tree: next.tree,
        tree_digest: next.treeDigest,
        summary: "Wrong base",
        ttl_ms: 10_000,
      };
      const wbSig = await signArtifactWithDelegation(delegate.privateKey, pinnedCert.value, wrongBaseU as unknown as Record<string, unknown>);
      expect(wbSig.ok).toBe(true);
      if (!wbSig.ok) return;
      const wbRes = await verifyArtifact({ artifact: { ...wrongBaseU, signatures: [wbSig.value] }, state }, { verifyBlobs: true, ports: { blobs } });
      expect(wbRes.ok).toBe(false);
      if (!wbRes.ok) expect(wbRes.error.code).toBe("InsufficientRole");

      // Excessive ttl_ms (25_000 > 20_000) -> InsufficientRole
      const bigTtlU: StageManifestUnsigned = {
        ...wrongBaseU,
        stage_id: "s-big-ttl",
        base_commit: c2Digest,
        parents: [c2Digest],
        ttl_ms: 25_000,
      };
      const btSig = await signArtifactWithDelegation(delegate.privateKey, pinnedCert.value, bigTtlU as unknown as Record<string, unknown>);
      expect(btSig.ok).toBe(true);
      if (!btSig.ok) return;
      const btRes = await verifyArtifact({ artifact: { ...bigTtlU, signatures: [btSig.value] }, state }, { verifyBlobs: true, ports: { blobs } });
      expect(btRes.ok).toBe(false);
      if (!btRes.ok) expect(btRes.error.code).toBe("InsufficientRole");

      // Missing ttl_ms when max_stage_ttl_ms is set -> InsufficientRole
      const noTtlU: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: polPinnedDigest,
        stage_id: "s-no-ttl",
        base_commit: c2Digest,
        parents: [c2Digest],
        signed_at: T0 + 300,
        tree: next.tree,
        tree_digest: next.treeDigest,
        summary: "No ttl",
      };
      const ntSig = await signArtifactWithDelegation(delegate.privateKey, pinnedCert.value, noTtlU as unknown as Record<string, unknown>);
      expect(ntSig.ok).toBe(true);
      if (!ntSig.ok) return;
      const ntRes = await verifyArtifact({ artifact: { ...noTtlU, signatures: [ntSig.value] }, state }, { verifyBlobs: true, ports: { blobs } });
      expect(ntRes.ok).toBe(false);
      if (!ntRes.ok) expect(ntRes.error.code).toBe("InsufficientRole");

      // Matching base_commit + ttl_ms <= 20_000 -> ACCEPTED!
      const okStageU: StageManifestUnsigned = {
        ...bigTtlU,
        stage_id: "s-ok",
        ttl_ms: 15_000,
      };
      const okSig = await signArtifactWithDelegation(delegate.privateKey, pinnedCert.value, okStageU as unknown as Record<string, unknown>);
      expect(okSig.ok).toBe(true);
      if (!okSig.ok) return;
      const okRes = await verifyArtifact({ artifact: { ...okStageU, signatures: [okSig.value] }, state }, { verifyBlobs: true, ports: { blobs } });
      expect(okRes.ok).toBe(true);
    });
  });
});
