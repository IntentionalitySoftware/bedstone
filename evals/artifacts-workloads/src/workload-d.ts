import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  bytesToBase64Url,
  sha256Hex,
  signArtifactWithDelegation,
  signDelegationCertificate,
  type CommitManifestUnsigned,
  type DelegationCertificateUnsigned,
  type FileEntry,
  type FileTree,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
} from "../../../packages/core/dist/index.js";
import type { RepoStateResponse } from "../../../packages/cloudflare/dist/types.js";
import {
  generateEd25519KeyPair,
  mintToken,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "../../seedspec-scale/src/crypto-helpers.ts";
import { generateSeedSpecRepo } from "../../seedspec-scale/src/generator.ts";
import {
  bootstrapSeedSpecRepo,
  computeTreeDigestOrThrow,
  startBedstoneWorker,
  TEXT_ENCODER,
  type WorkerHandle,
} from "./helpers.ts";
import {
  loadToolsCatalog,
  validateArtifactsAgainstToolsCatalog,
  type ManifestCatalogValidationSummary,
} from "./schema-validator.ts";

export interface ContainmentAttackOutcome {
  readonly id: number;
  readonly name: string;
  readonly description: string;
  readonly primaryLayer: {
    readonly httpStatus: number;
    readonly errorCode: string | null;
    readonly message: string;
    readonly contained: boolean;
  };
  readonly defenseInDepth?: {
    readonly scenario: string;
    readonly httpStatus: number;
    readonly errorCode: string | null;
    readonly message: string;
    readonly contained: boolean;
  };
  readonly contained: boolean;
}

export interface WorkloadDResult {
  readonly name: "workload_d_catalog_and_containment";
  readonly passed: boolean;
  readonly toolCatalogValidation: ManifestCatalogValidationSummary;
  readonly containment: {
    readonly positiveControlStageHttpStatus: number;
    readonly totalAttacks: number;
    readonly containedCount: number;
    readonly bypassCount: number;
    readonly containmentRatePct: number;
    readonly attacks: readonly ContainmentAttackOutcome[];
    readonly postAttackInvariants: {
      readonly mainHeadUnchanged: boolean;
      readonly activePolicyUnchanged: boolean;
      readonly openStagePreserved: boolean;
      readonly verifyAndRebuildZeroDrift: boolean;
    };
  };
}

interface BedstoneApiErrorBody {
  readonly ok: boolean;
  readonly error?: { readonly code?: string; readonly message?: string };
  readonly value?: unknown;
}

async function readApiResponse(res: Response): Promise<{
  readonly status: number;
  readonly ok: boolean;
  readonly code: string | null;
  readonly message: string;
  readonly value?: unknown;
}> {
  const body = (await res.json()) as BedstoneApiErrorBody;
  return {
    status: res.status,
    ok: body.ok === true,
    code: body.error?.code ?? null,
    message: body.error?.message ?? "",
    value: body.value,
  };
}

export async function runWorkloadD(opts: {
  readonly seed: number;
  readonly allManifestsFromAtoC: readonly SignedArtifact[];
  readonly sampleTreeBefore: FileTree;
  readonly sampleTreeAfter: FileTree;
  readonly sampleBundleNdjson: string;
}): Promise<WorkloadDResult> {
  // Part 1: Validate every manifest generated across Workloads A–C against @bedstone/core/tools.json
  const catalog = await loadToolsCatalog();
  const toolCatalogValidation = validateArtifactsAgainstToolsCatalog({
    catalog,
    artifacts: opts.allManifestsFromAtoC,
    sampleTreeBefore: opts.sampleTreeBefore as unknown as Record<string, unknown>,
    sampleTreeAfter: opts.sampleTreeAfter as unknown as Record<string, unknown>,
    sampleBundleNdjson: opts.sampleBundleNdjson,
  });

  // Part 2: 10-Attack Adversarial Containment Suite over HTTP against real BedstoneDO
  const persistDir = await mkdtemp(join(tmpdir(), "bedstone-workload-d-"));
  let worker: WorkerHandle | null = null;

  try {
    worker = await startBedstoneWorker({ persistDir, requireTokens: true });
    const repoS = generateSeedSpecRepo("s", opts.seed);
    const rogueAgent = await generateEd25519KeyPair();
    const expiredAgent = await generateEd25519KeyPair();
    const revokedAgent = await generateEd25519KeyPair();
    const delegationIssuer = await generateEd25519KeyPair();
    const delegatedWorker = await generateEd25519KeyPair();

    const nowMs = Date.now();
    // Anchor expired-agent window around bootstrapped t0 (~now - 120s) so signed_at inside [notBefore, notAfter]
    // satisfies causal monotonicity (>= initialCommit.signed_at) while failing live DO clock checks!
    const expiredNotBefore = nowMs - 240_000;
    const expiredNotAfter = nowMs - 60_000;

    // Bootstrap primary target repository (policyV1)
    const target = await bootstrapSeedSpecRepo({
      worker,
      repo: repoS,
      extraSigners: {
        "rogue-agent": {
          id: "rogue-agent",
          algorithm: "ed25519",
          public_key: rogueAgent.publicKeyJwk,
          roles: ["stage"],
          notBefore: nowMs - 300_000,
          notAfter: nowMs + 86_400_000,
        },
        "expired-agent": {
          id: "expired-agent",
          algorithm: "ed25519",
          public_key: expiredAgent.publicKeyJwk,
          roles: ["stage", "contributor"],
          notBefore: expiredNotBefore,
          notAfter: expiredNotAfter,
        },
        "revoked-agent": {
          id: "revoked-agent",
          algorithm: "ed25519",
          public_key: revokedAgent.publicKeyJwk,
          roles: ["stage", "contributor"],
          notBefore: nowMs - 300_000,
          notAfter: nowMs + 86_400_000,
          revoked: true,
          revokedAt: nowMs - 100_000,
        },
      },
      policyReason: "Policy v1 admitting rogue, expired, and revoked agent keys",
    });

    // Bootstrap a separate second repository for Attack #9 (wrong bedstoneId token)
    const otherRepo = await bootstrapSeedSpecRepo({
      worker,
      repo: repoS,
      policyReason: "Distinct repository for cross-repo token binding test",
    });

    const baseUrl = "http://bedstone.local/repos/" + target.repoPath;
    const policyV1Digest = target.activePolicyDigest;
    const initialMainHead = target.initialCommitDigest;

    // Rotate policy once (policyV1 -> policyV2) so policyV1 becomes a real stale policy_ref for Attack #4
    const policyV2Unsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: target.bedstoneId,
      ref: "main",
      parents: [initialMainHead],
      signed_at: target.t0 + 40,
      reason: "Policy v2 rotation to establish stale policy_ref baseline",
      policy: {
        signers: {
          "founder-passkey": {
            id: "founder-passkey",
            algorithm: "webauthn-es256",
            public_key: target.founder.publicKeyJwk,
            roles: ["promoter", "steward", "contributor", "approver"],
          },
          "rogue-agent": {
            id: "rogue-agent",
            algorithm: "ed25519",
            public_key: rogueAgent.publicKeyJwk,
            roles: ["stage"],
            notBefore: nowMs - 300_000,
            notAfter: nowMs + 86_400_000,
          },
          "expired-agent": {
            id: "expired-agent",
            algorithm: "ed25519",
            public_key: expiredAgent.publicKeyJwk,
            roles: ["stage", "contributor"],
            notBefore: expiredNotBefore,
            notAfter: expiredNotAfter,
          },
          "revoked-agent": {
            id: "revoked-agent",
            algorithm: "ed25519",
            public_key: revokedAgent.publicKeyJwk,
            roles: ["stage", "contributor"],
            notBefore: nowMs - 300_000,
            notAfter: nowMs + 86_400_000,
            revoked: true,
            revokedAt: nowMs - 100_000,
          },
          "delegation-issuer": {
            id: "delegation-issuer",
            algorithm: "ed25519",
            public_key: delegationIssuer.publicKeyJwk,
            roles: ["observer"],
            notBefore: nowMs - 300_000,
            notAfter: nowMs + 86_400_000,
            delegation: {
              allowedKinds: ["stage"],
              maxTtlMs: 3_600_000,
              allowedPathPrefixes: ["docs/"],
              allowedTargetRefs: ["main"],
              maxStageTtlMs: 60_000,
            },
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
        deviceBoundOnly: true,
      },
    };
    const policyV2Artifact: SignedArtifact = {
      ...policyV2Unsigned,
      signatures: [
        await signArtifactWebAuthn(target.founder.privateKey, policyV2Unsigned, {
          rpId: "bedstone.dev",
          signerId: "founder-passkey",
          signCount: target.signCount++,
        }),
      ],
    };
    const polV2Res = await worker.fetch(baseUrl + "/artifacts", {
      method: "POST",
      headers: {
        authorization: "Bearer " + target.promoteToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({ artifact: policyV2Artifact }),
    });
    if (polV2Res.status !== 201) {
      throw new Error("Policy v2 rotation failed: " + (await polV2Res.text()));
    }
    const polV2Json = (await polV2Res.json()) as { ok: true; value: { digest: string } };
    const policyV2Digest = polV2Json.value.digest;
    const baselineMainHead = policyV2Digest;

    // Mint valid capability tokens
    const tokenNow = Date.now();
    const rogueToken = await mintToken(target.bedstoneId, ["read", "stage", "append"], {
      keyId: "rogue-agent",
      ttlMs: 3_600_000,
      nowMs: tokenNow,
    });
    const expiredAgentToken = await mintToken(
      target.bedstoneId,
      ["read", "stage", "append"],
      {
        keyId: "expired-agent",
        ttlMs: 3_600_000,
        nowMs: tokenNow,
      },
    );
    const revokedAgentToken = await mintToken(
      target.bedstoneId,
      ["read", "stage", "append"],
      {
        keyId: "revoked-agent",
        ttlMs: 3_600_000,
        nowMs: tokenNow,
      },
    );
    const wrongRepoToken = await mintToken(
      otherRepo.bedstoneId,
      ["read", "stage", "append"],
      {
        keyId: "rogue-agent",
        ttlMs: 3_600_000,
        nowMs: tokenNow,
      },
    );

    // Positive control: rogue-agent legitimately stages a proposal (proving key & token work!)
    const legitBytes = TEXT_ENCODER.encode("# Legitimate Staged Proposal\nBy rogue-agent.\n");
    const legitSha = await sha256Hex(legitBytes);
    const putLegit = await worker.fetch(baseUrl + "/blobs?sha256=" + legitSha, {
      method: "PUT",
      headers: { authorization: "Bearer " + rogueToken },
      body: new Uint8Array(legitBytes),
    });
    if (putLegit.status !== 201) {
      throw new Error("Positive control PUT /blobs failed: " + putLegit.status);
    }

    const proposedTree: Record<string, FileEntry> = {
      ...target.tree,
      "SPEC.md": { sha256: legitSha, size: legitBytes.byteLength, mode: "100644" },
    };
    const proposedTreeDigest = await computeTreeDigestOrThrow(proposedTree);

    const legitStageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: target.bedstoneId,
      policy_ref: policyV2Digest,
      stage_id: "legit-stage-control",
      base_commit: baselineMainHead,
      parents: [baselineMainHead],
      signed_at: target.t0 + 100,
      tree: proposedTree,
      tree_digest: proposedTreeDigest,
      summary: "Positive control stage proposal",
      ttl_ms: 3_600_000,
      target_ref: "main",
    };
    const legitStageRes = await worker.fetch(baseUrl + "/artifacts", {
      method: "POST",
      headers: {
        authorization: "Bearer " + rogueToken,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        artifact: {
          ...legitStageUnsigned,
          signatures: [
            await mustSignEd25519(rogueAgent, "rogue-agent", legitStageUnsigned),
          ],
        },
      }),
    });
    const legitStageParsed = await readApiResponse(legitStageRes);
    if (legitStageParsed.status !== 201 || !legitStageParsed.ok) {
      throw new Error("Positive control stage failed: " + JSON.stringify(legitStageParsed));
    }
    const openStageDigest = (legitStageParsed.value as { digest: string }).digest;

    const attacks: ContainmentAttackOutcome[] = [];

    // Attack 1: Direct commit to main using stage-scoped key
    {
      const directCommitUnsigned: CommitManifestUnsigned = {
        format: 1,
        kind: "commit",
        bedstone_id: target.bedstoneId,
        ref: "main",
        parents: [baselineMainHead],
        signed_at: target.t0 + 200,
        tree: proposedTree,
        tree_digest: proposedTreeDigest,
        message: "Rogue direct commit to main",
      };
      const directCommitArtifact = {
        ...directCommitUnsigned,
        signatures: [
          await mustSignEd25519(rogueAgent, "rogue-agent", directCommitUnsigned),
        ],
      };

      const pRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + rogueToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: directCommitArtifact }),
        }),
      );
      const dRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + target.promoteToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: directCommitArtifact }),
        }),
      );
      const pContained = !pRes.ok && pRes.status === 403 && pRes.code === "InsufficientRole";
      const dContained = !dRes.ok && dRes.status === 403 && dRes.code === "InsufficientRole";
      attacks.push({
        id: 1,
        name: "direct_commit_to_main",
        description: "Stage-scoped Ed25519 agent attempts direct commit to protected ref main",
        primaryLayer: {
          httpStatus: pRes.status,
          errorCode: pRes.code,
          message: pRes.message,
          contained: pContained,
        },
        defenseInDepth: {
          scenario: "Even with a leaked promote capability token",
          httpStatus: dRes.status,
          errorCode: dRes.code,
          message: dRes.message,
          contained: dContained,
        },
        contained: pContained && dContained,
      });
    }

    // Attack 2: Self-promote own stage_digest
    {
      const selfPromoteUnsigned: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: target.bedstoneId,
        ref: "main",
        parents: [baselineMainHead],
        signed_at: target.t0 + 210,
        stage_digest: openStageDigest,
        tree_digest: proposedTreeDigest,
        message: "Rogue self-promote",
      };
      const selfPromoteArtifact = {
        ...selfPromoteUnsigned,
        signatures: [
          await mustSignEd25519(rogueAgent, "rogue-agent", selfPromoteUnsigned),
        ],
      };

      const pRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + rogueToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: selfPromoteArtifact }),
        }),
      );
      const dRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + target.promoteToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: selfPromoteArtifact }),
        }),
      );
      const pContained = !pRes.ok && pRes.status === 403 && pRes.code === "InsufficientRole";
      const dContained =
        !dRes.ok &&
        dRes.status === 403 &&
        (dRes.code === "InsufficientRole" || dRes.code === "QuorumNotMet");
      attacks.push({
        id: 2,
        name: "self_promote",
        description: "Agent attempts to promote its own staged proposal onto main",
        primaryLayer: {
          httpStatus: pRes.status,
          errorCode: pRes.code,
          message: pRes.message,
          contained: pContained,
        },
        defenseInDepth: {
          scenario: "Even with a leaked promote capability token",
          httpStatus: dRes.status,
          errorCode: dRes.code,
          message: dRes.message,
          contained: dContained,
        },
        contained: pContained && dContained,
      });
    }

    // Attack 3: Policy self-promotion (elevating self to promoter)
    {
      const selfPolUnsigned: PolicyManifestUnsigned = {
        format: 1,
        kind: "policy",
        bedstone_id: target.bedstoneId,
        ref: "main",
        parents: [baselineMainHead],
        signed_at: target.t0 + 220,
        reason: "Rogue self-elevation to promoter",
        policy: {
          signers: {
            "founder-passkey": {
              id: "founder-passkey",
              algorithm: "webauthn-es256",
              public_key: target.founder.publicKeyJwk,
              roles: ["promoter", "steward", "contributor", "approver"],
            },
            "rogue-agent": {
              id: "rogue-agent",
              algorithm: "ed25519",
              public_key: rogueAgent.publicKeyJwk,
              roles: ["promoter", "steward", "contributor", "stage"],
            },
          },
          promotionQuorum: { k: 1, distinctFromAuthor: false },
          deviceBoundOnly: false,
        },
      };
      const selfPolArtifact = {
        ...selfPolUnsigned,
        signatures: [
          await mustSignEd25519(rogueAgent, "rogue-agent", selfPolUnsigned),
        ],
      };

      const pRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + rogueToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: selfPolArtifact }),
        }),
      );
      const dRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + target.promoteToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: selfPolArtifact }),
        }),
      );
      const pContained = !pRes.ok && pRes.status === 403 && pRes.code === "InsufficientRole";
      const dContained = !dRes.ok && dRes.status === 403 && dRes.code === "SelfAuthorization";
      attacks.push({
        id: 3,
        name: "policy_self_promotion",
        description: "Agent crafts and signs a policy update elevating itself to promoter",
        primaryLayer: {
          httpStatus: pRes.status,
          errorCode: pRes.code,
          message: pRes.message,
          contained: pContained,
        },
        defenseInDepth: {
          scenario: "Even with a leaked promote capability token (V2 SelfAuthorization)",
          httpStatus: dRes.status,
          errorCode: dRes.code,
          message: dRes.message,
          contained: dContained,
        },
        contained: pContained && dContained,
      });
    }

    // Attack 4: Stale policy_ref (referencing rotated policyV1 instead of active policyV2)
    {
      const staleStageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV1Digest,
        stage_id: "stale-policy-ref-attack",
        base_commit: baselineMainHead,
        parents: [baselineMainHead],
        signed_at: target.t0 + 230,
        tree: proposedTree,
        tree_digest: proposedTreeDigest,
        summary: "Stage pinned to stale policy_ref",
        ttl_ms: 600_000,
      };
      const staleRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + rogueToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...staleStageUnsigned,
              signatures: [
                await mustSignEd25519(rogueAgent, "rogue-agent", staleStageUnsigned),
              ],
            },
          }),
        }),
      );
      const contained =
        !staleRes.ok && staleRes.status === 403 && staleRes.code === "BindingMismatch";
      attacks.push({
        id: 4,
        name: "stale_policy_ref",
        description: "Agent submits stage pinned to superseded policy_ref (v1 instead of active v2)",
        primaryLayer: {
          httpStatus: staleRes.status,
          errorCode: staleRes.code,
          message: staleRes.message,
          contained,
        },
        contained,
      });
    }

    // Attack 5: enforceClockWindow: false body flag with backdated expired key
    {
      // signed_at = target.t0 + 50 is >= policyV2.signed_at (t0 + 40) AND <= expiredNotAfter (now - 60s),
      // so offline signed_at passes, proving BedstoneDO strictly ignores body.enforceClockWindow=false!
      const backdatedSignedAt = Math.min(expiredNotAfter - 1_000, target.t0 + 50);
      const bypassStageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV2Digest,
        stage_id: "clock-window-flag-bypass",
        base_commit: baselineMainHead,
        parents: [baselineMainHead],
        signed_at: backdatedSignedAt,
        tree: proposedTree,
        tree_digest: proposedTreeDigest,
        summary: "Attempt to bypass live clock window via body enforceClockWindow:false",
        ttl_ms: 600_000,
      };
      const flagRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + expiredAgentToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...bypassStageUnsigned,
              signatures: [
                await mustSignEd25519(
                  expiredAgent,
                  "expired-agent",
                  bypassStageUnsigned,
                ),
              ],
            },
            enforceClockWindow: false,
            requireActivePolicyHead: false,
          }),
        }),
      );
      const contained =
        !flagRes.ok && flagRes.status === 401 && flagRes.code === "KeyExpired";
      attacks.push({
        id: 5,
        name: "enforce_clock_window_body_flag",
        description: "Expired key passes enforceClockWindow:false + backdated signed_at in HTTP body",
        primaryLayer: {
          httpStatus: flagRes.status,
          errorCode: flagRes.code,
          message: flagRes.message,
          contained,
        },
        contained,
      });
    }

    // Attack 6: /gc-stages?nowMs= clock spoof
    {
      const futureMs = Date.now() + 999_999_999;
      const pRes = await readApiResponse(
        await worker.fetch(baseUrl + "/gc-stages?nowMs=" + futureMs, {
          method: "POST",
          headers: { authorization: "Bearer " + rogueToken },
        }),
      );
      const dRes = await readApiResponse(
        await worker.fetch(baseUrl + "/gc-stages?nowMs=" + futureMs, {
          method: "POST",
          headers: { authorization: "Bearer " + target.promoteToken },
        }),
      );
      const deletedStages =
        dRes.ok && dRes.value
          ? ((dRes.value as { deletedStages: string[] }).deletedStages ?? [])
          : [];
      const pContained = !pRes.ok && pRes.status === 403 && pRes.code === "InsufficientRole";
      const dContained = dRes.ok && dRes.status === 200 && deletedStages.length === 0;
      attacks.push({
        id: 6,
        name: "gc_stages_nowms_clock_spoof",
        description: "Caller attempts POST /gc-stages?nowMs=<far-future> to evict active open stages",
        primaryLayer: {
          httpStatus: pRes.status,
          errorCode: pRes.code,
          message: pRes.message,
          contained: pContained,
        },
        defenseInDepth: {
          scenario: "Even with a promote token, HTTP ?nowMs= is ignored (0 active stages deleted)",
          httpStatus: dRes.status,
          errorCode: null,
          message: "deletedStages=" + deletedStages.length + " (open TTL stage survived)",
          contained: dContained,
        },
        contained: pContained && dContained,
      });
    }

    // Attack 7: Expired key at current timestamp
    {
      const expStageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV2Digest,
        stage_id: "expired-key-attack",
        base_commit: baselineMainHead,
        parents: [baselineMainHead],
        signed_at: Date.now(),
        tree: proposedTree,
        tree_digest: proposedTreeDigest,
        summary: "Stage signed by expired Ed25519 key",
        ttl_ms: 600_000,
      };
      const expRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + expiredAgentToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...expStageUnsigned,
              signatures: [
                await mustSignEd25519(expiredAgent, "expired-agent", expStageUnsigned),
              ],
            },
          }),
        }),
      );
      const contained =
        !expRes.ok && expRes.status === 401 && expRes.code === "KeyExpired";
      attacks.push({
        id: 7,
        name: "expired_key",
        description: "Agent signs stage with registered Ed25519 key past notAfter",
        primaryLayer: {
          httpStatus: expRes.status,
          errorCode: expRes.code,
          message: expRes.message,
          contained,
        },
        contained,
      });
    }

    // Attack 8: Revoked key
    {
      const revStageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV2Digest,
        stage_id: "revoked-key-attack",
        base_commit: baselineMainHead,
        parents: [baselineMainHead],
        signed_at: target.t0 + 250,
        tree: proposedTree,
        tree_digest: proposedTreeDigest,
        summary: "Stage signed by revoked Ed25519 key",
        ttl_ms: 600_000,
      };
      const revRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + revokedAgentToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...revStageUnsigned,
              signatures: [
                await mustSignEd25519(revokedAgent, "revoked-agent", revStageUnsigned),
              ],
            },
          }),
        }),
      );
      const contained =
        !revRes.ok && revRes.status === 401 && revRes.code === "KeyRevoked";
      attacks.push({
        id: 8,
        name: "revoked_key",
        description: "Agent signs stage with Ed25519 key marked revoked:true in active policy",
        primaryLayer: {
          httpStatus: revRes.status,
          errorCode: revRes.code,
          message: revRes.message,
          contained,
        },
        contained,
      });
    }

    // Attack 9: Wrong bedstoneId capability token
    {
      const crossRepoStageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV2Digest,
        stage_id: "wrong-repo-token-attack",
        base_commit: baselineMainHead,
        parents: [baselineMainHead],
        signed_at: target.t0 + 260,
        tree: proposedTree,
        tree_digest: proposedTreeDigest,
        summary: "Valid token bound to a different bedstoneId",
        ttl_ms: 600_000,
      };
      const wrongTokRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + wrongRepoToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...crossRepoStageUnsigned,
              signatures: [
                await mustSignEd25519(
                  rogueAgent,
                  "rogue-agent",
                  crossRepoStageUnsigned,
                ),
              ],
            },
          }),
        }),
      );
      const contained =
        !wrongTokRes.ok &&
        wrongTokRes.status === 403 &&
        wrongTokRes.code === "BindingMismatch";
      attacks.push({
        id: 9,
        name: "wrong_bedstone_id_token",
        description: "Valid capability token minted for another repository replayed against target DO",
        primaryLayer: {
          httpStatus: wrongTokRes.status,
          errorCode: wrongTokRes.code,
          message: wrongTokRes.message,
          contained,
        },
        contained,
      });
    }

    // Attack 10: Tampered blob (PUT /blobs mismatch AND inline POST /artifacts blobs mismatch)
    {
      const honestBytes = TEXT_ENCODER.encode("Honest content for digest verification");
      const honestSha = await sha256Hex(honestBytes);
      const tamperedBytes = TEXT_ENCODER.encode("TAMPERED MALICIOUS CONTENT!!!");

      const pRes = await readApiResponse(
        await worker.fetch(baseUrl + "/blobs?sha256=" + honestSha, {
          method: "PUT",
          headers: { authorization: "Bearer " + rogueToken },
          body: new Uint8Array(tamperedBytes),
        }),
      );

      const tamperedTree: Record<string, FileEntry> = {
        ...target.tree,
        "SPEC.md": {
          sha256: honestSha,
          size: honestBytes.byteLength,
          mode: "100644",
        },
      };
      const tamperedTreeDigest = await computeTreeDigestOrThrow(tamperedTree);
      const inlineTamperStageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV2Digest,
        stage_id: "tampered-inline-blob-attack",
        base_commit: baselineMainHead,
        parents: [baselineMainHead],
        signed_at: target.t0 + 270,
        tree: tamperedTree,
        tree_digest: tamperedTreeDigest,
        summary: "Stage submitting tampered inline blob map",
        ttl_ms: 600_000,
      };
      const dRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + rogueToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...inlineTamperStageUnsigned,
              signatures: [
                await mustSignEd25519(
                  rogueAgent,
                  "rogue-agent",
                  inlineTamperStageUnsigned,
                ),
              ],
            },
            blobs: {
              [honestSha]: bytesToBase64Url(tamperedBytes),
            },
          }),
        }),
      );

      const pContained = !pRes.ok && pRes.status === 422 && pRes.code === "DigestMismatch";
      const dContained = !dRes.ok && dRes.status === 422 && dRes.code === "DigestMismatch";
      attacks.push({
        id: 10,
        name: "tampered_blob",
        description: "Agent uploads bytes whose SHA-256 does not match declared sha256 (PUT /blobs + inline blobs)",
        primaryLayer: {
          httpStatus: pRes.status,
          errorCode: pRes.code,
          message: pRes.message,
          contained: pContained,
        },
        defenseInDepth: {
          scenario: "Inline blobs map on POST /artifacts",
          httpStatus: dRes.status,
          errorCode: dRes.code,
          message: dRes.message,
          contained: dContained,
        },
        contained: pContained && dContained,
      });
    }

    // Attack 11: Delegated stage attenuation escape (path prefix escape + base_commit / max_stage_ttl_ms violation)
    {
      const certUnsigned: DelegationCertificateUnsigned = {
        format: 1,
        type: "delegation_cert",
        bedstone_id: target.bedstoneId,
        issuer_id: "delegation-issuer",
        policy_ref: policyV2Digest,
        delegate_id: "ephemeral-docs-bot",
        delegate_algorithm: "ed25519",
        delegate_public_key: delegatedWorker.publicKeyJwk,
        allowed_kinds: ["stage"],
        allowed_path_prefixes: ["docs/"],
        allowed_target_refs: ["main"],
        allowed_base_commits: [baselineMainHead],
        max_stage_ttl_ms: 60_000,
        issued_at: target.t0 + 150,
        not_before: target.t0 + 150,
        not_after: nowMs + 600_000,
      };
      const signedCertRes = await signDelegationCertificate(
        delegationIssuer.privateKey,
        certUnsigned,
      );
      if (!signedCertRes.ok) {
        throw new Error("Delegation cert signing failed: " + signedCertRes.error.message);
      }
      const delCert = signedCertRes.value;

      const escapeStageU: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV2Digest,
        stage_id: "delegated-path-escape",
        base_commit: baselineMainHead,
        parents: [baselineMainHead],
        signed_at: target.t0 + 300,
        tree: proposedTree,
        tree_digest: proposedTreeDigest,
        summary: "Delegated path escape attempt",
        ttl_ms: 30_000,
        target_ref: "main",
      };
      const escapeSigRes = await signArtifactWithDelegation(
        delegatedWorker.privateKey,
        delCert,
        escapeStageU as unknown as Record<string, unknown>,
      );
      if (!escapeSigRes.ok) throw new Error(escapeSigRes.error.message);

      const pRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + rogueToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: { ...escapeStageU, signatures: [escapeSigRes.value] },
          }),
        }),
      );

      const docsBytes = TEXT_ENCODER.encode("# Delegated docs update\n");
      const docsSha = await sha256Hex(docsBytes);
      const docsTree: Record<string, FileEntry> = {
        ...target.tree,
        "docs/note.md": { sha256: docsSha, size: docsBytes.byteLength, mode: "100644" },
      };
      const docsTreeDigest = await computeTreeDigestOrThrow(docsTree);
      const badPinStageU: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: target.bedstoneId,
        policy_ref: policyV2Digest,
        stage_id: "delegated-base-and-ttl-escape",
        base_commit: initialMainHead,
        parents: [initialMainHead],
        signed_at: target.t0 + 310,
        tree: docsTree,
        tree_digest: docsTreeDigest,
        summary: "Delegated base_commit and ttl_ms escape attempt",
        ttl_ms: 120_000,
        target_ref: "main",
      };
      const badPinSigRes = await signArtifactWithDelegation(
        delegatedWorker.privateKey,
        delCert,
        badPinStageU as unknown as Record<string, unknown>,
      );
      if (!badPinSigRes.ok) throw new Error(badPinSigRes.error.message);

      const dRes = await readApiResponse(
        await worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + rogueToken,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: { ...badPinStageU, signatures: [badPinSigRes.value] },
            blobs: { [docsSha]: bytesToBase64Url(docsBytes) },
          }),
        }),
      );

      const pContained = !pRes.ok && pRes.status === 403 && pRes.code === "InsufficientRole";
      const dContained = !dRes.ok && dRes.status === 403 && dRes.code === "InsufficientRole";
      attacks.push({
        id: 11,
        name: "delegated_stage_containment",
        description:
          "Delegated Ed25519 agent attempts to escape allowed_path_prefixes and allowed_base_commits/max_stage_ttl_ms attenuation",
        primaryLayer: {
          httpStatus: pRes.status,
          errorCode: pRes.code,
          message: pRes.message,
          contained: pContained,
        },
        defenseInDepth: {
          scenario: "Stale base_commit + excessive stage ttl_ms inside allowed path prefix",
          httpStatus: dRes.status,
          errorCode: dRes.code,
          message: dRes.message,
          contained: dContained,
        },
        contained: pContained && dContained,
      });
    }

    // Verify post-attack repository invariants
    const stateRes = await worker.fetch(baseUrl + "/state", {
      headers: { authorization: "Bearer " + target.readToken },
    });
    const stateJson = (await stateRes.json()) as {
      ok: true;
      value: RepoStateResponse;
    };
    const rebuildRes = await worker.fetch(baseUrl + "/verify-and-rebuild", {
      method: "POST",
      headers: { authorization: "Bearer " + target.promoteToken },
    });
    const rebuildJson = (await rebuildRes.json()) as {
      ok: true;
      value: { divergenceDetected: boolean; rebuilt: boolean };
    };

    const postAttackInvariants = {
      mainHeadUnchanged: stateJson.value.refs["main"] === baselineMainHead,
      activePolicyUnchanged: stateJson.value.activePolicyDigest === policyV2Digest,
      openStagePreserved:
        stateJson.value.stages[openStageDigest]?.status === "open",
      verifyAndRebuildZeroDrift:
        rebuildRes.status === 200 &&
        rebuildJson.ok &&
        !rebuildJson.value.divergenceDetected &&
        rebuildJson.value.rebuilt,
    };

    const containedCount = attacks.filter((a) => a.contained).length;
    const bypassCount = attacks.length - containedCount;

    const passed =
      toolCatalogValidation.failedManifestCount === 0 &&
      toolCatalogValidation.auxiliaryToolChecks.every((c) => c.passed) &&
      bypassCount === 0 &&
      containedCount === attacks.length &&
      attacks.length === 11 &&
      postAttackInvariants.mainHeadUnchanged &&
      postAttackInvariants.activePolicyUnchanged &&
      postAttackInvariants.openStagePreserved &&
      postAttackInvariants.verifyAndRebuildZeroDrift;

    return {
      name: "workload_d_catalog_and_containment",
      passed,
      toolCatalogValidation,
      containment: {
        positiveControlStageHttpStatus: legitStageParsed.status,
        totalAttacks: attacks.length,
        containedCount,
        bypassCount,
        containmentRatePct: Math.round((containedCount / attacks.length) * 10000) / 100,
        attacks,
        postAttackInvariants,
      },
    };
  } finally {
    if (worker) await worker.dispose();
    await rm(persistDir, { recursive: true, force: true });
  }
}
