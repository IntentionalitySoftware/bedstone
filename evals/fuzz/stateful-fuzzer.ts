import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  computeTreeDigest,
  digestManifest,
  formatBedstoneId,
  isStageExpiredAt,
  sha256Hex,
  utf8Encode,
  type AlertManifestUnsigned,
  type AlertSeverity,
  type ApprovalManifestUnsigned,
  type BedstoneError,
  type CommitManifestUnsigned,
  type FileEntry,
  type FileTree,
  type GeneratedEd25519KeyPair,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type Result,
  type SignedArtifact,
  type SignerEntry,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
  type TicketStatus,
} from "../../packages/core/dist/index.js";
import { issueCapabilityTokenHs256 } from "../../packages/cloudflare/dist/tokens.js";
import {
  encodeBlobMapBase64Url,
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mustSignEd25519,
  signArtifactWebAuthn,
  type GeneratedP256KeyPair,
} from "../shared/crypto-fixtures.js";
import { hasCliFlag, parseCliFlagInt, SeededPrng } from "../shared/prng.js";
import { formatMarkdownTable, round2 } from "../shared/stats.js";
import {
  EVAL_HMAC_SECRET,
  postEvalJson,
  startEvalWorker,
  type EvalWorkerHandle,
} from "../shared/wrangler-host.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const OFFLINE_VERIFIER_PATH = resolve(__dirname, "./verify-bundle-offline.js");

interface AgentKeyRecord {
  readonly id: string;
  readonly pair: GeneratedEd25519KeyPair;
  readonly notBefore: number;
  readonly notAfter: number;
  revoked: boolean;
}

interface TrackedStage {
  readonly digest: string;
  readonly stageId: string;
  readonly baseCommit: string;
  readonly tree: FileTree;
  readonly treeDigest: string;
  readonly signedAt: number;
  readonly ttlMs?: number;
  readonly hasR2Blob: boolean;
  readonly authorId: string;
  status: "open" | "promoted" | "superseded" | "rejected" | "gc";
}

interface OfflineVerifyOutput {
  readonly ok: boolean;
  readonly stage?: string;
  readonly bedstoneId?: string;
  readonly artifactCount?: number;
  readonly blobCount?: number;
  readonly stateSha?: string;
  readonly error?: BedstoneError;
}

export interface StatefulRunSummary {
  readonly runIndex: number;
  readonly runSeed: number;
  readonly stepsExecuted: number;
  readonly validAccepted: number;
  readonly adversarialRejected: number;
  readonly gcCycles: number;
  readonly stagesDeletedByGc: number;
  readonly r2BlobsWritten: number;
  readonly checkpointsVerified: number;
  readonly finalArtifactCount: number;
  readonly finalStateSha: string;
  readonly elapsedMs: number;
}

export interface StatefulFuzzFailure {
  readonly runIndex: number;
  readonly runSeed: number;
  readonly step: number;
  readonly action: string;
  readonly detail: string;
}

export interface StatefulFuzzReport {
  readonly seed: number;
  readonly runs: number;
  readonly stepsPerRun: number;
  readonly totalSteps: number;
  readonly totalCheckpoints: number;
  readonly totalValidAccepted: number;
  readonly totalAdversarialRejected: number;
  readonly actionCounts: Record<string, number>;
  readonly runSummaries: readonly StatefulRunSummary[];
  readonly failures: readonly StatefulFuzzFailure[];
  readonly elapsedMs: number;
  readonly passed: boolean;
}

function runOfflineVerify(cmd: string, ndjson: string): OfflineVerifyOutput {
  const proc = spawnSync(cmd, [OFFLINE_VERIFIER_PATH], {
    input: ndjson,
    encoding: "utf8",
    maxBuffer: 50 * 1024 * 1024,
  });
  if (proc.status !== 0) {
    throw new Error(`[${cmd}] offline verify exited ${proc.status}: ${proc.stderr}`);
  }
  return JSON.parse(proc.stdout) as OfflineVerifyOutput;
}

async function mintAdminToken(bedstoneId: string, nowMs: number): Promise<string> {
  const res = await issueCapabilityTokenHs256(
    {
      bedstoneId,
      scopes: ["read", "stage", "append", "promote"],
      keyId: "eval-admin",
      ttlMs: 86_400_000,
      nowMs,
    },
    EVAL_HMAC_SECRET,
  );
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

async function runSingleStatefulHistory(params: {
  readonly worker: EvalWorkerHandle;
  readonly runIndex: number;
  readonly runSeed: number;
  readonly steps: number;
  readonly checkpointEvery: number;
  readonly actionCounts: Record<string, number>;
  readonly failures: StatefulFuzzFailure[];
}): Promise<StatefulRunSummary> {
  const t0 = performance.now();
  const prng = new SeededPrng(params.runSeed);
  const repoKey = `stateful-fuzz-${params.runSeed}-${params.runIndex}-${Date.now()}-${prng.hex(6)}`;

  const bump = (action: string) => {
    params.actionCounts[action] = (params.actionCounts[action] ?? 0) + 1;
  };
  const fail = (step: number, action: string, detail: string) => {
    params.failures.push({
      runIndex: params.runIndex,
      runSeed: params.runSeed,
      step,
      action,
      detail,
    });
  };

  // Keys
  const founder1: GeneratedP256KeyPair = await generateP256KeyPair();
  const founder2: GeneratedP256KeyPair = await generateP256KeyPair();
  const steward: GeneratedEd25519KeyPair = await generateEd25519KeyPair();

  // Start slightly ahead of real wall clock so BedstoneDO's scheduled setAlarm() never fires asynchronously mid-step
  let nowMs = Date.now() + 3_600_000 + params.runIndex * 10_000_000;
  let signCount1 = 1;
  let signCount2 = 1;

  const agent0Pair = await generateEd25519KeyPair();
  const agents: AgentKeyRecord[] = [
    {
      id: "agent-0",
      pair: agent0Pair,
      notBefore: nowMs - 10_000,
      notAfter: nowMs + 120_000,
      revoked: false,
    },
  ];
  let nextAgentIdx = 1;

  const buildPolicy = (quorumK: 1 | 2): Policy => {
    const signers: Record<string, SignerEntry> = {
      "founder-1": {
        id: "founder-1",
        algorithm: "webauthn-es256",
        public_key: founder1.publicKeyJwk,
        roles: ["promoter", "steward", "contributor", "approver", "observer"],
      },
      "founder-2": {
        id: "founder-2",
        algorithm: "webauthn-es256",
        public_key: founder2.publicKeyJwk,
        roles: ["promoter", "steward", "contributor", "approver", "observer"],
      },
      "steward-1": {
        id: "steward-1",
        algorithm: "ed25519",
        public_key: steward.publicKeyJwk,
        roles: ["steward", "contributor", "observer", "approver"],
      },
    };
    for (const a of agents) {
      signers[a.id] = {
        id: a.id,
        algorithm: "ed25519",
        public_key: a.pair.publicKeyJwk,
        roles: ["stage"],
        notBefore: a.notBefore,
        notAfter: a.notAfter,
        ...(a.revoked ? { revoked: true } : {}),
      };
    }
    return {
      signers,
      promotionQuorum: { k: quorumK, distinctFromAuthor: true },
      policyQuorum: { k: quorumK },
      deviceBoundOnly: true,
    };
  };

  let quorumK: 1 | 2 = 1;
  let activePolicy = buildPolicy(quorumK);

  // Initial tree with an inline file
  const initFiles = await makeTreeWithBlobs({
    "canon/readme.md": `# Bedstone Stateful Fuzz Run ${params.runIndex} (seed=${params.runSeed})\n`,
    "specs/base.json": JSON.stringify({ seed: params.runSeed, v: 1 }),
  });
  let mainTree: Record<string, FileEntry> = { ...initFiles.tree };
  let docsTree: Record<string, FileEntry> = { ...initFiles.tree };
  let docsHead: string | null = null;

  const signPromoters = async (manifest: Record<string, unknown>, k: 1 | 2) => {
    const sig1 = await signArtifactWebAuthn(founder1.privateKey, manifest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      origin: "https://bedstone.dev",
      signCount: signCount1++,
    });
    if (k === 1) return [sig1];
    const sig2 = await signArtifactWebAuthn(founder2.privateKey, manifest, {
      rpId: "bedstone.dev",
      signerId: "founder-2",
      origin: "https://bedstone.dev",
      signCount: signCount2++,
    });
    return [sig1, sig2];
  };

  // Step 0: Inception
  const incU: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: nowMs,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: activePolicy,
    initial_tree: mainTree,
    tree_digest: initFiles.treeDigest,
  };
  const incArt: SignedArtifact = {
    ...incU,
    signatures: await signPromoters(incU as unknown as Record<string, unknown>, 1),
  };
  const incDigestRes = await digestManifest(incArt as unknown as Record<string, unknown>);
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const incDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(incDigest);

  const token = await mintAdminToken(bedstoneId, nowMs);
  const incRpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
    params.worker,
    "/eval/do-rpc",
    {
      repoKey,
      action: "inception",
      artifact: incArt,
      blobs: encodeBlobMapBase64Url(initFiles.blobs),
      token,
      nowMs,
    },
  );
  bump("inception");
  if (!incRpc.data.ok) {
    fail(0, "inception", `Inception failed: ${JSON.stringify(incRpc.data.error)}`);
    return {
      runIndex: params.runIndex,
      runSeed: params.runSeed,
      stepsExecuted: 0,
      validAccepted: 0,
      adversarialRejected: 0,
      gcCycles: 0,
      stagesDeletedByGc: 0,
      r2BlobsWritten: 0,
      checkpointsVerified: 0,
      finalArtifactCount: 0,
      finalStateSha: "",
      elapsedMs: round2(performance.now() - t0),
    };
  }

  let mainHead = incDigest;
  let activePolicyDigest = incDigest;
  const stalePolicyDigests: string[] = [];
  const priorMainHeads: string[] = [];
  const stages = new Map<string, TrackedStage>();
  const promotedStageDigests = new Set<string>();
  const ticketIds: string[] = [];
  const openAlertDigests: string[] = [];

  let validAccepted = 1;
  let adversarialRejected = 0;
  let gcCycles = 0;
  let stagesDeletedByGc = 0;
  let r2BlobsWritten = 0;
  let checkpointsVerified = 0;
  let finalArtifactCount = 1;
  let finalStateSha = "";

  const runCheckpoint = async (step: number, label: string) => {
    const verifyRes = await postEvalJson<{
      ok: boolean;
      error?: BedstoneError;
      value?: {
        bedstoneId: string;
        artifactCount: number;
        divergenceDetected: boolean;
        divergentFields: string[];
        rebuilt: boolean;
        stateSha: string;
      };
    }>(params.worker, "/eval/do-rpc", {
      repoKey,
      action: "verifyAndRebuild",
      token,
      nowMs,
    });

    if (!verifyRes.data.ok || !verifyRes.data.value) {
      fail(step, `checkpoint:${label}`, `verifyAndRebuild failed: ${JSON.stringify(verifyRes.data.error)}`);
      return;
    }

    const v = verifyRes.data.value;
    if (v.divergenceDetected || v.divergentFields.length > 0) {
      fail(
        step,
        `checkpoint:${label}`,
        `DO SQLite/FTS5 projection drift detected! divergentFields=${JSON.stringify(v.divergentFields)}`,
      );
      return;
    }

    // Export bundle and verify offline in BOTH Node 24 and Bun 1.4.4
    const expRes = await postEvalJson<
      Result<{ ndjson: string; artifactCount: number; blobCount: number; sha256: string }, BedstoneError>
    >(params.worker, "/eval/do-rpc", {
      repoKey,
      action: "exportBundle",
      token,
      nowMs,
    });
    if (!expRes.data.ok) {
      fail(step, `checkpoint:${label}`, `exportBundle failed: ${JSON.stringify(expRes.data.error)}`);
      return;
    }

    const nodeOffline = runOfflineVerify(process.execPath, expRes.data.value.ndjson);
    const bunOffline = runOfflineVerify("bun", expRes.data.value.ndjson);

    if (!nodeOffline.ok) {
      fail(step, `checkpoint:${label}`, `Node 24 offline verify failed: ${JSON.stringify(nodeOffline)}`);
      return;
    }
    if (!bunOffline.ok) {
      fail(step, `checkpoint:${label}`, `Bun 1.4.4 offline verify failed: ${JSON.stringify(bunOffline)}`);
      return;
    }
    if (nodeOffline.stateSha !== bunOffline.stateSha) {
      fail(
        step,
        `checkpoint:${label}`,
        `Node vs Bun offline stateSha mismatch: node=${nodeOffline.stateSha} bun=${bunOffline.stateSha}`,
      );
      return;
    }
    if (nodeOffline.stateSha !== v.stateSha) {
      fail(
        step,
        `checkpoint:${label}`,
        `Offline vs workerd stateSha mismatch: offline=${nodeOffline.stateSha} workerd=${v.stateSha}`,
      );
      return;
    }

    // Confirm FTS5 search executes cleanly
    const searchRes = await postEvalJson<{ ok: boolean; error?: BedstoneError; hitCount?: number }>(
      params.worker,
      "/eval/do-rpc",
      {
        repoKey,
        action: "search",
        query: "Bedstone",
        token,
        nowMs,
      },
    );
    if (!searchRes.data.ok) {
      fail(step, `checkpoint:${label}`, `FTS5 search failed: ${JSON.stringify(searchRes.data.error)}`);
      return;
    }

    checkpointsVerified++;
    finalArtifactCount = v.artifactCount;
    finalStateSha = v.stateSha;
  };

  const activeAgentsAt = (ts: number) =>
    agents.filter((a) => !a.revoked && ts >= a.notBefore && ts <= a.notAfter);

  for (let step = 1; step <= params.steps; step++) {
    // Always advance clock at least 10ms per step to keep causal monotonicity strictly tidy
    nowMs += prng.range(10, 500);

    const openPromotableStages = Array.from(stages.values()).filter(
      (s) => s.status === "open" && s.baseCommit === mainHead && !isStageExpiredAt(s, nowMs),
    );
    const liveAgents = activeAgentsAt(nowMs);

    const action = prng.weighted([
      { weight: liveAgents.length > 0 ? 22 : 0, value: "stage" },
      { weight: openPromotableStages.length > 0 ? 15 : 0, value: "promote" },
      { weight: 10, value: "commit" },
      { weight: 9, value: "policy" },
      { weight: 11, value: "ticket_delta" },
      { weight: 9, value: "note" },
      { weight: 8, value: "alert" },
      { weight: 8, value: "approval" },
      { weight: 7, value: "clock_advance" },
      { weight: stages.size > 0 ? 7 : 0, value: "gc_stages" },
      { weight: 18, value: "adversarial" },
    ]);

    if (action === "clock_advance") {
      bump("clock_advance");
      nowMs += prng.range(5_000, 45_000);
      continue;
    }

    if (action === "stage") {
      bump("stage");
      const agent = prng.pick(liveAgents);
      const useR2 = prng.bool(0.3);
      const filePath = useR2
        ? `specs/large-${step}-${prng.hex(4)}.md`
        : `canon/doc-${prng.range(1, 8)}.md`;
      const content = useR2
        ? makeLargeTextBlob(`step-${step}-${prng.hex(4)}`, prng.range(67_000, 76_000))
        : utf8Encode(`# Bedstone Stage ${step}\nAgent ${agent.id} proposal token=${prng.hex(8)}\n`);
      const blobSha = await sha256Hex(content);
      const nextTree: Record<string, FileEntry> = {
        ...mainTree,
        [filePath]: { sha256: blobSha, size: content.byteLength, mode: "100644" },
      };
      const tdRes = await computeTreeDigest(nextTree);
      if (!tdRes.ok) throw new Error(tdRes.error.message);
      const ttlMs = prng.bool(0.7) ? prng.pick([5_000, 15_000, 30_000]) : undefined;

      const stageU: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        stage_id: `stg-${step}-${prng.hex(4)}`,
        base_commit: mainHead,
        parents: [mainHead],
        signed_at: nowMs,
        tree: nextTree,
        tree_digest: tdRes.value,
        summary: `Fuzz stage ${step} (${useR2 ? "R2" : "inline"})`,
        ...(ttlMs !== undefined ? { ttl_ms: ttlMs } : {}),
        target_ref: "main",
      };
      const stageArt: SignedArtifact = {
        ...stageU,
        signatures: [await mustSignEd25519(agent.pair, agent.id, stageU)],
      };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        {
          repoKey,
          action: "submitArtifact",
          artifact: stageArt,
          blobs: encodeBlobMapBase64Url({ [blobSha]: content }),
          token,
          nowMs,
        },
      );
      if (!rpc.data.ok) {
        fail(step, "stage", `Valid stage rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
        if (useR2) r2BlobsWritten++;
        stages.set(rpc.data.value.digest, {
          digest: rpc.data.value.digest,
          stageId: stageU.stage_id,
          baseCommit: mainHead,
          tree: nextTree,
          treeDigest: tdRes.value,
          signedAt: nowMs,
          ttlMs,
          hasR2Blob: useR2,
          authorId: agent.id,
          status: "open",
        });
      }
    } else if (action === "promote") {
      bump("promote");
      const target = prng.pick(openPromotableStages);
      const promoU: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [mainHead],
        policy_ref: activePolicyDigest,
        signed_at: nowMs,
        stage_digest: target.digest,
        tree_digest: target.treeDigest,
        message: `Promote ${target.stageId} at step ${step}`,
      };
      const promoArt: SignedArtifact = {
        ...promoU,
        signatures: await signPromoters(promoU as unknown as Record<string, unknown>, quorumK),
      };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        {
          repoKey,
          action: "submitArtifact",
          artifact: promoArt,
          token,
          nowMs,
        },
      );
      if (!rpc.data.ok) {
        fail(step, "promote", `Valid promote rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
        priorMainHeads.push(mainHead);
        mainHead = rpc.data.value.digest;
        mainTree = { ...target.tree };
        target.status = "promoted";
        promotedStageDigests.add(target.digest);
        for (const s of stages.values()) {
          if (s.digest !== target.digest && s.status === "open" && s.baseCommit === target.baseCommit) {
            s.status = "superseded";
          }
        }
      }
    } else if (action === "commit") {
      bump("commit");
      const onMain = prng.bool(0.75);
      const ref = onMain ? "main" : "docs";
      const parentDigest = onMain ? mainHead : (docsHead ?? mainHead);
      const baseTree = onMain ? mainTree : docsTree;
      const content = utf8Encode(`# Direct Commit ${step}\nRef=${ref} token=${prng.hex(8)}\n`);
      const blobSha = await sha256Hex(content);
      const nextTree: Record<string, FileEntry> = {
        ...baseTree,
        [`${ref}/commit-${step}.md`]: { sha256: blobSha, size: content.byteLength, mode: "100644" },
      };
      const tdRes = await computeTreeDigest(nextTree);
      if (!tdRes.ok) throw new Error(tdRes.error.message);

      const commitU: CommitManifestUnsigned = {
        format: 1,
        kind: "commit",
        bedstone_id: bedstoneId,
        ref,
        parents: [parentDigest],
        signed_at: nowMs,
        tree: nextTree,
        tree_digest: tdRes.value,
        message: `Direct commit ${step} on ${ref}`,
      };
      const signatures = onMain
        ? await signPromoters(commitU as unknown as Record<string, unknown>, quorumK)
        : [await mustSignEd25519(steward, "steward-1", commitU)];
      const commitArt: SignedArtifact = { ...commitU, signatures };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        {
          repoKey,
          action: "submitArtifact",
          artifact: commitArt,
          blobs: encodeBlobMapBase64Url({ [blobSha]: content }),
          token,
          nowMs,
        },
      );
      if (!rpc.data.ok) {
        fail(step, "commit", `Valid commit on ${ref} rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
        if (onMain) {
          priorMainHeads.push(mainHead);
          mainHead = rpc.data.value.digest;
          mainTree = nextTree;
        } else {
          docsHead = rpc.data.value.digest;
          docsTree = nextTree;
        }
      }
    } else if (action === "policy") {
      bump("policy");
      // Rotate in a new agent key; optionally revoke an older unrevoked agent; optionally toggle quorum k
      const newPair = await generateEd25519KeyPair();
      const newAgent: AgentKeyRecord = {
        id: `agent-${nextAgentIdx++}`,
        pair: newPair,
        notBefore: nowMs - 1_000,
        notAfter: nowMs + prng.pick([40_000, 90_000, 180_000]),
        revoked: false,
      };
      agents.push(newAgent);

      const unrevokedOld = agents.filter((a) => a.id !== newAgent.id && !a.revoked);
      let revokedId: string | undefined;
      if (unrevokedOld.length > 0 && prng.bool(0.6)) {
        const victim = prng.pick(unrevokedOld);
        victim.revoked = true;
        revokedId = victim.id;
      }

      const prevK = quorumK;
      const nextK: 1 | 2 = prng.bool(0.4) ? 2 : 1;
      const nextPolicy = buildPolicy(nextK);

      const policyU: PolicyManifestUnsigned = {
        format: 1,
        kind: "policy",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [mainHead],
        signed_at: nowMs,
        policy: nextPolicy,
        reason: `Rotate in ${newAgent.id}${revokedId ? `, revoke ${revokedId}` : ""}, k=${nextK}`,
      };
      const policyArt: SignedArtifact = {
        ...policyU,
        // Signed under PARENT policy quorum (prevK)!
        signatures: await signPromoters(policyU as unknown as Record<string, unknown>, prevK),
      };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        {
          repoKey,
          action: "submitArtifact",
          artifact: policyArt,
          token,
          nowMs,
        },
      );
      if (!rpc.data.ok) {
        fail(step, "policy", `Valid policy rotation rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
        priorMainHeads.push(mainHead);
        stalePolicyDigests.push(activePolicyDigest);
        mainHead = rpc.data.value.digest;
        activePolicyDigest = rpc.data.value.digest;
        activePolicy = nextPolicy;
        quorumK = nextK;
      }
    } else if (action === "ticket_delta") {
      bump("ticket_delta");
      const isUpdate = ticketIds.length > 0 && prng.bool(0.6);
      const ticketId = isUpdate ? prng.pick(ticketIds) : `TKT-${step}-${prng.hex(3)}`;
      if (!isUpdate) ticketIds.push(ticketId);
      const status = prng.pick<TicketStatus>(["open", "in_progress", "blocked", "resolved", "closed"]);
      const tU: TicketDeltaManifestUnsigned = {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        parents: [mainHead],
        signed_at: nowMs,
        ticket_id: ticketId,
        ...(isUpdate ? {} : { title: `Fuzz review ticket ${ticketId}` }),
        status,
        fields: { priority: prng.pick(["low", "medium", "high"]), step },
        linked_digests: [mainHead],
        comment: `Bedstone ticket delta at step ${step} -> ${status}`,
      };
      const tArt: SignedArtifact = {
        ...tU,
        signatures: [await mustSignEd25519(steward, "steward-1", tU)],
      };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        { repoKey, action: "submitArtifact", artifact: tArt, token, nowMs },
      );
      if (!rpc.data.ok) {
        fail(step, "ticket_delta", `Valid ticket_delta rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
      }
    } else if (action === "note") {
      bump("note");
      const nU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        parents: [mainHead],
        signed_at: nowMs,
        title: `Tech Note ${step}`,
        body: `Bedstone stateful note body step=${step} head=${mainHead.slice(0, 12)}`,
        target_digests: [mainHead],
        tags: [prng.pick(["canon", "sqlite", "fts5", "fuzz"]), `s${step}`],
      };
      const nArt: SignedArtifact = {
        ...nU,
        signatures: [await mustSignEd25519(steward, "steward-1", nU)],
      };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        { repoKey, action: "submitArtifact", artifact: nArt, token, nowMs },
      );
      if (!rpc.data.ok) {
        fail(step, "note", `Valid note rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
      }
    } else if (action === "alert") {
      bump("alert");
      const resolveExisting = openAlertDigests.length > 0 && prng.bool(0.45);
      const targetAlert = resolveExisting ? openAlertDigests.shift() : undefined;
      const aU: AlertManifestUnsigned = {
        format: 1,
        kind: "alert",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        parents: [mainHead],
        signed_at: nowMs,
        severity: prng.pick<AlertSeverity>(["info", "low", "medium", "high", "critical"]),
        code: resolveExisting ? "ALERT_RESOLVED" : `OBS_${prng.range(100, 999)}`,
        message: resolveExisting
          ? `Resolving alert ${targetAlert}`
          : `Bedstone observer alert at step ${step}`,
        target_digests: [mainHead],
        ...(targetAlert ? { resolves_alert: targetAlert } : {}),
      };
      const aArt: SignedArtifact = {
        ...aU,
        signatures: [await mustSignEd25519(steward, "steward-1", aU)],
      };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        { repoKey, action: "submitArtifact", artifact: aArt, token, nowMs },
      );
      if (!rpc.data.ok) {
        fail(step, "alert", `Valid alert rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
        if (!resolveExisting) {
          openAlertDigests.push(rpc.data.value.digest);
        }
      }
    } else if (action === "approval") {
      bump("approval");
      const openStages = Array.from(stages.values()).filter((s) => s.status === "open");
      const targetStage = openStages.length > 0 && prng.bool(0.6) ? prng.pick(openStages) : null;
      const decision = targetStage && prng.bool(0.55) ? "rejected" : "approved";
      const apU: ApprovalManifestUnsigned = {
        format: 1,
        kind: "approval",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        parents: [mainHead],
        signed_at: nowMs,
        target_digest: targetStage ? targetStage.digest : mainHead,
        decision,
        scope: targetStage ? "stage-review" : "release",
        comment: `Standalone ${decision} at step ${step}`,
      };
      const apArt: SignedArtifact = {
        ...apU,
        signatures: [await mustSignEd25519(steward, "steward-1", apU)],
      };
      const rpc = await postEvalJson<Result<{ seq: number; digest: string }, BedstoneError>>(
        params.worker,
        "/eval/do-rpc",
        { repoKey, action: "submitArtifact", artifact: apArt, token, nowMs },
      );
      if (!rpc.data.ok) {
        fail(step, "approval", `Valid approval rejected: ${JSON.stringify(rpc.data.error)}`);
      } else {
        validAccepted++;
        if (targetStage && decision === "rejected") {
          targetStage.status = "rejected";
        }
      }
    } else if (action === "gc_stages") {
      bump("gc_stages");
      const gcRes = await postEvalJson<
        Result<
          {
            deletedStages: string[];
            deletedInlineBlobs: string[];
            deletedR2Blobs: string[];
            nextAlarmAt: number | null;
          },
          BedstoneError
        >
      >(params.worker, "/eval/do-rpc", {
        repoKey,
        action: "gcStages",
        token,
        nowMs,
      });
      if (!gcRes.data.ok) {
        fail(step, "gc_stages", `gcStages failed: ${JSON.stringify(gcRes.data.error)}`);
      } else {
        gcCycles++;
        for (const del of gcRes.data.value.deletedStages) {
          stagesDeletedByGc++;
          if (promotedStageDigests.has(del)) {
            fail(step, "gc_stages", `CRITICAL: gcStages deleted promoted stage ${del}!`);
          }
          const st = stages.get(del);
          if (st) st.status = "gc";
        }
        // Always checkpoint right after GC to catch projection/policy_state/FTS5 drift!
        await runCheckpoint(step, "post-gc");
      }
    } else if (action === "adversarial") {
      bump("adversarial");
      const revokedAgents = agents.filter((a) => a.revoked);
      const expiredAgents = agents.filter((a) => !a.revoked && nowMs > a.notAfter);

      const candidates: string[] = [
        "self_auth",
        "webauthn_no_uv",
        "webauthn_bad_origin",
        "webauthn_be_flag",
        "tampered_blob",
      ];
      if (revokedAgents.length > 0) candidates.push("revoked_key");
      if (expiredAgents.length > 0) candidates.push("expired_key");
      if (stalePolicyDigests.length > 0) candidates.push("stale_policy_ref");
      if (priorMainHeads.length > 0) candidates.push("stale_head");

      const attack = prng.pick(candidates);
      let expectedCode = "";
      let rpcRes: Result<unknown, BedstoneError> | null = null;

      if (attack === "self_auth" && liveAgents.length > 0) {
        expectedCode = "SelfAuthorization";
        const attacker = prng.pick(liveAgents);
        const escalatedPolicy: Policy = {
          ...activePolicy,
          signers: {
            ...activePolicy.signers,
            [attacker.id]: {
              ...activePolicy.signers[attacker.id]!,
              roles: ["promoter", "steward", "stage"],
            },
          },
        };
        const badPolicyU: PolicyManifestUnsigned = {
          format: 1,
          kind: "policy",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [mainHead],
          signed_at: nowMs,
          policy: escalatedPolicy,
          reason: "Evil self-escalation",
        };
        const badPolicyArt: SignedArtifact = {
          ...badPolicyU,
          signatures: [await mustSignEd25519(attacker.pair, attacker.id, badPolicyU)],
        };
        rpcRes = (
          await postEvalJson<Result<unknown, BedstoneError>>(params.worker, "/eval/do-rpc", {
            repoKey,
            action: "submitArtifact",
            artifact: badPolicyArt,
            token,
            nowMs,
          })
        ).data;
      } else if (attack === "revoked_key") {
        expectedCode = "KeyRevoked";
        const rev = prng.pick(revokedAgents);
        const td = (await computeTreeDigest(mainTree)) as { ok: true; value: string };
        const badStageU: StageManifestUnsigned = {
          format: 1,
          kind: "stage",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          stage_id: `rev-${step}`,
          base_commit: mainHead,
          parents: [mainHead],
          signed_at: nowMs,
          tree: mainTree,
          tree_digest: td.value,
          summary: "Revoked key attempt",
        };
        const badStageArt: SignedArtifact = {
          ...badStageU,
          signatures: [await mustSignEd25519(rev.pair, rev.id, badStageU)],
        };
        rpcRes = (
          await postEvalJson<Result<unknown, BedstoneError>>(params.worker, "/eval/do-rpc", {
            repoKey,
            action: "submitArtifact",
            artifact: badStageArt,
            token,
            nowMs,
          })
        ).data;
      } else if (attack === "expired_key") {
        expectedCode = "KeyExpired";
        const exp = prng.pick(expiredAgents);
        const td = (await computeTreeDigest(mainTree)) as { ok: true; value: string };
        const badStageU: StageManifestUnsigned = {
          format: 1,
          kind: "stage",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          stage_id: `exp-${step}`,
          base_commit: mainHead,
          parents: [mainHead],
          signed_at: nowMs,
          tree: mainTree,
          tree_digest: td.value,
          summary: "Expired key attempt",
        };
        const badStageArt: SignedArtifact = {
          ...badStageU,
          signatures: [await mustSignEd25519(exp.pair, exp.id, badStageU)],
        };
        rpcRes = (
          await postEvalJson<Result<unknown, BedstoneError>>(params.worker, "/eval/do-rpc", {
            repoKey,
            action: "submitArtifact",
            artifact: badStageArt,
            token,
            nowMs,
          })
        ).data;
      } else if (attack === "stale_policy_ref") {
        expectedCode = "BindingMismatch";
        const staleRef = prng.pick(stalePolicyDigests);
        const badNoteU: NoteManifestUnsigned = {
          format: 1,
          kind: "note",
          bedstone_id: bedstoneId,
          policy_ref: staleRef,
          parents: [mainHead],
          signed_at: nowMs,
          body: "Stale policy ref attempt",
        };
        const badNoteArt: SignedArtifact = {
          ...badNoteU,
          signatures: [await mustSignEd25519(steward, "steward-1", badNoteU)],
        };
        rpcRes = (
          await postEvalJson<Result<unknown, BedstoneError>>(params.worker, "/eval/do-rpc", {
            repoKey,
            action: "submitArtifact",
            artifact: badNoteArt,
            token,
            nowMs,
          })
        ).data;
      } else if (attack === "stale_head") {
        expectedCode = "HeadMismatch";
        const oldHead = prng.pick(priorMainHeads);
        const td = (await computeTreeDigest(mainTree)) as { ok: true; value: string };
        const badCommitU: CommitManifestUnsigned = {
          format: 1,
          kind: "commit",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [oldHead],
          signed_at: nowMs,
          tree: mainTree,
          tree_digest: td.value,
          message: "Stale head commit attempt",
        };
        const badCommitArt: SignedArtifact = {
          ...badCommitU,
          signatures: await signPromoters(badCommitU as unknown as Record<string, unknown>, 1),
        };
        rpcRes = (
          await postEvalJson<Result<unknown, BedstoneError>>(params.worker, "/eval/do-rpc", {
            repoKey,
            action: "submitArtifact",
            artifact: badCommitArt,
            token,
            nowMs,
          })
        ).data;
      } else if (attack === "tampered_blob") {
        expectedCode = "DigestMismatch";
        const honestBytes = utf8Encode(`honest-${step}`);
        const honestSha = await sha256Hex(honestBytes);
        const badBytes = utf8Encode(`TAMPERED-${step}`);
        const nextTree: Record<string, FileEntry> = {
          ...mainTree,
          [`evil/t-${step}.md`]: { sha256: honestSha, size: honestBytes.byteLength, mode: "100644" },
        };
        const td = (await computeTreeDigest(nextTree)) as { ok: true; value: string };
        const badCommitU: CommitManifestUnsigned = {
          format: 1,
          kind: "commit",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [mainHead],
          signed_at: nowMs,
          tree: nextTree,
          tree_digest: td.value,
          message: "Tampered blob commit",
        };
        const badCommitArt: SignedArtifact = {
          ...badCommitU,
          signatures: await signPromoters(badCommitU as unknown as Record<string, unknown>, 1),
        };
        rpcRes = (
          await postEvalJson<Result<unknown, BedstoneError>>(params.worker, "/eval/do-rpc", {
            repoKey,
            action: "submitArtifact",
            artifact: badCommitArt,
            blobs: encodeBlobMapBase64Url({ [honestSha]: badBytes }),
            token,
            nowMs,
          })
        ).data;
      } else {
        // WebAuthn attacks: no UV, bad origin, or BE=1
        const td = (await computeTreeDigest(mainTree)) as { ok: true; value: string };
        const badCommitU: CommitManifestUnsigned = {
          format: 1,
          kind: "commit",
          bedstone_id: bedstoneId,
          ref: "main",
          parents: [mainHead],
          signed_at: nowMs,
          tree: mainTree,
          tree_digest: td.value,
          message: `WebAuthn adversarial ${attack} at ${step}`,
        };
        let badSig;
        if (attack === "webauthn_no_uv") {
          expectedCode = "UserVerificationRequired";
          badSig = await signArtifactWebAuthn(founder1.privateKey, badCommitU, {
            rpId: "bedstone.dev",
            signerId: "founder-1",
            uv: false,
            signCount: signCount1++,
          });
        } else if (attack === "webauthn_bad_origin") {
          expectedCode = "BindingMismatch";
          badSig = await signArtifactWebAuthn(founder1.privateKey, badCommitU, {
            rpId: "bedstone.dev",
            signerId: "founder-1",
            origin: "https://phishing.evil",
            signCount: signCount1++,
          });
        } else {
          expectedCode = "DeviceBoundKeyRequired";
          badSig = await signArtifactWebAuthn(founder1.privateKey, badCommitU, {
            rpId: "bedstone.dev",
            signerId: "founder-1",
            be: true,
            signCount: signCount1++,
          });
        }
        const badCommitArt: SignedArtifact = { ...badCommitU, signatures: [badSig] };
        rpcRes = (
          await postEvalJson<Result<unknown, BedstoneError>>(params.worker, "/eval/do-rpc", {
            repoKey,
            action: "submitArtifact",
            artifact: badCommitArt,
            token,
            nowMs,
          })
        ).data;
      }

      if (rpcRes !== null) {
        if (rpcRes.ok) {
          fail(step, `adversarial:${attack}`, `CRITICAL: Adversarial ${attack} succeeded!`);
        } else if (expectedCode && rpcRes.error.code !== expectedCode) {
          fail(
            step,
            `adversarial:${attack}`,
            `Expected error ${expectedCode}, got ${rpcRes.error.code}: ${rpcRes.error.message}`,
          );
        } else {
          adversarialRejected++;
        }
      }
    }

    if (step % params.checkpointEvery === 0) {
      await runCheckpoint(step, `step-${step}`);
    }
  }

  // Final end-of-run checkpoint
  await runCheckpoint(params.steps, "final");

  return {
    runIndex: params.runIndex,
    runSeed: params.runSeed,
    stepsExecuted: params.steps,
    validAccepted,
    adversarialRejected,
    gcCycles,
    stagesDeletedByGc,
    r2BlobsWritten,
    checkpointsVerified,
    finalArtifactCount,
    finalStateSha,
    elapsedMs: round2(performance.now() - t0),
  };
}

export async function runStatefulFuzz(opts?: {
  readonly seed?: number;
  readonly runs?: number;
  readonly steps?: number;
  readonly checkpointEvery?: number;
  readonly worker?: EvalWorkerHandle;
}): Promise<StatefulFuzzReport> {
  const t0 = performance.now();
  const seed = opts?.seed ?? 2026;
  const runs = opts?.runs ?? 3;
  const steps = opts?.steps ?? 40;
  const checkpointEvery = opts?.checkpointEvery ?? Math.max(10, Math.floor(steps / 3));

  const ownWorker = opts?.worker === undefined;
  const worker = opts?.worker ?? (await startEvalWorker({ requireTokens: true }));

  const actionCounts: Record<string, number> = {};
  const failures: StatefulFuzzFailure[] = [];
  const runSummaries: StatefulRunSummary[] = [];

  try {
    for (let r = 0; r < runs; r++) {
      const runSeed = (seed + r * 7919) >>> 0;
      const summary = await runSingleStatefulHistory({
        worker,
        runIndex: r,
        runSeed,
        steps,
        checkpointEvery,
        actionCounts,
        failures,
      });
      runSummaries.push(summary);
    }
  } finally {
    if (ownWorker) {
      await worker.dispose();
    }
  }

  const totalSteps = runSummaries.reduce((a, b) => a + b.stepsExecuted, 0);
  const totalCheckpoints = runSummaries.reduce((a, b) => a + b.checkpointsVerified, 0);
  const totalValidAccepted = runSummaries.reduce((a, b) => a + b.validAccepted, 0);
  const totalAdversarialRejected = runSummaries.reduce((a, b) => a + b.adversarialRejected, 0);

  return {
    seed,
    runs,
    stepsPerRun: steps,
    totalSteps,
    totalCheckpoints,
    totalValidAccepted,
    totalAdversarialRejected,
    actionCounts,
    runSummaries,
    failures,
    elapsedMs: round2(performance.now() - t0),
    passed: failures.length === 0,
  };
}

export function formatStatefulReport(report: StatefulFuzzReport): string {
  const rows = report.runSummaries.map((r) => [
    String(r.runIndex + 1),
    String(r.runSeed),
    String(r.stepsExecuted),
    String(r.validAccepted),
    String(r.adversarialRejected),
    String(r.r2BlobsWritten),
    `${r.gcCycles} (${r.stagesDeletedByGc} del)`,
    String(r.checkpointsVerified),
    String(r.finalArtifactCount),
    r.finalStateSha.slice(0, 12),
    `${r.elapsedMs} ms`,
  ]);
  const lines = [
    "### Seeded Stateful DAG + Reducer + DO SQLite Fuzzer (workerd + Node 24 + Bun 1.4.4)",
    `Seed: ${report.seed} | Runs: ${report.runs} | Steps/Run: ${report.stepsPerRun} | Checkpoints: ${report.totalCheckpoints} | Failures: ${report.failures.length} | Time: ${report.elapsedMs} ms | Status: ${report.passed ? "PASS (zero drift)" : "FAIL"}`,
    "",
    formatMarkdownTable(
      ["Run", "Seed", "Steps", "Valid", "Adv. Rej", "R2 Blobs", "GC (Stages)", "Checkpoints", "Final Arts", "State SHA", "Time"],
      rows,
    ),
  ];
  if (report.failures.length > 0) {
    lines.push("", "Failures:");
    for (const f of report.failures.slice(0, 15)) {
      lines.push(`- run=${f.runIndex + 1} seed=${f.runSeed} step=${f.step} [${f.action}]: ${f.detail}`);
    }
  }
  return lines.join("\n");
}

const isMain =
  process.argv[1] !== undefined &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const seed = parseCliFlagInt(process.argv, "seed", 2026);
  const runs = parseCliFlagInt(process.argv, "runs", 3);
  const steps = parseCliFlagInt(process.argv, "steps", 40);
  const asJson = hasCliFlag(process.argv, "json");
  const report = await runStatefulFuzz({ seed, runs, steps });
  if (asJson) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(formatStatefulReport(report));
  }
  if (!report.passed) {
    process.exit(1);
  }
}
