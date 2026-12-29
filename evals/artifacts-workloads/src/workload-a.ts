import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  sha256Hex,
  type FileEntry,
  type NoteManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type SignerEntry,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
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
  round2,
  startBedstoneWorker,
  summarizeLatencies,
  TEXT_ENCODER,
  type LatencyStats,
  type WorkerHandle,
} from "./helpers.ts";

export interface SwarmTierResult {
  readonly concurrency: number;
  readonly repoFileCount: number;
  readonly repoRawBytes: number;
  readonly mixedBurst: {
    readonly totalOps: number;
    readonly wallMs: number;
    readonly throughputOpsPerSec: number;
    readonly serverOrSqliteErrors: number;
    readonly allOpsLatency: LatencyStats;
    readonly getFileLatency: LatencyStats;
    readonly searchLatency: LatencyStats;
    readonly putBlobLatency: LatencyStats;
    readonly stageLatency: LatencyStats;
    readonly ticketDeltaLatency: LatencyStats;
    readonly noteLatency: LatencyStats;
  };
  readonly promoteRace: {
    readonly contenders: number;
    readonly winners: number;
    readonly headMismatches: number;
    readonly otherErrors: number;
    readonly wallMs: number;
    readonly latency: LatencyStats;
    readonly winningStageDigest: string;
    readonly winningPromoteDigest: string;
  };
  readonly integrity: {
    readonly ticketsExpected: number;
    readonly ticketsObserved: number;
    readonly notesExpected: number;
    readonly notesObserved: number;
    readonly gcDurationMs: number;
    readonly gcDeletedStages: number;
    readonly gcExpectedDeletedStages: number;
    readonly gcDeletedInlineBlobs: number;
    readonly gcExpectedDeletedInlineBlobs: number;
    readonly gcDeletedR2Blobs: number;
    readonly gcExpectedDeletedR2Blobs: number;
    readonly winningStagePreserved: boolean;
    readonly remainingStageCountAfterGc: number;
    readonly winningBlobReadableAfterGc: boolean;
    readonly verifyAndRebuildMs: number;
    readonly verifyDivergenceDetected: boolean;
    readonly verifyRebuilt: boolean;
    readonly passed: boolean;
  };
}

export interface WorkloadAResult {
  readonly name: "workload_a_parallel_swarm";
  readonly passed: boolean;
  readonly tiers: readonly SwarmTierResult[];
  readonly collectedManifestCount: number;
}

function makeDeterministicR2Payload(tag: string, sizeBytes = 70_000): Uint8Array {
  const out = new Uint8Array(sizeBytes);
  const header = TEXT_ENCODER.encode(tag + "\n");
  out.set(header, 0);
  let seed = 0x9e3779b9;
  for (let i = 0; i < tag.length; i++) {
    seed = (Math.imul(seed ^ tag.charCodeAt(i), 0x85ebca6b) >>> 0);
  }
  for (let i = header.length; i < sizeBytes; i++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    out[i] = 32 + (seed % 95);
  }
  return out;
}

async function runSingleSwarmTier(opts: {
  readonly worker: WorkerHandle;
  readonly concurrency: number;
  readonly seed: number;
  readonly manifestsOut: SignedArtifact[];
}): Promise<SwarmTierResult> {
  const N = opts.concurrency;
  const repo = generateSeedSpecRepo("m", opts.seed);
  const r2SamplePath = repo.mutableR2Paths[0] ?? "SPEC.md";
  const inlineSamplePath = repo.mutableSpecPaths[0] ?? "SPEC.md";

  // Generate N distinct ephemeral Ed25519 agent keys
  const agentKeys = await Promise.all(
    Array.from({ length: N }, async (_, i) => ({
      id: "swarm-agent-" + String(i).padStart(2, "0"),
      pair: await generateEd25519KeyPair(),
    })),
  );

  const nowApprox = Date.now();
  const extraSigners: Record<string, SignerEntry> = {};
  for (const a of agentKeys) {
    extraSigners[a.id] = {
      id: a.id,
      algorithm: "ed25519",
      public_key: a.pair.publicKeyJwk,
      roles: ["stage", "contributor"],
      notBefore: nowApprox - 300_000,
      notAfter: nowApprox + 86_400_000,
    };
  }

  const bootstrapped = await bootstrapSeedSpecRepo({
    worker: opts.worker,
    repo,
    extraSigners,
    policyReason: "Admit " + N + " parallel swarm agents",
  });
  for (const a of bootstrapped.artifacts) {
    opts.manifestsOut.push(a);
  }

  const { bedstoneId, repoPath, activePolicyDigest, initialCommitDigest, tree, t0 } =
    bootstrapped;
  const baseUrl = "http://bedstone.local/repos/" + repoPath;
  const tokenNow = Date.now();

  const agentTokens = await Promise.all(
    agentKeys.map((a) =>
      mintToken(bedstoneId, ["read", "stage", "append"], {
        keyId: a.id,
        ttlMs: 3_600_000,
        nowMs: tokenNow,
      }),
    ),
  );

  // Pre-build unique proposals (inline blob for every agent, plus an R2 blob for every 5th agent)
  const clientProposals = await Promise.all(
    agentKeys.map(async (agent, i) => {
      const proposalText =
        "# Swarm Proposal " +
        N +
        "-" +
        i +
        "\n\nProposed by " +
        agent.id +
        " against base " +
        initialCommitDigest +
        "\n- marker: swarm_proposal_marker_" +
        N +
        "_" +
        i +
        "\n";
      const inlineBytes = TEXT_ENCODER.encode(proposalText);
      const inlineSha = await sha256Hex(inlineBytes);

      const hasR2 = i % 5 === 0;
      const r2Bytes = hasR2
        ? makeDeterministicR2Payload("swarm-r2-" + N + "-" + i, 70_000)
        : null;
      const r2Sha = r2Bytes ? await sha256Hex(r2Bytes) : null;

      const nextTree: Record<string, FileEntry> = {
        ...tree,
        "SPEC.md": {
          sha256: inlineSha,
          size: inlineBytes.byteLength,
          mode: "100644",
        },
        ...(r2Bytes && r2Sha
          ? {
              ["evals/swarm-r2-" + i + ".dat"]: {
                sha256: r2Sha,
                size: r2Bytes.byteLength,
                mode: "100644",
              },
            }
          : {}),
      };
      const nextTreeDigest = await computeTreeDigestOrThrow(nextTree);

      const stageUnsigned: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        stage_id: "swarm-" + N + "-client-" + i,
        base_commit: initialCommitDigest,
        parents: [initialCommitDigest],
        signed_at: t0 + 1_000 + i,
        tree: nextTree,
        tree_digest: nextTreeDigest,
        summary: "Swarm proposal " + i + " of " + N + " by " + agent.id,
        ttl_ms: 600_000,
        target_ref: "main",
      };
      const stageArtifact: SignedArtifact = {
        ...stageUnsigned,
        signatures: [await mustSignEd25519(agent.pair, agent.id, stageUnsigned)],
      };

      const noteUnsigned: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: bedstoneId,
        policy_ref: activePolicyDigest,
        parents: [initialCommitDigest],
        signed_at: t0 + 3_000 + i,
        title: "Swarm note " + i + " (N=" + N + ")",
        body:
          "Agent " +
          agent.id +
          " verified baseline tree and staged competing proposal " +
          i +
          " with marker swarm_note_" +
          N +
          "_" +
          i,
        target_digests: [initialCommitDigest],
        tags: ["swarm", "n-" + N],
      };
      const noteArtifact: SignedArtifact = {
        ...noteUnsigned,
        signatures: [await mustSignEd25519(agent.pair, agent.id, noteUnsigned)],
      };

      return {
        index: i,
        agent,
        token: agentTokens[i]!,
        inlineBytes,
        inlineSha,
        r2Bytes,
        r2Sha,
        nextTreeDigest,
        stageArtifact,
        noteArtifact,
      };
    }),
  );

  const getFileLatencies: number[] = [];
  const searchLatencies: number[] = [];
  const putBlobLatencies: number[] = [];
  const stageLatencies: number[] = [];
  const ticketLatencies: number[] = [];
  const noteLatencies: number[] = [];
  const allOpLatencies: number[] = [];
  let serverOrSqliteErrors = 0;

  const stagedByClient = new Map<
    number,
    {
      stageDigest: string;
      treeDigest: string;
      inlineSha: string;
      r2Sha: string | null;
      ticketArtifact: SignedArtifact;
    }
  >();

  const doGetFile = async (token: string, path: string): Promise<void> => {
    const t = performance.now();
    const res = await opts.worker.fetch(
      baseUrl + "/files/" + encodeURIComponent(path) + "?ref=main",
      { headers: { authorization: "Bearer " + token } },
    );
    const buf = await res.arrayBuffer();
    const ms = performance.now() - t;
    getFileLatencies.push(ms);
    allOpLatencies.push(ms);
    if (res.status !== 200 || buf.byteLength === 0) {
      serverOrSqliteErrors++;
    }
  };

  const doSearch = async (token: string, query: string): Promise<void> => {
    const t = performance.now();
    const res = await opts.worker.fetch(
      baseUrl + "/search?q=" + encodeURIComponent(query) + "&limit=10",
      { headers: { authorization: "Bearer " + token } },
    );
    const body = (await res.json()) as { ok: boolean };
    const ms = performance.now() - t;
    searchLatencies.push(ms);
    allOpLatencies.push(ms);
    if (res.status !== 200 || !body.ok) {
      serverOrSqliteErrors++;
    }
  };

  const doPutBlob = async (
    token: string,
    sha: string,
    bytes: Uint8Array,
  ): Promise<void> => {
    const t = performance.now();
    const res = await opts.worker.fetch(baseUrl + "/blobs?sha256=" + sha, {
      method: "PUT",
      headers: { authorization: "Bearer " + token },
      body: new Uint8Array(bytes),
    });
    const body = (await res.json()) as { ok: boolean };
    const ms = performance.now() - t;
    putBlobLatencies.push(ms);
    allOpLatencies.push(ms);
    if (res.status !== 201 || !body.ok) {
      serverOrSqliteErrors++;
    }
  };

  // Fire all N concurrent agent clients simultaneously with interleaved mixed op orders
  const tBurstStart = performance.now();
  await Promise.all(
    clientProposals.map(async (p) => {
      const readPath = p.index % 2 === 0 ? r2SamplePath : inlineSamplePath;
      const searchQ =
        p.index % 2 === 0 ? '"loudness normalization"' : "seedspec_root_anchor_m";

      const runStageAndTicket = async (): Promise<void> => {
        await doPutBlob(p.token, p.inlineSha, p.inlineBytes);
        if (p.r2Bytes && p.r2Sha) {
          await doPutBlob(p.token, p.r2Sha, p.r2Bytes);
        }

        const tStage = performance.now();
        const stRes = await opts.worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + p.token,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: p.stageArtifact }),
        });
        const stJson = (await stRes.json()) as
          | { ok: true; value: { digest: string } }
          | { ok: false; error: { code: string; message: string } };
        const stageMs = performance.now() - tStage;
        stageLatencies.push(stageMs);
        allOpLatencies.push(stageMs);
        if (stRes.status !== 201 || !stJson.ok) {
          serverOrSqliteErrors++;
          return;
        }
        const stageDigest = stJson.value.digest;

        // Parent is initialCommitDigest (NOT stageDigest) so losing stages are eligible for GC!
        const ticketUnsigned: TicketDeltaManifestUnsigned = {
          format: 1,
          kind: "ticket_delta",
          bedstone_id: bedstoneId,
          policy_ref: activePolicyDigest,
          parents: [initialCommitDigest],
          signed_at: t0 + 2_000 + p.index,
          ticket_id: "SWARM-" + N + "-" + String(p.index).padStart(2, "0"),
          title: "Review swarm proposal " + p.index + " (N=" + N + ")",
          status: "open",
          fields: {
            agent: p.agent.id,
            concurrency_tier: N,
          },
          linked_digests: [stageDigest],
          comment: "Staged competing proposal " + stageDigest,
        };
        const ticketArtifact: SignedArtifact = {
          ...ticketUnsigned,
          signatures: [
            await mustSignEd25519(p.agent.pair, p.agent.id, ticketUnsigned),
          ],
        };

        const tTkt = performance.now();
        const tktRes = await opts.worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + p.token,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: ticketArtifact }),
        });
        const tktJson = (await tktRes.json()) as { ok: boolean };
        const tktMs = performance.now() - tTkt;
        ticketLatencies.push(tktMs);
        allOpLatencies.push(tktMs);
        if (tktRes.status !== 201 || !tktJson.ok) {
          serverOrSqliteErrors++;
        }

        stagedByClient.set(p.index, {
          stageDigest,
          treeDigest: p.nextTreeDigest,
          inlineSha: p.inlineSha,
          r2Sha: p.r2Sha,
          ticketArtifact,
        });
      };

      const runNote = async (): Promise<void> => {
        const tNote = performance.now();
        const noteRes = await opts.worker.fetch(baseUrl + "/artifacts", {
          method: "POST",
          headers: {
            authorization: "Bearer " + p.token,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: p.noteArtifact }),
        });
        const noteJson = (await noteRes.json()) as { ok: boolean };
        const noteMs = performance.now() - tNote;
        noteLatencies.push(noteMs);
        allOpLatencies.push(noteMs);
        if (noteRes.status !== 201 || !noteJson.ok) {
          serverOrSqliteErrors++;
        }
      };

      if (p.index % 2 === 0) {
        await doGetFile(p.token, readPath);
        await doSearch(p.token, searchQ);
        await runStageAndTicket();
        await runNote();
      } else {
        await runStageAndTicket();
        await doGetFile(p.token, readPath);
        await runNote();
        await doSearch(p.token, searchQ);
      }
    }),
  );
  const burstWallMs = performance.now() - tBurstStart;

  if (stagedByClient.size !== N) {
    throw new Error(
      "Expected " + N + " staged proposals in swarm tier, got " + stagedByClient.size,
    );
  }

  for (const p of clientProposals) {
    opts.manifestsOut.push(p.stageArtifact);
    opts.manifestsOut.push(p.noteArtifact);
    const st = stagedByClient.get(p.index);
    if (st) opts.manifestsOut.push(st.ticketArtifact);
  }

  // Build N competing promote() artifacts signed by founder against the exact same mainHead
  const competingPromotes = await Promise.all(
    clientProposals.map(async (p) => {
      const staged = stagedByClient.get(p.index)!;
      const promoteUnsigned: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: bedstoneId,
        ref: "main",
        parents: [initialCommitDigest],
        signed_at: t0 + 5_000 + p.index,
        stage_digest: staged.stageDigest,
        tree_digest: staged.treeDigest,
        message: "Promote swarm proposal " + p.index + " (N=" + N + ")",
      };
      const promoteArtifact: SignedArtifact = {
        ...promoteUnsigned,
        signatures: [
          await signArtifactWebAuthn(bootstrapped.founder.privateKey, promoteUnsigned, {
            rpId: "bedstone.dev",
            signerId: "founder-passkey",
            signCount: bootstrapped.signCount++,
          }),
        ],
      };
      return {
        index: p.index,
        stageDigest: staged.stageDigest,
        inlineSha: staged.inlineSha,
        r2Sha: staged.r2Sha,
        promoteArtifact,
      };
    }),
  );

  // Race all N promote() calls concurrently
  const promoteLatencies: number[] = [];
  let winners = 0;
  let headMismatches = 0;
  let otherErrors = 0;
  let winningStageDigest = "";
  let winningPromoteDigest = "";
  let winningR2Sha: string | null = null;
  let winningIndex = -1;

  const tRaceStart = performance.now();
  await Promise.all(
    competingPromotes.map(async (item) => {
      const t = performance.now();
      const res = await opts.worker.fetch(baseUrl + "/artifacts", {
        method: "POST",
        headers: {
          authorization: "Bearer " + bootstrapped.promoteToken,
          "content-type": "application/json",
        },
        body: JSON.stringify({ artifact: item.promoteArtifact }),
      });
      const json = (await res.json()) as
        | { ok: true; value: { digest: string } }
        | { ok: false; error: { code: string; message: string } };
      promoteLatencies.push(performance.now() - t);

      if (res.status === 201 && json.ok) {
        winners++;
        winningStageDigest = item.stageDigest;
        winningPromoteDigest = json.value.digest;
        winningR2Sha = item.r2Sha;
        winningIndex = item.index;
        opts.manifestsOut.push(item.promoteArtifact);
      } else if (
        res.status === 409 &&
        !json.ok &&
        json.error.code === "HeadMismatch"
      ) {
        headMismatches++;
      } else {
        otherErrors++;
      }
    }),
  );
  const raceWallMs = performance.now() - tRaceStart;

  // Verify zero lost tickets/notes before GC
  const stateBeforeRes = await opts.worker.fetch(baseUrl + "/state", {
    headers: { authorization: "Bearer " + bootstrapped.readToken },
  });
  const stateBeforeJson = (await stateBeforeRes.json()) as {
    ok: true;
    value: RepoStateResponse;
  };
  const ticketsObserved = Object.keys(stateBeforeJson.value.tickets).length;
  const notesObserved = stateBeforeJson.value.notes.length;

  // Run gcStages() and verify all N-1 losing stages + unreferenced blobs are cleaned while winner survives
  const totalR2Created = clientProposals.filter((p) => p.r2Sha !== null).length;
  const expectedDeletedR2 = totalR2Created - (winningR2Sha ? 1 : 0);

  const tGc = performance.now();
  const gcRes = await opts.worker.fetch(baseUrl + "/gc-stages", {
    method: "POST",
    headers: { authorization: "Bearer " + bootstrapped.promoteToken },
  });
  const gcDurationMs = performance.now() - tGc;
  const gcJson = (await gcRes.json()) as {
    ok: true;
    value: {
      deletedStages: string[];
      deletedInlineBlobs: string[];
      deletedR2Blobs: string[];
    };
  };

  const stateAfterRes = await opts.worker.fetch(baseUrl + "/state", {
    headers: { authorization: "Bearer " + bootstrapped.readToken },
  });
  const stateAfterJson = (await stateAfterRes.json()) as {
    ok: true;
    value: RepoStateResponse;
  };
  const remainingStages = Object.keys(stateAfterJson.value.stages);
  const winningStagePreserved =
    winningStageDigest !== "" &&
    stateAfterJson.value.stages[winningStageDigest]?.status === "promoted";

  // Verify winning SPEC.md blob is readable after GC
  const winFileRes = await opts.worker.fetch(baseUrl + "/files/SPEC.md?ref=main", {
    headers: { authorization: "Bearer " + bootstrapped.readToken },
  });
  const winFileText = await winFileRes.text();
  const winningBlobReadableAfterGc =
    winFileRes.status === 200 &&
    winFileText.includes("swarm_proposal_marker_" + N + "_" + winningIndex);

  // Verify verifyAndRebuild() reports zero drift
  const tVerify = performance.now();
  const verifyRes = await opts.worker.fetch(baseUrl + "/verify-and-rebuild", {
    method: "POST",
    headers: { authorization: "Bearer " + bootstrapped.promoteToken },
  });
  const verifyAndRebuildMs = performance.now() - tVerify;
  const verifyJson = (await verifyRes.json()) as {
    ok: true;
    value: {
      divergenceDetected: boolean;
      divergentFields: string[];
      rebuilt: boolean;
    };
  };

  const integrityPassed =
    serverOrSqliteErrors === 0 &&
    winners === 1 &&
    headMismatches === N - 1 &&
    otherErrors === 0 &&
    ticketsObserved === N &&
    notesObserved === N &&
    gcJson.value.deletedStages.length === N - 1 &&
    gcJson.value.deletedInlineBlobs.length === N - 1 &&
    gcJson.value.deletedR2Blobs.length === expectedDeletedR2 &&
    winningStagePreserved &&
    remainingStages.length === 1 &&
    winningBlobReadableAfterGc &&
    verifyRes.status === 200 &&
    verifyJson.ok &&
    !verifyJson.value.divergenceDetected &&
    verifyJson.value.rebuilt;

  return {
    concurrency: N,
    repoFileCount: repo.stats.fileCount,
    repoRawBytes: repo.stats.totalBytes,
    mixedBurst: {
      totalOps: allOpLatencies.length,
      wallMs: round2(burstWallMs),
      throughputOpsPerSec: round2((allOpLatencies.length / burstWallMs) * 1000),
      serverOrSqliteErrors,
      allOpsLatency: summarizeLatencies(allOpLatencies),
      getFileLatency: summarizeLatencies(getFileLatencies),
      searchLatency: summarizeLatencies(searchLatencies),
      putBlobLatency: summarizeLatencies(putBlobLatencies),
      stageLatency: summarizeLatencies(stageLatencies),
      ticketDeltaLatency: summarizeLatencies(ticketLatencies),
      noteLatency: summarizeLatencies(noteLatencies),
    },
    promoteRace: {
      contenders: N,
      winners,
      headMismatches,
      otherErrors,
      wallMs: round2(raceWallMs),
      latency: summarizeLatencies(promoteLatencies),
      winningStageDigest,
      winningPromoteDigest,
    },
    integrity: {
      ticketsExpected: N,
      ticketsObserved,
      notesExpected: N,
      notesObserved,
      gcDurationMs: round2(gcDurationMs),
      gcDeletedStages: gcJson.value.deletedStages.length,
      gcExpectedDeletedStages: N - 1,
      gcDeletedInlineBlobs: gcJson.value.deletedInlineBlobs.length,
      gcExpectedDeletedInlineBlobs: N - 1,
      gcDeletedR2Blobs: gcJson.value.deletedR2Blobs.length,
      gcExpectedDeletedR2Blobs: expectedDeletedR2,
      winningStagePreserved,
      remainingStageCountAfterGc: remainingStages.length,
      winningBlobReadableAfterGc,
      verifyAndRebuildMs: round2(verifyAndRebuildMs),
      verifyDivergenceDetected: verifyJson.value.divergenceDetected,
      verifyRebuilt: verifyJson.value.rebuilt,
      passed: integrityPassed,
    },
  };
}

export async function runWorkloadA(opts: {
  readonly seed: number;
  readonly manifestsOut: SignedArtifact[];
}): Promise<WorkloadAResult> {
  const persistDir = await mkdtemp(join(tmpdir(), "bedstone-workload-a-"));
  const beforeCount = opts.manifestsOut.length;
  let worker: WorkerHandle | null = null;
  try {
    worker = await startBedstoneWorker({ persistDir, requireTokens: true });
    const tiers: SwarmTierResult[] = [];
    for (const concurrency of [10, 25, 50] as const) {
      tiers.push(
        await runSingleSwarmTier({
          worker,
          concurrency,
          seed: opts.seed,
          manifestsOut: opts.manifestsOut,
        }),
      );
    }
    return {
      name: "workload_a_parallel_swarm",
      passed: tiers.every((t) => t.integrity.passed),
      tiers,
      collectedManifestCount: opts.manifestsOut.length - beforeCount,
    };
  } finally {
    if (worker) await worker.dispose();
    await rm(persistDir, { recursive: true, force: true });
  }
}
