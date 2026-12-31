import { describe, expect, it } from "vitest";
import {
  decodeBundle,
  explainArtifact,
  FORMAT_VERSION,
  verifyRepository,
  type ApprovalManifestUnsigned,
  type PromoteManifestUnsigned,
} from "@bedstone/core";
import {
  makePromote,
  makeStage,
  must,
  setupHostRepo,
  sign,
  ungated,
  type HostRepo,
} from "./host-fixtures.js";
import { makeTreeWithBlobs } from "./helpers.js";

async function submit(repo: HostRepo, artifact: { readonly signed_at: number }, nowMs = artifact.signed_at) {
  return repo.stub.submitArtifact({ artifact, token: repo.token, nowMs });
}

async function stageTree(repo: HostRepo, ttlMs?: number) {
  const tree = await makeTreeWithBlobs({ "README.md": "proposal\n" });
  const artifact = await makeStage(repo, "proposal", tree, {
    signedAt: repo.t0 + 1_000,
    ...(ttlMs !== undefined ? { ttlMs } : {}),
  });
  const nowMs = artifact.signed_at;
  const { digest } = must(
    await repo.stub.submitArtifact({ artifact, blobs: tree.blobs, token: repo.token, nowMs }),
  );
  return { digest, tree };
}

/** What the exported bundle says about the stage once `@bedstone/core` has verified it offline. */
async function explainExported(repo: HostRepo, stageDigest: string, asOfMs: number) {
  const bundle = must(await repo.stub.exportBundle({ token: repo.token }));
  const decoded = must(await decodeBundle(bundle.ndjson));
  const state = must(
    await verifyRepository({
      expectedBedstoneId: repo.bedstoneId,
      artifacts: decoded.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
    }),
  );
  return must(
    await explainArtifact({ state, subject: stageDigest, asOfMs, source: "bundle", blobs: decoded.blobStore }),
  );
}

describe("BEDS43-02: explain, gate readiness, GC, and promotion agree on ungated rejections", () => {
  it.each([
    { poc: "EXPLAIN-ROLE", signer: "finance", signedAt: 2_000, scope: undefined, rejected: false },
    { poc: "EXPLAIN-SIGNEDAT", signer: "founder", signedAt: 900, scope: undefined, rejected: true },
    { poc: "EXPLAIN-SCOPE", signer: "founder", signedAt: 2_000, scope: "finance", rejected: false },
  ] as const)("BEDS43-$poc: rejected = $rejected everywhere", async ({ poc, signer, signedAt, scope, rejected }) => {
    const repo = await setupHostRepo(`beds43-${poc.toLowerCase()}`, { policy: ungated });
    const { digest, tree } = await stageTree(repo);
    const rejection = await sign<ApprovalManifestUnsigned>(repo[signer], signer, {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: repo.t0 + signedAt,
      target_digest: digest,
      decision: "rejected",
      ...(scope !== undefined ? { scope } : {}),
    });
    const { digest: rejectionDigest } = must(await submit(repo, rejection, repo.t0 + 2_000));
    const nowMs = repo.t0 + 3_000;

    expect((await explainExported(repo, digest, nowMs)).status).toBe(
      rejected ? "rejected" : "ready_to_promote",
    );
    expect(must(await repo.stub.getStageGates({ stageDigest: digest, token: repo.readToken, nowMs }))).toMatchObject({
      ready: !rejected,
      rejected,
      gates: [],
      ungatedRejectionDigests: rejected ? [rejectionDigest] : [],
    });

    const promote = await makePromote(repo, digest, tree, [], nowMs);
    if (rejected) {
      const refused = await submit(repo, promote);
      expect(refused.ok ? undefined : refused.error).toMatchObject({
        code: "QuorumNotMet",
        reason: "active_rejection",
      });
    }
    const collected = must(await repo.stub.gcStages({ token: repo.token, nowMs }));
    expect(collected.deletedStages).toEqual(rejected ? [digest] : []);
    if (!rejected) must(await submit(repo, promote));
  });
});

describe("stage expiry and single-use promotion on the host", () => {
  it("accepts a promotion 1 ms before the stage expires and refuses one at expiry", async () => {
    const repo = await setupHostRepo("promote-expiry", { policy: ungated });
    const { digest, tree } = await stageTree(repo, 60_000);
    const refused = await submit(repo, await makePromote(repo, digest, tree, [], repo.t0 + 61_000));
    expect(refused.ok ? undefined : refused.error).toMatchObject({ code: "BindingMismatch", field: "signed_at" });
    must(await submit(repo, await makePromote(repo, digest, tree, [], repo.t0 + 60_999)));
  });

  it("refuses to promote a stage twice", async () => {
    const repo = await setupHostRepo("promote-twice", { policy: ungated });
    const { digest, tree } = await stageTree(repo);
    const first = must(await submit(repo, await makePromote(repo, digest, tree, [], repo.t0 + 2_000)));
    const { signatures: _signatures, ...unsigned } = await makePromote(repo, digest, tree, [], repo.t0 + 3_000);
    const again = await sign<PromoteManifestUnsigned>(repo.founder, "founder", {
      ...unsigned,
      parents: [first.digest, repo.incDigest],
      tree: tree.tree,
    });
    const refused = await submit(repo, again);
    expect(refused.ok ? undefined : refused.error).toMatchObject({ code: "BindingMismatch", field: "stage_digest" });
  });
});
