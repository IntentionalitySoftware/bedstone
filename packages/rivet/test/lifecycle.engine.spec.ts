import {
  decodeBundle,
  explainArtifact,
  FORMAT_VERSION,
  generateEd25519KeyPair,
  signArtifactWithDelegation,
  signDelegationCertificate,
  verifyCheckpoint,
  verifyRepository,
  verifyStateExtendsPin,
  type DelegationCertificateUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
} from "@bedstone/core";
import { describe, expect, it } from "vitest";
import {
  count,
  createRepo,
  digestOf,
  execSql,
  generateP256KeyPair,
  makeCommit,
  makeDecision,
  makeEmergencyRevocation,
  makePolicy,
  makePromote,
  makeStage,
  makeTree,
  MINUTE_MS,
  must,
  refusal,
  sign,
  signWebAuthn,
  startHarness,
  submit,
  ungated,
  unsignedApproval,
  type KeyPair,
  type Repo,
} from "./fixtures.js";

async function pkcs8(pair: KeyPair): Promise<string> {
  return Buffer.from(await crypto.subtle.exportKey("pkcs8", pair.privateKey)).toString("base64url");
}

function withCheckpoints(host: KeyPair) {
  return (policy: Policy): Policy => ({
    ...policy,
    signers: {
      ...policy.signers,
      host: { id: "host", algorithm: "ed25519", public_key: host.publicKeyBase64Url, roles: ["observer"] },
    },
    checkpointPolicy: { signerIds: ["host"], k: 1 },
  });
}

/** Decodes an export and verifies it with nothing but @bedstone/core. */
async function verifyOffline(repo: Repo) {
  const { ndjson } = must(await repo.handle.exportBundle({ token: repo.readToken }));
  const decoded = must(await decodeBundle(ndjson));
  const state = must(
    await verifyRepository(
      {
        expectedBedstoneId: repo.bedstoneId,
        artifacts: decoded.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
      },
      { verifyBlobs: true, ports: { blobs: decoded.blobStore } },
    ),
  );
  return { ndjson, decoded, state };
}

describe("repository lifecycle", () => {
  it("gates, promotes, checkpoints, and exports what @bedstone/core verifies offline", async (t) => {
    const host = await generateEd25519KeyPair();
    const harness = await startHarness(t, {
      checkpointSigner: { signerId: "host", privateKey: await pkcs8(host) },
    });
    const repo = await createRepo(harness, { policy: withCheckpoints(host) });
    const before = await verifyOffline(repo);
    const pin = must(
      await verifyCheckpoint({ state: before.state, checkpoint: before.decoded.checkpoint! }),
    ).nextPin;

    const tree = await makeTree({ "README.md": "promoted searchable text\n", "src/a.ts": "export {};\n" });
    const stage = must(await submit(repo, await makeStage(repo, "s1", tree), tree.blobs));
    expect(must(await repo.handle.getStageGates({ stageDigest: stage.digest, token: repo.token }))).toMatchObject({
      ready: false,
      missingScopes: ["finance"],
    });
    expect(refusal(await submit(repo, await makePromote(repo, stage.digest, tree)))).toMatchObject({
      code: "QuorumNotMet",
    });

    const approval = must(await submit(repo, await makeDecision(repo, stage.digest, "approved")));
    expect(must(await repo.handle.getStageGates({ stageDigest: stage.digest, token: repo.token }))).toMatchObject({
      ready: true,
    });
    const promote = await makePromote(repo, stage.digest, tree, [approval.digest]);
    const promoted = must(await submit(repo, promote));
    expect(refusal(await submit(repo, promote))).toMatchObject({ code: "BindingMismatch", field: "digest" });

    const file = must(await repo.handle.getFile({ path: "src/a.ts", token: repo.token }));
    expect(new TextDecoder().decode(file!.bytes)).toBe("export {};\n");
    const { hits } = must(await repo.handle.search({ query: "searchable", token: repo.token }));
    expect(hits).toEqual(expect.arrayContaining([expect.objectContaining({ entityKind: "file", entityId: "README.md" })]));
    const { stages } = must(await repo.handle.getStages({ token: repo.token }));
    expect(stages).toMatchObject([
      { digest: stage.digest, status: "promoted", promotedByDigest: promoted.digest, authorIds: ["agent"] },
    ]);

    const after = await verifyOffline(repo);
    expect(after.state.refs).toEqual({ main: promoted.digest });
    const checkpoint = must(
      await verifyCheckpoint({
        state: after.state,
        checkpoint: after.decoded.checkpoint!,
        pinnedCheckpoint: pin,
      }),
    );
    must(await verifyStateExtendsPin(after.state, pin));
    const served = must(await repo.handle.getCheckpoint({ token: repo.token }));
    expect(served.digest).toBe(checkpoint.checkpointDigest);
    expect(checkpoint.checkpoint.checkpoint_version).toBe(3);

    const asOfMs = harness.clock.now();
    const remote = must(await repo.handle.explainArtifact({ subject: stage.digest, asOfMs, token: repo.token }));
    const local = must(
      await explainArtifact({
        state: after.state,
        subject: stage.digest,
        asOfMs,
        source: "remote",
        blobs: after.decoded.blobStore,
        checkpoint: "verified",
        checkpointDigest: checkpoint.checkpointDigest,
        checkpointVersion: checkpoint.checkpoint.checkpoint_version,
        freshness: "unpinned",
      }),
    );
    expect(remote.status).toBe("promoted");
    expect(JSON.stringify(remote)).toBe(JSON.stringify(local));

    const rebuilt = must(await repo.handle.verifyAndRebuild({ token: repo.token }));
    expect(rebuilt).toMatchObject({ divergenceDetected: false, divergentFields: [], artifactCount: 4 });
    expect((await verifyOffline(repo)).ndjson).toBe(after.ndjson);
  });

  it("repairs drifted tables from the log and refuses a tampered blob", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    await execSql(repo, "UPDATE refs SET head_digest = ?", "0".repeat(64));
    await execSql(repo, "DELETE FROM files");
    const rebuilt = must(await repo.handle.verifyAndRebuild({ token: repo.token }));
    expect(rebuilt.divergenceDetected).toBe(true);
    expect(must(await repo.handle.verifyAndRebuild({ token: repo.token })).divergenceDetected).toBe(false);
    expect(must(await repo.handle.getFile({ path: "README.md", token: repo.token }))).not.toBeNull();

    await execSql(repo, "UPDATE inline_blobs SET bytes = ?", new Uint8Array([1]));
    expect(refusal(await repo.handle.getBlob({ sha256: repo.init.tree["README.md"]!.sha256, token: repo.token }))).toMatchObject({
      code: "DigestMismatch",
    });
    expect(refusal(await repo.handle.verifyAndRebuild({ token: repo.token }))).toMatchObject({ code: "DigestMismatch" });
  });

  it("refuses to promote an expired stage or the same stage twice", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    const expiring = must(
      await submit(repo, await makeStage(repo, "expiring", tree, { extra: { ttl_ms: MINUTE_MS } }), tree.blobs),
    );
    const lasting = must(await submit(repo, await makeStage(repo, "lasting", tree), tree.blobs));
    harness.clock.advance(MINUTE_MS + 1);
    expect(refusal(await submit(repo, await makePromote(repo, expiring.digest, tree)))).toMatchObject({
      code: "BindingMismatch",
      field: "signed_at",
    });

    const first = must(await submit(repo, await makePromote(repo, lasting.digest, tree)));
    const { signatures: _signatures, ...unsigned } = await makePromote(repo, lasting.digest, tree);
    const again = await sign<PromoteManifestUnsigned>(repo.founder, "founder", {
      ...unsigned,
      parents: [first.digest, repo.incDigest],
    });
    expect(refusal(await submit(repo, again))).toMatchObject({ code: "BindingMismatch", field: "stage_digest" });
  });

  it("treats a promoter's rejection of an ungated stage as blocking", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const tree = await makeTree({ "a.txt": "a\n" });
    const stage = must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    const { scope: _scope, ...rejection } = unsignedApproval(repo, stage.digest, "rejected");
    const { digest } = must(await submit(repo, await sign(repo.founder, "founder", rejection)));
    expect(must(await repo.handle.getStageGates({ stageDigest: stage.digest, token: repo.token }))).toMatchObject({
      ready: false,
      rejected: true,
      ungatedRejectionDigests: [digest],
    });
    expect(refusal(await submit(repo, await makePromote(repo, stage.digest, tree)))).toMatchObject({
      code: "QuorumNotMet",
      reason: "active_rejection",
    });
    expect(must(await repo.handle.gcStages({ token: repo.token })).deletedStages).toEqual([stage.digest]);
  });

  it("accepts one delegation hop within its bounds and stops it when its issuer is revoked", async (t) => {
    const harness = await startHarness(t);
    const repo = await createRepo(harness, {
      policy: (base) => ({
        ...base,
        signers: {
          ...base.signers,
          compromised: {
            ...base.signers["compromised"]!,
            delegation: { allowedKinds: ["stage"], maxTtlMs: 10 * MINUTE_MS, allowedPathPrefixes: ["src/"], allowedTargetRefs: ["main"] },
          },
        },
      }),
    });
    const delegate = await generateEd25519KeyPair();
    const now = harness.clock.now();
    const certificate = must(
      await signDelegationCertificate(repo.compromised.privateKey, {
        format: FORMAT_VERSION,
        type: "delegation_cert",
        bedstone_id: repo.bedstoneId,
        issuer_id: "compromised",
        policy_ref: repo.incDigest,
        delegate_id: "worker-1",
        delegate_algorithm: "ed25519",
        delegate_public_key: delegate.publicKeyBase64Url,
        allowed_kinds: ["stage"],
        allowed_path_prefixes: ["src/"],
        allowed_target_refs: ["main"],
        issued_at: now - 1_000,
        not_before: now - 1_000,
        not_after: now + 5 * MINUTE_MS,
      } as DelegationCertificateUnsigned),
    );
    const delegatedStage = async (stageId: string, path: string) => {
      const tree = await makeTree({ "README.md": `${repo.key}\n`, [path]: `${stageId}\n` });
      const { signatures: _signatures, ...unsigned } = await makeStage(repo, stageId, tree);
      const signature = must(
        await signArtifactWithDelegation(delegate.privateKey, certificate, unsigned as StageManifestUnsigned),
      );
      return submit(repo, { ...unsigned, signatures: [signature] }, tree.blobs);
    };

    expect(must(await delegatedStage("inside", "src/a.ts")).delegation).toMatchObject({
      issuerId: "compromised",
      delegateId: "worker-1",
    });
    expect((await delegatedStage("outside", "docs/a.md")).ok).toBe(false);

    const loosened = await makePolicy(
      repo,
      { ...repo.policy, promotionQuorum: { k: 1, roles: ["promoter", "stage"] } },
      "steward",
    );
    expect((await submit(repo, loosened)).ok).toBe(false);
    must(await submit(repo, await makeEmergencyRevocation(repo)));
    expect((await delegatedStage("late", "src/b.ts")).ok).toBe(false);
    expect(await count(repo, "stages")).toBe(1);
  });

  it("requires a device-bound passkey when the policy does", async (t) => {
    const passkey = await generateP256KeyPair();
    const repo = await createRepo(await startHarness(t), {
      policy: (base) => ({
        ...base,
        deviceBoundOnly: true,
        signers: {
          ...base.signers,
          passkey: {
            id: "passkey",
            algorithm: "webauthn-es256",
            public_key: passkey.publicKeyJwk,
            roles: ["approver"],
            approvalScopes: ["finance"],
          },
        },
      }),
    });
    const tree = await makeTree({ "a.txt": "a\n" });
    const stage = must(await submit(repo, await makeStage(repo, "s", tree), tree.blobs));
    const unsigned = unsignedApproval(repo, stage.digest, "approved");
    const approve = async (be: boolean) =>
      submit(repo, {
        ...unsigned,
        signatures: [await signWebAuthn(passkey.privateKey, "passkey", unsigned, { be })],
      });
    expect(refusal(await approve(true))).toMatchObject({ code: "DeviceBoundKeyRequired" });
    const approval = must(await approve(false));
    must(await submit(repo, await makePromote(repo, stage.digest, tree, [approval.digest])));
  });

  it("keeps history, tree, and note reads consistent across commits", async (t) => {
    const repo = await createRepo(await startHarness(t), { policy: ungated });
    const next = await makeTree({ "b.txt": "b\n" });
    const commit = await makeCommit(repo, next);
    must(await submit(repo, commit, next.blobs));
    const note = await sign<NoteManifestUnsigned>(repo.founder, "founder", {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: repo.clock.now(),
      title: "Decision",
      body: "Kept the inline tier",
    });
    must(await submit(repo, note));
    const history = must(await repo.handle.getHistory({ token: repo.token }));
    expect(history.entries.map((entry) => entry.kind)).toEqual(["note", "commit", "inception"]);
    const state = must(await repo.handle.getState({ token: repo.token }));
    expect(state.refs).toEqual({ main: await digestOf(commit) });
    expect(state).toMatchObject({ trees: { main: next.tree }, artifactCount: 3 });
    expect(must(await repo.handle.listFiles({ inline: true, token: repo.token }))).toMatchObject({
      entries: [{ path: "b.txt", content: "b\n" }],
    });
  });
});
