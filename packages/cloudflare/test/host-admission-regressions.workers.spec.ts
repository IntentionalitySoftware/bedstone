import { runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  computeTreeDigest,
  FORMAT_VERSION,
  type FileTree,
  type Policy,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
} from "@bedstone/core";
import {
  filled,
  HOUR_MS,
  inR2,
  makeEmergencyRevocation,
  makePolicy,
  makeStage,
  must,
  postArtifact,
  setLimits,
  setupHostRepo,
  sign,
  sqlCount,
  withBucket,
} from "./host-fixtures.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  signArtifactWebAuthn,
} from "./helpers.js";

describe("CONC-10: a token without a signing key gets no pins and no R2 I/O", () => {
  it("refuses a forged 3,000-file stage before touching storage, and GC still collects the victim's blobs", async () => {
    const repo = await setupHostRepo("conc10-forged");
    const victim = await makeTreeWithBlobs({ "small.txt": "v".repeat(3_000), "big.bin": filled(300_000, 0x76) });
    const stage = must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "victim", victim, { signedAt: repo.t0 + 100, ttlMs: HOUR_MS }),
        blobs: victim.blobs,
        token: repo.token,
        nowMs: repo.t0 + 105,
      }),
    );
    const tree: Record<string, FileTree[string]> = { ...victim.tree };
    for (let i = 0; i < 3_000; i++) {
      tree[`filler/${i}`] = { sha256: i.toString(16).padStart(8, "0") + "ab".repeat(28), size: 1, mode: "100644" };
    }
    const forged = await makeStage(
      repo,
      "forged",
      { tree, treeDigest: must(await computeTreeDigest(tree)), blobs: {} },
      { signedAt: repo.t0 + 2 * HOUR_MS, signer: { pair: await generateEd25519KeyPair(), id: "agent" } },
    );

    await withBucket(repo, {}, async (calls) => {
      const outcome = await runInDurableObject(repo.stub, async (instance) => {
        const pins = (instance as unknown as { inFlightBlobs: Map<string, number> }).inFlightBlobs;
        let maxPins = 0;
        const set = pins.set.bind(pins);
        pins.set = (sha, count) => {
          const result = set(sha, count);
          maxPins = Math.max(maxPins, pins.size);
          return result;
        };
        const [refused, gc] = await Promise.all([
          instance.submitArtifact({ artifact: forged, token: repo.stageToken, nowMs: repo.t0 + 2 * HOUR_MS }),
          instance.gcStages({ token: repo.token, nowMs: repo.t0 + 2 * HOUR_MS }),
        ]);
        return { refused, gc, maxPins };
      });
      expect(outcome.refused.ok ? null : outcome.refused.error).toMatchObject({
        code: "BindingMismatch",
        field: "signatures",
      });
      expect(outcome.maxPins).toBe(0);
      expect(calls.get + calls.put).toBe(0);
      expect(must(outcome.gc).deletedStages).toEqual([stage.digest]);
    });
    expect(await inR2(repo, victim.tree["big.bin"]!.sha256)).toBe(false);
    expect(await sqlCount(repo, "SELECT COUNT(*) AS c FROM uploaded_blobs")).toBe(0);
  });
});

describe("C-2: errors before signature verification reveal nothing about the repository", () => {
  it("answers every forged probe from a write-only token identically", async () => {
    const repo = await setupHostRepo("c2-oracle");
    const activePolicy = must(
      await repo.stub.submitArtifact({
        artifact: await makePolicy(repo, { ...repo.policy, protectedRefs: ["main", "policy", "release"] }, { ref: "policy" }),
        token: repo.token,
      }),
    ).digest;
    const secret = await makeTreeWithBlobs({ "secret.txt": "unreleased proposal\n" });
    const stage = must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "secret", secret, { extra: { policy_ref: activePolicy } }),
        blobs: secret.blobs,
        token: repo.token,
      }),
    ).digest;
    const attacker = await generateEd25519KeyPair();
    const promoteToken = await mintTestToken(repo.bedstoneId, ["promote"], { keyId: "attacker" });
    const empty = await makeTreeWithBlobs({ "a.txt": "x" });

    const forgeStage = (signerId: string, extra: object) =>
      makeStage(repo, "probe", empty, { signer: { pair: attacker, id: signerId }, extra });
    const forgePromote = (stageDigest: string, parent: string) =>
      sign<PromoteManifestUnsigned>(attacker, "nobody", {
        format: FORMAT_VERSION,
        kind: "promote",
        bedstone_id: repo.bedstoneId,
        ref: "main",
        parents: [parent],
        signed_at: Date.now(),
        stage_digest: stageDigest,
        tree_digest: secret.treeDigest,
      });
    const missing = "f".repeat(64);
    const probes: Array<readonly [token: string, artifact: unknown]> = [
      [repo.stageToken, await forgeStage("nobody", {})],
      [repo.stageToken, await forgeStage("nobody", { policy_ref: activePolicy })],
      [repo.stageToken, await forgeStage("finance", { policy_ref: activePolicy })],
      [repo.stageToken, await forgeStage("agent", { policy_ref: activePolicy })],
      [repo.stageToken, await forgeStage("nobody", { base_commit: stage, parents: [stage] })],
      [repo.stageToken, await forgeStage("nobody", { base_commit: missing, parents: [missing] })],
      [promoteToken, await forgePromote(stage, repo.incDigest)],
      [promoteToken, await forgePromote(missing, repo.incDigest)],
      [promoteToken, await forgePromote(stage, missing)],
    ];
    const answers = new Set<string>();
    for (const [token, artifact] of probes) {
      const response = await postArtifact(repo, token, artifact);
      const { error } = (await response.json()) as { error: Record<string, unknown> };
      const { artifactDigest: _ownDigest, ...rest } = error;
      answers.add(JSON.stringify([response.status, rest]));
    }
    expect([...answers].map((answer) => JSON.parse(answer) as unknown)).toEqual([
      [
        expect.any(Number),
        {
          code: "BindingMismatch",
          message: "Artifact signatures do not verify against a signer authorized by the governing policy",
          field: "signatures",
        },
      ],
    ]);
  });

  it("does not tell a write-only token with a retired key which policy replaced it", async () => {
    const repo = await setupHostRepo("c2-retired");
    must(await repo.stub.submitArtifact({ artifact: await makeEmergencyRevocation(repo, "policy"), token: repo.token }));
    const tree = await makeTreeWithBlobs({ "a.txt": "x" });
    const stale = await makeStage(repo, "stale", tree, { signer: { pair: repo.compromised, id: "compromised" } });
    const refused = await repo.stub.submitArtifact({ artifact: stale, blobs: tree.blobs, token: repo.stageToken });
    expect(refused.ok ? null : refused.error).toMatchObject({ code: "BindingMismatch", field: "policy_ref" });
    expect(refused.ok ? null : refused.error).not.toHaveProperty("expected");
  });
});

describe("RES-01: forged submissions cannot lock out an emergency revocation", () => {
  it("admits the revocation and other signers' writes after a token has burned its own allowance", async () => {
    const repo = await setupHostRepo("res01-lockout");
    await setLimits(repo, { repoMaxWritesPerWindow: 5 });
    const tree = await makeTreeWithBlobs({ "a.txt": "x" });
    const statuses: number[] = [];
    for (let i = 0; i < 7; i++) {
      const forged = await makeStage(repo, `forged-${i}`, tree, { signer: { pair: repo.compromised, id: "agent" } });
      const response = await postArtifact(repo, repo.stageToken, forged, tree.blobs);
      statuses.push(response.status);
      await response.arrayBuffer();
    }
    expect(statuses.slice(0, 5)).not.toContain(429);
    expect(statuses.slice(5)).toEqual([429, 429]);

    must(
      await repo.stub.submitArtifact({
        artifact: await makeStage(repo, "genuine", tree),
        blobs: tree.blobs,
        token: repo.token,
      }),
    );
    const revocation = await postArtifact(repo, repo.token, await makeEmergencyRevocation(repo));
    expect(revocation.status).toBe(201);
    await revocation.arrayBuffer();
  });

  it("admits the revocation even when genuine writes have filled the shared window", async () => {
    const repo = await setupHostRepo("res01-busy");
    await setLimits(repo, { repoMaxWritesPerWindow: 1 });
    const tree = await makeTreeWithBlobs({ "a.txt": "x" });
    const submitStage = async (id: string) =>
      repo.stub.submitArtifact({
        artifact: await makeStage(repo, id, tree),
        blobs: tree.blobs,
        token: repo.token,
      });
    must(await submitStage("one"));
    const limited = await submitStage("two");
    expect(limited.ok ? null : limited.error.code).toBe("RateLimited");
    must(await repo.stub.submitArtifact({ artifact: await makeEmergencyRevocation(repo), token: repo.token }));
  });
});

describe("early refusals keep core's error codes", () => {
  it.each(["agent", "outsider", "compromised"] as const)(
    "reports SelfAuthorization when %s signs a policy that grants itself authority",
    async (who) => {
      const repo = await setupHostRepo("admission-self-auth");
      const pair = who === "outsider" ? await generateEd25519KeyPair() : repo[who];
      const policy: Policy = {
        ...repo.policy,
        signers: {
          ...repo.policy.signers,
          [who]: { id: who, algorithm: "ed25519", public_key: pair.publicKeyBase64Url, roles: ["promoter"] },
        },
      };
      const refused = await repo.stub.submitArtifact({
        artifact: await sign<PolicyManifestUnsigned>(pair, who, {
          format: FORMAT_VERSION,
          kind: "policy",
          bedstone_id: repo.bedstoneId,
          ref: "main",
          parents: [repo.incDigest],
          signed_at: Date.now(),
          policy,
          reason: "takeover",
        }),
        token: repo.token,
      });
      expect(refused.ok ? null : refused.error).toMatchObject({ code: "SelfAuthorization", signerId: who });
    },
  );
});

describe("early refusals keep WebAuthn error codes", () => {
  it("reports UserVerificationRequired to a reader and nothing specific to a write-only token", async () => {
    const passkey = await generateP256KeyPair();
    const repo = await setupHostRepo("admission-webauthn", {
      policy: (policy) => ({
        ...policy,
        signers: {
          ...policy.signers,
          passkey: {
            id: "passkey",
            algorithm: "webauthn-es256",
            public_key: passkey.publicKeyRawBase64Url,
            roles: ["stage"],
          },
        },
      }),
    });
    const tree = await makeTreeWithBlobs({ "a.txt": "x" });
    const { signatures: _signatures, ...unsigned } = await makeStage(repo, "passkey", tree);
    const submit = async (uv: boolean, token: string) =>
      repo.stub.submitArtifact({
        artifact: {
          ...unsigned,
          signatures: [
            await signArtifactWebAuthn(passkey.privateKey, unsigned, { rpId: "bedstone.dev", signerId: "passkey", uv }),
          ],
        },
        blobs: tree.blobs,
        token,
      });
    const reader = await submit(false, repo.token);
    expect(reader.ok ? null : reader.error.code).toBe("UserVerificationRequired");
    const writer = await submit(false, repo.stageToken);
    expect(writer.ok ? null : writer.error).toMatchObject({ code: "BindingMismatch", field: "signatures" });
    must(await submit(true, repo.stageToken));
  });
});

describe("signature checks and GC", () => {
  it("holds GC back until a submission that is still being checked has pinned its blobs", async () => {
    const repo = await setupHostRepo("admission-gc");
    const tree = await makeTreeWithBlobs({ "big.bin": filled(300_000, 0x19) });
    must(await repo.stub.putBlob({ bytes: tree.blobs[tree.tree["big.bin"]!.sha256]!, token: repo.token }));
    const artifact = await makeStage(repo, "manifest-only", tree);
    const [submitted, collected] = await runInDurableObject(repo.stub, (instance) =>
      Promise.all([
        instance.submitArtifact({ artifact, token: repo.token }),
        instance.gcStages({ token: repo.token, nowMs: Date.now() + 2 * HOUR_MS, orphanBlobGraceMs: 0 }),
      ]),
    );
    must(submitted);
    must(collected);
    expect(await inR2(repo, tree.tree["big.bin"]!.sha256)).toBe(true);
  });
});
