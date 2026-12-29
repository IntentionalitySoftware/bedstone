import { env, SELF, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  createFixedClock,
  digestManifest,
  formatBedstoneId,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  formatR2BlobKey,
  issueCapabilityTokenEd25519,
  issueCapabilityTokenHs256,
  verifyCapabilityToken,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
  TEST_HMAC_SECRET,
} from "./helpers.js";

interface MiniRepo {
  bedstoneId: string;
  incDigest: string;
  stub: DurableObjectStub;
  token: string;
  agentToken: string;
  founder: Awaited<ReturnType<typeof generateEd25519KeyPair>>;
  agent: Awaited<ReturnType<typeof generateEd25519KeyPair>>;
  t0: number;
}

async function setupRepo(
  name: string,
  t0: number,
  scopes: Array<"read" | "stage" | "append" | "promote"> = [
    "read",
    "stage",
    "append",
    "promote",
  ],
  ttlMs = 60_000,
  includeLargeBlob = false,
): Promise<MiniRepo> {
  const founder = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();
  const baseTree = includeLargeBlob
    ? await makeTreeWithBlobs({
        "large.bin": makeLargeTextBlob("inception-large", 70_000),
      })
    : undefined;
  const incUnsigned: InceptionManifestUnsigned = {
    format: 1,
    kind: "inception",
    signed_at: t0,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "steward", "contributor"],
        },
        agent: {
          id: "agent",
          algorithm: "ed25519",
          public_key: agent.publicKeyBase64Url,
          roles: ["stage"],
        },
      },
      promotionQuorum: { k: 1 },
    },
    ...(baseTree
      ? { initial_tree: baseTree.tree, tree_digest: baseTree.treeDigest }
      : {}),
  };
  const incArtifact = {
    ...incUnsigned,
    signatures: [await mustSignEd25519(founder, "founder", incUnsigned)],
  };
  const incDigestRes = await digestManifest(
    incArtifact as unknown as Record<string, unknown>,
  );
  if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
  const incDigest = incDigestRes.value;
  const bedstoneId = formatBedstoneId(incDigest);
  const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(name));
  const token = await mintTestToken(bedstoneId, scopes, {
    keyId: "founder",
    ttlMs,
    nowMs: t0,
  });
  const agentToken = await mintTestToken(bedstoneId, ["stage", "append"], {
    keyId: "agent",
    ttlMs,
    nowMs: t0,
  });
  const incRes = await stub.inception({
    artifact: incArtifact,
    ...(baseTree ? { blobs: baseTree.blobs } : {}),
    token,
    nowMs: t0,
  });
  if (!incRes.ok) throw new Error(JSON.stringify(incRes.error));
  return { bedstoneId, incDigest, stub, token, agentToken, founder, agent, t0 };
}

async function makeStage(
  repo: MiniRepo,
  stageId: string,
  base: string,
  files: Record<string, string | Uint8Array>,
  signedAt: number,
  ttlMs?: number,
) {
  const tree = await makeTreeWithBlobs(files);
  const unsigned: StageManifestUnsigned = {
    format: 1,
    kind: "stage",
    bedstone_id: repo.bedstoneId,
    policy_ref: repo.incDigest,
    stage_id: stageId,
    base_commit: base,
    parents: [base],
    signed_at: signedAt,
    tree: tree.tree,
    tree_digest: tree.treeDigest,
    summary: `stage ${stageId}`,
    ...(ttlMs !== undefined ? { ttl_ms: ttlMs } : {}),
  };
  const artifact = {
    ...unsigned,
    signatures: [await mustSignEd25519(repo.agent, "agent", unsigned)],
  };
  return {
    artifact,
    blobs: tree.blobs,
    treeDigest: tree.treeDigest,
    tree: tree.tree,
  };
}

describe("Security Review #1 Regressions (@bedstone/cloudflare)", () => {
  it("H-1: HTTP POST /artifacts ignores untrusted enforceClockWindow and requireActivePolicyHead body flags", async () => {
    const tNow = Date.now();
    const founder = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const incUnsigned: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: tNow - 200_000,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyBase64Url,
            roles: ["stage", "contributor"],
            notBefore: tNow - 200_000,
            notAfter: tNow - 100_000,
          },
        },
        promotionQuorum: { k: 1 },
      },
    };
    const incArtifact = {
      ...incUnsigned,
      signatures: [await mustSignEd25519(founder, "founder", incUnsigned)],
    };
    const incDigest = await digestManifest(
      incArtifact as unknown as Record<string, unknown>,
    );
    if (!incDigest.ok) throw new Error(incDigest.error.message);
    const bedstoneId = formatBedstoneId(incDigest.value);
    const repoKey = "reg-h1-http-flags";
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));
    const founderToken = await mintTestToken(bedstoneId, ["read", "promote"], {
      keyId: "founder",
      ttlMs: 60_000,
    });
    const agentToken = await mintTestToken(bedstoneId, ["stage", "append"], {
      keyId: "agent",
      ttlMs: 60_000,
    });
    expect((await stub.inception({ artifact: incArtifact, token: founderToken })).ok).toBe(true);

    const tree = await makeTreeWithBlobs({ "agent.txt": "backdated" });
    const stageUnsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest.value,
      stage_id: "expired-agent-stage",
      base_commit: incDigest.value,
      parents: [incDigest.value],
      signed_at: tNow - 150_000,
      tree: tree.tree,
      tree_digest: tree.treeDigest,
      summary: "signed by expired agent key",
    };
    const stageArtifact = {
      ...stageUnsigned,
      signatures: [await mustSignEd25519(agent, "agent", stageUnsigned)],
    };
    const encodedBlobs = Object.fromEntries(
      Object.entries(tree.blobs).map(([k, v]) => [k, bytesToBase64Url(v)]),
    );

    // Client-supplied enforceClockWindow:false MUST STILL BE REJECTED with 401 KeyExpired
    const bypassClockRes = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/artifacts`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${agentToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          artifact: stageArtifact,
          enforceClockWindow: false,
          blobs: encodedBlobs,
        }),
      },
    );
    expect(bypassClockRes.status).toBe(401);
    const bypassClockBody = (await bypassClockRes.json()) as {
      ok: boolean;
      error?: { code: string };
    };
    expect(bypassClockBody.ok).toBe(false);
    expect(bypassClockBody.error?.code).toBe("KeyExpired");

    // Policy update revokes agent on main (new active policy head)
    const revokeUnsigned: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: tNow - 190_000,
      reason: "revoke agent",
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyBase64Url,
            roles: ["stage", "contributor"],
            notBefore: tNow - 200_000,
            notAfter: tNow - 100_000,
            revoked: true,
            revokedAt: tNow - 180_000,
          },
        },
        promotionQuorum: { k: 1 },
      },
    };
    const revokeRes = await stub.submitArtifact({
      artifact: {
        ...revokeUnsigned,
        signatures: [await mustSignEd25519(founder, "founder", revokeUnsigned)],
      },
      token: founderToken,
    });
    expect(revokeRes.ok).toBe(true);

    // Note pinned to stale inception policy_ref with requireActivePolicyHead:false + enforceClockWindow:false MUST BE REJECTED (403 BindingMismatch)
    const noteUnsigned: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      policy_ref: incDigest.value,
      parents: [incDigest.value],
      signed_at: tNow - 150_000,
      body: "stale policy note from revoked agent",
    };
    const noteArtifact = {
      ...noteUnsigned,
      signatures: [await mustSignEd25519(agent, "agent", noteUnsigned)],
    };
    const staleBypass = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/artifacts`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${agentToken}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          artifact: noteArtifact,
          requireActivePolicyHead: false,
          enforceClockWindow: false,
          expectedPolicyRef: incDigest.value,
        }),
      },
    );
    expect(staleBypass.status).toBe(403);
    const staleBody = (await staleBypass.json()) as {
      ok: boolean;
      error?: { code: string };
    };
    expect(staleBody.ok).toBe(false);
    expect(staleBody.error?.code).toBe("BindingMismatch");
  });

  it("M-1: verifyAndRebuild detects concurrent submitArtifact and retries without losing projections", async () => {
    const t0 = Date.now();
    const repo = await setupRepo(
      "reg-m1-rebuild-race",
      t0,
      ["read", "stage", "append", "promote"],
      60_000,
      true,
    );
    const unsigned: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 100,
      title: "race-note",
      body: "race note body",
    };
    const noteArtifact = {
      ...unsigned,
      signatures: [await mustSignEd25519(repo.founder, "founder", unsigned)],
    };

    const outcome = await runInDurableObject(repo.stub, async (instance: any) => {
      const rebuildPromise = instance.verifyAndRebuild({
        token: repo.token,
        nowMs: t0 + 100,
      });
      await Promise.resolve();
      const submitPromise = instance.submitArtifact({
        artifact: noteArtifact,
        token: repo.token,
        nowMs: t0 + 100,
      });
      const [rebuildRes, submitRes] = await Promise.all([
        rebuildPromise,
        submitPromise,
      ]);
      const stateRes = await instance.getState({
        token: repo.token,
        nowMs: t0 + 100,
      });
      const notePresent = stateRes.ok
        ? stateRes.value.notes.some((n: any) => n.body === "race note body")
        : false;
      const secondRebuild = await instance.verifyAndRebuild({
        token: repo.token,
        nowMs: t0 + 100,
      });
      return {
        rebuildOk: rebuildRes.ok,
        submitOk: submitRes.ok,
        notePresent,
        divergent: secondRebuild.ok
          ? secondRebuild.value.divergentFields
          : ["secondRebuildFailed"],
        artifactCount: stateRes.ok ? stateRes.value.artifactCount : -1,
      };
    });

    expect(outcome.rebuildOk).toBe(true);
    expect(outcome.submitOk).toBe(true);
    expect(outcome.artifactCount).toBe(2);
    expect(outcome.notePresent).toBe(true);
    expect(outcome.divergent).toEqual([]);
  });

  it("M-2: gcStages preserves >64KiB R2 blob referenced by concurrent submitArtifact", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-m2-gc-r2-race", t0);

    const files: Record<string, Uint8Array> = {};
    const targetName = "zz-last.bin";
    const targetBytes = makeLargeTextBlob("shared-target", 70_000);
    for (let i = 0; i < 30; i++) {
      files[`a-${String(i).padStart(2, "0")}.bin`] = makeLargeTextBlob(
        `filler-${i}`,
        66_000,
      );
    }
    files[targetName] = targetBytes;

    const stage1 = await makeStage(
      repo,
      "expired-shared",
      repo.incDigest,
      files,
      t0 + 10,
      10_000,
    );
    const s1Res = await repo.stub.submitArtifact({
      artifact: stage1.artifact,
      blobs: stage1.blobs,
      token: repo.agentToken,
      nowMs: t0 + 10,
    });
    expect(s1Res.ok).toBe(true);

    const targetSha = stage1.tree[targetName]!.sha256;
    const r2Key = formatR2BlobKey(repo.bedstoneId, targetSha);
    expect(await env.BEDSTONE_BLOBS.head(r2Key)).not.toBeNull();

    const stage2 = await makeStage(
      repo,
      "concurrent-stage2",
      repo.incDigest,
      { [targetName]: targetBytes },
      t0 + 500,
    );

    const outcome = await runInDurableObject(repo.stub, async (instance: any, state: any) => {
      const gcPromise = instance.gcStages({
        token: repo.token,
        nowMs: t0 + 20_000,
      });
      await Promise.resolve();
      const submitPromise = instance.submitArtifact({
        artifact: stage2.artifact,
        blobs: stage2.blobs,
        token: repo.agentToken,
        nowMs: t0 + 500,
      });
      const [gcRes, s2Res] = await Promise.all([gcPromise, submitPromise]);
      const rebuild = await instance.verifyAndRebuild({
        token: repo.token,
        nowMs: t0 + 20_000,
      });
      await state.storage.deleteAlarm();
      return {
        gcOk: gcRes.ok,
        deletesTarget: gcRes.ok
          ? gcRes.value.deletedR2Blobs.includes(targetSha)
          : false,
        s2Ok: s2Res.ok,
        rebuildOk: rebuild.ok,
      };
    });

    const postHead = await env.BEDSTONE_BLOBS.head(r2Key);
    expect(outcome.gcOk).toBe(true);
    expect(outcome.s2Ok).toBe(true);
    expect(outcome.deletesTarget).toBe(false);
    expect(postHead).not.toBeNull();
    expect(outcome.rebuildOk).toBe(true);
  });

  it("M-3: HTTP /gc-stages ignores ?nowMs= and always validates token expiry against DO clock", async () => {
    const t0 = Date.now();
    const repoKey = "reg-m3-nowms";
    const repo = await setupRepo(repoKey, t0, ["read", "promote"], 60_000);

    // Mint an already-expired token relative to DO clock (expiresAt = t0 - 1_000)
    const expiredToken = await mintTestToken(
      repo.bedstoneId,
      ["read", "promote"],
      {
        keyId: "founder",
        ttlMs: 1_000,
        nowMs: t0 - 2_000,
      },
    );

    // HTTP rollback ?nowMs= before expiry MUST FAIL with 401 KeyExpired
    const httpRollback = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/gc-stages?nowMs=${t0 - 1_500}`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${expiredToken}` },
      },
    );
    expect(httpRollback.status).toBe(401);
    const httpRollbackBody = (await httpRollback.json()) as {
      ok: boolean;
      error?: { code: string };
    };
    expect(httpRollbackBody.ok).toBe(false);
    expect(httpRollbackBody.error?.code).toBe("KeyExpired");

    // Negative ?nowMs=-999999 with expired token MUST ALSO FAIL with 401 KeyExpired
    const negHttp = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/gc-stages?nowMs=-999999`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${expiredToken}` },
      },
    );
    expect(negHttp.status).toBe(401);
    const negBody = (await negHttp.json()) as {
      ok: boolean;
      error?: { code: string };
    };
    expect(negBody.ok).toBe(false);
    expect(negBody.error?.code).toBe("KeyExpired");

    // Even RPC gcStages with rolled-back nowMs validates token against DO clock -> KeyExpired
    const rpcRollback = await repo.stub.gcStages({
      token: expiredToken,
      nowMs: t0 - 1_500,
    });
    expect(rpcRollback.ok).toBe(false);
    if (!rpcRollback.ok) expect(rpcRollback.error.code).toBe("KeyExpired");

    // RPC gcStages rejects negative nowMs with InvalidManifest even with valid token
    const rpcNeg = await repo.stub.gcStages({
      token: repo.token,
      nowMs: -1,
    });
    expect(rpcNeg.ok).toBe(false);
    if (!rpcNeg.ok) expect(rpcNeg.error.code).toBe("InvalidManifest");

    // With fixed DO clock advanced past valid token's expiry, HTTP /gc-stages rejects
    await runInDurableObject(repo.stub, (instance: any) => {
      instance.setClock(createFixedClock(t0 + 120_000));
    });
    const afterAdvance = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/gc-stages?nowMs=${t0 + 100}`,
      {
        method: "POST",
        headers: { authorization: `Bearer ${repo.token}` },
      },
    );
    expect(afterAdvance.status).toBe(401);
    const afterAdvanceBody = (await afterAdvance.json()) as {
      ok: boolean;
      error?: { code: string };
    };
    expect(afterAdvanceBody.ok).toBe(false);
    expect(afterAdvanceBody.error?.code).toBe("KeyExpired");
  });

  it("M-4 (DO): rejects multi-parent promote without explicit merged tree or with stale unrelated base", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-m4-do-promote", t0);

    const s1 = await makeStage(
      repo,
      "s1",
      repo.incDigest,
      { "a.txt": "v1" },
      t0 + 10,
    );
    const rS1 = await repo.stub.submitArtifact({
      artifact: s1.artifact,
      blobs: s1.blobs,
      token: repo.agentToken,
      nowMs: t0 + 10,
    });
    expect(rS1.ok).toBe(true);
    if (!rS1.ok) return;

    const p1U: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.incDigest],
      signed_at: t0 + 20,
      stage_digest: rS1.value.digest,
      tree_digest: s1.treeDigest,
    };
    const rP1 = await repo.stub.submitArtifact({
      artifact: {
        ...p1U,
        signatures: [await mustSignEd25519(repo.founder, "founder", p1U)],
      },
      token: repo.token,
      nowMs: t0 + 20,
    });
    expect(rP1.ok).toBe(true);
    if (!rP1.ok) return;

    const sStale = await makeStage(
      repo,
      "s-stale",
      repo.incDigest,
      { "b.txt": "stale" },
      t0 + 30,
    );
    const rStale = await repo.stub.submitArtifact({
      artifact: sStale.artifact,
      blobs: sStale.blobs,
      token: repo.agentToken,
      nowMs: t0 + 30,
    });
    expect(rStale.ok).toBe(true);
    if (!rStale.ok) return;

    const bogusMergeU: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [rP1.value.digest, repo.incDigest],
      signed_at: t0 + 40,
      stage_digest: rStale.value.digest,
      tree_digest: "0".repeat(64),
    };
    const rBogus = await repo.stub.submitArtifact({
      artifact: {
        ...bogusMergeU,
        signatures: [await mustSignEd25519(repo.founder, "founder", bogusMergeU)],
      },
      token: repo.token,
      nowMs: t0 + 40,
    });
    expect(rBogus.ok).toBe(false);
    if (!rBogus.ok) expect(rBogus.error.code).toBe("BindingMismatch");
  });

  it("M-6: gcStages excludes protected expired open stages from nextAlarmAt (no infinite alarm loop)", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-m6-alarm-loop", t0);

    const stage1 = await makeStage(
      repo,
      "expired-protected",
      repo.incDigest,
      { "a.txt": "a" },
      t0 + 10,
      10_000,
    );
    const s1Res = await repo.stub.submitArtifact({
      artifact: stage1.artifact,
      blobs: stage1.blobs,
      token: repo.agentToken,
      nowMs: t0 + 10,
    });
    expect(s1Res.ok).toBe(true);
    if (!s1Res.ok) return;
    const stage1Digest = s1Res.value.digest;

    const stage2Files = await makeTreeWithBlobs({ "b.txt": "b" });
    const stage2Unsigned: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "protector",
      base_commit: stage1Digest,
      parents: [stage1Digest],
      signed_at: t0 + 20,
      tree: stage2Files.tree,
      tree_digest: stage2Files.treeDigest,
      summary: "protects stage1",
    };
    const s2Res = await repo.stub.submitArtifact({
      artifact: {
        ...stage2Unsigned,
        signatures: [
          await mustSignEd25519(repo.agent, "agent", stage2Unsigned),
        ],
      },
      blobs: stage2Files.blobs,
      token: repo.agentToken,
      nowMs: t0 + 20,
    });
    expect(s2Res.ok).toBe(true);

    const gc = await repo.stub.gcStages({
      token: repo.token,
      nowMs: t0 + 20_000,
    });
    expect(gc.ok).toBe(true);
    if (!gc.ok) return;
    expect(gc.value.deletedStages).toEqual([]);
    expect(gc.value.nextAlarmAt).toBeNull();

    const storedAlarm = await runInDurableObject(
      repo.stub,
      async (_instance: unknown, state: any) => state.storage.getAlarm(),
    );
    expect(storedAlarm).toBeNull();
  });

  it("L-1: Worker returns clean 400 JSON error on malformed percent-encoding in :repoKey", async () => {
    for (const badPath of [
      "https://bedstone.test/repos/%E0%A4%A/state",
      "https://bedstone.test/repos/%ZZ/state",
    ]) {
      const res = await SELF.fetch(badPath);
      expect(res.status).toBe(400);
      const body = (await res.json()) as {
        ok: boolean;
        error?: { code: string };
      };
      expect(body.ok).toBe(false);
      expect(body.error?.code).toBe("InvalidManifest");
    }
  });

  it("L-4: verifyCapabilityToken enforces allowedAlgorithms, CryptoKey type checks, and strict bedstoneId format", async () => {
    const repoId = "bedstone:" + "a".repeat(64);
    const t0 = 1_770_000_000_000;
    const ed = await generateEd25519KeyPair();

    const hsTok = await issueCapabilityTokenHs256(
      { bedstoneId: repoId, scopes: ["read"], keyId: "k1", ttlMs: 5_000, nowMs: t0 },
      TEST_HMAC_SECRET,
    );
    expect(hsTok.ok).toBe(true);
    if (!hsTok.ok) return;

    const edTok = await issueCapabilityTokenEd25519(
      { bedstoneId: repoId, scopes: ["read"], keyId: "k2", ttlMs: 5_000, nowMs: t0 },
      ed.privateKey,
    );
    expect(edTok.ok).toBe(true);
    if (!edTok.ok) return;

    // allowedAlgorithms rejects hs256 when only ed25519 is permitted
    const disallowed = await verifyCapabilityToken(
      hsTok.value,
      { hmacSecret: TEST_HMAC_SECRET, allowedAlgorithms: ["ed25519"] },
      { expectedBedstoneId: repoId, requiredScope: "read", nowMs: t0 + 100 },
    );
    expect(disallowed.ok).toBe(false);
    if (!disallowed.ok) expect(disallowed.error.code).toBe("BindingMismatch");

    // Buggy resolveKey returning Ed25519 CryptoKey for hs256 token -> typed BindingMismatch (no WebCrypto throw)
    const confusedHs = await verifyCapabilityToken(
      hsTok.value,
      { resolveKey: () => ed.publicKey },
      { expectedBedstoneId: repoId, requiredScope: "read", nowMs: t0 + 100 },
    );
    expect(confusedHs.ok).toBe(false);
    if (!confusedHs.ok) expect(confusedHs.error.code).toBe("BindingMismatch");

    // Algorithm-specific resolvers work cleanly
    const resolvedEd = await verifyCapabilityToken(
      edTok.value,
      { resolveEd25519Key: () => ed.publicKey },
      { expectedBedstoneId: repoId, requiredScope: "read", nowMs: t0 + 100 },
    );
    expect(resolvedEd.ok).toBe(true);

    // Invalid bedstoneId rejected at issuance
    const badRepoTok = await issueCapabilityTokenHs256(
      { bedstoneId: "not-a-bedstone-id", scopes: ["read"], keyId: "k1", ttlMs: 5_000, nowMs: t0 },
      TEST_HMAC_SECRET,
    );
    expect(badRepoTok.ok).toBe(false);
    if (!badRepoTok.ok) expect(badRepoTok.error.code).toBe("InvalidManifest");
  });

  it("Wave 2: concurrent ticket_delta (same ticket_id) and concurrent note submissions preserve BOTH writes with zero verifyAndRebuild divergence", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-w2-concurrent-nonref", t0);

    const td1U: TicketDeltaManifestUnsigned = {
      format: 1,
      kind: "ticket_delta",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      ticket_id: "CONC-42",
      title: "Concurrent ticket title",
      status: "in_progress",
      fields: { owner: "alpha", severity: "high" },
      linked_digests: [repo.incDigest],
      comment: "first_concurrent_ticket_comment_alpha",
    };
    const td2U: TicketDeltaManifestUnsigned = {
      format: 1,
      kind: "ticket_delta",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 20,
      ticket_id: "CONC-42",
      fields: { reviewer: "beta" },
      comment: "second_concurrent_ticket_comment_beta",
    };
    const note1U: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 30,
      title: "Concurrent note one",
      body: "concurrent_note_marker_one",
      tags: ["conc-1"],
    };
    const note2U: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 40,
      title: "Concurrent note two",
      body: "concurrent_note_marker_two",
      tags: ["conc-2"],
    };

    const td1 = {
      ...td1U,
      signatures: [await mustSignEd25519(repo.founder, "founder", td1U)],
    };
    const td2 = {
      ...td2U,
      signatures: [await mustSignEd25519(repo.founder, "founder", td2U)],
    };
    const note1 = {
      ...note1U,
      signatures: [await mustSignEd25519(repo.founder, "founder", note1U)],
    };
    const note2 = {
      ...note2U,
      signatures: [await mustSignEd25519(repo.founder, "founder", note2U)],
    };

    const outcome = await runInDurableObject(repo.stub, async (instance: any) => {
      const [rTd1, rTd2, rNote1, rNote2] = await Promise.all([
        instance.submitArtifact({ artifact: td1, token: repo.token, nowMs: t0 + 50 }),
        instance.submitArtifact({ artifact: td2, token: repo.token, nowMs: t0 + 50 }),
        instance.submitArtifact({ artifact: note1, token: repo.token, nowMs: t0 + 50 }),
        instance.submitArtifact({ artifact: note2, token: repo.token, nowMs: t0 + 50 }),
      ]);
      const stateRes = await instance.getState({ token: repo.token, nowMs: t0 + 50 });
      const searchAlpha = await instance.search({
        query: "first_concurrent_ticket_comment_alpha",
        kind: "ticket",
        token: repo.token,
      });
      const searchBeta = await instance.search({
        query: "second_concurrent_ticket_comment_beta",
        kind: "ticket",
        token: repo.token,
      });
      const searchNote1 = await instance.search({
        query: "concurrent_note_marker_one",
        kind: "note",
        token: repo.token,
      });
      const searchNote2 = await instance.search({
        query: "concurrent_note_marker_two",
        kind: "note",
        token: repo.token,
      });
      const rebuildRes = await instance.verifyAndRebuild({
        token: repo.token,
        nowMs: t0 + 50,
      });
      return {
        allOk: rTd1.ok && rTd2.ok && rNote1.ok && rNote2.ok,
        ticket: stateRes.ok ? stateRes.value.tickets["CONC-42"] : null,
        notesCount: stateRes.ok ? stateRes.value.notes.length : -1,
        noteBodies: stateRes.ok ? stateRes.value.notes.map((n: any) => n.body) : [],
        searchAlphaHits: searchAlpha.ok ? searchAlpha.value.hits.length : 0,
        searchBetaHits: searchBeta.ok ? searchBeta.value.hits.length : 0,
        searchNote1Hits: searchNote1.ok ? searchNote1.value.hits.length : 0,
        searchNote2Hits: searchNote2.ok ? searchNote2.value.hits.length : 0,
        rebuildOk: rebuildRes.ok,
        divergenceDetected: rebuildRes.ok ? rebuildRes.value.divergenceDetected : true,
        divergentFields: rebuildRes.ok ? rebuildRes.value.divergentFields : ["failed"],
      };
    });

    expect(outcome.allOk).toBe(true);
    expect(outcome.ticket).not.toBeNull();
    expect(outcome.ticket.deltas.length).toBe(2);
    expect(outcome.ticket.comments.length).toBe(2);
    expect(outcome.ticket.fields.owner).toBe("alpha");
    expect(outcome.ticket.fields.reviewer).toBe("beta");
    expect(outcome.notesCount).toBe(2);
    expect(outcome.noteBodies).toContain("concurrent_note_marker_one");
    expect(outcome.noteBodies).toContain("concurrent_note_marker_two");
    expect(outcome.searchAlphaHits).toBe(1);
    expect(outcome.searchBetaHits).toBe(1);
    expect(outcome.searchNote1Hits).toBe(1);
    expect(outcome.searchNote2Hits).toBe(1);
    expect(outcome.rebuildOk).toBe(true);
    expect(outcome.divergenceDetected).toBe(false);
    expect(outcome.divergentFields).toEqual([]);
  });

  it("Wave 2: putBlob pins >64KiB R2 blob and awaits active R2 deletes against concurrent gcStages", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-w2-putblob-gc-race", t0);

    const files: Record<string, Uint8Array> = {};
    const targetName = "zz-putblob-target.bin";
    const targetBytes = makeLargeTextBlob("putblob-gc-target", 70_000);
    for (let i = 0; i < 20; i++) {
      files[`a-${String(i).padStart(2, "0")}.bin`] = makeLargeTextBlob(
        `putblob-filler-${i}`,
        66_000,
      );
    }
    files[targetName] = targetBytes;

    const stage1 = await makeStage(
      repo,
      "expired-putblob-race",
      repo.incDigest,
      files,
      t0 + 10,
      10_000,
    );
    const s1Res = await repo.stub.submitArtifact({
      artifact: stage1.artifact,
      blobs: stage1.blobs,
      token: repo.agentToken,
      nowMs: t0 + 10,
    });
    expect(s1Res.ok).toBe(true);

    const targetSha = stage1.tree[targetName]!.sha256;
    const r2Key = formatR2BlobKey(repo.bedstoneId, targetSha);
    expect(await env.BEDSTONE_BLOBS.head(r2Key)).not.toBeNull();

    const outcome = await runInDurableObject(repo.stub, async (instance: any, state: any) => {
      const gcPromise = instance.gcStages({
        token: repo.token,
        nowMs: t0 + 20_000,
      });
      await Promise.resolve();
      const putPromise = instance.putBlob({
        bytes: targetBytes,
        expectedSha256: targetSha,
        token: repo.agentToken,
      });
      const [gcRes, putRes] = await Promise.all([gcPromise, putPromise]);
      const readRes = await instance.getBlob({
        sha256: targetSha,
        token: repo.token,
      });
      await state.storage.deleteAlarm();
      return {
        gcOk: gcRes.ok,
        putOk: putRes.ok,
        readOk: readRes.ok && readRes.value !== null && readRes.value.size === targetBytes.byteLength,
      };
    });

    expect(outcome.gcOk).toBe(true);
    expect(outcome.putOk).toBe(true);
    expect(outcome.readOk).toBe(true);
    expect(await env.BEDSTONE_BLOBS.head(r2Key)).not.toBeNull();
  });

  it("Wave 2: scheduleNextStageAlarm clamps expired unprotected stages to >= nowMs + 1000 instead of dropping them", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-w2-alarm-clamp", t0);

    // Submit an unprotected stage whose ttl_ms is already expired relative to submission nowMs (t0 + 5_000)
    const expiredStage = await makeStage(
      repo,
      "already-expired-unprotected",
      repo.incDigest,
      { "tmp.txt": "expired" },
      t0 + 10,
      100,
    );
    const sRes = await repo.stub.submitArtifact({
      artifact: expiredStage.artifact,
      blobs: expiredStage.blobs,
      token: repo.agentToken,
      nowMs: t0 + 5_000,
    });
    expect(sRes.ok).toBe(true);

    const alarmAt = await runInDurableObject(
      repo.stub,
      async (_instance: unknown, state: any) => {
        const current = await state.storage.getAlarm();
        await state.storage.deleteAlarm();
        return current;
      },
    );
    expect(alarmAt).not.toBeNull();
    expect(alarmAt).toBeGreaterThanOrEqual(t0 + 6_000);
  });

  it("Wave 2: verifyAndRebuild detects and repairs tampering in normalized policies and artifact_policies tables", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-w2-normalized-policy-repair", t0);

    const noteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      title: "Policy norm check",
      body: "Checking normalized artifact_policies table repair",
    };
    const noteRes = await repo.stub.submitArtifact({
      artifact: {
        ...noteU,
        signatures: [await mustSignEd25519(repo.founder, "founder", noteU)],
      },
      token: repo.token,
      nowMs: t0 + 10,
    });
    expect(noteRes.ok).toBe(true);
    if (!noteRes.ok) return;

    await runInDurableObject(repo.stub, (_instance: unknown, state: any) => {
      state.storage.sql.exec(
        "UPDATE artifact_policies SET policy_digest = ? WHERE artifact_digest = ?",
        "f".repeat(64),
        noteRes.value.digest,
      );
    });

    const rebuildRes = await repo.stub.verifyAndRebuild({
      token: repo.token,
      nowMs: t0 + 20,
    });
    expect(rebuildRes.ok).toBe(true);
    if (!rebuildRes.ok) return;
    expect(rebuildRes.value.divergenceDetected).toBe(true);
    expect(rebuildRes.value.divergentFields).toContain("policyAtArtifact");
    expect(rebuildRes.value.divergentFields).toContain("policyDigestAtArtifact");

    const cleanRes = await repo.stub.verifyAndRebuild({
      token: repo.token,
      nowMs: t0 + 20,
    });
    expect(cleanRes.ok).toBe(true);
    if (cleanRes.ok) {
      expect(cleanRes.value.divergenceDetected).toBe(false);
      expect(cleanRes.value.divergentFields).toEqual([]);
    }
  });
});
