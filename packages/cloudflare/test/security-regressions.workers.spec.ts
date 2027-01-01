import { env, SELF, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalPublicKeyFingerprint,
  createFixedClock,
  decodeBundle,
  digestManifest,
  formatBedstoneId,
  importEcdsaP256PublicKey,
  importEd25519PublicKey,
  sha256Hex,
  validateSignerPublicKey,
  verifyEd25519,
  verifyRepository,
  type AlertManifestUnsigned,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  FTS_MAX_BODY_CHARS,
  MAX_BLOB_REQUEST_BYTES,
  MAX_JSON_REQUEST_BYTES,
  MAX_SEARCH_QUERY_CHARS,
  formatR2BlobKey,
  issueCapabilityTokenEd25519,
  issueCapabilityTokenHs256,
  verifyCapabilityToken,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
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
        "large.bin": makeLargeTextBlob("inception-large", 270_000),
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

  it("M-2: gcStages preserves >inlineBlobMaxBytes R2 blob referenced by concurrent submitArtifact", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-m2-gc-r2-race", t0);

    const files: Record<string, Uint8Array> = {};
    const targetName = "zz-last.bin";
    const targetBytes = makeLargeTextBlob("shared-target", 270_000);
    for (let i = 0; i < 20; i++) {
      files[`a-${String(i).padStart(2, "0")}.bin`] = makeLargeTextBlob(
        `filler-${i}`,
        265_000,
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

  it("Wave 2: putBlob pins >inlineBlobMaxBytes R2 blob and awaits active R2 deletes against concurrent gcStages", async () => {
    const t0 = Date.now();
    const repo = await setupRepo("reg-w2-putblob-gc-race", t0);

    const files: Record<string, Uint8Array> = {};
    const targetName = "zz-putblob-target.bin";
    const targetBytes = makeLargeTextBlob("putblob-gc-target", 270_000);
    for (let i = 0; i < 20; i++) {
      files[`a-${String(i).padStart(2, "0")}.bin`] = makeLargeTextBlob(
        `putblob-filler-${i}`,
        265_000,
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

describe("Security Review #2 Regressions (@bedstone/cloudflare, BEDS-11)", () => {
  async function httpJson(
    method: string,
    repoKey: string,
    path: string,
    token: string | undefined,
    body?: unknown,
  ) {
    const res = await SELF.fetch(`https://bedstone.test/repos/${repoKey}${path}`, {
      method,
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* non-json */
    }
    return { status: res.status, json, text, headers: res.headers };
  }

  function b64Blobs(blobs: Record<string, Uint8Array>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(blobs)) out[k] = bytesToBase64Url(v);
    return out;
  }

  async function offlineVerifyBundle(ndjson: string) {
    const decoded = await decodeBundle(ndjson);
    if (!decoded.ok) return decoded;
    return verifyRepository(
      {
        expectedBedstoneId: decoded.value.bedstoneId,
        artifacts: decoded.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      { mode: "offline", verifyBlobs: true, ports: { blobs: decoded.value.blobStore } },
    );
  }

  it("C-1 (POC-W1): rejects revoked-key policy fork on ref 'policy' and post-revocation commit on 'main' over public HTTP ingress", async () => {
    const repoKey = "reg2-c1-policy-fork";
    const t0 = Date.now() - 60_000;
    const alice = await generateEd25519KeyPair();
    const mallory = await generateEd25519KeyPair();
    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          alice: { id: "alice", algorithm: "ed25519", public_key: alice.publicKeyBase64Url, roles: ["promoter"] },
          mallory: { id: "mallory", algorithm: "ed25519", public_key: mallory.publicKeyBase64Url, roles: ["promoter"] },
        },
        promotionQuorum: { k: 1 },
      },
    };
    const inc = { ...incU, signatures: [await mustSignEd25519(alice, "alice", incU)] };
    const incDigestRes = await digestManifest(inc as unknown as Record<string, unknown>);
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);
    const aliceTok = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote"], { keyId: "alice", ttlMs: 600_000 });
    const malloryTok = await mintTestToken(bedstoneId, ["read", "promote", "append"], { keyId: "mallory", ttlMs: 600_000 });

    expect((await httpJson("POST", repoKey, "/inception", aliceTok, { artifact: inc })).status).toBe(201);

    // Alice revokes Mallory on main
    const revokeU: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: t0 + 1000,
      policy: {
        signers: {
          alice: { id: "alice", algorithm: "ed25519", public_key: alice.publicKeyBase64Url, roles: ["promoter"] },
          mallory: { id: "mallory", algorithm: "ed25519", public_key: mallory.publicKeyBase64Url, roles: ["promoter"], revoked: true, revokedAt: t0 + 1000 },
        },
        promotionQuorum: { k: 1 },
      },
      reason: "revoke mallory",
    };
    const revoke = { ...revokeU, signatures: [await mustSignEd25519(alice, "alice", revokeU)] };
    const revokeDigestRes = await digestManifest(revoke as unknown as Record<string, unknown>);
    if (!revokeDigestRes.ok) throw new Error(revokeDigestRes.error.message);
    const revokeDigest = revokeDigestRes.value;
    expect((await httpJson("POST", repoKey, "/artifacts", aliceTok, { artifact: revoke })).status).toBe(201);

    // Mallory tries to fork ref "policy" from pre-revocation inception -> MUST FAIL HeadMismatch (HTTP 409)
    const evilU: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "policy",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: t0 + 2000,
      policy: {
        signers: {
          mallory: { id: "mallory", algorithm: "ed25519", public_key: mallory.publicKeyBase64Url, roles: ["promoter", "approver"] },
        },
        promotionQuorum: { k: 1 },
      },
      reason: "takeover",
    };
    const evil = { ...evilU, signatures: [await mustSignEd25519(mallory, "mallory", evilU)] };
    const evilRes = await httpJson("POST", repoKey, "/artifacts", malloryTok, { artifact: evil });
    expect(evilRes.status).toBe(409);
    expect(evilRes.json.ok).toBe(false);
    expect(evilRes.json.error.code).toBe("HeadMismatch");

    // Active policy remains Alice's revocation
    const st = await httpJson("GET", repoKey, "/state", aliceTok);
    expect(st.json.value.activePolicyDigest).toBe(revokeDigest);
    expect(st.json.value.activePolicy.signers.mallory.revoked).toBe(true);

    // Verify-and-rebuild & offline bundle stay clean
    const rebuild = await httpJson("POST", repoKey, "/verify-and-rebuild", aliceTok);
    expect(rebuild.status).toBe(200);
    expect(rebuild.json.value.divergenceDetected).toBe(false);

    const bundle = await httpJson("GET", repoKey, "/bundle", aliceTok);
    expect(bundle.status).toBe(200);
    const offline = await offlineVerifyBundle(bundle.text);
    expect(offline.ok).toBe(true);
  });

  it("H-1 (POC-W2): gcStages fixed-point closure protects transitive parents of surviving stages so verifyAndRebuild and offline bundle stay valid", async () => {
    const repoKey = "reg2-h1-gc-fixed-point";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);

    const mkStage = async (id: string, base: string, signedAt: number, ttl?: number) => {
      const t = await makeTreeWithBlobs({ [`proposal-${id}.md`]: `content ${id}` });
      const u: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: repo.bedstoneId,
        policy_ref: repo.incDigest,
        stage_id: id,
        base_commit: base,
        parents: [base],
        signed_at: signedAt,
        tree: t.tree,
        tree_digest: t.treeDigest,
        summary: id,
        ...(ttl !== undefined ? { ttl_ms: ttl } : {}),
      };
      const art = { ...u, signatures: [await mustSignEd25519(repo.agent, "agent", u)] };
      const res = await httpJson("POST", repoKey, "/artifacts", repo.agentToken, {
        artifact: art,
        blobs: b64Blobs(t.blobs),
      });
      expect(res.status).toBe(201);
      return res.json.value.digest as string;
    };

    // Chain S1(expired) <- S2(expired) <- S3(permanent)
    const s1 = await mkStage("s1", repo.incDigest, t0 + 10, 1);
    const s2 = await mkStage("s2", s1, t0 + 20, 1);
    const s3 = await mkStage("s3", s2, t0 + 30);

    // Also create a separate expired chain E1(expired) <- E2(expired) with NO permanent child
    const e1 = await mkStage("e1", repo.incDigest, t0 + 40, 1);
    const e2 = await mkStage("e2", e1, t0 + 50, 1);

    const alarmRan = await runDurableObjectAlarm(repo.stub);
    expect(alarmRan).toBe(true);
    const gcRes = await repo.stub.gcStages({ token: repo.token, nowMs: Date.now() + 60_000 });
    expect(gcRes.ok).toBe(true);
    if (!gcRes.ok) return;
    // S1, S2, S3 must ALL survive; E1 and E2 must BOTH be gone after alarm + GC!
    const stAfter = await httpJson("GET", repoKey, "/state", repo.token);
    const remainingStages = Object.keys(stAfter.json.value.stages);
    expect(remainingStages).toContain(s1);
    expect(remainingStages).toContain(s2);
    expect(remainingStages).toContain(s3);
    expect(remainingStages).not.toContain(e1);
    expect(remainingStages).not.toContain(e2);

    const rebuild = await httpJson("POST", repoKey, "/verify-and-rebuild", repo.token);
    expect(rebuild.status).toBe(200);
    expect(rebuild.json.value.divergenceDetected).toBe(false);

    const bundle = await httpJson("GET", repoKey, "/bundle", repo.token);
    expect(bundle.status).toBe(200);
    const offline = await offlineVerifyBundle(bundle.text);
    expect(offline.ok).toBe(true);
  });

  it("M-3 (POC-W4): workerd agrees 100% with Node and Bun on rejecting all non-canonical P-256 and Ed25519 SPKI encodings", async () => {
    const key = await generateP256KeyPair();
    const rawRes = base64UrlToBytes(key.publicKeyRawBase64Url);
    const spkiRes = base64UrlToBytes(key.publicKeySpkiBase64Url);
    expect(rawRes.ok && spkiRes.ok).toBe(true);
    if (!rawRes.ok || !spkiRes.ok) return;
    const raw = rawRes.value;
    const spki = spkiRes.value;
    const x = raw.subarray(1, 33);
    const y = raw.subarray(33, 65);
    const algId = spki.subarray(2, 23);
    const cat = (...parts: Uint8Array[]) => {
      const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
      let off = 0;
      for (const p of parts) {
        out.set(p, off);
        off += p.length;
      }
      return out;
    };
    const hybrid = cat(Uint8Array.of(0x06 | (y[31]! & 1)), x, y);
    const compressed = cat(Uint8Array.of(0x02 | (y[31]! & 1)), x);

    const fpJwk = canonicalPublicKeyFingerprint("webauthn-es256", key.publicKeyJwk);
    const fpStd = canonicalPublicKeyFingerprint("webauthn-es256", key.publicKeySpkiBase64Url);
    expect(fpJwk.ok && fpStd.ok && fpJwk.value === fpStd.value).toBe(true);
    expect((await importEcdsaP256PublicKey(key.publicKeySpkiBase64Url)).ok).toBe(true);

    const badVariants = [
      cat(Uint8Array.of(0x30, 0x59), algId, Uint8Array.of(0x03, 0x42, 0x00), hybrid),
      cat(Uint8Array.of(0x30, 0x81, 0x59), algId, Uint8Array.of(0x03, 0x42, 0x00), raw),
      cat(Uint8Array.of(0x30, 0x5a), algId, Uint8Array.of(0x03, 0x81, 0x42, 0x00), raw),
      cat(spki, new Uint8Array(8)),
      cat(Uint8Array.of(0x30, 0x39), algId, Uint8Array.of(0x03, 0x22, 0x00), compressed, new Uint8Array(30)),
    ];
    for (const bad of badVariants) {
      const b64 = bytesToBase64Url(bad);
      expect(validateSignerPublicKey("webauthn-es256", b64, "pk").ok).toBe(false);
      expect(canonicalPublicKeyFingerprint("webauthn-es256", b64).ok).toBe(false);
      expect((await importEcdsaP256PublicKey(b64)).ok).toBe(false);
    }

    const ed = await generateEd25519KeyPair();
    const edSpki = new Uint8Array(await crypto.subtle.exportKey("spki", ed.publicKey));
    expect(validateSignerPublicKey("ed25519", bytesToBase64Url(edSpki), "pk").ok).toBe(true);
    const badEd = cat(edSpki, new Uint8Array(4));
    expect(validateSignerPublicKey("ed25519", bytesToBase64Url(badEd), "pk").ok).toBe(false);
    expect((await importEd25519PublicKey(bytesToBase64Url(badEd))).ok).toBe(false);
  });

  it("M-4 (POC-W6): verifyAndRebuild fails closed with CorruptProjection if an authoritative artifact row is deleted out of band", async () => {
    const repoKey = "reg2-m4-row-deletion";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);

    const alertU: AlertManifestUnsigned = {
      format: 1,
      kind: "alert",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      severity: "critical",
      code: "KEY_LEAK",
      message: "promoter key leaked",
      target_digests: [repo.incDigest],
    };
    const alert = { ...alertU, signatures: [await mustSignEd25519(repo.founder, "founder", alertU)] };
    const alertRes = await httpJson("POST", repoKey, "/artifacts", repo.token, { artifact: alert });
    expect(alertRes.status).toBe(201);
    const alertDigest = alertRes.json.value.digest as string;

    // Tamper authoritative SQLite table by deleting the alert row
    await runInDurableObject(repo.stub, (_i: unknown, state: any) => {
      state.storage.sql.exec("DELETE FROM artifacts WHERE digest = ?", alertDigest);
    });

    // verifyAndRebuild MUST fail closed with CorruptProjection (HTTP 500), NOT silently erase the alert
    const rebuild = await httpJson("POST", repoKey, "/verify-and-rebuild", repo.token);
    expect(rebuild.status).toBe(500);
    expect(rebuild.json.ok).toBe(false);
    expect(rebuild.json.error.code).toBe("CorruptProjection");

    // Alert remains visible in derived projections until operator investigates
    const st = await httpJson("GET", repoKey, "/state", repo.token);
    expect(Object.keys(st.json.value.alerts)).toContain(alertDigest);
  });

  it("M-5 (POC-W3): gcStages respects inFlightBlobs for inline blobs and submitArtifact re-checks inline blobs inside transactionSync", async () => {
    const repoKey = "reg2-m5-inline-pin";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);
    // s1 is already expired, so its alarm is due in one second and on a slow machine would collect it before s2 arrives.
    const disableScheduledGc = (instance: any) => {
      instance.alarm = async () => {};
    };
    await runInDurableObject(repo.stub, disableScheduledGc);

    const shared = await makeTreeWithBlobs({ "a-shared.md": "shared inline blob protected across concurrent GC" });
    const sharedSha = shared.tree["a-shared.md"]!.sha256;
    const s1U: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "expiring",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      tree: shared.tree,
      tree_digest: shared.treeDigest,
      summary: "expiring",
      ttl_ms: 100,
    };
    const s1 = { ...s1U, signatures: [await mustSignEd25519(repo.agent, "agent", s1U)] };
    const s1Res = await repo.stub.submitArtifact({ artifact: s1, blobs: shared.blobs, token: repo.agentToken, nowMs: t0 + 10 });
    expect(s1Res.ok).toBe(true);
    if (!s1Res.ok) return;
    const s1Digest = s1Res.value.digest;

    // Pre-upload 4 R2 blobs so verifying s2 performs real async R2 I/O
    const files: Record<string, Uint8Array | string> = { "a-shared.md": "shared inline blob protected across concurrent GC" };
    for (let i = 0; i < 4; i++) {
      const big = new Uint8Array(270_000).fill(0x30 + i);
      files[`r${i}.bin`] = big;
      expect((await repo.stub.putBlob({ bytes: big, token: repo.agentToken })).ok).toBe(true);
    }
    const t2 = await makeTreeWithBlobs(files);
    const s2U: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "permanent",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 500,
      tree: t2.tree,
      tree_digest: t2.treeDigest,
      summary: "permanent",
    };
    const s2 = { ...s2U, signatures: [await mustSignEd25519(repo.agent, "agent", s2U)] };

    // (a) Deterministic overlap: trigger HTTP POST /gc-stages while POST /artifacts is mid-verification holding inFlightBlobs
    await runInDurableObject(repo.stub, async (instance: any) => {
      const realBucket = instance.env.BEDSTONE_BLOBS;
      const overlap = {
        triggered: false,
        pinCountDuringOverlap: 0,
        gcStatus: 0,
        gcJson: null as any,
      };
      instance.__m5RealBucket = realBucket;
      instance.__m5Overlap = overlap;
      const wrapped = new Proxy(realBucket, {
        get(target: any, prop: any) {
          if (prop === "get" || prop === "head") {
            return async (k: string, ...rest: any[]) => {
              if (!overlap.triggered) {
                overlap.triggered = true;
                overlap.pinCountDuringOverlap = instance.inFlightBlobs.get(sharedSha) ?? 0;
                const gcHttpRes = await instance.fetch(
                  new Request("https://bedstone.test/gc-stages", {
                    method: "POST",
                    headers: { authorization: `Bearer ${repo.token}` },
                  }),
                );
                overlap.gcStatus = gcHttpRes.status;
                overlap.gcJson = await gcHttpRes.json();
              }
              return target[prop](k, ...rest);
            };
          }
          const v = target[prop];
          return typeof v === "function" ? v.bind(target) : v;
        },
      });
      instance.env = { ...instance.env, BEDSTONE_BLOBS: wrapped };
    });

    const subRes = await httpJson("POST", repoKey, "/artifacts", repo.agentToken, { artifact: s2 });
    const overlap = await runInDurableObject(repo.stub, (instance: any) => {
      instance.env = { ...instance.env, BEDSTONE_BLOBS: instance.__m5RealBucket };
      const out = {
        ...instance.__m5Overlap,
        remainingInFlightPins: instance.inFlightBlobs.size as number,
      };
      delete instance.__m5RealBucket;
      delete instance.__m5Overlap;
      return out;
    });

    expect(subRes.status).toBe(201);
    expect(overlap.triggered).toBe(true);
    expect(overlap.pinCountDuringOverlap).toBe(1);
    expect(overlap.gcStatus).toBe(200);
    expect(overlap.gcJson.value.deletedStages).toContain(s1Digest);
    expect(overlap.gcJson.value.deletedInlineBlobs).not.toContain(sharedSha);
    expect(overlap.remainingInFlightPins).toBe(0);

    const blob = await repo.stub.getBlob({ sha256: sharedSha, token: repo.token });
    expect(blob.ok && blob.value !== null).toBe(true);

    const rebuild = await repo.stub.verifyAndRebuild({ token: repo.token });
    expect(rebuild.ok).toBe(true);
    if (rebuild.ok) expect(rebuild.value.divergenceDetected).toBe(false);
    const bundle = await httpJson("GET", repoKey, "/bundle", repo.token);
    expect(bundle.status).toBe(200);
    expect((await offlineVerifyBundle(bundle.text)).ok).toBe(true);

    // (b) submitArtifact takes no pins before the signature verifies; a GC that starts meanwhile waits for that check
    const earlyShared = await makeTreeWithBlobs({ "a-early.md": "pinned synchronously before digestManifest" });
    const earlySha = earlyShared.tree["a-early.md"]!.sha256;
    const sEarly1U: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "expiring-early-pin",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 20,
      tree: earlyShared.tree,
      tree_digest: earlyShared.treeDigest,
      summary: "expiring-early-pin",
      ttl_ms: 100,
    };
    const sEarly1 = { ...sEarly1U, signatures: [await mustSignEd25519(repo.agent, "agent", sEarly1U)] };
    const sEarly1Res = await repo.stub.submitArtifact({ artifact: sEarly1, blobs: earlyShared.blobs, token: repo.agentToken, nowMs: t0 + 20 });
    expect(sEarly1Res.ok).toBe(true);
    if (!sEarly1Res.ok) return;
    const sEarly1Digest = sEarly1Res.value.digest;

    const sEarly2U: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "permanent-early-pin",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 600,
      tree: earlyShared.tree,
      tree_digest: earlyShared.treeDigest,
      summary: "permanent-early-pin",
    };
    const sEarly2 = { ...sEarly2U, signatures: [await mustSignEd25519(repo.agent, "agent", sEarly2U)] };

    const earlyOutcome = await runInDurableObject(repo.stub, async (instance: any) => {
      const submitPromise = instance.submitArtifact({ artifact: sEarly2, token: repo.agentToken });
      const pinBeforeFirstAwait = instance.inFlightBlobs.get(earlySha) ?? 0;
      const gcPromise = instance.gcStages({ token: repo.token });
      const [sRes, gRes] = await Promise.all([submitPromise, gcPromise]);
      return {
        pinBeforeFirstAwait,
        submitOk: sRes.ok,
        gcOk: gRes.ok,
        deletedStages: gRes.ok ? gRes.value.deletedStages : [],
        deletedInlineBlobs: gRes.ok ? gRes.value.deletedInlineBlobs : [],
        remainingInFlightPins: instance.inFlightBlobs.size as number,
      };
    });
    expect(earlyOutcome.pinBeforeFirstAwait).toBe(0);
    expect(earlyOutcome.submitOk).toBe(true);
    expect(earlyOutcome.gcOk).toBe(true);
    expect(earlyOutcome.deletedStages).toContain(sEarly1Digest);
    expect(earlyOutcome.deletedInlineBlobs).not.toContain(earlySha);
    expect(earlyOutcome.remainingInFlightPins).toBe(0);

    // (c) Re-check inside transactionSync: if an inline blob vanishes after verification before commit, fail closed with 422
    const repoKey2 = "reg2-m5-fail-closed";
    const repo2 = await setupRepo(repoKey2, t0, ["read", "stage", "append", "promote"], 600_000);
    await runInDurableObject(repo2.stub, disableScheduledGc);
    const vanishBytes = new TextEncoder().encode("inline blob deleted between verify and transactionSync");
    const putVanish = await repo2.stub.putBlob({ bytes: vanishBytes, token: repo2.agentToken });
    expect(putVanish.ok).toBe(true);
    const r2Big = new Uint8Array(270_000).fill(0x55);
    expect((await repo2.stub.putBlob({ bytes: r2Big, token: repo2.agentToken })).ok).toBe(true);
    const vanishTree = await makeTreeWithBlobs({ "a-vanish.md": vanishBytes, "r0.bin": r2Big });
    const vanishSha = vanishTree.tree["a-vanish.md"]!.sha256;
    const sVanishU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo2.bedstoneId,
      policy_ref: repo2.incDigest,
      stage_id: "vanish-before-tx",
      base_commit: repo2.incDigest,
      parents: [repo2.incDigest],
      signed_at: t0 + 700,
      tree: vanishTree.tree,
      tree_digest: vanishTree.treeDigest,
      summary: "vanish-before-tx",
    };
    const sVanish = { ...sVanishU, signatures: [await mustSignEd25519(repo2.agent, "agent", sVanishU)] };

    await runInDurableObject(repo2.stub, (instance: any, state: any) => {
      const realBucket = instance.env.BEDSTONE_BLOBS;
      let deleted = false;
      instance.__m5RealBucket = realBucket;
      const wrapped = new Proxy(realBucket, {
        get(target: any, prop: any) {
          if (prop === "get" || prop === "head") {
            return async (k: string, ...rest: any[]) => {
              if (!deleted) {
                deleted = true;
                state.storage.sql.exec("DELETE FROM inline_blobs WHERE sha256 = ?", vanishSha);
              }
              return target[prop](k, ...rest);
            };
          }
          const v = target[prop];
          return typeof v === "function" ? v.bind(target) : v;
        },
      });
      instance.env = { ...instance.env, BEDSTONE_BLOBS: wrapped };
    });

    const vanishRes = await httpJson("POST", repoKey2, "/artifacts", repo2.agentToken, { artifact: sVanish });
    const vanishPinsAfter = await runInDurableObject(repo2.stub, (instance: any) => {
      instance.env = { ...instance.env, BEDSTONE_BLOBS: instance.__m5RealBucket };
      delete instance.__m5RealBucket;
      return instance.inFlightBlobs.size as number;
    });
    expect(vanishRes.status).toBe(422);
    expect(vanishRes.json.ok).toBe(false);
    expect(vanishRes.json.error.code).toBe("DigestMismatch");
    expect(vanishRes.json.error.message).toContain("at commit time");
    expect(vanishPinsAfter).toBe(0);

    // (d) When POST /gc-stages finishes before POST /artifacts enters, submitArtifact fails closed with 422 and commits zero dangling refs
    const goneTree = await makeTreeWithBlobs({ "a-gone.md": "deleted by earlier gc-stages" });
    const goneSha = goneTree.tree["a-gone.md"]!.sha256;
    const sGoneExpU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo2.bedstoneId,
      policy_ref: repo2.incDigest,
      stage_id: "expiring-before-submit",
      base_commit: repo2.incDigest,
      parents: [repo2.incDigest],
      signed_at: t0 + 10,
      tree: goneTree.tree,
      tree_digest: goneTree.treeDigest,
      summary: "expiring-before-submit",
      ttl_ms: 100,
    };
    const sGoneExp = { ...sGoneExpU, signatures: [await mustSignEd25519(repo2.agent, "agent", sGoneExpU)] };
    const sGoneExpRes = await repo2.stub.submitArtifact({ artifact: sGoneExp, blobs: goneTree.blobs, token: repo2.agentToken, nowMs: t0 + 10 });
    expect(sGoneExpRes.ok).toBe(true);
    if (!sGoneExpRes.ok) return;

    const gcFirstRes = await httpJson("POST", repoKey2, "/gc-stages", repo2.token);
    expect(gcFirstRes.status).toBe(200);
    expect(gcFirstRes.json.value.deletedStages).toContain(sGoneExpRes.value.digest);
    expect(gcFirstRes.json.value.deletedInlineBlobs).toContain(goneSha);

    const sAfterGcU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo2.bedstoneId,
      policy_ref: repo2.incDigest,
      stage_id: "after-gc-dangling",
      base_commit: repo2.incDigest,
      parents: [repo2.incDigest],
      signed_at: t0 + 800,
      tree: goneTree.tree,
      tree_digest: goneTree.treeDigest,
      summary: "after-gc-dangling",
    };
    const sAfterGc = { ...sAfterGcU, signatures: [await mustSignEd25519(repo2.agent, "agent", sAfterGcU)] };
    const afterGcRes = await httpJson("POST", repoKey2, "/artifacts", repo2.agentToken, { artifact: sAfterGc });
    expect(afterGcRes.status).toBe(422);
    expect(afterGcRes.json.ok).toBe(false);
    expect(afterGcRes.json.error.code).toBe("DigestMismatch");

    const st2 = await httpJson("GET", repoKey2, "/state", repo2.token);
    expect(Object.keys(st2.json.value.stages)).toHaveLength(0);
    const rebuild2 = await repo2.stub.verifyAndRebuild({ token: repo2.token });
    expect(rebuild2.ok).toBe(true);
    if (rebuild2.ok) expect(rebuild2.value.divergenceDetected).toBe(false);
    const bundle2 = await httpJson("GET", repoKey2, "/bundle", repo2.token);
    expect(bundle2.status).toBe(200);
    expect((await offlineVerifyBundle(bundle2.text)).ok).toBe(true);
  });

  it("L-2 (POC-W7): streaming GET /bundle pins inline blobs across both passes so concurrent GC cannot corrupt the stream", async () => {
    const repoKey = "reg2-l2-bundle-stream";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);

    const files: Record<string, string> = {};
    for (let i = 0; i < 6; i++) files[`f${i}.md`] = `inline blob ${i} ${"x".repeat(1000)}`;
    const t = await makeTreeWithBlobs(files);
    const s1U: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "expiring-stream",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      tree: t.tree,
      tree_digest: t.treeDigest,
      summary: "expiring-stream",
      ttl_ms: 100,
    };
    const s1 = { ...s1U, signatures: [await mustSignEd25519(repo.agent, "agent", s1U)] };
    expect((await repo.stub.submitArtifact({ artifact: s1, blobs: t.blobs, token: repo.agentToken, nowMs: t0 + 10 })).ok).toBe(true);

    // Start streaming GET /bundle, then run GC after headers arrive before pulling body
    const res = await SELF.fetch(`https://bedstone.test/repos/${repoKey}/bundle`, {
      headers: { authorization: `Bearer ${repo.token}` },
    });
    expect(res.status).toBe(200);
    const headerSha = res.headers.get("x-bedstone-bundle-sha256");

    const gc = await repo.stub.gcStages({ token: repo.token, nowMs: t0 + 1000 });
    expect(gc.ok).toBe(true);
    // All 6 inline blobs are pinned by the open bundle stream, so GC must delete 0 of them
    if (gc.ok) expect(gc.value.deletedInlineBlobs).toHaveLength(0);

    const body = new Uint8Array(await res.arrayBuffer());
    const bodySha = Array.from(
      new Uint8Array(await crypto.subtle.digest("SHA-256", body)),
      (b) => b.toString(16).padStart(2, "0"),
    ).join("");
    expect(bodySha).toBe(headerSha);
    expect((await offlineVerifyBundle(new TextDecoder().decode(body))).ok).toBe(true);
  });

  it("L-3 (POC-W8): rejects new commits citing a missing R2 blob even when previously cached in verifiedBlobSizes", async () => {
    const repoKey = "reg2-l3-blob-cache";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);

    const big = new Uint8Array(270_000).fill(0x42);
    const t1 = await makeTreeWithBlobs({ "big.bin": big });
    const c1U: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      message: "c1",
    };
    const c1 = { ...c1U, signatures: [await mustSignEd25519(repo.founder, "founder", c1U)] };
    const c1Res = await repo.stub.submitArtifact({ artifact: c1, blobs: t1.blobs, token: repo.token, nowMs: t0 + 10 });
    expect(c1Res.ok).toBe(true);
    if (!c1Res.ok) return;

    const bigSha = t1.tree["big.bin"]!.sha256;
    const r2Key = formatR2BlobKey(repo.bedstoneId, bigSha);
    expect(await env.BEDSTONE_BLOBS.head(r2Key)).not.toBeNull();
    await env.BEDSTONE_BLOBS.delete(r2Key);

    // Even BEFORE calling verifyAndRebuild, a new commit citing the vanished R2 blob MUST fail DigestMismatch!
    const t2 = await makeTreeWithBlobs({ "big.bin": big, "note.md": "second commit" });
    const smallOnly: Record<string, Uint8Array> = {};
    for (const [sha, bytes] of Object.entries(t2.blobs)) {
      if (sha !== bigSha) smallOnly[sha] = bytes;
    }
    const c2U: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: repo.bedstoneId,
      ref: "main",
      parents: [c1Res.value.digest],
      signed_at: t0 + 20,
      tree: t2.tree,
      tree_digest: t2.treeDigest,
      message: "c2",
    };
    const c2 = { ...c2U, signatures: [await mustSignEd25519(repo.founder, "founder", c2U)] };
    const c2Res = await repo.stub.submitArtifact({ artifact: c2, blobs: smallOnly, token: repo.token, nowMs: t0 + 20 });
    expect(c2Res.ok).toBe(false);
    if (!c2Res.ok) expect(c2Res.error.code).toBe("DigestMismatch");
  });

  it("L-4 (POC-W9a): forged artifact with >inlineBlobMaxBytes blob writes ZERO objects to R2", async () => {
    const repoKey = "reg2-l4-defer-r2";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);
    const stranger = await generateEd25519KeyPair();

    const junk = new Uint8Array(270_000).fill(0x5a);
    const jt = await makeTreeWithBlobs({ "junk.bin": junk });
    const forgedU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "forged",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      tree: jt.tree,
      tree_digest: jt.treeDigest,
      summary: "forged",
    };
    const forged = { ...forgedU, signatures: [await mustSignEd25519(stranger, "agent", forgedU)] };
    const res = await httpJson("POST", repoKey, "/artifacts", repo.agentToken, {
      artifact: forged,
      blobs: b64Blobs(jt.blobs),
    });
    expect(res.status).toBe(403);
    expect(res.json.error.code).toBe("BindingMismatch");

    const r2Key = formatR2BlobKey(repo.bedstoneId, jt.tree["junk.bin"]!.sha256);
    expect(await env.BEDSTONE_BLOBS.head(r2Key)).toBeNull();
  });

  it("L-5 (POC-W9b): rejects ttl_ms=MAX_SAFE_INTEGER with HTTP 400 InvalidManifest before commit and keeps gc-stages healthy", async () => {
    const repoKey = "reg2-l5-ttl-bound";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);
    const empty = await makeTreeWithBlobs({});

    const hugeU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "huge-ttl",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 10,
      tree: empty.tree,
      tree_digest: empty.treeDigest,
      summary: "huge",
      ttl_ms: Number.MAX_SAFE_INTEGER,
    };
    const huge = { ...hugeU, signatures: [await mustSignEd25519(repo.agent, "agent", hugeU)] };
    const res = await httpJson("POST", repoKey, "/artifacts", repo.agentToken, { artifact: huge });
    expect(res.status).toBe(400);
    expect(res.json.error.code).toBe("InvalidManifest");

    const st = await httpJson("GET", repoKey, "/state", repo.token);
    expect(Object.keys(st.json.value.stages)).toHaveLength(0);

    const gc = await httpJson("POST", repoKey, "/gc-stages", repo.token);
    expect(gc.status).toBe(200);
  });

  it("L-6 (POC-W5a): rejects far-future signed_at over HTTP and expires within-skew future stages using host ingest time", async () => {
    const repoKey = "reg2-l6-signed-at-skew";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);
    const empty = await makeTreeWithBlobs({});

    // 10 years in the future -> rejected with BindingMismatch (HTTP 403)
    const farFutureU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "future-10y",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: Date.now() + 10 * 365 * 86_400_000,
      tree: empty.tree,
      tree_digest: empty.treeDigest,
      summary: "future-10y",
      ttl_ms: 1,
    };
    const farFuture = { ...farFutureU, signatures: [await mustSignEd25519(repo.agent, "agent", farFutureU)] };
    const farRes = await httpJson("POST", repoKey, "/artifacts", repo.agentToken, { artifact: farFuture });
    expect(farRes.status).toBe(403);
    expect(farRes.json.error.code).toBe("BindingMismatch");

    // Within 5-minute skew (+4 min ahead of ingest clock) with ttl_ms=100 expires based on host ingested_at + 100!
    const ingestNow = t0 + 1000;
    const skewedU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "skewed-4m",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: ingestNow + 240_000,
      tree: empty.tree,
      tree_digest: empty.treeDigest,
      summary: "skewed-4m",
      ttl_ms: 100,
    };
    const skewed = { ...skewedU, signatures: [await mustSignEd25519(repo.agent, "agent", skewedU)] };
    const skewRes = await repo.stub.submitArtifact({
      artifact: skewed,
      token: repo.agentToken,
      nowMs: ingestNow,
    });
    expect(skewRes.ok).toBe(true);
    if (!skewRes.ok) return;

    // GC at ingestNow + 500 (WAY before signed_at + 100!) MUST collect the stage!
    const gcRes = await repo.stub.gcStages({ token: repo.token, nowMs: ingestNow + 500 });
    expect(gcRes.ok).toBe(true);
    if (gcRes.ok) {
      expect(gcRes.value.deletedStages).toContain(skewRes.value.digest);
    }
  });

  it("L-7 (POC-W5c): refuses PUT /blobs on an uninitialized DO even with a valid Repo A token", async () => {
    const repoKey = "reg2-l7-repo-a";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);

    const uninitKey = "reg2-l7-uninitialized";
    const blob = new Uint8Array(60_000).fill(0x41);
    const put = await SELF.fetch(`https://bedstone.test/repos/${uninitKey}/blobs`, {
      method: "PUT",
      headers: { authorization: `Bearer ${repo.agentToken}` },
      body: blob,
    });
    expect(put.status).toBe(400);
    const putJson = (await put.json()) as { ok: boolean; error?: { code: string; message: string } };
    expect(putJson.ok).toBe(false);
    expect(putJson.error?.code).toBe("InvalidManifest");
    expect(putJson.error?.message).toContain("not been initialized");
  });
});

describe("Security Review #3 Regressions (@bedstone/cloudflare, BEDS-17)", () => {
  async function httpJson(
    method: string,
    repoKey: string,
    path: string,
    token: string | undefined,
    body?: unknown,
  ) {
    const res = await SELF.fetch(`https://bedstone.test/repos/${repoKey}${path}`, {
      method,
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(body !== undefined ? { "content-type": "application/json" } : {}),
      },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    const text = await res.text();
    let json: any = null;
    try {
      json = JSON.parse(text);
    } catch {
      /* non-json */
    }
    return { status: res.status, json, text, headers: res.headers };
  }

  function b64Blobs(blobs: Record<string, Uint8Array>): Record<string, string> {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(blobs)) out[k] = bytesToBase64Url(v);
    return out;
  }

  it("R3-H-1 (inverted POC-W-C1-PROTECTED-REFS): rejects protectedRefs removal and enforces activePolicy revocation on main and side refs over live HTTP", async () => {
    const repoKey = "reg3-h1-protected-refs-http";
    const t0 = Date.now() - 30_000;
    const founder = await generateEd25519KeyPair();
    const bob = await generateEd25519KeyPair();
    const mallory = await generateEd25519KeyPair();
    const entry = (
      id: string,
      pair: typeof founder,
      roles: Array<"promoter" | "contributor">,
      extra: object = {},
    ) => ({
      id,
      algorithm: "ed25519" as const,
      public_key: pair.publicKeyBase64Url,
      roles,
      ...extra,
    });

    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: entry("founder", founder, ["promoter", "contributor"]),
          bob: entry("bob", bob, ["contributor"]),
          mallory: entry("mallory", mallory, ["promoter", "contributor"]),
        },
        promotionQuorum: { k: 1 },
      },
    };
    const inc = { ...incU, signatures: [await mustSignEd25519(founder, "founder", incU)] };
    const incD = await digestManifest(inc as unknown as Record<string, unknown>);
    if (!incD.ok) throw new Error("digest");
    const incDigest = incD.value;
    const bedstoneId = formatBedstoneId(incDigest);
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoKey));
    const token = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { ttlMs: 600_000, nowMs: t0 },
    );
    expect((await stub.inception({ artifact: inc, token, nowMs: t0 })).ok).toBe(true);

    // Pre-revocation commits on main and on side ref "feature/x"
    const oldTree = await makeTreeWithBlobs({ "README.md": "honest" });
    const oldMainU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: t0 + 500,
      tree: oldTree.tree,
      tree_digest: oldTree.treeDigest,
      message: "old main",
    };
    const oldMain = { ...oldMainU, signatures: [await mustSignEd25519(founder, "founder", oldMainU)] };
    const oldMainRes = await stub.submitArtifact({
      artifact: oldMain,
      blobs: oldTree.blobs,
      token,
      nowMs: t0 + 500,
    });
    expect(oldMainRes.ok).toBe(true);
    if (!oldMainRes.ok) return;

    const oldSideU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "feature/x",
      parents: [incDigest],
      signed_at: t0 + 600,
      tree: oldTree.tree,
      tree_digest: oldTree.treeDigest,
      message: "old side",
    };
    const oldSide = { ...oldSideU, signatures: [await mustSignEd25519(bob, "bob", oldSideU)] };
    const oldSideRes = await stub.submitArtifact({
      artifact: oldSide,
      blobs: oldTree.blobs,
      token,
      nowMs: t0 + 600,
    });
    expect(oldSideRes.ok).toBe(true);
    if (!oldSideRes.ok) return;

    // 1. Policy updates omitting "main" or "policy" (or empty []) are rejected with HTTP 400 InvalidManifest
    for (const badRefs of [[], ["policy"], ["main"]]) {
      const badPolicyU: PolicyManifestUnsigned = {
        format: 1,
        kind: "policy",
        bedstone_id: bedstoneId,
        ref: "policy",
        parents: [incDigest],
        policy_ref: incDigest,
        signed_at: t0 + 1000,
        policy: {
          protectedRefs: badRefs,
          signers: {
            founder: entry("founder", founder, ["promoter", "contributor"]),
            bob: entry("bob", bob, ["contributor"]),
            mallory: entry("mallory", mallory, ["promoter", "contributor"], {
              revoked: true,
              revokedAt: t0 + 1000,
            }),
          },
          promotionQuorum: { k: 1 },
        },
      };
      const badPolicy = {
        ...badPolicyU,
        signatures: [await mustSignEd25519(founder, "founder", badPolicyU)],
      };
      const res = await httpJson("POST", repoKey, "/artifacts", token, { manifest: badPolicy });
      expect(res.status).toBe(400);
      expect(res.json.error.code).toBe("InvalidManifest");
    }

    // 2. Valid policy update with custom ref "release" revoking Mallory succeeds (HTTP 201)
    const validPolicyU: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "policy",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: t0 + 1000,
      policy: {
        protectedRefs: ["main", "policy", "release"],
        signers: {
          founder: entry("founder", founder, ["promoter", "contributor"]),
          bob: entry("bob", bob, ["contributor"]),
          mallory: entry("mallory", mallory, ["promoter", "contributor"], {
            revoked: true,
            revokedAt: t0 + 1000,
          }),
        },
        promotionQuorum: { k: 1 },
      },
    };
    const validPolicy = {
      ...validPolicyU,
      signatures: [await mustSignEd25519(founder, "founder", validPolicyU)],
    };
    const polRes = await httpJson("POST", repoKey, "/artifacts", token, { manifest: validPolicy });
    expect(polRes.status).toBe(201);

    // 3. Mallory attempts HTTP commit to main (stale policy_ref -> 403 BindingMismatch; omitted policy_ref -> 401 KeyRevoked)
    const evilTree = await makeTreeWithBlobs({ "canon/backdoor.md": "revoked key" });
    const evilMainStaleU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [oldMainRes.value.digest],
      policy_ref: incDigest,
      signed_at: t0 + 2000,
      tree: evilTree.tree,
      tree_digest: evilTree.treeDigest,
      message: "revocation bypass main",
    };
    const evilMainStale = {
      ...evilMainStaleU,
      signatures: [await mustSignEd25519(mallory, "mallory", evilMainStaleU)],
    };
    const resMainStale = await httpJson("POST", repoKey, "/artifacts", token, {
      manifest: evilMainStale,
      blobs: b64Blobs(evilTree.blobs),
    });
    expect(resMainStale.status).toBe(403);
    expect(resMainStale.json.error.code).toBe("BindingMismatch");

    // 4. Mallory attempts HTTP commit to unprotected side ref "feature/x" (omitting policy_ref) -> 401 KeyRevoked
    const evilSideU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "feature/x",
      parents: [oldSideRes.value.digest],
      signed_at: t0 + 2000,
      tree: evilTree.tree,
      tree_digest: evilTree.treeDigest,
      message: "revocation bypass side",
    };
    const evilSide = {
      ...evilSideU,
      signatures: [await mustSignEd25519(mallory, "mallory", evilSideU)],
    };
    const resSideRevoked = await httpJson("POST", repoKey, "/artifacts", token, {
      manifest: evilSide,
      blobs: b64Blobs(evilTree.blobs),
    });
    expect(resSideRevoked.status).toBe(401);
    expect(resSideRevoked.json.error.code).toBe("KeyRevoked");

    // 5. Honest active contributor Bob commits to "feature/x" -> HTTP 201 and verifyAndRebuild stays clean
    const goodSideTree = await makeTreeWithBlobs({ "feature.md": "honest side commit" });
    const goodSideU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "feature/x",
      parents: [oldSideRes.value.digest],
      signed_at: t0 + 2500,
      tree: goodSideTree.tree,
      tree_digest: goodSideTree.treeDigest,
      message: "honest side commit",
    };
    const goodSide = { ...goodSideU, signatures: [await mustSignEd25519(bob, "bob", goodSideU)] };
    const resGoodSide = await httpJson("POST", repoKey, "/artifacts", token, {
      manifest: goodSide,
      blobs: b64Blobs(goodSideTree.blobs),
    });
    expect(resGoodSide.status).toBe(201);

    const rebuild = await stub.verifyAndRebuild({ token });
    expect(rebuild.ok).toBe(true);
    if (rebuild.ok) {
      expect(rebuild.value.divergenceDetected).toBe(false);
      expect(rebuild.value.state.refs["main"]).toBe(oldMainRes.value.digest);
      expect(rebuild.value.state.refs["feature/x"]).toBe(resGoodSide.json.value.digest);
    }
  });

  it("R3-L-3: GET /outbox enforces default limit, hard max cap (1000), and cursor pagination without breaking existing callers", async () => {
    const repoKey = "reg3-l3-outbox-pagination";
    const t0 = Date.now() - 60_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);
    const readToken = await mintTestToken(repo.bedstoneId, ["read"], {
      ttlMs: 600_000,
      nowMs: t0,
    });

    // Submit 12 notes -> 13 total pending outbox events (1 inception + 12 notes)
    for (let i = 1; i <= 12; i++) {
      const noteU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: repo.bedstoneId,
        policy_ref: repo.incDigest,
        parents: [repo.incDigest],
        signed_at: t0 + i * 100,
        body: `outbox-note-${i}`,
      };
      const note = {
        ...noteU,
        signatures: [await mustSignEd25519(repo.founder, "founder", noteU)],
      };
      const res = await repo.stub.submitArtifact({
        artifact: note,
        token: repo.token,
        nowMs: t0 + i * 100,
      });
      expect(res.ok).toBe(true);
    }

    // 1. Default GET /outbox returns all 13 events with default limit=100 and nextCursor=null
    const defRes = await httpJson("GET", repoKey, "/outbox", readToken);
    expect(defRes.status).toBe(200);
    expect(defRes.json.ok).toBe(true);
    expect(defRes.json.value).toHaveLength(13);
    expect(defRes.json.limit).toBe(100);
    expect(defRes.json.nextCursor).toBeNull();
    expect(defRes.headers.get("x-bedstone-next-cursor")).toBeNull();

    // 2. Paginate through all 13 events with limit=5 using cursor
    const seenSeqs: number[] = [];
    let cursor: number | null = null;
    let pages = 0;
    do {
      const qs = cursor === null ? "?limit=5" : `?limit=5&cursor=${cursor}`;
      const page = await httpJson("GET", repoKey, `/outbox${qs}`, readToken);
      expect(page.status).toBe(200);
      expect(page.json.ok).toBe(true);
      expect(page.json.limit).toBe(5);
      pages += 1;
      for (const ev of page.json.value) {
        seenSeqs.push(ev.seq);
      }
      cursor = page.json.nextCursor;
      if (cursor !== null) {
        expect(page.headers.get("x-bedstone-next-cursor")).toBe(String(cursor));
      } else {
        expect(page.headers.get("x-bedstone-next-cursor")).toBeNull();
      }
    } while (cursor !== null);

    expect(pages).toBe(3);
    expect(seenSeqs).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);

    // 3. Hard-cap clamping: limit=999999 -> clamped to 1000; limit=0 -> clamped to 1
    const maxClamped = await httpJson("GET", repoKey, "/outbox?limit=999999", readToken);
    expect(maxClamped.status).toBe(200);
    expect(maxClamped.json.limit).toBe(1000);
    expect(maxClamped.json.value).toHaveLength(13);
    expect(maxClamped.json.nextCursor).toBeNull();

    const minClamped = await httpJson("GET", repoKey, "/outbox?limit=0", readToken);
    expect(minClamped.status).toBe(200);
    expect(minClamped.json.limit).toBe(1);
    expect(minClamped.json.value).toHaveLength(1);
    expect(minClamped.json.nextCursor).not.toBeNull();

    // 4. Invalid query parameters return HTTP 400 InvalidManifest
    for (const badQs of ["?cursor=-1", "?cursor=abc", "?limit=abc", "?limit=1.5"]) {
      const bad = await httpJson("GET", repoKey, `/outbox${badQs}`, readToken);
      expect(bad.status).toBe(400);
      expect(bad.json.error.code).toBe("InvalidManifest");
    }

    // 5. RPC backwards compatibility (getPendingOutbox returns bounded array) & getPendingOutboxPage
    const rpcCompat = await repo.stub.getPendingOutbox({ token: readToken, limit: 4 });
    expect(rpcCompat.ok).toBe(true);
    if (rpcCompat.ok) {
      expect(rpcCompat.value).toHaveLength(4);
    }
    const rpcPage = await repo.stub.getPendingOutboxPage({ token: readToken, limit: 4 });
    expect(rpcPage.ok).toBe(true);
    if (rpcPage.ok) {
      expect(rpcPage.value.events).toHaveLength(4);
      expect(rpcPage.value.nextCursor).not.toBeNull();
      expect(rpcPage.value.limit).toBe(4);
    }
  });

  it("R3-H-2 (inverts POC-W-ED-SMALL): workerd rejects all Ed25519 small-order torsion and non-canonical keys in raw, SPKI, and JWK forms, blocking forged inception & takeover", async () => {
    const fromHex = (hex: string) =>
      Uint8Array.from(hex.match(/.{2}/g)!, (h) => Number.parseInt(h, 16));
    const edSpkiPrefix = Uint8Array.from([
      0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    const wrapSpki = (raw32: Uint8Array) => {
      const out = new Uint8Array(44);
      out.set(edSpkiPrefix, 0);
      out.set(raw32, 12);
      return bytesToBase64Url(out);
    };

    const identity = fromHex("01" + "00".repeat(31));
    const B = fromHex("5866666666666666666666666666666666666666666666666666666666666666");
    const forgedRB = new Uint8Array(64);
    forgedRB.set(B, 0);
    forgedRB[32] = 1;
    const forgedId = new Uint8Array(64);
    forgedId.set(identity, 0);

    const vectors: ReadonlyArray<Uint8Array> = [
      identity,
      fromHex("00".repeat(32)),
      fromHex("00".repeat(31) + "80"),
      fromHex("ec" + "ff".repeat(30) + "7f"),
      fromHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
      fromHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
      fromHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
      fromHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
      fromHex("ed" + "ff".repeat(30) + "7f"),
      fromHex("01" + "00".repeat(30) + "80"),
    ];

    for (const raw of vectors) {
      const b64 = bytesToBase64Url(raw);
      const spki = wrapSpki(raw);
      const jwk = { kty: "OKP" as const, crv: "Ed25519" as const, x: b64 };
      for (const k of [b64, spki, jwk] as const) {
        const v = validateSignerPublicKey("ed25519", k, "public_key");
        expect(v.ok).toBe(false);
        if (!v.ok) expect(v.error.code).toBe("InvalidManifest");
        const fp = canonicalPublicKeyFingerprint("ed25519", k);
        expect(fp.ok).toBe(false);
        if (!fp.ok) expect(fp.error.code).toBe("InvalidManifest");
        const imp = await importEd25519PublicKey(k);
        expect(imp.ok).toBe(false);
        if (!imp.ok) expect(imp.error.code).toBe("InvalidManifest");
        for (const sig of [forgedRB, forgedId]) {
          const ver = await verifyEd25519(k, "any-digest", bytesToBase64Url(sig));
          expect(ver.ok).toBe(false);
          if (!ver.ok) expect(ver.error.code).toBe("InvalidManifest");
        }
      }
    }

    // Forged inception via verifyRepository and DO RPC must both fail InvalidManifest
    const ghostPolicy = {
      signers: {
        ghost: {
          id: "ghost",
          algorithm: "ed25519" as const,
          public_key: bytesToBase64Url(identity),
          roles: ["promoter", "steward", "contributor"] as Array<"promoter" | "steward" | "contributor">,
        },
      },
      promotionQuorum: { k: 1 },
    };
    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: Date.now() - 10_000,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: ghostPolicy,
    };
    const forgedInc = {
      ...incU,
      signatures: [{ algorithm: "ed25519" as const, signer_id: "ghost", signature: bytesToBase64Url(forgedId) }],
    };
    const repoVerify = await verifyRepository({ artifacts: [forgedInc] }, { verifyBlobs: true });
    expect(repoVerify.ok).toBe(false);
    if (!repoVerify.ok) expect(repoVerify.error.code).toBe("InvalidManifest");

    const dRes = await digestManifest(incU as unknown as Record<string, unknown>);
    expect(dRes.ok).toBe(true);
    if (!dRes.ok) return;
    const ghostId = formatBedstoneId(dRes.value);
    const ghostStub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("r3-h2-ghost-forged"));
    const ghostToken = await mintTestToken(ghostId, ["promote"], { ttlMs: 60_000 });
    const incRpc = await ghostStub.inception({ artifact: forgedInc, token: ghostToken });
    expect(incRpc.ok).toBe(false);
    if (!incRpc.ok) expect(incRpc.error.code).toBe("InvalidManifest");
  });

  it("R3-M-1 & R3-L-4 (inverts POC-W-SHADOW-REF & POC-W-M4 policy-stage-parent): rejects shadow policies on custom refs and policy artifacts parented by stages or notes", async () => {
    const t0 = Date.now() - 20_000;
    const repo = await setupRepo("r3-m1-l4-policy", t0, ["read", "stage", "append", "promote"], 600_000);

    // M-1: shadow policy on custom ref -> InvalidManifest
    const shadowU: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: repo.bedstoneId,
      ref: "custom",
      parents: [repo.incDigest],
      policy_ref: repo.incDigest,
      signed_at: t0 + 1000,
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: repo.founder.publicKeyBase64Url,
            roles: ["promoter", "steward", "contributor"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      reason: "shadow policy on custom ref",
    };
    const shadow = { ...shadowU, signatures: [await mustSignEd25519(repo.founder, "founder", shadowU)] };
    const shadowRes = await repo.stub.submitArtifact({ artifact: shadow, token: repo.token, nowMs: t0 + 1000 });
    expect(shadowRes.ok).toBe(false);
    if (!shadowRes.ok) expect(shadowRes.error.code).toBe("InvalidManifest");

    // L-4: policy artifact parented by a stage or note -> BindingMismatch
    const stageTree = await makeTreeWithBlobs({ "p.txt": "stage parent" });
    const stageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "s-pol-parent",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1500,
      tree: stageTree.tree,
      tree_digest: stageTree.treeDigest,
      summary: "stage parent",
    };
    const stage = { ...stageU, signatures: [await mustSignEd25519(repo.founder, "founder", stageU)] };
    const stageRes = await repo.stub.submitArtifact({ artifact: stage, blobs: stageTree.blobs, token: repo.token, nowMs: t0 + 1500 });
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;

    const noteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1600,
      body: "note parent",
    };
    const noteArt = { ...noteU, signatures: [await mustSignEd25519(repo.founder, "founder", noteU)] };
    const noteRes = await repo.stub.submitArtifact({ artifact: noteArt, token: repo.token, nowMs: t0 + 1600 });
    expect(noteRes.ok).toBe(true);
    if (!noteRes.ok) return;

    for (const badParent of [stageRes.value.digest, noteRes.value.digest]) {
      const polU: PolicyManifestUnsigned = {
        ...shadowU,
        ref: "policy",
        parents: [badParent],
        signed_at: t0 + 2000,
        reason: "unchained parent",
      };
      const pol = { ...polU, signatures: [await mustSignEd25519(repo.founder, "founder", polU)] };
      const polRes = await repo.stub.submitArtifact({ artifact: pol, token: repo.token, nowMs: t0 + 2000 });
      expect(polRes.ok).toBe(false);
      if (!polRes.ok) expect(polRes.error.code).toBe("BindingMismatch");
    }
  });

  it("R3-M-5 & R3-L-2 (inverts POC-W-BODY): enforces pre-auth checks, HTTP 413 body caps, search query cap, FTS5 truncation, unreferenced blob filtering, and orphan PUT /blobs GC", async () => {
    const repoKey = "r3-m5-l2-storage-dos";
    const t0 = Date.now() - 20_000;
    const repo = await setupRepo(repoKey, t0, ["read", "stage", "append", "promote"], 600_000);
    const readToken = await mintTestToken(repo.bedstoneId, ["read"], { ttlMs: 600_000 });
    const stageToken = await mintTestToken(repo.bedstoneId, ["stage"], { ttlMs: 600_000 });

    // 1. Pre-auth guard on POST /artifacts rejects invalid token BEFORE JSON parse or base64 decode
    const badAuthArt = await SELF.fetch(`https://bedstone.test/repos/${repoKey}/artifacts`, {
      method: "POST",
      headers: {
        authorization: "Bearer definitely-invalid-token",
        "content-type": "application/json",
      },
      body: JSON.stringify({ manifest: {}, blobs: { ["a".repeat(64)]: "A".repeat(1024) } }),
    });
    expect(badAuthArt.status).toBe(400);
    const badAuthArtBody = (await badAuthArt.json()) as { error: { code: string; path?: string } };
    expect(badAuthArtBody.error.code).toBe("InvalidManifest");
    expect(badAuthArtBody.error.path).toBe("capability_token");

    // 2. Oversized Content-Length and oversized streamed bodies both return HTTP 413
    const overJson = await repo.stub.fetch(
      new Request("https://bedstone.do/artifacts", {
        method: "POST",
        headers: {
          authorization: `Bearer ${repo.token}`,
          "content-type": "application/json",
          "content-length": String(MAX_JSON_REQUEST_BYTES + 1),
        },
      }),
    );
    expect(overJson.status).toBe(413);
    await overJson.text();

    const overBlob = await repo.stub.fetch(
      new Request("https://bedstone.do/blobs", {
        method: "PUT",
        headers: {
          authorization: `Bearer ${stageToken}`,
          "content-type": "application/octet-stream",
          "content-length": String(MAX_BLOB_REQUEST_BYTES + 1),
        },
      }),
    );
    expect(overBlob.status).toBe(413);
    await overBlob.text();

    // Streamed body exceeding 16 MiB without Content-Length also returns HTTP 413
    const chunk1MiB = new Uint8Array(1024 * 1024).fill(0x20);
    let sentChunks = 0;
    const oversizeStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (sentChunks >= 17) {
          controller.close();
          return;
        }
        sentChunks++;
        controller.enqueue(chunk1MiB);
      },
    });
    const overStream = await repo.stub.fetch(
      new Request("https://bedstone.do/artifacts", {
        method: "POST",
        headers: {
          authorization: `Bearer ${repo.token}`,
          "content-type": "application/json",
        },
        body: oversizeStream,
      }),
    );
    expect(overStream.status).toBe(413);
    await overStream.text();

    // 3. GET /search and RPC search reject queries > MAX_SEARCH_QUERY_CHARS with HTTP 400 / InvalidManifest
    const longQ = "a".repeat(MAX_SEARCH_QUERY_CHARS + 1);
    const httpSearch = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/search?q=${longQ}`,
      { headers: { authorization: `Bearer ${readToken}` } },
    );
    expect(httpSearch.status).toBe(400);
    await httpSearch.text();
    const rpcSearch = await repo.stub.search({ query: longQ, token: readToken });
    expect(rpcSearch.ok).toBe(false);
    if (!rpcSearch.ok) expect(rpcSearch.error.code).toBe("InvalidManifest");

    // 4. 1.1 MiB note body rejected with InvalidManifest; 100 KiB note accepted with FTS5 truncated to 65,536 chars and zero rebuild divergence
    const hugeNoteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1000,
      body: "word ".repeat(220_000),
    };
    const hugeNote = { ...hugeNoteU, signatures: [await mustSignEd25519(repo.founder, "founder", hugeNoteU)] };
    const hugeRes = await repo.stub.submitArtifact({ artifact: hugeNote, token: repo.token, nowMs: t0 + 1000 });
    expect(hugeRes.ok).toBe(false);
    if (!hugeRes.ok) expect(hugeRes.error.code).toBe("InvalidManifest");

    const mediumBody = "term ".repeat(20_000); // 100,000 chars (> 65,536, < 512 KiB)
    const medNoteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 1100,
      body: mediumBody,
    };
    const medNote = { ...medNoteU, signatures: [await mustSignEd25519(repo.founder, "founder", medNoteU)] };
    const medRes = await repo.stub.submitArtifact({ artifact: medNote, token: repo.token, nowMs: t0 + 1100 });
    expect(medRes.ok).toBe(true);
    const ftsLen = await runInDurableObject(repo.stub, (_i: unknown, state) => ({
      notesLen: state.storage.sql.exec<{ n: number }>("SELECT MAX(length(body)) AS n FROM notes").toArray()[0]?.n ?? 0,
      ftsLen: state.storage.sql.exec<{ n: number }>("SELECT MAX(length(body)) AS n FROM search_fts WHERE entity_kind = 'note'").toArray()[0]?.n ?? 0,
    }));
    expect(ftsLen.notesLen).toBe(mediumBody.length);
    expect(ftsLen.ftsLen).toBe(FTS_MAX_BODY_CHARS);
    const rebuildFts = await repo.stub.verifyAndRebuild({ token: repo.token });
    expect(rebuildFts.ok).toBe(true);
    if (rebuildFts.ok) expect(rebuildFts.value.divergenceDetected).toBe(false);

    // 5. Unreferenced blobs supplied in submitArtifact({ blobs }) are NOT persisted to inline_blobs or R2
    const orphanInline = new Uint8Array(1024).fill(0x42);
    const orphanInlineSha = await sha256Hex(orphanInline);
    const orphanR2 = new Uint8Array(270 * 1024).fill(0x44);
    const orphanR2Sha = await sha256Hex(orphanR2);
    const stageTree = await makeTreeWithBlobs({ "staged.txt": "referenced" });
    const stageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      stage_id: "orphan-filter",
      base_commit: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 2000,
      tree: stageTree.tree,
      tree_digest: stageTree.treeDigest,
      summary: "only persist referenced",
    };
    const stage = { ...stageU, signatures: [await mustSignEd25519(repo.founder, "founder", stageU)] };
    const subOrphan = await repo.stub.submitArtifact({
      artifact: stage,
      blobs: { ...stageTree.blobs, [orphanInlineSha]: orphanInline, [orphanR2Sha]: orphanR2 },
      token: repo.token,
      nowMs: t0 + 2000,
    });
    expect(subOrphan.ok).toBe(true);
    const orphanSqlCount = await runInDurableObject(
      repo.stub,
      (_i: unknown, state) =>
        state.storage.sql
          .exec<{ n: number }>("SELECT COUNT(*) AS n FROM inline_blobs WHERE sha256 = ?", orphanInlineSha)
          .toArray()[0]?.n ?? 0,
    );
    expect(orphanSqlCount).toBe(0);
    expect(await env.BEDSTONE_BLOBS.head(formatR2BlobKey(repo.bedstoneId, orphanR2Sha))).toBeNull();

    // 6. Standalone PUT /blobs (R2 > 256 KiB + inline) uploaded with stage-only token are reclaimed by gcStages past grace period
    const standaloneR2 = new Uint8Array(270 * 1024).fill(0x43);
    const standaloneR2Sha = await sha256Hex(standaloneR2);
    const putR2Res = await SELF.fetch(
      `https://bedstone.test/repos/${repoKey}/blobs?sha256=${standaloneR2Sha}`,
      {
        method: "PUT",
        headers: {
          authorization: `Bearer ${stageToken}`,
          "content-type": "application/octet-stream",
        },
        body: standaloneR2,
      },
    );
    expect(putR2Res.status).toBe(201);
    await putR2Res.text();

    // Within grace period -> survives GC
    const gcEarly = await repo.stub.gcStages({
      token: repo.token,
      nowMs: Date.now() + 10_000,
      orphanBlobGraceMs: 60_000,
    });
    expect(gcEarly.ok).toBe(true);
    if (gcEarly.ok) expect(gcEarly.value.deletedR2Blobs).not.toContain(standaloneR2Sha);

    // Past grace period -> reclaimed cleanly from R2!
    const gcLate = await repo.stub.gcStages({
      token: repo.token,
      nowMs: Date.now() + 120_000,
      orphanBlobGraceMs: 60_000,
    });
    expect(gcLate.ok).toBe(true);
    if (gcLate.ok) expect(gcLate.value.deletedR2Blobs).toContain(standaloneR2Sha);
    const afterGc = await repo.stub.getBlob({ sha256: standaloneR2Sha, token: readToken });
    expect(afterGc.ok && afterGc.value === null).toBe(true);
  });

  it("R3-L-1 (inverts POC-W-OUTBOX): outbox refuses null emitter by default, recovers from transient failures without wedging, and dead-letters poison pills after maxAttempts", async () => {
    const t0 = Date.now() - 20_000;
    const repo = await setupRepo("r3-l1-outbox-resilience", t0, ["read", "stage", "append", "promote"], 600_000);

    for (let i = 1; i <= 3; i++) {
      const nU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: repo.bedstoneId,
        policy_ref: repo.incDigest,
        parents: [repo.incDigest],
        signed_at: t0 + i * 1000,
        body: `event ${i}`,
      };
      const n = { ...nU, signatures: [await mustSignEd25519(repo.founder, "founder", nU)] };
      const res = await repo.stub.submitArtifact({ artifact: n, token: repo.token, nowMs: t0 + i * 1000 });
      expect(res.ok).toBe(true);
    }

    // 1. Null emitter without acknowledgeWithoutSink returns explicit InvalidManifest and leaves all 4 rows pending
    const nullDrain = await runInDurableObject(repo.stub, (instance: any) =>
      instance.drainOutboxWithEmitter(null, { token: repo.token, nowMs: t0 + 10_000 }),
    );
    expect(nullDrain.ok).toBe(false);
    if (!nullDrain.ok) expect(nullDrain.error.code).toBe("InvalidManifest");
    const pendingAfterNull = await repo.stub.getPendingOutbox({ token: repo.token });
    expect(pendingAfterNull.ok && pendingAfterNull.value.length).toBe(4);

    // 2. Transient failure on "event 1" does NOT throw and does NOT wedge "event 2" or "event 3"
    const seen: string[] = [];
    let failOnce = true;
    const firstDrain = await runInDurableObject(repo.stub, (instance: any) =>
      instance.drainOutboxWithEmitter(
        {
          emit(ev: { summary: string }) {
            if (ev.summary === "event 1" && failOnce) {
              failOnce = false;
              throw new Error("transient sink failure");
            }
            seen.push(ev.summary);
          },
        },
        { token: repo.token, nowMs: t0 + 11_000 },
      ),
    );
    expect(firstDrain.ok).toBe(true);
    if (firstDrain.ok) {
      expect(firstDrain.value.deliveredCount).toBe(3); // inception, event 2, event 3
      expect(firstDrain.value.failedCount).toBe(1);
      expect(firstDrain.value.deadLetteredCount).toBe(0);
      expect(firstDrain.value.remainingCount).toBe(1);
    }
    expect(seen).toEqual(["inception rp=bedstone.dev", "event 2", "event 3"]);

    // Retry delivers "event 1" cleanly
    const retryDrain = await runInDurableObject(repo.stub, (instance: any) =>
      instance.drainOutboxWithEmitter(
        { emit(ev: { summary: string }) { seen.push(ev.summary); } },
        { token: repo.token, nowMs: t0 + 12_000 },
      ),
    );
    expect(retryDrain.ok).toBe(true);
    if (retryDrain.ok) {
      expect(retryDrain.value.deliveredCount).toBe(1);
      expect(retryDrain.value.remainingCount).toBe(0);
    }

    // 3. Permanent poison pill ("poison") dead-letters after maxAttempts=3 while "healthy" still drains immediately
    for (const label of ["poison", "healthy"]) {
      const nU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: repo.bedstoneId,
        policy_ref: repo.incDigest,
        parents: [repo.incDigest],
        signed_at: t0 + (label === "poison" ? 13_000 : 14_000),
        body: label,
      };
      const n = { ...nU, signatures: [await mustSignEd25519(repo.founder, "founder", nU)] };
      expect((await repo.stub.submitArtifact({ artifact: n, token: repo.token, nowMs: nU.signed_at })).ok).toBe(true);
    }

    const healthySeen: string[] = [];
    const runPoisonDrain = (nowMs: number) =>
      runInDurableObject(repo.stub, (instance: any) =>
        instance.drainOutboxWithEmitter(
          {
            emit(ev: { summary: string }) {
              if (ev.summary === "poison") throw new Error("permanent consumer failure");
              healthySeen.push(ev.summary);
            },
          },
          { token: repo.token, nowMs, maxAttempts: 3 },
        ),
      );

    const d1 = await runPoisonDrain(t0 + 20_000);
    expect(d1.ok && d1.value.deliveredCount === 1 && d1.value.failedCount === 1 && d1.value.deadLetteredCount === 0 && d1.value.remainingCount === 1).toBe(true);
    expect(healthySeen).toEqual(["healthy"]);

    const d2 = await runPoisonDrain(t0 + 21_000);
    expect(d2.ok && d2.value.failedCount === 1 && d2.value.deadLetteredCount === 0 && d2.value.remainingCount === 1).toBe(true);

    const d3 = await runPoisonDrain(t0 + 22_000);
    expect(d3.ok && d3.value.failedCount === 1 && d3.value.deadLetteredCount === 1 && d3.value.remainingCount === 0).toBe(true);

    const deadRow = await runInDurableObject(repo.stub, (_i: unknown, state) =>
      state.storage.sql
        .exec<{ attempts: number; last_error: string | null; dead_lettered_at: number | null }>(
          "SELECT attempts, last_error, dead_lettered_at FROM event_outbox WHERE summary = 'poison'",
        )
        .toArray()[0],
    );
    expect(deadRow?.attempts).toBe(3);
    expect(deadRow?.last_error).toContain("permanent consumer failure");
    expect(deadRow?.dead_lettered_at).toBe(t0 + 22_000);

    // 4. Explicit acknowledgeWithoutSink: true works when intentionally requested
    const ackNoteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: repo.bedstoneId,
      policy_ref: repo.incDigest,
      parents: [repo.incDigest],
      signed_at: t0 + 25_000,
      body: "ack-only",
    };
    const ackNote = { ...ackNoteU, signatures: [await mustSignEd25519(repo.founder, "founder", ackNoteU)] };
    expect((await repo.stub.submitArtifact({ artifact: ackNote, token: repo.token, nowMs: t0 + 25_000 })).ok).toBe(true);
    const ackDrain = await runInDurableObject(repo.stub, (instance: any) =>
      instance.drainOutboxWithEmitter(null, {
        token: repo.token,
        nowMs: t0 + 26_000,
        acknowledgeWithoutSink: true,
      }),
    );
    expect(ackDrain.ok && ackDrain.value.deliveredCount === 1 && ackDrain.value.remainingCount === 0).toBe(true);
  });
});
