import { env, runInDurableObject, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  digestManifest,
  formatBedstoneId,
  sha256Hex,
  utf8Encode,
  type AlertManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
} from "@bedstone/core";
import {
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
  signArtifactWebAuthn,
  TEST_HMAC_SECRET,
} from "./helpers.js";

describe("Capability Tokens, Live V4 Clock, R2 Tamper, FTS5, and HTTP Worker Routes", () => {
  it("supports sub-60s TTLs (5s & 250ms) for both HS256 and Ed25519 tokens and rejects expired/mismatched scopes & bedstoneIds", async () => {
    const edPair = await generateEd25519KeyPair();
    const repoA = "bedstone:" + "a".repeat(64);
    const repoB = "bedstone:" + "b".repeat(64);
    const t0 = 1_770_000_000_000;

    // 5-second HS256 token (no 60s minimum floor)
    const hs5s = await issueCapabilityTokenHs256(
      {
        bedstoneId: repoA,
        scopes: ["stage"],
        keyId: "agent-hs",
        ttlMs: 5_000,
        nowMs: t0,
      },
      TEST_HMAC_SECRET,
    );
    expect(hs5s.ok).toBe(true);
    if (!hs5s.ok) return;

    // Valid at t0 + 4999ms
    const okBefore = await verifyCapabilityToken(
      hs5s.value,
      { hmacSecret: TEST_HMAC_SECRET },
      { expectedBedstoneId: repoA, requiredScope: "stage", nowMs: t0 + 4_999 },
    );
    expect(okBefore.ok).toBe(true);

    // Expired at t0 + 5000ms
    const expAt = await verifyCapabilityToken(
      hs5s.value,
      { hmacSecret: TEST_HMAC_SECRET },
      { expectedBedstoneId: repoA, requiredScope: "stage", nowMs: t0 + 5_000 },
    );
    expect(expAt.ok).toBe(false);
    if (!expAt.ok) expect(expAt.error.code).toBe("KeyExpired");

    // Wrong scope
    const badScope = await verifyCapabilityToken(
      hs5s.value,
      { hmacSecret: TEST_HMAC_SECRET },
      { expectedBedstoneId: repoA, requiredScope: "promote", nowMs: t0 + 100 },
    );
    expect(badScope.ok).toBe(false);
    if (!badScope.ok) expect(badScope.error.code).toBe("InsufficientRole");

    // Wrong bedstoneId
    const badRepo = await verifyCapabilityToken(
      hs5s.value,
      { hmacSecret: TEST_HMAC_SECRET },
      { expectedBedstoneId: repoB, requiredScope: "stage", nowMs: t0 + 100 },
    );
    expect(badRepo.ok).toBe(false);
    if (!badRepo.ok) expect(badRepo.error.code).toBe("BindingMismatch");

    // 250ms Ed25519 token
    const ed250ms = await issueCapabilityTokenEd25519(
      {
        bedstoneId: repoA,
        scopes: ["read", "append"],
        keyId: "agent-ed",
        ttlMs: 250,
        nowMs: t0,
      },
      edPair.privateKey,
    );
    expect(ed250ms.ok).toBe(true);
    if (!ed250ms.ok) return;

    const edValid = await verifyCapabilityToken(
      ed250ms.value,
      { ed25519PublicKey: edPair.publicKeyBase64Url },
      { expectedBedstoneId: repoA, requiredScope: "append", nowMs: t0 + 249 },
    );
    expect(edValid.ok).toBe(true);

    const edExpired = await verifyCapabilityToken(
      ed250ms.value,
      { ed25519PublicKey: edPair.publicKeyBase64Url },
      { expectedBedstoneId: repoA, requiredScope: "append", nowMs: t0 + 250 },
    );
    expect(edExpired.ok).toBe(false);
    if (!edExpired.ok) expect(edExpired.error.code).toBe("KeyExpired");
  });

  it("enforces capability tokens AND cryptographic manifest verification (leaked promote token cannot bypass crypto) + live V4 clock window", async () => {
    const founder = await generateP256KeyPair();
    const stageAgent = await generateEd25519KeyPair();
    const t0 = Date.now();

    const base = await makeTreeWithBlobs({ "canon/root.md": "root" });
    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyJwk,
            roles: ["promoter", "steward"],
          },
          "stage-agent": {
            id: "stage-agent",
            algorithm: "ed25519",
            public_key: stageAgent.publicKeyBase64Url,
            roles: ["stage"],
            notBefore: t0,
            notAfter: t0 + 10_000,
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: base.tree,
      tree_digest: base.treeDigest,
    };
    const inc = {
      ...incU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, incU, {
          rpId: "bedstone.dev",
          signerId: "founder",
        }),
      ],
    };
    const incDigest = (await digestManifest(inc as unknown as Record<string, unknown>));
    if (!incDigest.ok) throw new Error(incDigest.error.message);
    const bedstoneId = formatBedstoneId(incDigest.value);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("sec-invariant-repo"));
    const promoteToken = await mintTestToken(bedstoneId, ["read", "promote"], {
      ttlMs: 60_000,
      nowMs: t0,
    });
    const stageToken = await mintTestToken(bedstoneId, ["stage"], {
      ttlMs: 60_000,
      nowMs: t0,
    });
    const readOnlyToken = await mintTestToken(bedstoneId, ["read"], {
      ttlMs: 60_000,
      nowMs: t0,
    });

    // Missing token is rejected
    const noTokenRes = await stub.inception({ artifact: inc, blobs: base.blobs });
    expect(noTokenRes.ok).toBe(false);
    if (!noTokenRes.ok) expect(noTokenRes.error.code).toBe("InsufficientRole");

    // Valid inception
    expect(
      (await stub.inception({ artifact: inc, blobs: base.blobs, token: promoteToken, nowMs: t0 })).ok,
    ).toBe(true);

    // Stage with read-only token is rejected by capability token layer
    const nextTree = await makeTreeWithBlobs({ "canon/root.md": "root-v2" });
    const stageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      stage_id: "s-1",
      base_commit: incDigest.value,
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: t0 + 100,
      tree: nextTree.tree,
      tree_digest: nextTree.treeDigest,
      summary: "Update root",
    };
    const stageArt = {
      ...stageU,
      signatures: [await mustSignEd25519(stageAgent, "stage-agent", stageU)],
    };
    const badScopeStage = await stub.submitArtifact({
      artifact: stageArt,
      blobs: nextTree.blobs,
      token: readOnlyToken,
      nowMs: t0 + 100,
    });
    expect(badScopeStage.ok).toBe(false);
    if (!badScopeStage.ok) expect(badScopeStage.error.code).toBe("InsufficientRole");

    // Stage with valid stage token succeeds
    const stageRes = await stub.submitArtifact({
      artifact: stageArt,
      blobs: nextTree.blobs,
      token: stageToken,
      nowMs: t0 + 100,
    });
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;

    // LEAKED PROMOTE TOKEN ATTACK:
    // Rogue agent possesses a valid `promote`-scoped capability token, but signs `promote` with its `stage`-only Ed25519 key!
    // Must STILL fail cryptographic manifest verification with InsufficientRole!
    const forgedPromoteU: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest.value],
      signed_at: t0 + 200,
      stage_digest: stageRes.value.digest,
      tree_digest: nextTree.treeDigest,
    };
    const forgedPromoteRes = await stub.submitArtifact({
      artifact: {
        ...forgedPromoteU,
        signatures: [await mustSignEd25519(stageAgent, "stage-agent", forgedPromoteU)],
      },
      token: promoteToken,
      nowMs: t0 + 200,
    });
    expect(forgedPromoteRes.ok).toBe(false);
    if (!forgedPromoteRes.ok) {
      expect(forgedPromoteRes.error.code).toBe("InsufficientRole");
    }

    // LIVE HOST CLOCK V4 WINDOW CHECK:
    // Even if rogue agent backdates artifact.signed_at inside [notBefore, notAfter],
    // live ingestion checks host clock (t0 + 20_000 > notAfter t0 + 10_000) and rejects with KeyExpired!
    const backdatedStageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      stage_id: "s-backdated",
      base_commit: incDigest.value,
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: t0 + 500, // backdated within [t0, t0+10_000]
      tree: nextTree.tree,
      tree_digest: nextTree.treeDigest,
      summary: "Backdated after key expiry",
    };
    const backdatedRes = await stub.submitArtifact({
      artifact: {
        ...backdatedStageU,
        signatures: [await mustSignEd25519(stageAgent, "stage-agent", backdatedStageU)],
      },
      token: stageToken,
      nowMs: t0 + 20_000, // host clock past notAfter!
    });
    expect(backdatedRes.ok).toBe(false);
    if (!backdatedRes.ok) {
      expect(backdatedRes.error.code).toBe("KeyExpired");
    }
  });

  it("fails closed with DigestMismatch on R2 object byte tamper and inline SQLite blob tamper", async () => {
    const founder = await generateP256KeyPair();
    const t0 = Date.now();
    const largeBlob = makeLargeTextBlob("r2-tamper-test", 270_000);
    const { tree, treeDigest, blobs } = await makeTreeWithBlobs({
      "small.txt": "small inline payload",
      "large.txt": largeBlob,
    });
    const smallSha = tree["small.txt"]!.sha256;
    const largeSha = tree["large.txt"]!.sha256;

    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyRawBase64Url,
            roles: ["promoter"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: tree,
      tree_digest: treeDigest,
    };
    const inc = {
      ...incU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, incU, {
          rpId: "bedstone.dev",
          signerId: "founder",
        }),
      ],
    };
    const incDigest = (await digestManifest(inc as unknown as Record<string, unknown>));
    if (!incDigest.ok) throw new Error(incDigest.error.message);
    const bedstoneId = formatBedstoneId(incDigest.value);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("r2-tamper-repo"));
    const token = await mintTestToken(bedstoneId, ["read", "promote"]);
    expect((await stub.inception({ artifact: inc, blobs, token })).ok).toBe(true);

    // Flip 1 byte directly in R2 object!
    const r2Key = formatR2BlobKey(bedstoneId, largeSha);
    const tamperedBytes = new Uint8Array(largeBlob);
    tamperedBytes[123] = tamperedBytes[123]! ^ 0xff;
    await env.BEDSTONE_BLOBS.put(r2Key, tamperedBytes);

    const getBlobRes = await stub.getBlob({ sha256: largeSha, token });
    expect(getBlobRes.ok).toBe(false);
    if (!getBlobRes.ok) expect(getBlobRes.error.code).toBe("DigestMismatch");

    const getFileRes = await stub.getFile({ path: "large.txt", token });
    expect(getFileRes.ok).toBe(false);
    if (!getFileRes.ok) expect(getFileRes.error.code).toBe("DigestMismatch");

    const rebuildRes = await stub.verifyAndRebuild({ token });
    expect(rebuildRes.ok).toBe(false);
    if (!rebuildRes.ok) expect(rebuildRes.error.code).toBe("DigestMismatch");

    const exportRes = await stub.exportBundle({ token });
    expect(exportRes.ok).toBe(false);
    if (!exportRes.ok) expect(exportRes.error.code).toBe("DigestMismatch");

    // Restore R2 object, then tamper 1 byte of inline SQLite blob!
    await env.BEDSTONE_BLOBS.put(r2Key, largeBlob);
    await runInDurableObject(stub, (_instance, state) => {
      const badInline = utf8Encode("small inline payloaX");
      state.storage.sql.exec(
        "UPDATE inline_blobs SET bytes = ? WHERE sha256 = ?",
        badInline.buffer.slice(badInline.byteOffset, badInline.byteOffset + badInline.byteLength),
        smallSha,
      );
    });

    const inlineGet = await stub.getBlob({ sha256: smallSha, token });
    expect(inlineGet.ok).toBe(false);
    if (!inlineGet.ok) expect(inlineGet.error.code).toBe("DigestMismatch");
  });

  it("supports FTS5 search across files, notes, alerts, and HTTP Worker routes", async () => {
    const founder = await generateP256KeyPair();
    const observer = await generateEd25519KeyPair();
    const t0 = Date.now();

    const { tree, treeDigest, blobs } = await makeTreeWithBlobs({
      "canon/governance.md": "Bedstone enforces parent-policy verification with WebAuthn.",
    });
    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyRawBase64Url,
            roles: ["promoter", "contributor", "observer"],
          },
          observer: {
            id: "observer",
            algorithm: "ed25519",
            public_key: observer.publicKeyBase64Url,
            roles: ["observer", "contributor"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: tree,
      tree_digest: treeDigest,
    };
    const inc = {
      ...incU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, incU, {
          rpId: "bedstone.dev",
          signerId: "founder",
        }),
      ],
    };
    const incDigest = (await digestManifest(inc as unknown as Record<string, unknown>));
    if (!incDigest.ok) throw new Error(incDigest.error.message);
    const bedstoneId = formatBedstoneId(incDigest.value);
    const token = await mintTestToken(bedstoneId, ["read", "append", "promote"]);

    // Health route
    const health = await SELF.fetch("https://bedstone.test/health");
    expect(health.status).toBe(200);
    expect(((await health.json()) as { ok: boolean }).ok).toBe(true);

    // HTTP inception via Worker entrypoint
    const b64Blobs: Record<string, string> = {};
    for (const [sha, bytes] of Object.entries(blobs)) {
      b64Blobs[sha] = bytesToBase64Url(bytes);
    }
    const repoPath = encodeURIComponent(bedstoneId);
    const httpInc = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/inception`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ artifact: inc, blobs: b64Blobs }),
      },
    );
    expect(httpInc.status).toBe(201);
    expect(((await httpInc.json()) as { ok: boolean }).ok).toBe(true);

    // Submit note + alert via HTTP /artifacts
    const noteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: t0 + 10,
      title: "Quorum rationale",
      body: "Fossil-inspired immutable artifacts enable zero-trust offline audits.",
      tags: ["fossil", "audit"],
    };
    const noteHttp = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/artifacts`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          artifact: {
            ...noteU,
            signatures: [await mustSignEd25519(observer, "observer", noteU)],
          },
        }),
      },
    );
    expect(noteHttp.status).toBe(201);
    expect(((await noteHttp.json()) as { ok: boolean }).ok).toBe(true);

    const alertU: AlertManifestUnsigned = {
      format: 1,
      kind: "alert",
      bedstone_id: bedstoneId,
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: t0 + 20,
      severity: "high",
      code: "KEY_ROTATION_DUE",
      message: "Rotate ephemeral observer Ed25519 signing key before window expiry.",
      target_digests: [incDigest.value],
    };
    const alertHttp = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/artifacts`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${token}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          artifact: {
            ...alertU,
            signatures: [await mustSignEd25519(observer, "observer", alertU)],
          },
        }),
      },
    );
    expect(alertHttp.status).toBe(201);
    expect(((await alertHttp.json()) as { ok: boolean }).ok).toBe(true);

    // FTS5 search via HTTP
    const searchHttp = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/search?q=WebAuthn`,
      { headers: { authorization: `Bearer ${token}` } },
    );
    expect(searchHttp.status).toBe(200);
    const searchJson = (await searchHttp.json()) as {
      ok: boolean;
      value: { hits: Array<{ entityKind: string; entityId: string }> };
    };
    expect(searchJson.ok).toBe(true);
    expect(searchJson.value.hits[0]?.entityId).toBe("canon/governance.md");

    const alertSearchHttp = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/search?q=KEY_ROTATION_DUE&kind=alert`,
      { headers: { authorization: `Bearer ${token}` } },
    );
    const alertSearchJson = (await alertSearchHttp.json()) as {
      ok: boolean;
      value: { hits: Array<{ entityKind: string }> };
    };
    expect(alertSearchJson.value.hits.length).toBe(1);
    expect(alertSearchJson.value.hits[0]?.entityKind).toBe("alert");

    // HTTP /files/* and /bundle
    const fileHttp = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/files/canon/governance.md?ref=main`,
      { headers: { authorization: `Bearer ${token}` } },
    );
    expect(fileHttp.status).toBe(200);
    const fileText = new TextDecoder().decode(await fileHttp.arrayBuffer());
    expect(fileText).toContain("parent-policy verification");

    const bundleHttp = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/bundle`,
      { headers: { authorization: `Bearer ${token}` } },
    );
    expect(bundleHttp.status).toBe(200);
    const bundleNdjson = new TextDecoder().decode(await bundleHttp.arrayBuffer());
    expect(await sha256Hex(bundleNdjson)).toBe(
      bundleHttp.headers.get("x-bedstone-bundle-sha256"),
    );

    // Unauthenticated HTTP request fails with 403
    const unauth = await SELF.fetch(
      `https://bedstone.test/repos/${repoPath}/state`,
    );
    expect(unauth.status).toBe(403);
    expect(((await unauth.json()) as { ok: boolean }).ok).toBe(false);
  });

  it("enforces live policy_ref === currentActivePolicyHead (V1/V3) and allowed_origins WebAuthn binding (V5) on BedstoneDO", async () => {
    const founder = await generateP256KeyPair();
    const agent = await generateEd25519KeyPair();
    const t0 = Date.now();

    const base = await makeTreeWithBlobs({ "canon/v1.md": "v1" });
    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: t0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://app.bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyJwk,
            roles: ["promoter", "steward", "contributor"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyJwk,
            roles: ["stage", "contributor"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: base.tree,
      tree_digest: base.treeDigest,
    };

    // Disallowed WebAuthn origin on inception must fail with BindingMismatch
    const badOriginInc = {
      ...incU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, incU, {
          rpId: "bedstone.dev",
          origin: "https://evil.bedstone.dev",
          signerId: "founder",
        }),
      ],
    };
    const badIncDigest = await digestManifest(
      badOriginInc as unknown as Record<string, unknown>,
    );
    if (!badIncDigest.ok) throw new Error(badIncDigest.error.message);
    const badRepoId = formatBedstoneId(badIncDigest.value);
    const badStub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("bad-origin-repo"));
    const badToken = await mintTestToken(badRepoId, ["read", "promote"], { nowMs: t0 });
    const badOriginRes = await badStub.inception({
      artifact: badOriginInc,
      blobs: base.blobs,
      token: badToken,
      nowMs: t0,
    });
    expect(badOriginRes.ok).toBe(false);
    if (!badOriginRes.ok) {
      expect(badOriginRes.error.code).toBe("BindingMismatch");
    }

    // Valid allowed origin succeeds
    const inc = {
      ...incU,
      signatures: [
        await signArtifactWebAuthn(founder.privateKey, incU, {
          rpId: "bedstone.dev",
          origin: "https://app.bedstone.dev",
          signerId: "founder",
        }),
      ],
    };
    const incDigestRes = await digestManifest(inc as unknown as Record<string, unknown>);
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("live-policy-ref-repo"));
    const token = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote"], {
      nowMs: t0,
      ttlMs: 60_000,
    });
    expect((await stub.inception({ artifact: inc, blobs: base.blobs, token, nowMs: t0 })).ok).toBe(true);

    // Rotate active policy on main
    const policy2U: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: t0 + 100,
      reason: "Rotate active policy head",
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "webauthn-es256",
            public_key: founder.publicKeyJwk,
            roles: ["promoter", "steward", "contributor"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyJwk,
            roles: ["stage", "contributor"],
          },
        },
        promotionQuorum: { k: 1 },
      },
    };
    const policy2Res = await stub.submitArtifact({
      artifact: {
        ...policy2U,
        signatures: [
          await signArtifactWebAuthn(founder.privateKey, policy2U, {
            rpId: "bedstone.dev",
            origin: "https://app.bedstone.dev",
            signerId: "founder",
            signCount: 2,
          }),
        ],
      },
      token,
      nowMs: t0 + 100,
    });
    expect(policy2Res.ok).toBe(true);
    if (!policy2Res.ok) return;
    const activePolicyDigest = policy2Res.value.digest;

    // Live ingestion MUST REJECT a non-branch note anchored to the superseded policy_ref (incDigest)!
    const staleNoteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: t0 + 200,
      title: "Stale policy_ref note",
      body: "Must be rejected under live ingestion because policy_ref !== activePolicyDigest",
    };
    const staleNoteRes = await stub.submitArtifact({
      artifact: {
        ...staleNoteU,
        signatures: [await mustSignEd25519(agent, "agent", staleNoteU)],
      },
      token,
      nowMs: t0 + 200,
    });
    expect(staleNoteRes.ok).toBe(false);
    if (!staleNoteRes.ok) {
      expect(staleNoteRes.error.code).toBe("BindingMismatch");
    }

    // Live ingestion ACCEPTS the same note anchored to currentActivePolicyHead (activePolicyDigest)
    const freshNoteU: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      parents: [incDigest],
      policy_ref: activePolicyDigest,
      signed_at: t0 + 210,
      title: "Current policy_ref note",
      body: "Anchored to active policy head",
    };
    const freshNoteRes = await stub.submitArtifact({
      artifact: {
        ...freshNoteU,
        signatures: [await mustSignEd25519(agent, "agent", freshNoteU)],
      },
      token,
      nowMs: t0 + 210,
    });
    expect(freshNoteRes.ok).toBe(true);

    // verifyAndRebuild() (offline replay mode) passes cleanly
    const rebuildRes = await stub.verifyAndRebuild({ token, nowMs: t0 + 220 });
    expect(rebuildRes.ok).toBe(true);
    if (rebuildRes.ok) {
      expect(rebuildRes.value.state.activePolicyDigest).toBe(activePolicyDigest);
      expect(rebuildRes.value.state.allowedOrigins).toEqual(["https://app.bedstone.dev"]);
    }
  });
});
