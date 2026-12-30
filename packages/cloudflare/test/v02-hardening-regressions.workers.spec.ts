import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  decodeBundle,
  digestManifest,
  FORMAT_VERSION,
  formatBedstoneId,
  signArtifactWithDelegation,
  signDelegationCertificate,
  verifyCheckpoint,
  verifyRepository,
  type ApprovalManifestUnsigned,
  type DelegationCertificateUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type Policy,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
} from "@bedstone/core";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
} from "./helpers.js";

const RP_ID = "bedstone.dev";
const ORIGIN = "https://bedstone.dev";

async function httpJson(
  stub: DurableObjectStub,
  method: string,
  path: string,
  token: string,
  body?: unknown,
): Promise<{ status: number; json: any }> {
  const res = await stub.fetch(`https://bedstone.local${path}`, {
    method,
    headers: {
      authorization: `Bearer ${token}`,
      ...(body !== undefined ? { "content-type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return { status: res.status, json: await res.json() };
}

describe("Security Fix #5 (v0.2 Hardening Sweep - BEDS-23/24/25) Workers DO Regressions", () => {
  it("F-1 (POC-W1 inverted): HTTP POST /artifacts rejects backdated promote after rejection and GET /stages/:digest/gates stays in exact parity", async () => {
    const founder = await generateEd25519KeyPair();
    const stager = await generateEd25519KeyPair();
    const sec1 = await generateEd25519KeyPair();
    const ciBot = await generateEd25519KeyPair();
    const baseNow = Date.now() - 20_000;
    const init = await makeTreeWithBlobs({ "README.md": "# Repo\n" });
    const backdoor = await makeTreeWithBlobs({
      "README.md": "# Repo\n",
      "src/backdoor.ts": "export const backdoor = true;\n",
    });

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
      signed_at: baseNow,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy,
      initial_tree: init.tree,
      tree_digest: init.treeDigest,
    };
    const inc = { ...incU, signatures: [await mustSignEd25519(founder, "founder", incU)] };
    const incDigest = ((await digestManifest(inc as unknown as Record<string, unknown>)) as { ok: true; value: string }).value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(`fix5-f1-${crypto.randomUUID()}`));
    const writeToken = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote"], { ttlMs: 300_000 });
    const readToken = await mintTestToken(bedstoneId, ["read"], { ttlMs: 300_000 });

    const blobsToJson = (b: Record<string, Uint8Array>) =>
      Object.fromEntries(Object.entries(b).map(([k, v]) => [k, bytesToBase64Url(v)]));

    expect((await httpJson(stub, "POST", "/inception", writeToken, { artifact: inc, blobs: blobsToJson(init.blobs) })).status).toBe(201);

    const stageU: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "s-backdoor",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 1000,
      tree: backdoor.tree,
      tree_digest: backdoor.treeDigest,
      summary: "Backdoor stage",
      target_ref: "main",
    };
    const stageRes = await httpJson(stub, "POST", "/artifacts", writeToken, {
      artifact: { ...stageU, signatures: [await mustSignEd25519(stager, "stager", stageU)] },
      blobs: blobsToJson(backdoor.blobs),
    });
    expect(stageRes.status).toBe(201);
    const stageDigest = stageRes.json.value.digest as string;

    // Approve at baseNow+2000, then reject at baseNow+3000
    const appU: ApprovalManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 2000,
      target_digest: stageDigest,
      decision: "approved",
      scope: "security",
    };
    const appRes = await httpJson(stub, "POST", "/artifacts", writeToken, {
      artifact: { ...appU, signatures: [await mustSignEd25519(sec1, "sec-1", appU)] },
    });
    expect(appRes.status).toBe(201);
    const appDigest = appRes.json.value.digest as string;

    const rejU: ApprovalManifestUnsigned = {
      ...appU,
      signed_at: baseNow + 3000,
      decision: "rejected",
    };
    expect((await httpJson(stub, "POST", "/artifacts", writeToken, {
      artifact: { ...rejU, signatures: [await mustSignEd25519(sec1, "sec-1", rejU)] },
    })).status).toBe(201);

    const gates = await httpJson(stub, "GET", `/stages/${stageDigest}/gates`, readToken);
    expect(gates.status).toBe(200);
    expect(gates.json.value.ready).toBe(false);
    expect(gates.json.value.gates[0].rejectedBy).toEqual(["sec-1"]);

    // Backdated promote (baseNow+2500 between approval and rejection) MUST FAIL 403 QuorumNotMet!
    const backdatedPromoU: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: baseNow + 2500,
      stage_digest: stageDigest,
      tree_digest: backdoor.treeDigest,
      approval_digests: [appDigest],
    };
    const backdatedRes = await httpJson(stub, "POST", "/artifacts", writeToken, {
      artifact: { ...backdatedPromoU, signatures: [await mustSignEd25519(ciBot, "ci-bot", backdatedPromoU)] },
    });
    expect(backdatedRes.status).toBe(403);
    expect(backdatedRes.json.error.code).toBe("QuorumNotMet");
  });

  it("M-2 (BEDS-25 inverted): DO does NOT emit an invalid 1-signer checkpoint when checkpointPolicy.k > 1 and verifyAndRebuild reports zero drift", async () => {
    const founder = await generateEd25519KeyPair();
    const host = await generateEd25519KeyPair();
    const witness2 = await generateEd25519KeyPair();
    const init = await makeTreeWithBlobs({ "README.md": "quorum test\n" });
    const now = Date.now() - 10_000;

    const policy: Policy = {
      signers: {
        founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter", "contributor"] },
        host: { id: "host", algorithm: "ed25519", public_key: host.publicKeyBase64Url, roles: ["observer"] },
        witness2: { id: "witness2", algorithm: "ed25519", public_key: witness2.publicKeyBase64Url, roles: ["observer"] },
      },
      promotionQuorum: { k: 1, roles: ["promoter"] },
      checkpointPolicy: { signerIds: ["host", "witness2"], k: 2 },
    };

    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: now,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy,
      initial_tree: init.tree,
      tree_digest: init.treeDigest,
    };
    const inc = { ...incU, signatures: [await mustSignEd25519(founder, "founder", incU)] };
    const incDigest = ((await digestManifest(inc as unknown as Record<string, unknown>)) as { ok: true; value: string }).value;
    const bedstoneId = formatBedstoneId(incDigest);
    const token = await mintTestToken(bedstoneId, ["read", "append", "promote"]);
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(`fix5-m2-${crypto.randomUUID()}`));

    await runInDurableObject(stub, async (instance) => {
      const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", host.privateKey));
      instance.setCheckpointSigner({ signerId: "host", privateKey: bytesToBase64Url(pkcs8) });

      const incRes = await instance.inception({ artifact: inc, blobs: init.blobs, token, nowMs: now });
      expect(incRes.ok).toBe(true);

      // GET /checkpoint must return BindingMismatch (404 over HTTP) because k=2 cannot be satisfied by 1 host signer
      const cp = await instance.getCheckpoint({ token });
      expect(cp.ok).toBe(false);
      if (!cp.ok) {
        expect(cp.error.code).toBe("BindingMismatch");
        expect(cp.error.field).toBe("checkpoint");
      }

      // exportBundle must NOT include an under-quorum checkpoint
      const bundle = await instance.exportBundle({ token });
      expect(bundle.ok).toBe(true);
      if (!bundle.ok) return;
      const decoded = await decodeBundle(bundle.value.ndjson);
      expect(decoded.ok).toBe(true);
      if (!decoded.ok) return;
      expect(decoded.value.checkpoint).toBeUndefined();

      // verifyAndRebuild must report zero divergence!
      const rebuild = await instance.verifyAndRebuild({ token });
      expect(rebuild.ok).toBe(true);
      if (rebuild.ok) {
        expect(rebuild.value.divergenceDetected).toBe(false);
        expect(rebuild.value.divergentFields).toEqual([]);
      }

      // Subsequent permanent write keeps checkpoint unavailable without error
      const noteU: NoteManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "note",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: now + 500,
        body: "Permanent note under k=2",
      };
      const noteRes = await instance.submitArtifact({
        artifact: { ...noteU, signatures: [await mustSignEd25519(founder, "founder", noteU)] },
        token,
        nowMs: now + 500,
      });
      expect(noteRes.ok).toBe(true);
      expect((await instance.getCheckpoint({ token })).ok).toBe(false);
    });

    const httpCp = await httpJson(stub, "GET", "/checkpoint", token);
    expect(httpCp.status).toBe(404);
  });

  it("F-4 / V02-03 / M-3 / I-2 inverted: canonical scope-aware gcStages preserves gate-ready stages, tombstones collected stages with clean BindingMismatch, and sanitizes errors", async () => {
    const founder = await generateEd25519KeyPair();
    const stager = await generateEd25519KeyPair();
    const appA = await generateEd25519KeyPair();
    const appB = await generateEd25519KeyPair();
    const finOnly = await generateEd25519KeyPair();
    const baseNow = Date.now() - 20_000;
    const init = await makeTreeWithBlobs({ "README.md": "# GC\n" });

    const policy: Policy = {
      signers: {
        founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
        stager: { id: "stager", algorithm: "ed25519", public_key: stager.publicKeyBase64Url, roles: ["stage"] },
        "app-a": { id: "app-a", algorithm: "ed25519", public_key: appA.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["release"] },
        "app-b": { id: "app-b", algorithm: "ed25519", public_key: appB.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["release", "other"] },
        "fin-only": { id: "fin-only", algorithm: "ed25519", public_key: finOnly.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["finance"] },
      },
      promotionQuorum: { k: 1, roles: ["promoter"], distinctFromAuthor: true },
      policyQuorum: { k: 1, roles: ["promoter"] },
      approvalGates: [{ scope: "release", k: 1, refs: ["main"], distinctFromAuthor: true }],
    };

    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: baseNow,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy,
      initial_tree: init.tree,
      tree_digest: init.treeDigest,
    };
    const inc = { ...incU, signatures: [await mustSignEd25519(founder, "founder", incU)] };
    const incDigest = ((await digestManifest(inc as unknown as Record<string, unknown>)) as { ok: true; value: string }).value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(`fix5-gc-${crypto.randomUUID()}`));
    const fullToken = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote"], { ttlMs: 300_000, nowMs: baseNow });
    const readToken = await mintTestToken(bedstoneId, ["read"], { ttlMs: 300_000, nowMs: baseNow });

    expect((await stub.inception({ artifact: inc, blobs: init.blobs, token: fullToken, nowMs: baseNow })).ok).toBe(true);

    const submitStage = async (id: string, at: number) => {
      const tr = await makeTreeWithBlobs({ "README.md": `# ${id}\n` });
      const su: StageManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "stage",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        stage_id: id,
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: at,
        tree: tr.tree,
        tree_digest: tr.treeDigest,
        summary: id,
        target_ref: "main",
      };
      const art = { ...su, signatures: [await mustSignEd25519(stager, "stager", su)] };
      const r = await stub.submitArtifact({ artifact: art, blobs: tr.blobs, token: fullToken, nowMs: at });
      if (!r.ok) throw new Error(r.error.message);
      return { digest: r.value.digest, art, blobs: tr.blobs };
    };
    const submitApproval = async (
      stageDigest: string,
      signer: string,
      key: typeof appA,
      decision: "approved" | "rejected",
      scope: string,
      at: number,
    ) => {
      const au: ApprovalManifestUnsigned = {
        format: FORMAT_VERSION,
        kind: "approval",
        bedstone_id: bedstoneId,
        policy_ref: incDigest,
        parents: [incDigest],
        signed_at: at,
        target_digest: stageDigest,
        decision,
        scope,
      };
      const art = { ...au, signatures: [await mustSignEd25519(key, signer, au)] };
      const r = await stub.submitArtifact({ artifact: art, token: fullToken, nowMs: at });
      if (!r.ok) throw new Error(r.error.message);
    };

    // s1 (POC-GC1 / M-3 / F-4): app-a approves release; app-b rejects "other"; fin-only rejects "finance" AND "release" -> MUST SURVIVE GC!
    const s1 = await submitStage("s1", baseNow + 100);
    await submitApproval(s1.digest, "app-a", appA, "approved", "release", baseNow + 200);
    await submitApproval(s1.digest, "app-b", appB, "rejected", "other", baseNow + 300);
    await submitApproval(s1.digest, "fin-only", finOnly, "rejected", "finance", baseNow + 310);
    await submitApproval(s1.digest, "fin-only", finOnly, "rejected", "release", baseNow + 320);

    // s2 (POC-GC2): app-a approves release; app-b rejects release (outvoted by app-a on k=1 gate) -> MUST SURVIVE GC!
    const s2 = await submitStage("s2", baseNow + 400);
    await submitApproval(s2.digest, "app-a", appA, "approved", "release", baseNow + 500);
    await submitApproval(s2.digest, "app-b", appB, "rejected", "release", baseNow + 600);

    // s3 (unauthorized rejection on unsatisfied stage): fin-only rejects "release" -> MUST SURVIVE GC!
    const s3 = await submitStage("s3", baseNow + 650);
    await submitApproval(s3.digest, "fin-only", finOnly, "rejected", "release", baseNow + 660);

    // s4 (genuinely rejected unsatisfied stage): app-a rejects "release" -> MUST BE DELETED by GC!
    const s4 = await submitStage("s4", baseNow + 700);
    await submitApproval(s4.digest, "app-a", appA, "rejected", "release", baseNow + 750);

    const gc = await stub.gcStages({ token: fullToken, nowMs: baseNow + 1000 });
    expect(gc.ok).toBe(true);
    if (gc.ok) {
      expect(gc.value.deletedStages).toEqual([s4.digest]);
    }

    expect((await stub.getStageGates({ stageDigest: s1.digest, token: readToken })).ok).toBe(true);
    expect((await stub.getStageGates({ stageDigest: s2.digest, token: readToken })).ok).toBe(true);
    expect((await stub.getStageGates({ stageDigest: s3.digest, token: readToken })).ok).toBe(true);
    expect((await stub.getStageGates({ stageDigest: s4.digest, token: readToken })).ok).toBe(false);

    // I-2: Re-submitting GC'd stage s4 returns clean typed BindingMismatch (no SQLite error leak!)
    const replayRpc = await stub.submitArtifact({ artifact: s4.art, blobs: s4.blobs, token: fullToken, nowMs: baseNow + 1100 });
    expect(replayRpc.ok).toBe(false);
    if (!replayRpc.ok) {
      expect(replayRpc.error.code).toBe("BindingMismatch");
      expect(replayRpc.error.message).toContain("previously garbage-collected");
      expect(replayRpc.error.message).not.toContain("SQLITE");
      expect(replayRpc.error.message).not.toContain("event_outbox");
    }

    const blobsToJson = (b: Record<string, Uint8Array>) =>
      Object.fromEntries(Object.entries(b).map(([k, v]) => [k, bytesToBase64Url(v)]));
    const replayHttp = await httpJson(stub, "POST", "/artifacts", fullToken, {
      artifact: s4.art,
      blobs: blobsToJson(s4.blobs),
    });
    expect(replayHttp.status).toBe(403);
    expect(replayHttp.json.error.code).toBe("BindingMismatch");
    expect(String(replayHttp.json.error.message)).not.toContain("SQLITE");

    // Malformed JSON returns sanitized 400 message
    const badJsonRes = await stub.fetch("https://bedstone.local/artifacts", {
      method: "POST",
      headers: { authorization: `Bearer ${fullToken}`, "content-type": "application/json" },
      body: "{not-json",
    });
    expect(badJsonRes.status).toBe(400);
    const badJsonBody = (await badJsonRes.json()) as { error: { code: string; message: string } };
    expect(badJsonBody.error.code).toBe("InvalidManifest");
    expect(badJsonBody.error.message).toBe("Invalid JSON request payload");
  });

  it("F-6 (POC-W4 inverted) & F-7 (POC-W3 inverted): blocks delegate_id impersonation, includes delegation in ClaimCheckEvent outbox, and accepts multi-digit limit/cursor query params", async () => {
    const founder = await generateEd25519KeyPair();
    const secLead = await generateEd25519KeyPair();
    const issuer = await generateEd25519KeyPair();
    const delegate = await generateEd25519KeyPair();
    const baseNow = Date.now() - 20_000;
    const init = await makeTreeWithBlobs({ "README.md": "# Outbox & Pagination\n" });

    const policy: Policy = {
      signers: {
        founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter", "contributor"] },
        "sec-lead": { id: "sec-lead", algorithm: "ed25519", public_key: secLead.publicKeyBase64Url, roles: ["approver"], approvalScopes: ["security"] },
        issuer: {
          id: "issuer",
          algorithm: "ed25519",
          public_key: issuer.publicKeyBase64Url,
          roles: ["observer"],
          delegation: { allowedKinds: ["note"], maxTtlMs: 300_000 },
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"] },
    };

    const incU: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: baseNow,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy,
      initial_tree: init.tree,
      tree_digest: init.treeDigest,
    };
    const inc = { ...incU, signatures: [await mustSignEd25519(founder, "founder", incU)] };
    const incDigest = ((await digestManifest(inc as unknown as Record<string, unknown>)) as { ok: true; value: string }).value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(`fix5-f6-f7-${crypto.randomUUID()}`));
    const fullToken = await mintTestToken(bedstoneId, ["read", "stage", "append", "promote"], { ttlMs: 300_000 });
    const readToken = await mintTestToken(bedstoneId, ["read"], { ttlMs: 300_000 });

    expect((await stub.inception({ artifact: inc, blobs: init.blobs, token: fullToken, nowMs: baseNow })).ok).toBe(true);

    // F-6: Impersonating registered signer "sec-lead" via delegate_id -> HTTP 403 BindingMismatch
    const impCertU: DelegationCertificateUnsigned = {
      format: FORMAT_VERSION,
      type: "delegation_cert",
      bedstone_id: bedstoneId,
      issuer_id: "issuer",
      policy_ref: incDigest,
      delegate_id: "sec-lead",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyBase64Url,
      allowed_kinds: ["note"],
      issued_at: baseNow + 100,
      not_before: baseNow + 100,
      not_after: baseNow + 200_000,
    };
    const impCert = await signDelegationCertificate(issuer.privateKey, impCertU);
    expect(impCert.ok).toBe(true);
    if (!impCert.ok) return;

    const noteU: NoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "note",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 200,
      body: "Note body",
    };
    const impSig = await signArtifactWithDelegation(delegate.privateKey, impCert.value, noteU as unknown as Record<string, unknown>);
    expect(impSig.ok).toBe(true);
    if (!impSig.ok) return;

    const impHttp = await httpJson(stub, "POST", "/artifacts", fullToken, {
      artifact: { ...noteU, signatures: [impSig.value] },
    });
    expect(impHttp.status).toBe(403);
    expect(impHttp.json.error.code).toBe("BindingMismatch");

    // Valid distinct delegate_id populates ClaimCheckEvent.delegation in response AND outbox
    const goodCert = await signDelegationCertificate(issuer.privateKey, {
      ...impCertU,
      delegate_id: "worker-bot-1",
    });
    expect(goodCert.ok).toBe(true);
    if (!goodCert.ok) return;
    const goodSig = await signArtifactWithDelegation(delegate.privateKey, goodCert.value, noteU as unknown as Record<string, unknown>);
    expect(goodSig.ok).toBe(true);
    if (!goodSig.ok) return;

    const goodHttp = await httpJson(stub, "POST", "/artifacts", fullToken, {
      artifact: { ...noteU, signatures: [goodSig.value] },
    });
    expect(goodHttp.status).toBe(201);
    expect(goodHttp.json.value.event.delegation).toEqual({
      issuerId: "issuer",
      delegateId: "worker-bot-1",
      certDigest: goodHttp.json.value.delegation.certDigest,
    });

    const pending = await stub.getPendingOutbox({ token: readToken });
    expect(pending.ok).toBe(true);
    if (pending.ok) {
      const delEvt = pending.value.find((e) => e.kind === "note");
      expect(delEvt?.delegation).toEqual({
        issuerId: "issuer",
        delegateId: "worker-bot-1",
        certDigest: goodHttp.json.value.delegation.certDigest,
      });
    }

    // F-7: Multi-digit limit & cursor query params work; "1d" and "0" still return 400
    expect((await httpJson(stub, "GET", "/files?ref=main&limit=25", readToken)).status).toBe(200);
    expect((await httpJson(stub, "GET", "/history?limit=15&cursor=10", readToken)).status).toBe(200);
    expect((await httpJson(stub, "GET", "/history?limit=50", readToken)).status).toBe(200);
    expect((await httpJson(stub, "GET", "/history?limit=1d", readToken)).status).toBe(400);
    expect((await httpJson(stub, "GET", "/files?ref=main&limit=0", readToken)).status).toBe(400);
  });
});
