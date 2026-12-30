import { SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  decodeBundle,
  digestManifest,
  explainArtifact,
  FORMAT_VERSION,
  formatBedstoneId,
  verifyRepository,
  type InceptionManifestUnsigned,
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

function encodeBlobMap(
  blobs: Record<string, Uint8Array>,
): Record<string, string> {
  return Object.fromEntries(
    Object.entries(blobs).map(([sha, bytes]) => [sha, bytesToBase64Url(bytes)]),
  );
}

async function fetchJson(
  url: string,
  method: string,
  token: string,
  body?: unknown,
): Promise<{ status: number; json: any }> {
  const resp = await SELF.fetch(url, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  return { status: resp.status, json: await resp.json() };
}

describe("Wave 2 (@bedstone/cloudflare workerd): enriched QuorumNotMet HTTP 403 & explain on exported bundle", () => {
  it("returns HTTP 403 JSON with enriched QuorumNotMet detail (stageDigest, evaluatedPolicy, unmetGates, nextActions) and zero extra writes", async () => {
    const founder = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const finance = await generateEd25519KeyPair();
    const operator = await generateEd25519KeyPair();

    const baseNow = Date.now() - 10_000;
    const t0 = await makeTreeWithBlobs({
      "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 200 }) + "\n",
    });
    const t1 = await makeTreeWithBlobs({
      "refunds.json": JSON.stringify({ automatic_refund_limit_usd: 500 }) + "\n",
    });

    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "steward"],
        },
        "proposal-agent": {
          id: "proposal-agent",
          algorithm: "ed25519",
          public_key: agent.publicKeyBase64Url,
          roles: ["stage"],
        },
        finance: {
          id: "finance",
          algorithm: "ed25519",
          public_key: finance.publicKeyBase64Url,
          roles: ["approver"],
          approvalScopes: ["finance"],
        },
        operator: {
          id: "operator",
          algorithm: "ed25519",
          public_key: operator.publicKeyBase64Url,
          roles: ["steward"],
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter"] },
      approvalGates: [{ scope: "finance", k: 1, distinctFromAuthor: true }],
      approvalGateExecutorRoles: ["steward"],
    };

    const incUnsigned: InceptionManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "inception",
      signed_at: baseNow,
      rp_id: RP_ID,
      allowed_origins: [ORIGIN],
      policy,
      initial_tree: t0.tree,
      tree_digest: t0.treeDigest,
    };
    const incSig = await mustSignEd25519(founder, "founder", incUnsigned);
    const inception = { ...incUnsigned, signatures: [incSig] };
    const incDigRes = await digestManifest(inception as unknown as Record<string, unknown>);
    expect(incDigRes.ok).toBe(true);
    if (!incDigRes.ok) return;
    const incDigest = incDigRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    const token = await mintTestToken(
      bedstoneId,
      ["read", "stage", "append", "promote"],
      { keyId: "operator" },
    );
    const baseUrl = `https://bedstone.test/repos/wave2-quorum-${crypto.randomUUID()}`;

    const initRes = await fetchJson(`${baseUrl}/inception`, "POST", token, {
      artifact: inception,
      blobs: encodeBlobMap(t0.blobs),
    });
    expect(initRes.status).toBe(201);

    const stageUnsigned: StageManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "refund-500",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: baseNow + 1000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "Raise automatic refund limit to 500",
      target_ref: "main",
    };
    const stageSig = await mustSignEd25519(agent, "proposal-agent", stageUnsigned);
    const stageArt = { ...stageUnsigned, signatures: [stageSig] };
    const stageDigRes = await digestManifest(stageArt as unknown as Record<string, unknown>);
    expect(stageDigRes.ok).toBe(true);
    if (!stageDigRes.ok) return;
    const stageDigest = stageDigRes.value;

    const stageRes = await fetchJson(`${baseUrl}/artifacts`, "POST", token, {
      artifact: stageArt,
      blobs: encodeBlobMap(t1.blobs),
    });
    expect(stageRes.status).toBe(201);

    const stateBefore = await fetchJson(`${baseUrl}/state`, "GET", token);
    expect(stateBefore.status).toBe(200);
    expect(stateBefore.json.value.artifactCount).toBe(2);

    // Attempt promote without finance approval -> HTTP 403 enriched QuorumNotMet!
    const promoUnsigned: PromoteManifestUnsigned = {
      format: FORMAT_VERSION,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: baseNow + 2000,
      stage_digest: stageDigest,
      tree_digest: t1.treeDigest,
    };
    const promoSig = await mustSignEd25519(operator, "operator", promoUnsigned);
    const promoArt = { ...promoUnsigned, signatures: [promoSig] };

    const promoRes = await fetchJson(`${baseUrl}/artifacts`, "POST", token, {
      artifact: promoArt,
    });
    expect(promoRes.status).toBe(403);
    expect(promoRes.json.ok).toBe(false);
    expect(promoRes.json.error.code).toBe("QuorumNotMet");
    expect(promoRes.json.error.stageDigest).toBe(stageDigest);
    expect(promoRes.json.error.evaluatedPolicy).toBe(incDigest);
    expect(promoRes.json.error.unmetGates).toEqual([
      { scope: "finance", required: 1, achieved: 0, distinctFromAuthor: true },
    ]);
    expect(promoRes.json.error.nextActions).toEqual([
      { kind: "request_approval", scope: "finance" },
    ]);

    // Zero extra writes on refused promotion!
    const stateAfter = await fetchJson(`${baseUrl}/state`, "GET", token);
    expect(stateAfter.status).toBe(200);
    expect(stateAfter.json.value.artifactCount).toBe(stateBefore.json.value.artifactCount);
    expect(stateAfter.json.value.pendingOutboxCount).toBe(stateBefore.json.value.pendingOutboxCount);

    // Exported bundle verifies and explains cleanly offline inside workerd
    const bundleResp = await SELF.fetch(`${baseUrl}/bundle`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    expect(bundleResp.status).toBe(200);
    const bundleNdjson = new TextDecoder().decode(await bundleResp.arrayBuffer());
    const decoded = await decodeBundle(bundleNdjson);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    const verified = await verifyRepository(
      {
        expectedBedstoneId: bedstoneId,
        artifacts: decoded.value.records.map((r) => ({ rawJson: r.rawJson, expectedDigest: r.digest })),
      },
      { verifyBlobs: true, ports: { blobs: decoded.value.blobStore } },
    );
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;

    const exp = await explainArtifact({
      state: verified.value,
      blobs: decoded.value.blobStore,
      subject: stageDigest,
      asOfMs: baseNow + 2500,
      source: "remote",
      expectedId: bedstoneId,
    });
    expect(exp.ok).toBe(true);
    if (!exp.ok) return;
    expect(exp.value.status).toBe("awaiting_approval");
    expect(exp.value.nextActions).toEqual([{ kind: "request_approval", scope: "finance" }]);
    expect(exp.value.changes[0]).toMatchObject({
      path: "refunds.json",
      pointer: "/automatic_refund_limit_usd",
      before: 200,
      after: 500,
    });
  });
});
