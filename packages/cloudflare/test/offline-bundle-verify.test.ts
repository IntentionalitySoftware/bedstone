import { execFile } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { describe, expect, it } from "vitest";

const execFileAsync = promisify(execFile);
import { unstable_startWorker } from "wrangler";
import {
  bytesToBase64Url,
  decodeBundle,
  digestManifest,
  formatBedstoneId,
  sha256Hex,
  verifyRepository,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  issueCapabilityTokenEd25519,
  issueCapabilityTokenHs256,
  verifyCapabilityToken,
} from "../src/tokens.js";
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

const __dirname = dirname(fileURLToPath(import.meta.url));
const WRANGLER_CONFIG = resolve(__dirname, "../wrangler.toml");
const CLI_BIN = resolve(__dirname, "../../cli/dist/bin.js");

describe("Node 24 Offline Bundle Verification (exported from real BedstoneDO in workerd)", () => {
  it("verifies a full multi-attempt R2-spillover bundle exported from workerd completely offline in Node 24", async () => {
    const worker = await unstable_startWorker({
      config: WRANGLER_CONFIG,
      dev: {
        server: { hostname: "127.0.0.1", port: 0 },
        persist: false,
        inspector: false,
        logLevel: "error",
      },
      bindings: {
        BEDSTONE_TOKEN_HMAC_SECRET: {
          type: "plain_text",
          value: TEST_HMAC_SECRET,
        },
        BEDSTONE_REQUIRE_TOKENS: {
          type: "plain_text",
          value: "true",
        },
      },
    });

    let exportedNdjson = "";
    let expectedBedstoneId = "";
    let attempt1LargeBytes: Uint8Array;
    let attempt1LargeSha = "";
    let attempt2LargeSha = "";
    let stage1Digest = "";

    try {
      const founder = await generateP256KeyPair();
      const attempt1 = await generateEd25519KeyPair();
      const attempt2 = await generateEd25519KeyPair();
      const t0 = Date.now();

      // 1. Inception (ES256 WebAuthn passkey)
      const base = await makeTreeWithBlobs({
        "seedspec/manifest.json": JSON.stringify({ version: 1, status: "seed" }),
      });
      const incU: InceptionManifestUnsigned = {
        format: 1,
        kind: "inception",
        signed_at: t0,
        rp_id: "bedstone.dev",
        allowed_origins: ["https://bedstone.dev"],
        policy: {
          signers: {
            "founder-passkey": {
              id: "founder-passkey",
              algorithm: "webauthn-es256",
              public_key: founder.publicKeyJwk,
              roles: ["promoter", "steward", "contributor"],
            },
          },
          promotionQuorum: { k: 1, distinctFromAuthor: true },
          deviceBoundOnly: true,
        },
        initial_tree: base.tree,
        tree_digest: base.treeDigest,
      };
      const inc = {
        ...incU,
        signatures: [
          await signArtifactWebAuthn(founder.privateKey, incU, {
            rpId: "bedstone.dev",
            signerId: "founder-passkey",
            signCount: 1,
          }),
        ],
      };
      const incDigestRes = await digestManifest(
        inc as unknown as Record<string, unknown>,
      );
      if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
      const incDigest = incDigestRes.value;
      expectedBedstoneId = formatBedstoneId(incDigest);
      const repoPath = encodeURIComponent(expectedBedstoneId);

      const promoteToken = await mintTestToken(
        expectedBedstoneId,
        ["read", "promote"],
        { keyId: "founder-passkey", ttlMs: 30_000, nowMs: t0 },
      );
      const agent1Token = await mintTestToken(
        expectedBedstoneId,
        ["stage", "append"],
        { keyId: "attempt-1", ttlMs: 30_000, nowMs: t0 },
      );
      const agent2Token = await mintTestToken(
        expectedBedstoneId,
        ["stage", "append"],
        { keyId: "attempt-2", ttlMs: 30_000, nowMs: t0 },
      );

      const baseB64: Record<string, string> = {};
      for (const [sha, bytes] of Object.entries(base.blobs)) {
        baseB64[sha] = bytesToBase64Url(bytes);
      }

      const incHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/inception`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${promoteToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({ artifact: inc, blobs: baseB64 }),
        },
      );
      expect(incHttp.status).toBe(201);

      // 2. Policy admitting attempt-1 and attempt-2
      const policyU: PolicyManifestUnsigned = {
        format: 1,
        kind: "policy",
        bedstone_id: expectedBedstoneId,
        ref: "main",
        parents: [incDigest],
        signed_at: t0 + 50,
        policy: {
          signers: {
            "founder-passkey": {
              id: "founder-passkey",
              algorithm: "webauthn-es256",
              public_key: founder.publicKeyJwk,
              roles: ["promoter", "steward", "contributor"],
            },
            "attempt-1": {
              id: "attempt-1",
              algorithm: "ed25519",
              public_key: attempt1.publicKeyJwk,
              roles: ["stage", "contributor"],
              notBefore: t0 - 5_000,
              notAfter: t0 + 120_000,
            },
            "attempt-2": {
              id: "attempt-2",
              algorithm: "ed25519",
              public_key: attempt2.publicKeyBase64Url,
              roles: ["stage", "contributor"],
              notBefore: t0 - 5_000,
              notAfter: t0 + 120_000,
            },
          },
          promotionQuorum: { k: 1, distinctFromAuthor: true },
          deviceBoundOnly: true,
        },
      };
      const polHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/artifacts`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${promoteToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...policyU,
              signatures: [
                await signArtifactWebAuthn(founder.privateKey, policyU, {
                  rpId: "bedstone.dev",
                  signerId: "founder-passkey",
                  signCount: 2,
                }),
              ],
            },
          }),
        },
      );
      expect(polHttp.status).toBe(201);
      const polJson = (await polHttp.json()) as {
        ok: true;
        value: { digest: string };
      };
      const mainHead = polJson.value.digest;

      // 3. Upload >256 KiB R2 spillover blobs via PUT /blobs and submit competing stages
      attempt1LargeBytes = makeLargeTextBlob("offline-attempt-1", 270_000);
      const attempt2LargeBytes = makeLargeTextBlob("offline-attempt-2", 272_000);

      const tree1 = await makeTreeWithBlobs({
        "seedspec/manifest.json": JSON.stringify({ version: 2, winner: "attempt-1" }),
        "seedspec/spec-body.md": attempt1LargeBytes,
      });
      const tree2 = await makeTreeWithBlobs({
        "seedspec/manifest.json": JSON.stringify({ version: 2, winner: "attempt-2" }),
        "seedspec/spec-body.md": attempt2LargeBytes,
      });
      attempt1LargeSha = tree1.tree["seedspec/spec-body.md"]!.sha256;
      attempt2LargeSha = tree2.tree["seedspec/spec-body.md"]!.sha256;

      const put1 = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/blobs?sha256=${attempt1LargeSha}`,
        {
          method: "PUT",
          headers: { authorization: `Bearer ${agent1Token}` },
          body: attempt1LargeBytes,
        },
      );
      expect(put1.status).toBe(201);
      const put1Json = (await put1.json()) as {
        ok: true;
        value: { storage: string };
      };
      expect(put1Json.value.storage).toBe("r2");

      const put2 = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/blobs?sha256=${attempt2LargeSha}`,
        {
          method: "PUT",
          headers: { authorization: `Bearer ${agent2Token}` },
          body: attempt2LargeBytes,
        },
      );
      expect(put2.status).toBe(201);

      const stage1U: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: expectedBedstoneId,
        stage_id: "offline-stage-1",
        base_commit: mainHead,
        parents: [mainHead],
        policy_ref: mainHead,
        signed_at: t0 + 100,
        tree: tree1.tree,
        tree_digest: tree1.treeDigest,
        summary: "Attempt 1 SeedSpec",
        ttl_ms: 5_000,
        target_ref: "main",
      };
      const s1Http = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/artifacts`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${agent1Token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...stage1U,
              signatures: [await mustSignEd25519(attempt1, "attempt-1", stage1U)],
            },
            blobs: {
              [tree1.tree["seedspec/manifest.json"]!.sha256]: bytesToBase64Url(
                tree1.blobs[tree1.tree["seedspec/manifest.json"]!.sha256]!,
              ),
            },
          }),
        },
      );
      expect(s1Http.status).toBe(201);
      const s1Json = (await s1Http.json()) as {
        ok: true;
        value: { digest: string };
      };
      stage1Digest = s1Json.value.digest;

      const stage2U: StageManifestUnsigned = {
        format: 1,
        kind: "stage",
        bedstone_id: expectedBedstoneId,
        stage_id: "offline-stage-2",
        base_commit: mainHead,
        parents: [mainHead],
        policy_ref: mainHead,
        signed_at: t0 + 110,
        tree: tree2.tree,
        tree_digest: tree2.treeDigest,
        summary: "Attempt 2 SeedSpec",
        ttl_ms: 5_000,
        target_ref: "main",
      };
      const s2Http = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/artifacts`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${agent2Token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...stage2U,
              signatures: [await mustSignEd25519(attempt2, "attempt-2", stage2U)],
            },
            blobs: {
              [tree2.tree["seedspec/manifest.json"]!.sha256]: bytesToBase64Url(
                tree2.blobs[tree2.tree["seedspec/manifest.json"]!.sha256]!,
              ),
            },
          }),
        },
      );
      expect(s2Http.status).toBe(201);
      const s2Json = (await s2Http.json()) as {
        ok: true;
        value: { digest: string };
      };

      // 4. Ticket delta + note
      const ticketU: TicketDeltaManifestUnsigned = {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: expectedBedstoneId,
        parents: [mainHead],
        policy_ref: mainHead,
        signed_at: t0 + 150,
        ticket_id: "REV-OFFLINE-1",
        title: "Offline verification review",
        status: "resolved",
        linked_digests: [stage1Digest, s2Json.value.digest],
        comment: "Approved attempt-1 for offline verification",
      };
      const tHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/artifacts`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${agent1Token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...ticketU,
              signatures: [await mustSignEd25519(attempt1, "attempt-1", ticketU)],
            },
          }),
        },
      );
      expect(tHttp.status).toBe(201);

      const noteU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: expectedBedstoneId,
        parents: [mainHead],
        policy_ref: mainHead,
        signed_at: t0 + 160,
        title: "Offline audit note",
        body: "Exported bundle must verify in Node 24 with zero network access.",
        tags: ["offline"],
      };
      const nHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/artifacts`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${agent2Token}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...noteU,
              signatures: [await mustSignEd25519(attempt2, "attempt-2", noteU)],
            },
          }),
        },
      );
      expect(nHttp.status).toBe(201);

      // 5. Promote attempt-1 -> 201; attempt-2 -> 409 HeadMismatch
      const promo1U: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: expectedBedstoneId,
        ref: "main",
        parents: [mainHead],
        signed_at: t0 + 200,
        stage_digest: stage1Digest,
        tree_digest: tree1.treeDigest,
        message: "Promote attempt-1",
      };
      const p1Http = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/artifacts`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${promoteToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...promo1U,
              signatures: [
                await signArtifactWebAuthn(founder.privateKey, promo1U, {
                  rpId: "bedstone.dev",
                  signerId: "founder-passkey",
                  signCount: 3,
                }),
              ],
            },
          }),
        },
      );
      expect(p1Http.status).toBe(201);

      const promo2U: PromoteManifestUnsigned = {
        format: 1,
        kind: "promote",
        bedstone_id: expectedBedstoneId,
        ref: "main",
        parents: [mainHead],
        signed_at: t0 + 210,
        stage_digest: s2Json.value.digest,
        tree_digest: tree2.treeDigest,
      };
      const p2Http = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/artifacts`,
        {
          method: "POST",
          headers: {
            authorization: `Bearer ${promoteToken}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            artifact: {
              ...promo2U,
              signatures: [
                await signArtifactWebAuthn(founder.privateKey, promo2U, {
                  rpId: "bedstone.dev",
                  signerId: "founder-passkey",
                  signCount: 4,
                }),
              ],
            },
          }),
        },
      );
      expect(p2Http.status).toBe(409);

      // 6. GC stages with clock advanced past promoted stage's ttl_ms (t0 + 60_000)
      const gcToken = await mintTestToken(expectedBedstoneId, ["read", "promote"], {
        keyId: "founder-passkey",
        ttlMs: 30_000,
        nowMs: t0 + 60_000,
      });
      const gcHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/gc-stages?nowMs=${t0 + 60_000}`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${gcToken}` },
        },
      );
      expect(gcHttp.status).toBe(200);
      const gcJson = (await gcHttp.json()) as {
        ok: true;
        value: { deletedStages: string[]; deletedR2Blobs: string[] };
      };
      expect(gcJson.value.deletedStages).toEqual([s2Json.value.digest]);
      expect(gcJson.value.deletedR2Blobs).toEqual([attempt2LargeSha]);

      // Verify DO verifyAndRebuild() passes cleanly after GC past promoted stage's ttl_ms
      const rebuildHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/verify-and-rebuild`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${promoteToken}` },
        },
      );
      expect(rebuildHttp.status).toBe(200);
      const rebuildJson = (await rebuildHttp.json()) as {
        ok: true;
        value: { divergenceDetected: boolean; rebuilt: boolean };
      };
      expect(rebuildJson.ok).toBe(true);
      expect(rebuildJson.value.divergenceDetected).toBe(false);
      expect(rebuildJson.value.rebuilt).toBe(true);

      // 7. Drain outbox
      const drainHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/drain-outbox`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${promoteToken}` },
        },
      );
      expect(drainHttp.status).toBe(200);

      // 8. Export deterministic bundle from workerd
      const bundleHttp = await worker.fetch(
        `http://bedstone.local/repos/${repoPath}/bundle`,
        {
          headers: { authorization: `Bearer ${promoteToken}` },
        },
      );
      expect(bundleHttp.status).toBe(200);
      exportedNdjson = await bundleHttp.text();
      expect(await sha256Hex(exportedNdjson)).toBe(
        bundleHttp.headers.get("x-bedstone-bundle-sha256"),
      );
    } finally {
      await worker.dispose();
    }

    // 9. COMPLETELY OFFLINE VERIFICATION IN NODE 24 (workerd is disposed!)
    const decoded = await decodeBundle(exportedNdjson);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    expect(decoded.value.bedstoneId).toBe(expectedBedstoneId);

    const verified = await verifyRepository(
      {
        expectedBedstoneId,
        artifacts: decoded.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      { ports: { blobs: decoded.value.blobStore }, verifyBlobs: true },
    );
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;

    // Verify promoted stage survived GC past ttl_ms, R2 spillover blob is byte-exact, and superseded stage was purged
    expect(verified.value.stages[stage1Digest]?.status).toBe("promoted");
    expect(verified.value.trees["main"]?.["seedspec/spec-body.md"]?.sha256).toBe(
      attempt1LargeSha,
    );
    expect(decoded.value.blobs.get(attempt1LargeSha)).toEqual(attempt1LargeBytes!);
    expect(decoded.value.blobs.has(attempt2LargeSha)).toBe(false);
    expect(verified.value.tickets["REV-OFFLINE-1"]?.status).toBe("resolved");
    expect(verified.value.notes.length).toBe(1);

    // 10. ALSO run real offline `bedstone verify` CLI against the exported NDJSON bundle file
    const tempDir = await mkdtemp(join(tmpdir(), "bedstone-cf-offline-"));
    try {
      const bundlePath = join(tempDir, "exported.ndjson");
      await writeFile(bundlePath, exportedNdjson, "utf8");
      const { stdout } = await execFileAsync(process.execPath, [
        CLI_BIN,
        "verify",
        bundlePath,
        "--json",
      ]);
      const cliOut = JSON.parse(stdout) as {
        ok: boolean;
        verified: boolean;
        bedstoneId: string;
        allowedOrigins: string[];
        activePolicyDigest: string;
      };
      expect(cliOut.ok).toBe(true);
      expect(cliOut.verified).toBe(true);
      expect(cliOut.bedstoneId).toBe(expectedBedstoneId);
      expect(cliOut.allowedOrigins).toEqual(["https://bedstone.dev"]);
      expect(cliOut.activePolicyDigest).toBeTruthy();
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  }, 30_000);

  it("verifies sub-60s capability tokens (HS256 and Ed25519) in Node 24", async () => {
    const ed = await generateEd25519KeyPair();
    const repoId = "bedstone:" + "c".repeat(64);
    const now = 1_770_000_000_000;

    const hs = await issueCapabilityTokenHs256(
      { bedstoneId: repoId, scopes: ["read"], keyId: "k1", ttlMs: 5_000, nowMs: now },
      TEST_HMAC_SECRET,
    );
    expect(hs.ok).toBe(true);
    if (!hs.ok) return;
    expect(
      (
        await verifyCapabilityToken(
          hs.value,
          { hmacSecret: TEST_HMAC_SECRET },
          { expectedBedstoneId: repoId, requiredScope: "read", nowMs: now + 4_999 },
        )
      ).ok,
    ).toBe(true);
    expect(
      (
        await verifyCapabilityToken(
          hs.value,
          { hmacSecret: TEST_HMAC_SECRET },
          { expectedBedstoneId: repoId, requiredScope: "read", nowMs: now + 5_000 },
        )
      ).ok,
    ).toBe(false);

    const edTok = await issueCapabilityTokenEd25519(
      { bedstoneId: repoId, scopes: ["stage"], keyId: "k2", ttlMs: 100, nowMs: now },
      ed.privateKey,
    );
    expect(edTok.ok).toBe(true);
    if (!edTok.ok) return;
    expect(
      (
        await verifyCapabilityToken(
          edTok.value,
          { ed25519PublicKey: ed.publicKeyBase64Url },
          { expectedBedstoneId: repoId, requiredScope: "stage", nowMs: now + 99 },
        )
      ).ok,
    ).toBe(true);
    expect(
      (
        await verifyCapabilityToken(
          edTok.value,
          { ed25519PublicKey: ed.publicKeyBase64Url },
          { expectedBedstoneId: repoId, requiredScope: "stage", nowMs: now + 100 },
        )
      ).ok,
    ).toBe(false);
  });
});
