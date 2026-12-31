import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  digestManifest,
  formatBedstoneId,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "@bedstone/core";
import {
  generateEd25519KeyPair,
  generateP256KeyPair,
  makeLargeTextBlob,
  makeTreeWithBlobs,
  mintTestToken,
  mustSignEd25519,
  signArtifactWebAuthn,
} from "./helpers.js";

describe("Section 7.2 Projection Integrity (BedstoneDO SQLite + FTS5)", () => {
  async function setupRepo(repoName: string) {
    const founder = await generateP256KeyPair();
    const steward = await generateEd25519KeyPair();
    const now = Date.now();

    const largeSpec = makeLargeTextBlob("canon-spec", 270_000);
    const { tree, treeDigest, blobs } = await makeTreeWithBlobs({
      "canon/readme.md": "# Bedstone Canon\nCryptographic governance spec\n",
      "specs/large-seedspec.md": largeSpec,
    });

    const incUnsigned: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: now,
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
          "steward-ed": {
            id: "steward-ed",
            algorithm: "ed25519",
            public_key: steward.publicKeyJwk,
            roles: ["steward", "contributor", "stage"],
          },
        },
        promotionQuorum: { k: 1 },
        deviceBoundOnly: true,
      },
      initial_tree: tree,
      tree_digest: treeDigest,
    };
    const incSig = await signArtifactWebAuthn(founder.privateKey, incUnsigned, {
      rpId: "bedstone.dev",
      signerId: "founder-passkey",
    });
    const incArtifact = { ...incUnsigned, signatures: [incSig] };
    const incDigestRes = await digestManifest(
      incArtifact as unknown as Record<string, unknown>,
    );
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName(repoName));
    const adminToken = await mintTestToken(bedstoneId, [
      "read",
      "stage",
      "append",
      "promote",
    ]);

    const incRes = await stub.inception({
      artifact: incArtifact,
      blobs,
      token: adminToken,
    });
    expect(incRes.ok).toBe(true);

    const ticketUnsigned: TicketDeltaManifestUnsigned = {
      format: 1,
      kind: "ticket_delta",
      bedstone_id: bedstoneId,
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: now + 10,
      ticket_id: "TKT-101",
      title: "Verify SeedSpec quorum invariants",
      status: "open",
      fields: { priority: "high", component: "verifier" },
      comment: "Initial review ticket for SeedSpec audit",
    };
    const ticketArtifact = {
      ...ticketUnsigned,
      signatures: [await mustSignEd25519(steward, "steward-ed", ticketUnsigned)],
    };
    const tRes = await stub.submitArtifact({
      artifact: ticketArtifact,
      token: adminToken,
    });
    expect(tRes.ok).toBe(true);

    const noteUnsigned: NoteManifestUnsigned = {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      parents: [incDigest],
      policy_ref: incDigest,
      signed_at: now + 20,
      title: "Architecture note",
      body: "Derived projections and FTS5 are strictly rebuildable from authoritative artifacts.",
      tags: ["sqlite", "fts5"],
    };
    const noteArtifact = {
      ...noteUnsigned,
      signatures: [await mustSignEd25519(steward, "steward-ed", noteUnsigned)],
    };
    const nRes = await stub.submitArtifact({
      artifact: noteArtifact,
      token: adminToken,
    });
    expect(nRes.ok).toBe(true);

    return { stub, bedstoneId, incDigest, adminToken, tree };
  }

  it("detects direct corruption in files, tickets, and search_fts and deterministically restores verified state", async () => {
    const { stub, adminToken, tree } = await setupRepo("proj-integrity-repair");
    const originalSha = tree["canon/readme.md"]!.sha256;

    // Directly tamper derived SQLite tables (files, tickets, search_fts)
    await runInDurableObject(stub, (_instance, state) => {
      state.storage.sql.exec(
        "UPDATE files SET sha256 = ?, size = 999999 WHERE ref = 'main' AND path = 'canon/readme.md'",
        "0".repeat(64),
      );
      state.storage.sql.exec(
        "UPDATE tickets SET title = 'TAMPERED TITLE', status = 'closed' WHERE ticket_id = 'TKT-101'",
      );
      state.storage.sql.exec("DELETE FROM search_fts");
    });

    // Confirm derived reads reflect the corruption before rebuild
    const preState = await stub.getState({ token: adminToken });
    expect(preState.ok).toBe(true);
    if (!preState.ok) return;
    expect(preState.value.trees["main"]?.["canon/readme.md"]?.sha256).toBe(
      "0".repeat(64),
    );
    expect(preState.value.tickets["TKT-101"]?.title).toBe("TAMPERED TITLE");
    expect(preState.value.tickets["TKT-101"]?.status).toBe("closed");

    const preSearch = await stub.search({
      query: "quorum",
      token: adminToken,
    });
    expect(preSearch.ok).toBe(true);
    if (preSearch.ok) {
      expect(preSearch.value.hits.length).toBe(0);
    }

    // verifyAndRebuild() detects divergence and atomically rebuilds all derived tables + FTS5
    const rebuildRes = await stub.verifyAndRebuild({ token: adminToken });
    expect(rebuildRes.ok).toBe(true);
    if (!rebuildRes.ok) return;
    expect(rebuildRes.value.rebuilt).toBe(true);
    expect(rebuildRes.value.divergenceDetected).toBe(true);
    expect(rebuildRes.value.divergentFields).toContain("trees");
    expect(rebuildRes.value.divergentFields).toContain("tickets");
    expect(rebuildRes.value.divergentFields).toContain("search_fts");

    // Verify restored derived state
    const postState = await stub.getState({ token: adminToken });
    expect(postState.ok).toBe(true);
    if (!postState.ok) return;
    expect(postState.value.trees["main"]?.["canon/readme.md"]?.sha256).toBe(
      originalSha,
    );
    expect(postState.value.tickets["TKT-101"]?.title).toBe(
      "Verify SeedSpec quorum invariants",
    );
    expect(postState.value.tickets["TKT-101"]?.status).toBe("open");

    // Verify FTS5 index was deterministically restored for files, tickets, and notes
    const ticketSearch = await stub.search({
      query: "quorum",
      kind: "ticket",
      token: adminToken,
    });
    expect(ticketSearch.ok).toBe(true);
    if (ticketSearch.ok) {
      expect(ticketSearch.value.hits.map((h) => h.entityId)).toContain("TKT-101");
    }

    const fileSearch = await stub.search({
      query: "spillover",
      kind: "file",
      token: adminToken,
    });
    expect(fileSearch.ok).toBe(true);
    if (fileSearch.ok) {
      expect(fileSearch.value.hits.map((h) => h.entityId)).toContain(
        "specs/large-seedspec.md",
      );
    }

    // Second verifyAndRebuild() reports zero divergence
    const cleanRes = await stub.verifyAndRebuild({ token: adminToken });
    expect(cleanRes.ok).toBe(true);
    if (cleanRes.ok) {
      expect(cleanRes.value.divergenceDetected).toBe(false);
      expect(cleanRes.value.divergentFields).toEqual([]);
    }
  });

  it("fails closed with DigestMismatch when a byte in artifacts.raw_json is corrupted", async () => {
    const { stub, adminToken } = await setupRepo("proj-integrity-raw-corrupt");

    // Corrupt a single character inside an authoritative artifacts.raw_json field (valid JSON, altered content)
    await runInDurableObject(stub, (_instance, state) => {
      const row = state.storage.sql
        .exec<{ seq: number; raw_json: string }>(
          "SELECT seq, raw_json FROM artifacts WHERE kind = 'note' LIMIT 1",
        )
        .one();
      const tampered = row.raw_json.replace("Architecture note", "ArchiteXture note");
      expect(tampered).not.toBe(row.raw_json);
      state.storage.sql.exec(
        "UPDATE artifacts SET raw_json = ? WHERE seq = ?",
        tampered,
        row.seq,
      );
    });

    const res = await stub.verifyAndRebuild({ token: adminToken });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("DigestMismatch");
    }
  });

  it("fails closed with DigestMismatch when artifacts.raw_json syntax itself is corrupted", async () => {
    const { stub, adminToken } = await setupRepo("proj-integrity-syntax-corrupt");

    await runInDurableObject(stub, (_instance, state) => {
      const row = state.storage.sql
        .exec<{ seq: number; raw_json: string }>(
          "SELECT seq, raw_json FROM artifacts WHERE kind = 'note' LIMIT 1",
        )
        .one();
      state.storage.sql.exec(
        "UPDATE artifacts SET raw_json = ? WHERE seq = ?",
        "X" + row.raw_json.slice(1),
        row.seq,
      );
    });

    const res = await stub.verifyAndRebuild({ token: adminToken });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe("DigestMismatch");
    }
  });
});
