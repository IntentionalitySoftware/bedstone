import { describe, expect, it } from "vitest";
import {
  DEFAULT_MAX_FUTURE_SKEW_MS,
  MAX_STAGE_TTL_MS,
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalPublicKeyFingerprint,
  computeTreeDigest,
  createFixedClock,
  createMemoryBlobStore,
  decodeBundle,
  diffTrees,
  digestManifest,
  encodeBundle,
  formatBedstoneId,
  generateEd25519KeyPair,
  importEcdsaP256PublicKey,
  importEd25519PublicKey,
  sha256Hex,
  utf8Encode,
  validatePolicy,
  validateSignedArtifact,
  validateSignerPublicKey,
  verifyArtifact,
  verifyRepository,
  type BlobStorePort,
  type GeneratedEd25519KeyPair,
  type Policy,
  type SignedArtifact,
  type UnsignedArtifact,
  type VerifiedRepoState,
} from "../src/index.js";
import {
  generateP256KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
} from "./helpers.js";

async function signEd(
  key: GeneratedEd25519KeyPair,
  signerId: string,
  manifest: UnsignedArtifact,
): Promise<SignedArtifact> {
  const sig = await mustSignEd25519(key, signerId, manifest);
  return { ...manifest, signatures: [sig] } as SignedArtifact;
}

function mapBlobPort(blobs: ReadonlyMap<string, Uint8Array>): BlobStorePort {
  return {
    get: async (sha) => blobs.get(sha) ?? null,
    put: async () => {},
    has: async (sha) => blobs.has(sha),
  };
}

describe("Security Review #1 Regressions (@bedstone/core)", () => {
  it("M-4: enforces tree, tree_digest, committed parent kinds, and stage.base_commit on multi-parent promote", async () => {
    const founder = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "contributor"],
        },
        agent: {
          id: "agent",
          algorithm: "ed25519",
          public_key: agent.publicKeyBase64Url,
          roles: ["stage"],
        },
      },
      promotionQuorum: { k: 1 },
    };

    const inception = await signEd(founder, "founder", {
      format: 1,
      kind: "inception",
      signed_at: 1000,
      rp_id: "bedstone.local",
      allowed_origins: ["https://bedstone.local"],
      policy,
    });
    const s0 = await verifyRepository({ artifacts: [inception] });
    expect(s0.ok).toBe(true);
    if (!s0.ok) return;
    let state = s0.value;
    const incDigest = state.inceptionDigest;
    const bedstoneId = state.bedstoneId;

    // Advance main to C1 via stage + promote
    const t1 = await makeTreeWithBlobs({ "a.txt": "v2" });
    const sAdvance = await signEd(agent, "agent", {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "advance",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: 2000,
      tree: t1.tree,
      tree_digest: t1.treeDigest,
      summary: "advance main",
    });
    const r1 = await verifyArtifact(
      { artifact: sAdvance, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(t1.blobs) } },
    );
    expect(r1.ok).toBe(true);
    if (!r1.ok) return;
    state = r1.value.state;

    const pAdvance = await signEd(founder, "founder", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: 3000,
      stage_digest: r1.value.entry.digest,
      tree_digest: t1.treeDigest,
    });
    const r2 = await verifyArtifact(
      { artifact: pAdvance, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(t1.blobs) } },
    );
    expect(r2.ok).toBe(true);
    if (!r2.ok) return;
    const c1Digest = r2.value.entry.digest;
    state = r2.value.state;

    // Create a note artifact (non-committed kind)
    const note = await signEd(founder, "founder", {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: 3500,
      body: "not a branch head",
    });
    const rNote = await verifyArtifact({ artifact: note, state });
    expect(rNote.ok).toBe(true);
    if (!rNote.ok) return;
    const noteDigest = rNote.value.entry.digest;
    state = rNote.value.state;

    // Stale stage based on inception
    const t2 = await makeTreeWithBlobs({ "secret.txt": "stale-overwrite" });
    const sStale = await signEd(agent, "agent", {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "stale",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: 4000,
      tree: t2.tree,
      tree_digest: t2.treeDigest,
      summary: "stale stage",
    });
    const r3 = await verifyArtifact(
      { artifact: sStale, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(t2.blobs) } },
    );
    expect(r3.ok).toBe(true);
    if (!r3.ok) return;
    const sStaleDigest = r3.value.entry.digest;
    state = r3.value.state;

    const allBlobs = new Map<string, Uint8Array>([...t1.blobs, ...t2.blobs]);

    // 1. Multi-parent promote omitting tree with bogus tree_digest -> BindingMismatch
    const multiBogus = await signEd(founder, "founder", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [c1Digest, incDigest],
      signed_at: 5000,
      stage_digest: sStaleDigest,
      tree_digest: "0".repeat(64),
    });
    const rMultiBogus = await verifyArtifact(
      { artifact: multiBogus, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(allBlobs) } },
    );
    expect(rMultiBogus.ok).toBe(false);
    if (!rMultiBogus.ok) expect(rMultiBogus.error.code).toBe("BindingMismatch");

    // 2. Multi-parent promote omitting explicit merged tree (even with stage tree_digest) -> BindingMismatch
    const multiNoTree = await signEd(founder, "founder", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [c1Digest, incDigest],
      signed_at: 5000,
      stage_digest: sStaleDigest,
      tree_digest: t2.treeDigest,
    });
    const rMultiNoTree = await verifyArtifact(
      { artifact: multiNoTree, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(allBlobs) } },
    );
    expect(rMultiNoTree.ok).toBe(false);
    if (!rMultiNoTree.ok) expect(rMultiNoTree.error.code).toBe("BindingMismatch");

    // 3. Multi-parent promote with non-committed extra parent (note) -> BindingMismatch
    const multiNoteParent = await signEd(founder, "founder", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [c1Digest, noteDigest],
      signed_at: 5000,
      stage_digest: sStaleDigest,
      tree: t2.tree,
      tree_digest: t2.treeDigest,
    });
    const rMultiNote = await verifyArtifact(
      { artifact: multiNoteParent, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(allBlobs) } },
    );
    expect(rMultiNote.ok).toBe(false);
    if (!rMultiNote.ok) expect(rMultiNote.error.code).toBe("BindingMismatch");

    // 4. Multi-parent promote with explicit tree but mismatched tree_digest -> BindingMismatch
    const multiBadDigest = await signEd(founder, "founder", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [c1Digest, incDigest],
      signed_at: 5000,
      stage_digest: sStaleDigest,
      tree: t2.tree,
      tree_digest: "f".repeat(64),
    });
    const rMultiBadDigest = await verifyArtifact(
      { artifact: multiBadDigest, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(allBlobs) } },
    );
    expect(rMultiBadDigest.ok).toBe(false);
    if (!rMultiBadDigest.ok) expect(rMultiBadDigest.error.code).toBe("BindingMismatch");

    // 5. Valid explicit merge promote with committed parents + matching tree & tree_digest succeeds
    const mergedTree = await makeTreeWithBlobs({
      "a.txt": "v2",
      "secret.txt": "merged",
    });
    const mergedBlobs = new Map<string, Uint8Array>([
      ...allBlobs,
      ...mergedTree.blobs,
    ]);
    const validMerge = await signEd(founder, "founder", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [c1Digest, incDigest],
      signed_at: 5000,
      stage_digest: sStaleDigest,
      tree: mergedTree.tree,
      tree_digest: mergedTree.treeDigest,
    });
    const rValidMerge = await verifyArtifact(
      { artifact: validMerge, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(mergedBlobs) } },
    );
    expect(rValidMerge.ok).toBe(true);
    if (rValidMerge.ok) {
      const actualDigest = await computeTreeDigest(
        rValidMerge.value.state.trees["main"]!,
      );
      expect(actualDigest.ok && actualDigest.value).toBe(mergedTree.treeDigest);
    }
  });

  it("M-5: enforces pathRules on promote (add/modify/delete) with path-boundary matching", async () => {
    const founder = await generateEd25519KeyPair();
    const steward = await generateEd25519KeyPair();
    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter"],
        },
        steward: {
          id: "steward",
          algorithm: "ed25519",
          public_key: steward.publicKeyBase64Url,
          roles: ["steward"],
        },
      },
      promotionQuorum: { k: 1, roles: ["promoter", "steward"] },
      commitRolesByRef: { main: ["promoter", "steward"] },
      pathRules: [
        { prefix: "secrets/", allowedRoles: ["promoter"] },
        { prefix: "restricted", allowedRoles: ["promoter"] },
      ],
    };

    const inception = await signEd(founder, "founder", {
      format: 1,
      kind: "inception",
      signed_at: 1000,
      rp_id: "bedstone.local",
      allowed_origins: ["https://bedstone.local"],
      policy,
    });
    const s0 = await verifyRepository({ artifacts: [inception] });
    expect(s0.ok).toBe(true);
    if (!s0.ok) return;
    let state = s0.value;
    const incDigest = state.inceptionDigest;
    const bedstoneId = state.bedstoneId;

    const secretTree = await makeTreeWithBlobs({
      "secrets/key.txt": "top-secret",
    });

    // Steward can stage a proposal, but CANNOT promote onto main
    const stage = await signEd(steward, "steward", {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "s-secret",
      base_commit: incDigest,
      parents: [incDigest],
      signed_at: 2000,
      tree: secretTree.tree,
      tree_digest: secretTree.treeDigest,
      summary: "add secret",
    });
    const rStage = await verifyArtifact(
      { artifact: stage, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(secretTree.blobs) } },
    );
    expect(rStage.ok).toBe(true);
    if (!rStage.ok) return;
    state = rStage.value.state;
    const secretStageDigest = rStage.value.entry.digest;

    const stewardPromote = await signEd(steward, "steward", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: 2100,
      stage_digest: secretStageDigest,
      tree_digest: secretTree.treeDigest,
    });
    const rStewardPromote = await verifyArtifact(
      { artifact: stewardPromote, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(secretTree.blobs) } },
    );
    expect(rStewardPromote.ok).toBe(false);
    if (!rStewardPromote.ok) {
      expect(rStewardPromote.error.code).toBe("InsufficientRole");
    }

    // Promoter CAN promote the same stage
    const founderPromote = await signEd(founder, "founder", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: 2200,
      stage_digest: secretStageDigest,
      tree_digest: secretTree.treeDigest,
    });
    const rFounderPromote = await verifyArtifact(
      { artifact: founderPromote, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(secretTree.blobs) } },
    );
    expect(rFounderPromote.ok).toBe(true);
    if (!rFounderPromote.ok) return;
    state = rFounderPromote.value.state;
    const head1 = rFounderPromote.value.entry.digest;

    // Steward CANNOT delete secrets/key.txt via stage -> promote
    const deleteTree = await makeTreeWithBlobs({ "docs/ok.md": "hi" });
    const delStage = await signEd(steward, "steward", {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "s-del",
      base_commit: head1,
      parents: [head1],
      signed_at: 2300,
      tree: deleteTree.tree,
      tree_digest: deleteTree.treeDigest,
      summary: "delete secret",
    });
    const rDelStage = await verifyArtifact(
      { artifact: delStage, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(deleteTree.blobs) } },
    );
    expect(rDelStage.ok).toBe(true);
    if (!rDelStage.ok) return;
    state = rDelStage.value.state;

    const stewardDelPromote = await signEd(steward, "steward", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [head1],
      signed_at: 2400,
      stage_digest: rDelStage.value.entry.digest,
      tree_digest: deleteTree.treeDigest,
    });
    const rStewardDel = await verifyArtifact(
      { artifact: stewardDelPromote, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(deleteTree.blobs) } },
    );
    expect(rStewardDel.ok).toBe(false);
    if (!rStewardDel.ok) {
      expect(rStewardDel.error.code).toBe("InsufficientRole");
    }

    // Steward CAN promote an unrelated file (including boundary-safe "restricted-public/ok.txt") when secrets/key.txt is unchanged
    const safeTree = await makeTreeWithBlobs({
      "secrets/key.txt": "top-secret",
      "restricted-public/ok.txt": "not under restricted/",
    });
    const safeStage = await signEd(steward, "steward", {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      stage_id: "s-safe",
      base_commit: head1,
      parents: [head1],
      signed_at: 2500,
      tree: safeTree.tree,
      tree_digest: safeTree.treeDigest,
      summary: "unrelated change",
    });
    const rSafeStage = await verifyArtifact(
      { artifact: safeStage, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(safeTree.blobs) } },
    );
    expect(rSafeStage.ok).toBe(true);
    if (!rSafeStage.ok) return;
    state = rSafeStage.value.state;

    const safePromote = await signEd(steward, "steward", {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [head1],
      signed_at: 2600,
      stage_digest: rSafeStage.value.entry.digest,
      tree_digest: safeTree.treeDigest,
    });
    const rSafePromote = await verifyArtifact(
      { artifact: safePromote, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(safeTree.blobs) } },
    );
    expect(rSafePromote.ok).toBe(true);
  });

  it("M-7 & L-2: handles Object.prototype names safely and rejects __proto__/constructor/prototype cleanly without TypeError", async () => {
    const founder = await generateEd25519KeyPair();
    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "contributor", "stage"],
        },
      },
      promotionQuorum: { k: 1 },
    };
    const inception = await signEd(founder, "founder", {
      format: 1,
      kind: "inception",
      signed_at: 1000,
      rp_id: "bedstone.local",
      allowed_origins: ["https://bedstone.local"],
      policy,
    });
    const s0 = await verifyRepository({ artifacts: [inception] });
    expect(s0.ok).toBe(true);
    if (!s0.ok) return;
    let state = s0.value;

    // 1. signer_id "toString" / "constructor" returns typed InsufficientRole (no TypeError)
    for (const badSignerId of ["toString", "constructor", "hasOwnProperty"]) {
      const noteU: UnsignedArtifact = {
        format: 1,
        kind: "note",
        bedstone_id: state.bedstoneId,
        policy_ref: state.inceptionDigest,
        parents: [state.inceptionDigest],
        signed_at: 2000,
        body: "hello",
      };
      const fakeSig = {
        algorithm: "ed25519" as const,
        signer_id: badSignerId,
        signature: (await mustSignEd25519(founder, "founder", noteU)).signature,
      };
      const res = await verifyArtifact({
        artifact: { ...noteU, signatures: [fakeSig] },
        state,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("InsufficientRole");
    }

    // 2. policy.signers with __proto__/constructor/prototype rejected with InvalidManifest
    for (const reserved of ["__proto__", "constructor", "prototype"]) {
      const signersObj: Record<string, unknown> = {};
      Object.defineProperty(signersObj, reserved, {
        value: {
          id: reserved,
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter"],
        },
        enumerable: true,
      });
      const vPol = validatePolicy({
        signers: signersObj,
        promotionQuorum: { k: 1 },
      });
      expect(vPol.ok).toBe(false);
      if (!vPol.ok) expect(vPol.error.code).toBe("InvalidManifest");
    }

    // 3. Tree with __proto__ path segment rejected with InvalidManifest
    const bytes = utf8Encode("hello");
    const sha = await sha256Hex(bytes);
    const badTree: Record<string, unknown> = {};
    Object.defineProperty(badTree, "__proto__", {
      value: { sha256: sha, size: bytes.byteLength, mode: "100644" },
      enumerable: true,
    });
    const badCommitVal = validateSignedArtifact({
      format: 1,
      kind: "commit",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.inceptionDigest],
      signed_at: 2000,
      tree: badTree,
      tree_digest: "0".repeat(64),
      message: "bad tree",
      signatures: [
        { algorithm: "ed25519", signer_id: "founder", signature: "A".repeat(86) },
      ],
    });
    expect(badCommitVal.ok).toBe(false);
    if (!badCommitVal.ok) expect(badCommitVal.error.code).toBe("InvalidManifest");

    // 4. Commit to ref "toString" succeeds cleanly; ref "constructor"/"__proto__" rejected with InvalidManifest
    const tToString = await makeTreeWithBlobs({ toString: "hello" });
    const commitToString = await signEd(founder, "founder", {
      format: 1,
      kind: "commit",
      bedstone_id: state.bedstoneId,
      ref: "toString",
      parents: [state.inceptionDigest],
      signed_at: 2000,
      tree: tToString.tree,
      tree_digest: tToString.treeDigest,
      message: "ref toString",
    });
    const rCommit = await verifyArtifact(
      { artifact: commitToString, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(tToString.blobs) } },
    );
    expect(rCommit.ok).toBe(true);
    if (rCommit.ok) {
      state = rCommit.value.state;
      expect(Object.hasOwn(state.refs, "toString")).toBe(true);
    }

    const badRefCommit = validateSignedArtifact({
      ...commitToString,
      ref: "constructor",
    });
    expect(badRefCommit.ok).toBe(false);
    if (!badRefCommit.ok) expect(badRefCommit.error.code).toBe("InvalidManifest");

    // 5. ticket_delta with ticket_id "toString" succeeds without TypeError; "__proto__"/"constructor" rejected
    const tdToString = await signEd(founder, "founder", {
      format: 1,
      kind: "ticket_delta",
      bedstone_id: state.bedstoneId,
      policy_ref: state.inceptionDigest,
      parents: [state.inceptionDigest],
      signed_at: 2100,
      ticket_id: "toString",
      title: "safe ticket",
      status: "open",
    });
    const rTd = await verifyArtifact({ artifact: tdToString, state });
    expect(rTd.ok).toBe(true);
    if (rTd.ok) {
      expect(Object.hasOwn(rTd.value.state.tickets, "toString")).toBe(true);
      expect(rTd.value.state.tickets["toString"]?.title).toBe("safe ticket");
    }

    for (const badTicketId of ["__proto__", "constructor", "prototype"]) {
      const badTd = await signEd(founder, "founder", {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: state.bedstoneId,
        policy_ref: state.inceptionDigest,
        parents: [state.inceptionDigest],
        signed_at: 2100,
        ticket_id: badTicketId,
        title: "bad",
      });
      const rBadTd = await verifyArtifact({ artifact: badTd, state });
      expect(rBadTd.ok).toBe(false);
      if (!rBadTd.ok) expect(rBadTd.error.code).toBe("InvalidManifest");
    }

    // 6. diffTrees handles path "toString" as added with before === undefined
    const d = diffTrees({}, tToString.tree);
    expect(d.entries).toHaveLength(1);
    expect(d.entries[0]?.kind).toBe("added");
    expect(d.entries[0]?.before).toBeUndefined();
  });

  it("M-8: rejects duplicate active public keys across encodings and enforces key-material distinctFromAuthor across policy rotation", async () => {
    const key1 = await generateEd25519KeyPair();
    const key2 = await generateEd25519KeyPair();
    const p256 = await generateP256KeyPair();

    // Canonical fingerprint unifies raw, JWK, and SPKI encodings for Ed25519 and P-256
    const edSpki = new Uint8Array(
      await globalThis.crypto.subtle.exportKey("spki", key1.publicKey),
    );
    const fpEdRaw = canonicalPublicKeyFingerprint("ed25519", key1.publicKeyBase64Url);
    const fpEdJwk = canonicalPublicKeyFingerprint("ed25519", key1.publicKeyJwk);
    const fpEdSpki = canonicalPublicKeyFingerprint("ed25519", bytesToBase64Url(edSpki));
    expect(fpEdRaw.ok && fpEdJwk.ok && fpEdSpki.ok).toBe(true);
    if (fpEdRaw.ok && fpEdJwk.ok && fpEdSpki.ok) {
      expect(fpEdRaw.value).toBe(fpEdJwk.value);
      expect(fpEdRaw.value).toBe(fpEdSpki.value);
    }

    const p256Raw = new Uint8Array(
      await globalThis.crypto.subtle.exportKey("raw", p256.publicKey),
    );
    const p256Spki = new Uint8Array(
      await globalThis.crypto.subtle.exportKey("spki", p256.publicKey),
    );
    const fpEcJwk = canonicalPublicKeyFingerprint("webauthn-es256", p256.publicKeyJwk);
    const fpEcRaw = canonicalPublicKeyFingerprint(
      "webauthn-es256",
      bytesToBase64Url(p256Raw),
    );
    const fpEcSpki = canonicalPublicKeyFingerprint(
      "webauthn-es256",
      bytesToBase64Url(p256Spki),
    );
    expect(fpEcJwk.ok && fpEcRaw.ok && fpEcSpki.ok).toBe(true);
    if (fpEcJwk.ok && fpEcRaw.ok && fpEcSpki.ok) {
      expect(fpEcJwk.value).toBe(fpEcRaw.value);
      expect(fpEcJwk.value).toBe(fpEcSpki.value);
    }

    // 1. validatePolicy rejects duplicate active Ed25519 key (raw vs JWK)
    const dupEdPolicy = validatePolicy({
      signers: {
        p1: {
          id: "p1",
          algorithm: "ed25519",
          public_key: key1.publicKeyBase64Url,
          roles: ["promoter"],
        },
        p2: {
          id: "p2",
          algorithm: "ed25519",
          public_key: key1.publicKeyJwk,
          roles: ["promoter"],
        },
      },
      promotionQuorum: { k: 2 },
    });
    expect(dupEdPolicy.ok).toBe(false);
    if (!dupEdPolicy.ok) expect(dupEdPolicy.error.code).toBe("InvalidManifest");

    // 2. validatePolicy rejects duplicate active P-256 key (JWK vs SPKI)
    const dupEcPolicy = validatePolicy({
      signers: {
        p1: {
          id: "p1",
          algorithm: "webauthn-es256",
          public_key: p256.publicKeyJwk,
          roles: ["promoter"],
        },
        p2: {
          id: "p2",
          algorithm: "webauthn-es256",
          public_key: bytesToBase64Url(p256Spki),
          roles: ["promoter"],
        },
      },
      promotionQuorum: { k: 2 },
    });
    expect(dupEcPolicy.ok).toBe(false);
    if (!dupEcPolicy.ok) expect(dupEcPolicy.error.code).toBe("InvalidManifest");

    // 3. Cross-policy distinctFromAuthor bypass attempt:
    // Stage authored by "agent" (key2) under P0; P1 revokes "agent" and registers "promoter-alias" with key2.
    const inc = await signEd(key1, "founder", {
      format: 1,
      kind: "inception",
      signed_at: 1000,
      rp_id: "bedstone.local",
      allowed_origins: ["https://bedstone.local"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: key1.publicKeyBase64Url,
            roles: ["promoter"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: key2.publicKeyBase64Url,
            roles: ["stage"],
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
      },
    });
    const r0 = await verifyRepository({ artifacts: [inc] });
    expect(r0.ok).toBe(true);
    if (!r0.ok) return;
    let state = r0.value;

    // Policy P1 revokes "agent" and registers "promoter-alias" with key2 (JWK form)
    const polUpdate = await signEd(key1, "founder", {
      format: 1,
      kind: "policy",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.inceptionDigest],
      signed_at: 1500,
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: key1.publicKeyBase64Url,
            roles: ["promoter"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: key2.publicKeyBase64Url,
            roles: ["stage"],
            revoked: true,
          },
          "promoter-alias": {
            id: "promoter-alias",
            algorithm: "ed25519",
            public_key: key2.publicKeyJwk,
            roles: ["promoter"],
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
      },
    });
    const rPol = await verifyArtifact({ artifact: polUpdate, state });
    expect(rPol.ok).toBe(true);
    if (!rPol.ok) return;
    const p1Digest = rPol.value.entry.digest;
    state = rPol.value.state;

    // Stage authored by "agent" pinned to inception (before revocation) based on p1Digest
    const t = await makeTreeWithBlobs({ "x.txt": "hello" });
    const st = await signEd(key2, "agent", {
      format: 1,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.inceptionDigest,
      stage_id: "s-alias",
      base_commit: p1Digest,
      parents: [p1Digest],
      signed_at: 2000,
      tree: t.tree,
      tree_digest: t.treeDigest,
      summary: "authored by key2",
    });
    const rSt = await verifyArtifact(
      { artifact: st, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(t.blobs) } },
    );
    expect(rSt.ok).toBe(true);
    if (!rSt.ok) return;
    state = rSt.value.state;

    // "promoter-alias" (same key2!) attempts to promote -> MUST FAIL QuorumNotMet (distinctFromAuthor)!
    const aliasPromote = await signEd(key2, "promoter-alias", {
      format: 1,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [p1Digest],
      signed_at: 3000,
      stage_digest: rSt.value.entry.digest,
      tree_digest: t.treeDigest,
    });
    const rAliasPromo = await verifyArtifact(
      { artifact: aliasPromote, state },
      { verifyBlobs: true, ports: { blobs: mapBlobPort(t.blobs) } },
    );
    expect(rAliasPromo.ok).toBe(false);
    if (!rAliasPromo.ok) {
      expect(rAliasPromo.error.code).toBe("QuorumNotMet");
      expect(rAliasPromo.error.reason).toBe("distinctFromAuthor");
    }
  });

  it("M-9: rejects duplicate artifact entries in verifyRepository, verifyArtifact, encodeBundle, and decodeBundle", async () => {
    const founder = await generateEd25519KeyPair();
    const policy: Policy = {
      signers: {
        founder: {
          id: "founder",
          algorithm: "ed25519",
          public_key: founder.publicKeyBase64Url,
          roles: ["promoter", "approver", "contributor"],
        },
      },
      promotionQuorum: { k: 1 },
    };
    const inception = await signEd(founder, "founder", {
      format: 1,
      kind: "inception",
      signed_at: 1000,
      rp_id: "bedstone.local",
      allowed_origins: ["https://bedstone.local"],
      policy,
    });
    const incDigestRes = await digestManifest(
      inception as unknown as Record<string, unknown>,
    );
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);
    const incDigest = incDigestRes.value;
    const bedstoneId = formatBedstoneId(incDigest);

    const note = await signEd(founder, "founder", {
      format: 1,
      kind: "note",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: 2000,
      body: "note body",
    });
    const approval = await signEd(founder, "founder", {
      format: 1,
      kind: "approval",
      bedstone_id: bedstoneId,
      policy_ref: incDigest,
      parents: [incDigest],
      signed_at: 3000,
      target_digest: "a".repeat(64),
      decision: "approved",
    });

    // Unique log passes
    const uniqueRes = await verifyRepository({
      artifacts: [inception, note, approval],
    });
    expect(uniqueRes.ok).toBe(true);

    // Duplicate note in verifyRepository -> BindingMismatch
    const dupNoteRes = await verifyRepository({
      artifacts: [inception, note, note],
    });
    expect(dupNoteRes.ok).toBe(false);
    if (!dupNoteRes.ok) expect(dupNoteRes.error.code).toBe("BindingMismatch");

    // Duplicate approval in verifyRepository -> BindingMismatch
    const dupApprovalRes = await verifyRepository({
      artifacts: [inception, note, approval, approval],
    });
    expect(dupApprovalRes.ok).toBe(false);
    if (!dupApprovalRes.ok) {
      expect(dupApprovalRes.error.code).toBe("BindingMismatch");
    }

    // encodeBundle rejects duplicate artifacts -> BindingMismatch
    const encDup = await encodeBundle({
      artifacts: [inception, approval, approval],
    });
    expect(encDup.ok).toBe(false);
    if (!encDup.ok) expect(encDup.error.code).toBe("BindingMismatch");

    // decodeBundle rejects crafted NDJSON with duplicated artifact line -> BindingMismatch
    const encUnique = await encodeBundle({
      artifacts: [inception, approval],
    });
    expect(encUnique.ok).toBe(true);
    if (!encUnique.ok) return;
    const lines = encUnique.value.trimEnd().split("\n");
    const dupBundle = [...lines, lines[2]!].join("\n") + "\n";
    const decDup = await decodeBundle(dupBundle);
    expect(decDup.ok).toBe(false);
    if (!decDup.ok) expect(decDup.error.code).toBe("BindingMismatch");
  });
});

describe("Security Review #2 Regressions (@bedstone/core, BEDS-11)", () => {
  const T0 = 1_800_000_000_000;
  const RP_ID = "bedstone.dev";

  async function signMultiEd(
    unsigned: UnsignedArtifact,
    ...signers: Array<[string, GeneratedEd25519KeyPair]>
  ): Promise<SignedArtifact> {
    const signatures = [];
    for (const [id, pair] of signers) {
      signatures.push(await mustSignEd25519(pair, id, unsigned));
    }
    return { ...unsigned, signatures } as SignedArtifact;
  }

  function edSigner(
    id: string,
    pair: GeneratedEd25519KeyPair,
    roles: Policy["signers"][string]["roles"],
    extra: Partial<Policy["signers"][string]> = {},
  ): Policy["signers"][string] {
    return {
      id,
      algorithm: "ed25519",
      public_key: pair.publicKeyBase64Url,
      roles,
      ...extra,
    };
  }

  async function digestOf(a: SignedArtifact): Promise<string> {
    const r = await digestManifest(a as unknown as Record<string, unknown>);
    if (!r.ok) throw new Error(r.error.message);
    return r.value;
  }

  it("C-1 (POC-C1): rejects revoked-key policy fork on ref 'policy' from pre-revocation parent in live & offline modes while allowing honest lineage updates", async () => {
    const alice = await generateEd25519KeyPair();
    const mallory = await generateEd25519KeyPair();
    const blobs = createMemoryBlobStore();

    const inc = await signMultiEd(
      {
        format: 1,
        kind: "inception",
        signed_at: T0,
        rp_id: RP_ID,
        allowed_origins: ["https://" + RP_ID],
        policy: {
          signers: {
            alice: edSigner("alice", alice, ["promoter"]),
            mallory: edSigner("mallory", mallory, ["promoter"]),
          },
          promotionQuorum: { k: 1 },
        },
      },
      ["alice", alice],
    );
    const rInc = await verifyArtifact(
      { artifact: inc, state: null },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0), blobs } },
    );
    expect(rInc.ok).toBe(true);
    if (!rInc.ok) return;
    let state: VerifiedRepoState = rInc.value.state;
    const incDigest = rInc.value.entry.digest;

    // Alice revokes Mallory on main
    const revoke = await signMultiEd(
      {
        format: 1,
        kind: "policy",
        bedstone_id: state.bedstoneId,
        ref: "main",
        parents: [incDigest],
        policy_ref: incDigest,
        signed_at: T0 + 1000,
        policy: {
          signers: {
            alice: edSigner("alice", alice, ["promoter"]),
            mallory: edSigner("mallory", mallory, ["promoter"], {
              revoked: true,
              revokedAt: T0 + 1000,
            }),
          },
          promotionQuorum: { k: 1 },
        },
        reason: "mallory compromised",
      },
      ["alice", alice],
    );
    const rRevoke = await verifyArtifact(
      { artifact: revoke, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 1000), blobs } },
    );
    expect(rRevoke.ok).toBe(true);
    if (!rRevoke.ok) return;
    state = rRevoke.value.state;
    const revokeDigest = rRevoke.value.entry.digest;

    // Exploit attempt: Mallory forks ref "policy" from pre-revocation inception
    const evilFork = await signMultiEd(
      {
        format: 1,
        kind: "policy",
        bedstone_id: state.bedstoneId,
        ref: "policy",
        parents: [incDigest],
        policy_ref: incDigest,
        signed_at: T0 + 2000,
        policy: {
          signers: {
            mallory: edSigner("mallory", mallory, ["promoter", "approver"]),
          },
          promotionQuorum: { k: 1 },
        },
        reason: "takeover",
      },
      ["mallory", mallory],
    );
    const rLiveEvil = await verifyArtifact(
      { artifact: evilFork, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 2000), blobs } },
    );
    expect(rLiveEvil.ok).toBe(false);
    if (!rLiveEvil.ok) {
      expect(rLiveEvil.error.code).toBe("HeadMismatch");
    }

    // Offline replay MUST also reject the forged policy fork
    const rOfflineEvil = await verifyRepository(
      { expectedBedstoneId: state.bedstoneId, artifacts: [inc, revoke, evilFork] },
      { mode: "offline", verifyBlobs: true, ports: { blobs } },
    );
    expect(rOfflineEvil.ok).toBe(false);
    if (!rOfflineEvil.ok) {
      expect(rOfflineEvil.error.code).toBe("HeadMismatch");
    }

    // Honest follow-up policy on ref "policy" descending from activePolicyDigest (revokeDigest) succeeds
    const honestPolicy = await signMultiEd(
      {
        format: 1,
        kind: "policy",
        bedstone_id: state.bedstoneId,
        ref: "policy",
        parents: [revokeDigest],
        policy_ref: revokeDigest,
        signed_at: T0 + 3000,
        policy: state.activePolicy,
        reason: "move policy lineage onto policy ref",
      },
      ["alice", alice],
    );
    const rHonest = await verifyArtifact(
      { artifact: honestPolicy, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 3000), blobs } },
    );
    expect(rHonest.ok).toBe(true);
    if (!rHonest.ok) return;
    expect(rHonest.value.state.activePolicyDigest).toBe(await digestOf(honestPolicy));

    const rOfflineHonest = await verifyRepository(
      { expectedBedstoneId: state.bedstoneId, artifacts: [inc, revoke, honestPolicy] },
      { mode: "offline", verifyBlobs: true, ports: { blobs } },
    );
    expect(rOfflineHonest.ok).toBe(true);
  });

  it("C-1b (POC-C1b): policy rotated on 'policy' ref governs 'main' immediately (revoked key cannot commit or update policy on 'main'; honest commit inherits active policy)", async () => {
    const alice = await generateEd25519KeyPair();
    const mallory = await generateEd25519KeyPair();
    const blobs = createMemoryBlobStore();

    const basePolicy: Policy = {
      signers: {
        alice: edSigner("alice", alice, ["promoter"]),
        mallory: edSigner("mallory", mallory, ["promoter"]),
      },
      promotionQuorum: { k: 1 },
    };
    const inc = await signMultiEd(
      {
        format: 1,
        kind: "inception",
        signed_at: T0,
        rp_id: RP_ID,
        allowed_origins: ["https://" + RP_ID],
        policy: basePolicy,
      },
      ["alice", alice],
    );
    const rInc = await verifyArtifact(
      { artifact: inc, state: null },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0), blobs } },
    );
    expect(rInc.ok).toBe(true);
    if (!rInc.ok) return;
    let state = rInc.value.state;
    const incDigest = rInc.value.entry.digest;

    // Revoke Mallory on dedicated "policy" ref
    const revoke = await signMultiEd(
      {
        format: 1,
        kind: "policy",
        bedstone_id: state.bedstoneId,
        ref: "policy",
        parents: [incDigest],
        policy_ref: incDigest,
        signed_at: T0 + 1000,
        policy: {
          ...basePolicy,
          signers: {
            ...basePolicy.signers,
            mallory: edSigner("mallory", mallory, ["promoter"], {
              revoked: true,
              revokedAt: T0 + 1000,
            }),
          },
        },
      },
      ["alice", alice],
    );
    const rRevoke = await verifyArtifact(
      { artifact: revoke, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 1000), blobs } },
    );
    expect(rRevoke.ok).toBe(true);
    if (!rRevoke.ok) return;
    state = rRevoke.value.state;
    const revokeDigest = rRevoke.value.entry.digest;

    // Exploit 1: revoked key commits onto main -> MUST FAIL KeyRevoked (live & offline)
    const evilTree = await makeTreeWithBlobs({ "spec/backdoor.md": "owned" });
    for (const [k, v] of evilTree.blobs) await blobs.put(k, v);
    const badCommit = await signMultiEd(
      {
        format: 1,
        kind: "commit",
        bedstone_id: state.bedstoneId,
        ref: "main",
        parents: [incDigest],
        signed_at: T0 + 2000,
        tree: evilTree.tree,
        tree_digest: evilTree.treeDigest,
        message: "post-revocation commit",
      },
      ["mallory", mallory],
    );
    const rBadCommitLive = await verifyArtifact(
      { artifact: badCommit, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 2000), blobs } },
    );
    expect(rBadCommitLive.ok).toBe(false);
    if (!rBadCommitLive.ok) expect(rBadCommitLive.error.code).toBe("KeyRevoked");

    const rBadCommitOffline = await verifyRepository(
      { expectedBedstoneId: state.bedstoneId, artifacts: [inc, revoke, badCommit] },
      { mode: "offline", verifyBlobs: true, ports: { blobs } },
    );
    expect(rBadCommitOffline.ok).toBe(false);
    if (!rBadCommitOffline.ok) expect(rBadCommitOffline.error.code).toBe("KeyRevoked");

    // Exploit 2: policy update on main from pre-revocation incDigest -> MUST FAIL HeadMismatch
    const badPolicyOnMain = await signMultiEd(
      {
        format: 1,
        kind: "policy",
        bedstone_id: state.bedstoneId,
        ref: "main",
        parents: [incDigest],
        signed_at: T0 + 2500,
        policy: { signers: { mallory: edSigner("mallory", mallory, ["promoter"]) }, promotionQuorum: { k: 1 } },
      },
      ["mallory", mallory],
    );
    const rBadPol = await verifyArtifact(
      { artifact: badPolicyOnMain, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 2500), blobs } },
    );
    expect(rBadPol.ok).toBe(false);
    if (!rBadPol.ok) expect(rBadPol.error.code).toBe("HeadMismatch");

    // Honest flow: Alice commits on main -> authorized against activePolicy (revokeDigest) and records revokeDigest
    const honestTree = await makeTreeWithBlobs({ "README.md": "honest" });
    for (const [k, v] of honestTree.blobs) await blobs.put(k, v);
    const honestCommit = await signMultiEd(
      {
        format: 1,
        kind: "commit",
        bedstone_id: state.bedstoneId,
        ref: "main",
        parents: [incDigest],
        signed_at: T0 + 3000,
        tree: honestTree.tree,
        tree_digest: honestTree.treeDigest,
        message: "honest commit on main",
      },
      ["alice", alice],
    );
    const rHonestCommit = await verifyArtifact(
      { artifact: honestCommit, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 3000), blobs } },
    );
    expect(rHonestCommit.ok).toBe(true);
    if (!rHonestCommit.ok) return;
    const honestCommitDigest = rHonestCommit.value.entry.digest;
    expect(rHonestCommit.value.state.policyDigestAtArtifact[honestCommitDigest]).toBe(revokeDigest);
    expect(rHonestCommit.value.state.policyDigestByRef["main"]).toBe(revokeDigest);

    // Offline replay agrees 100%
    const rOffline = await verifyRepository(
      { expectedBedstoneId: state.bedstoneId, artifacts: [inc, revoke, honestCommit] },
      { mode: "offline", verifyBlobs: true, ports: { blobs } },
    );
    expect(rOffline.ok).toBe(true);
    if (rOffline.ok) {
      expect(rOffline.value.policyDigestAtArtifact[honestCommitDigest]).toBe(revokeDigest);
    }
  });

  it("M-1 (POC-C2): enforces promotionQuorum.k on direct commits to protected refs when k > 1", async () => {
    const alice = await generateEd25519KeyPair();
    const bob = await generateEd25519KeyPair();
    const steward = await generateEd25519KeyPair();
    const blobs = createMemoryBlobStore();

    const inc = await signMultiEd(
      {
        format: 1,
        kind: "inception",
        signed_at: T0,
        rp_id: RP_ID,
        allowed_origins: ["https://" + RP_ID],
        policy: {
          signers: {
            alice: edSigner("alice", alice, ["promoter"]),
            bob: edSigner("bob", bob, ["promoter"]),
            steward: edSigner("steward", steward, ["steward"]),
          },
          promotionQuorum: { k: 2, distinctFromAuthor: true },
        },
      },
      ["alice", alice],
      ["bob", bob],
    );
    const rInc = await verifyArtifact(
      { artifact: inc, state: null },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0), blobs } },
    );
    expect(rInc.ok).toBe(true);
    if (!rInc.ok) return;
    const state = rInc.value.state;
    const incDigest = rInc.value.entry.digest;

    const tree = await makeTreeWithBlobs({ "canon/rules.md": "change" });
    for (const [k, v] of tree.blobs) await blobs.put(k, v);

    const commitMainU: UnsignedArtifact = {
      format: 1,
      kind: "commit",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [incDigest],
      signed_at: T0 + 30,
      tree: tree.tree,
      tree_digest: tree.treeDigest,
      message: "direct commit on main",
    };

    // Solo commit on main -> QuorumNotMet
    const rSolo = await verifyArtifact(
      { artifact: await signMultiEd(commitMainU, ["alice", alice]), state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 30), blobs } },
    );
    expect(rSolo.ok).toBe(false);
    if (!rSolo.ok) expect(rSolo.error.code).toBe("QuorumNotMet");

    // 2-of-2 commit on main -> ACCEPTED
    const rQuorum = await verifyArtifact(
      { artifact: await signMultiEd(commitMainU, ["alice", alice], ["bob", bob]), state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 30), blobs } },
    );
    expect(rQuorum.ok).toBe(true);

    // Non-protected ref still requires k=1
    const commitDocs = await signMultiEd(
      { ...commitMainU, ref: "docs", message: "docs commit" },
      ["steward", steward],
    );
    const rDocs = await verifyArtifact(
      { artifact: commitDocs, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 30), blobs } },
    );
    expect(rDocs.ok).toBe(true);
  });

  it("M-2 (POC-C3): distinctFromAuthor rejects multi-parent merge promote smuggling promoter-authored tree entries while allowing clean merges", async () => {
    const pat = await generateEd25519KeyPair();
    const agent = await generateEd25519KeyPair();
    const blobs = createMemoryBlobStore();

    const inc = await signMultiEd(
      {
        format: 1,
        kind: "inception",
        signed_at: T0,
        rp_id: RP_ID,
        allowed_origins: ["https://" + RP_ID],
        policy: {
          signers: {
            pat: edSigner("pat", pat, ["promoter"]),
            agent: edSigner("agent", agent, ["stage"]),
          },
          promotionQuorum: { k: 1, distinctFromAuthor: true },
          commitRolesByRef: { main: [] },
        },
      },
      ["pat", pat],
    );
    const rInc = await verifyArtifact(
      { artifact: inc, state: null },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0), blobs } },
    );
    expect(rInc.ok).toBe(true);
    if (!rInc.ok) return;
    let state = rInc.value.state;
    const incDigest = rInc.value.entry.digest;

    const t0 = await makeTreeWithBlobs({ "README.md": "v1 by agent", "existing.md": "kept" });
    for (const [k, v] of t0.blobs) await blobs.put(k, v);
    const s0 = await signMultiEd(
      {
        format: 1,
        kind: "stage",
        bedstone_id: state.bedstoneId,
        policy_ref: incDigest,
        stage_id: "s0",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + 10,
        tree: t0.tree,
        tree_digest: t0.treeDigest,
        summary: "s0",
      },
      ["agent", agent],
    );
    const rS0 = await verifyArtifact(
      { artifact: s0, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 10), blobs } },
    );
    expect(rS0.ok).toBe(true);
    if (!rS0.ok) return;
    state = rS0.value.state;

    const p0 = await signMultiEd(
      {
        format: 1,
        kind: "promote",
        bedstone_id: state.bedstoneId,
        ref: "main",
        parents: [incDigest],
        signed_at: T0 + 20,
        stage_digest: rS0.value.entry.digest,
        tree_digest: t0.treeDigest,
      },
      ["pat", pat],
    );
    const rP0 = await verifyArtifact(
      { artifact: p0, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 20), blobs } },
    );
    expect(rP0.ok).toBe(true);
    if (!rP0.ok) return;
    state = rP0.value.state;
    const headDigest = rP0.value.entry.digest;

    // Agent proposes s1 based on incDigest adding agent-only file
    const t1 = await makeTreeWithBlobs({ "agent-feature.md": "feature by agent" });
    for (const [k, v] of t1.blobs) await blobs.put(k, v);
    const s1 = await signMultiEd(
      {
        format: 1,
        kind: "stage",
        bedstone_id: state.bedstoneId,
        policy_ref: incDigest,
        stage_id: "s1",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + 30,
        tree: t1.tree,
        tree_digest: t1.treeDigest,
        summary: "s1",
      },
      ["agent", agent],
    );
    const rS1 = await verifyArtifact(
      { artifact: s1, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 30), blobs } },
    );
    expect(rS1.ok).toBe(true);
    if (!rS1.ok) return;
    state = rS1.value.state;
    const s1Digest = rS1.value.entry.digest;

    // Exploit: Pat tries to smuggle "policy/override.md" into a merge promote
    const smuggled = await makeTreeWithBlobs({
      "README.md": "v1 by agent",
      "agent-feature.md": "feature by agent",
      "policy/override.md": "written only by pat",
    });
    for (const [k, v] of smuggled.blobs) await blobs.put(k, v);
    const evilMerge = await signMultiEd(
      {
        format: 1,
        kind: "promote",
        bedstone_id: state.bedstoneId,
        ref: "main",
        parents: [headDigest, incDigest],
        signed_at: T0 + 50,
        stage_digest: s1Digest,
        tree: smuggled.tree,
        tree_digest: smuggled.treeDigest,
        message: "smuggled merge",
      },
      ["pat", pat],
    );
    const rEvil = await verifyArtifact(
      { artifact: evilMerge, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 50), blobs } },
    );
    expect(rEvil.ok).toBe(false);
    if (!rEvil.ok) {
      expect(rEvil.error.code).toBe("BindingMismatch");
      expect(rEvil.error.field).toBe("tree");
    }

    // Honest clean merge combining verbatim entries from headDigest + s1.tree -> ACCEPTED
    const cleanMerged = await makeTreeWithBlobs({
      "README.md": "v1 by agent",
      "existing.md": "kept",
      "agent-feature.md": "feature by agent",
    });
    const honestMerge = await signMultiEd(
      {
        format: 1,
        kind: "promote",
        bedstone_id: state.bedstoneId,
        ref: "main",
        parents: [headDigest, incDigest],
        signed_at: T0 + 60,
        stage_digest: s1Digest,
        tree: cleanMerged.tree,
        tree_digest: cleanMerged.treeDigest,
        message: "clean merge",
      },
      ["pat", pat],
    );
    const rClean = await verifyArtifact(
      { artifact: honestMerge, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 60), blobs } },
    );
    expect(rClean.ok).toBe(true);
  });

  it("M-3 (POC-C4 & SPKI probe): rejects all non-canonical P-256 and Ed25519 SPKI encodings with InvalidManifest", async () => {
    const p256 = await generateP256KeyPair();
    const rawRes = base64UrlToBytes(p256.publicKeyRawBase64Url);
    const spkiRes = base64UrlToBytes(p256.publicKeySpkiBase64Url);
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
    const badP256Variants: Record<string, Uint8Array> = {
      hybridPoint: cat(Uint8Array.of(0x30, 0x59), algId, Uint8Array.of(0x03, 0x42, 0x00), hybrid),
      berOuterLongLen: cat(Uint8Array.of(0x30, 0x81, 0x59), algId, Uint8Array.of(0x03, 0x42, 0x00), raw),
      berBitStringLongLen: cat(Uint8Array.of(0x30, 0x5a), algId, Uint8Array.of(0x03, 0x81, 0x42, 0x00), raw),
      trailingGarbage: cat(spki, new Uint8Array(8)),
      compressedPadded: cat(Uint8Array.of(0x30, 0x39), algId, Uint8Array.of(0x03, 0x22, 0x00), compressed, new Uint8Array(30)),
    };

    // Standard canonical forms all succeed and produce the exact same fingerprint
    const fpJwk = canonicalPublicKeyFingerprint("webauthn-es256", p256.publicKeyJwk);
    const fpRaw = canonicalPublicKeyFingerprint("webauthn-es256", p256.publicKeyRawBase64Url);
    const fpStd = canonicalPublicKeyFingerprint("webauthn-es256", p256.publicKeySpkiBase64Url);
    expect(fpJwk.ok && fpRaw.ok && fpStd.ok).toBe(true);
    if (fpJwk.ok && fpRaw.ok && fpStd.ok) {
      expect(fpRaw.value).toBe(fpJwk.value);
      expect(fpStd.value).toBe(fpJwk.value);
    }
    expect((await importEcdsaP256PublicKey(p256.publicKeySpkiBase64Url)).ok).toBe(true);

    // Every non-canonical P-256 SPKI variant is rejected everywhere with InvalidManifest
    for (const [_name, bytes] of Object.entries(badP256Variants)) {
      const b64 = bytesToBase64Url(bytes);
      const val = validateSignerPublicKey("webauthn-es256", b64, "pk");
      expect(val.ok).toBe(false);
      if (!val.ok) expect(val.error.code).toBe("InvalidManifest");

      const fp = canonicalPublicKeyFingerprint("webauthn-es256", b64);
      expect(fp.ok).toBe(false);
      if (!fp.ok) expect(fp.error.code).toBe("InvalidManifest");

      const imp = await importEcdsaP256PublicKey(b64);
      expect(imp.ok).toBe(false);
      if (!imp.ok) expect(imp.error.code).toBe("InvalidManifest");

      const polRes = validatePolicy({
        signers: {
          p1: { id: "p1", algorithm: "webauthn-es256", public_key: p256.publicKeyJwk, roles: ["promoter"] },
          p2: { id: "p2", algorithm: "webauthn-es256", public_key: b64, roles: ["promoter"] },
        },
        promotionQuorum: { k: 2 },
      });
      expect(polRes.ok).toBe(false);
      if (!polRes.ok) expect(polRes.error.code).toBe("InvalidManifest");
    }

    // Ed25519 non-canonical SPKI variants are also rejected everywhere with InvalidManifest
    const ed = await generateEd25519KeyPair();
    const edSpki = new Uint8Array(await crypto.subtle.exportKey("spki", ed.publicKey));
    const edRaw = new Uint8Array(await crypto.subtle.exportKey("raw", ed.publicKey));
    const badEdSpkiPrefix = new Uint8Array(edSpki);
    badEdSpkiPrefix[0] = 0x31; // wrong outer tag
    const badEdLongLen = cat(Uint8Array.of(0x30, 0x81, 0x2a), edSpki.subarray(2));
    const badEdTrailing = cat(edSpki, new Uint8Array(4));

    const edFpJwk = canonicalPublicKeyFingerprint("ed25519", ed.publicKeyJwk);
    const edFpStd = canonicalPublicKeyFingerprint("ed25519", bytesToBase64Url(edSpki));
    expect(edFpJwk.ok && edFpStd.ok && edFpJwk.value === edFpStd.value).toBe(true);
    expect(edRaw.byteLength).toBe(32);

    for (const badBytes of [badEdSpkiPrefix, badEdLongLen, badEdTrailing]) {
      const b64 = bytesToBase64Url(badBytes);
      const val = validateSignerPublicKey("ed25519", b64, "pk");
      expect(val.ok).toBe(false);
      if (!val.ok) expect(val.error.code).toBe("InvalidManifest");
      const fp = canonicalPublicKeyFingerprint("ed25519", b64);
      expect(fp.ok).toBe(false);
      const imp = await importEd25519PublicKey(b64);
      expect(imp.ok).toBe(false);
    }
  });

  it("L-1 (POC-C5): commit creating a new ref parented on a stage cannot bypass pathRules", async () => {
    const pat = await generateEd25519KeyPair();
    const carl = await generateEd25519KeyPair();
    const blobs = createMemoryBlobStore();

    const inc = await signMultiEd(
      {
        format: 1,
        kind: "inception",
        signed_at: T0,
        rp_id: RP_ID,
        allowed_origins: ["https://" + RP_ID],
        policy: {
          signers: {
            pat: edSigner("pat", pat, ["promoter"]),
            carl: edSigner("carl", carl, ["contributor"]),
          },
          promotionQuorum: { k: 1 },
          pathRules: [{ prefix: "secrets/", allowedRoles: ["promoter"] }],
        },
      },
      ["pat", pat],
    );
    const rInc = await verifyArtifact(
      { artifact: inc, state: null },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0), blobs } },
    );
    expect(rInc.ok).toBe(true);
    if (!rInc.ok) return;
    let state = rInc.value.state;
    const incDigest = rInc.value.entry.digest;

    const t = await makeTreeWithBlobs({ "secrets/deploy-key": "attacker" });
    for (const [k, v] of t.blobs) await blobs.put(k, v);

    const stage = await signMultiEd(
      {
        format: 1,
        kind: "stage",
        bedstone_id: state.bedstoneId,
        policy_ref: incDigest,
        stage_id: "x",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + 20,
        tree: t.tree,
        tree_digest: t.treeDigest,
        summary: "x",
      },
      ["carl", carl],
    );
    const rStage = await verifyArtifact(
      { artifact: stage, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 20), blobs } },
    );
    expect(rStage.ok).toBe(true);
    if (!rStage.ok) return;
    state = rStage.value.state;

    const bypass = await signMultiEd(
      {
        format: 1,
        kind: "commit",
        bedstone_id: state.bedstoneId,
        ref: "release",
        parents: [rStage.value.entry.digest],
        signed_at: T0 + 30,
        tree: t.tree,
        tree_digest: t.treeDigest,
        message: "bypass attempt",
      },
      ["carl", carl],
    );
    const rBypass = await verifyArtifact(
      { artifact: bypass, state },
      { mode: "live", verifyBlobs: true, ports: { clock: createFixedClock(T0 + 30), blobs } },
    );
    expect(rBypass.ok).toBe(false);
    if (!rBypass.ok) expect(rBypass.error.code).toBe("InsufficientRole");
  });

  it("L-5 & L-6: rejects ttl_ms > MAX_STAGE_TTL_MS with InvalidManifest and rejects far-future signed_at in live mode with BindingMismatch", async () => {
    const alice = await generateEd25519KeyPair();
    const empty = await makeTreeWithBlobs({});
    const inc = await signMultiEd(
      {
        format: 1,
        kind: "inception",
        signed_at: T0,
        rp_id: RP_ID,
        allowed_origins: ["https://" + RP_ID],
        policy: {
          signers: { alice: edSigner("alice", alice, ["promoter", "stage"]) },
          promotionQuorum: { k: 1 },
        },
      },
      ["alice", alice],
    );
    const rInc = await verifyArtifact(
      { artifact: inc, state: null },
      { mode: "live", ports: { clock: createFixedClock(T0) } },
    );
    expect(rInc.ok).toBe(true);
    if (!rInc.ok) return;
    const state = rInc.value.state;
    const incDigest = rInc.value.entry.digest;

    // L-5: MAX_SAFE_INTEGER ttl_ms rejected at validation
    const hugeTtlStage = await signMultiEd(
      {
        format: 1,
        kind: "stage",
        bedstone_id: state.bedstoneId,
        policy_ref: incDigest,
        stage_id: "huge-ttl",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + 10,
        tree: empty.tree,
        tree_digest: empty.treeDigest,
        summary: "huge",
        ttl_ms: Number.MAX_SAFE_INTEGER,
      },
      ["alice", alice],
    );
    const vHuge = validateSignedArtifact(hugeTtlStage);
    expect(vHuge.ok).toBe(false);
    if (!vHuge.ok) expect(vHuge.error.code).toBe("InvalidManifest");

    // Exact MAX_STAGE_TTL_MS is valid
    const maxOkStage = await signMultiEd(
      {
        format: 1,
        kind: "stage",
        bedstone_id: state.bedstoneId,
        policy_ref: incDigest,
        stage_id: "max-ok",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + 10,
        tree: empty.tree,
        tree_digest: empty.treeDigest,
        summary: "max-ok",
        ttl_ms: MAX_STAGE_TTL_MS,
      },
      ["alice", alice],
    );
    expect(validateSignedArtifact(maxOkStage).ok).toBe(true);

    // L-6: signed_at beyond clock.now() + DEFAULT_MAX_FUTURE_SKEW_MS rejected in live mode
    const farFutureStage = await signMultiEd(
      {
        format: 1,
        kind: "stage",
        bedstone_id: state.bedstoneId,
        policy_ref: incDigest,
        stage_id: "future",
        base_commit: incDigest,
        parents: [incDigest],
        signed_at: T0 + DEFAULT_MAX_FUTURE_SKEW_MS + 1,
        tree: empty.tree,
        tree_digest: empty.treeDigest,
        summary: "future",
        ttl_ms: 1000,
      },
      ["alice", alice],
    );
    const rFutureLive = await verifyArtifact(
      { artifact: farFutureStage, state },
      { mode: "live", ports: { clock: createFixedClock(T0) } },
    );
    expect(rFutureLive.ok).toBe(false);
    if (!rFutureLive.ok) {
      expect(rFutureLive.error.code).toBe("BindingMismatch");
      expect(rFutureLive.error.field).toBe("signed_at");
    }

    // Offline mode still verifies without live clock skew rejection
    const rFutureOffline = await verifyArtifact(
      { artifact: farFutureStage, state },
      { mode: "offline" },
    );
    expect(rFutureOffline.ok).toBe(true);
  });
});
