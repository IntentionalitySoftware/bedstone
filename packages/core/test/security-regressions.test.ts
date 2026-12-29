import { describe, expect, it } from "vitest";
import {
  bytesToBase64Url,
  canonicalPublicKeyFingerprint,
  computeTreeDigest,
  decodeBundle,
  diffTrees,
  digestManifest,
  encodeBundle,
  formatBedstoneId,
  generateEd25519KeyPair,
  sha256Hex,
  utf8Encode,
  validatePolicy,
  validateSignedArtifact,
  verifyArtifact,
  verifyRepository,
  type BlobStorePort,
  type GeneratedEd25519KeyPair,
  type Policy,
  type SignedArtifact,
  type UnsignedArtifact,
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
