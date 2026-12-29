import { describe, expect, it } from "vitest";
import {
  canonicalizeJcs,
  computeTreeDigest,
  diffTrees,
  digestManifest,
  formatBedstoneId,
  generateEd25519KeyPair,
  MAX_JCS_DEPTH,
  parseStrictCanonicalJson,
  signArtifactEd25519,
  verifyArtifact,
  verifyRepository,
  type CommitManifestUnsigned,
  type InceptionManifestUnsigned,
  type NoteManifestUnsigned,
  type SignedArtifact,
  type TicketDeltaManifestUnsigned,
} from "../src/index.js";

describe("Fuzzer-discovered regression tests (fail-closed & cross-runtime parity)", () => {
  it("fails closed with InvalidManifest on JCS nesting depth > MAX_JCS_DEPTH without stack overflow", () => {
    // Exactly MAX_JCS_DEPTH succeeds
    let okNested: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < MAX_JCS_DEPTH - 1; i++) {
      okNested = { a: okNested };
    }
    const atLimit = canonicalizeJcs(okNested);
    expect(atLimit.ok).toBe(true);

    // One level past MAX_JCS_DEPTH fails closed with typed InvalidManifest
    const overLimit = canonicalizeJcs({ a: okNested });
    expect(overLimit.ok).toBe(false);
    if (!overLimit.ok) {
      expect(overLimit.error.code).toBe("InvalidManifest");
    }

    // Extreme nesting (depth 10,000) that previously threw RangeError in Node 24 while succeeding in Bun
    const deepJson = '{"a":'.repeat(10_000) + "1" + "}".repeat(10_000);
    const parsed = parseStrictCanonicalJson(deepJson);
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) {
      expect(parsed.error.code).toBe("InvalidManifest");
    }
  });

  it("handles Object.prototype keys (toString, constructor, __proto__) safely in verifier, reducer, and diffTrees", async () => {
    const pair = await generateEd25519KeyPair();
    const emptyTree = {};
    const td = await computeTreeDigest(emptyTree);
    expect(td.ok).toBe(true);
    if (!td.ok) return;

    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: 1767000000000,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: pair.publicKeyJwk,
            roles: ["promoter", "steward", "contributor", "stage"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: emptyTree,
      tree_digest: td.value,
    };
    const incSig = await signArtifactEd25519(pair.privateKey, "founder", incU);
    expect(incSig.ok).toBe(true);
    if (!incSig.ok) return;
    const inc: SignedArtifact = { ...incU, signatures: [incSig.value] };
    const incDig = await digestManifest(inc as unknown as Record<string, unknown>);
    expect(incDig.ok).toBe(true);
    if (!incDig.ok) return;
    const bedstoneId = formatBedstoneId(incDig.value);

    const repoRes = await verifyRepository({
      expectedBedstoneId: bedstoneId,
      artifacts: [{ artifact: inc }],
    });
    expect(repoRes.ok).toBe(true);
    if (!repoRes.ok) return;
    const state = repoRes.value;

    // 1. Unknown signer_id colliding with Object.prototype ("toString", "constructor", "__proto__")
    for (const protoSigner of ["toString", "constructor", "valueOf", "__proto__"]) {
      const noteU: NoteManifestUnsigned = {
        format: 1,
        kind: "note",
        bedstone_id: bedstoneId,
        policy_ref: incDig.value,
        parents: [incDig.value],
        signed_at: 1767000001000,
        body: "proto signer check",
      };
      const sig = await signArtifactEd25519(pair.privateKey, protoSigner, noteU);
      expect(sig.ok).toBe(true);
      if (!sig.ok) return;
      const res = await verifyArtifact({
        artifact: { ...noteU, signatures: [sig.value] },
        state,
        expectedBedstoneId: bedstoneId,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(["InsufficientRole", "InvalidManifest"]).toContain(res.error.code);
      }
    }

    // 2. ticket_id colliding with Object.prototype ("toString" succeeds safely; reserved "__proto__" fails closed)
    {
      const tktU: TicketDeltaManifestUnsigned = {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: incDig.value,
        parents: [incDig.value],
        signed_at: 1767000002000,
        ticket_id: "toString",
        title: "Proto ticket",
        status: "open",
        comment: "Must not throw TypeError",
      };
      const sig = await signArtifactEd25519(pair.privateKey, "founder", tktU);
      expect(sig.ok).toBe(true);
      if (!sig.ok) return;
      const res = await verifyArtifact({
        artifact: { ...tktU, signatures: [sig.value] },
        state,
        expectedBedstoneId: bedstoneId,
      });
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(Object.hasOwn(res.value.state.tickets, "toString")).toBe(true);
        expect(res.value.state.tickets["toString"]?.title).toBe("Proto ticket");
      }
    }
    {
      const tktBadU: TicketDeltaManifestUnsigned = {
        format: 1,
        kind: "ticket_delta",
        bedstone_id: bedstoneId,
        policy_ref: incDig.value,
        parents: [incDig.value],
        signed_at: 1767000002100,
        ticket_id: "__proto__",
        title: "Reserved proto ticket",
        status: "open",
      };
      const sig = await signArtifactEd25519(pair.privateKey, "founder", tktBadU);
      expect(sig.ok).toBe(true);
      if (!sig.ok) return;
      const res = await verifyArtifact({
        artifact: { ...tktBadU, signatures: [sig.value] },
        state,
        expectedBedstoneId: bedstoneId,
      });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("InvalidManifest");
      }
    }

    // 3. Branch ref colliding with Object.prototype ("toString", "constructor")
    const commitU: CommitManifestUnsigned = {
      format: 1,
      kind: "commit",
      bedstone_id: bedstoneId,
      ref: "toString",
      parents: [incDig.value],
      signed_at: 1767000003000,
      tree: emptyTree,
      tree_digest: td.value,
      message: "Commit onto ref named toString",
    };
    const cSig = await signArtifactEd25519(pair.privateKey, "founder", commitU);
    expect(cSig.ok).toBe(true);
    if (!cSig.ok) return;
    const cRes = await verifyArtifact({
      artifact: { ...commitU, signatures: [cSig.value] },
      state,
      expectedBedstoneId: bedstoneId,
    });
    expect(cRes.ok).toBe(true);
    if (cRes.ok) {
      expect(Object.hasOwn(cRes.value.state.refs, "toString")).toBe(true);
    }

    // 4. diffTrees with file path colliding with Object.prototype ("toString", "constructor")
    const entry = { sha256: "a".repeat(64), size: 10, mode: "100644" };
    const diff = diffTrees({}, { toString: entry, constructor: entry });
    expect(diff.stats).toEqual({ added: 2, removed: 0, modified: 0, unchanged: 0 });
  });
});
