import { describe, expect, it } from "vitest";
import {
  diffTrees,
  reduceProjections,
  verifyProjectionIntegrity,
  verifyRepository,
  type FileTree,
  type InceptionManifestUnsigned,
  type SignedArtifact,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
} from "./helpers.js";

const T0 = 1_767_100_000_000;

describe("Reducer, Projection Integrity (V7), and diffTrees", () => {
  it("diffTrees computes deterministic added, removed, modified, and unchanged counts", async () => {
    const before = (
      await makeTreeWithBlobs({
        "a/keep.md": "same",
        "b/change.md": "old",
        "c/remove.md": "gone",
      })
    ).tree;

    const afterBase = (
      await makeTreeWithBlobs({
        "a/keep.md": "same",
        "b/change.md": "new",
        "d/add.md": "added",
      })
    ).tree;

    // Also test mode-only modification
    const after: FileTree = {
      ...afterBase,
      "a/keep.md": { ...afterBase["a/keep.md"]!, mode: "100755" },
    };

    const diff = diffTrees(before, after);
    expect(diff.stats).toEqual({
      added: 1,
      removed: 1,
      modified: 2,
      unchanged: 0,
    });
    expect(diff.entries.map((e) => `${e.kind}:${e.path}`)).toEqual([
      "modified:a/keep.md",
      "modified:b/change.md",
      "removed:c/remove.md",
      "added:d/add.md",
    ]);
  });

  it("reduces append-only ticket deltas, alert resolutions, and detects CorruptProjection (V7)", async () => {
    const founder = await generateEd25519KeyPair();
    const initial = await makeTreeWithBlobs({ "spec.md": "# v0" });

    const inceptionUnsigned: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: T0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter", "steward", "contributor", "observer", "approver"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: initial.tree,
      tree_digest: initial.treeDigest,
    };
    const inception: SignedArtifact = {
      ...inceptionUnsigned,
      signatures: [await mustSignEd25519(founder, "founder", inceptionUnsigned)],
    };

    const r0 = await verifyRepository({ artifacts: [inception] });
    if (!r0.ok) throw new Error(r0.error.message);
    const repoId = r0.value.bedstoneId;
    const head0 = r0.value.inceptionDigest;

    const td1Unsigned = {
      format: 1 as const,
      kind: "ticket_delta" as const,
      bedstone_id: repoId,
      policy_ref: head0,
      parents: [head0],
      signed_at: T0 + 1000,
      ticket_id: "T-10",
      title: "Audit policy",
      status: "open" as const,
      fields: { priority: "p1", owner: "alice" },
      comment: "Initial review",
    };
    const td1: SignedArtifact = {
      ...td1Unsigned,
      signatures: [await mustSignEd25519(founder, "founder", td1Unsigned)],
    };

    const td2Unsigned = {
      format: 1 as const,
      kind: "ticket_delta" as const,
      bedstone_id: repoId,
      policy_ref: head0,
      parents: [head0],
      signed_at: T0 + 2000,
      ticket_id: "T-10",
      status: "resolved" as const,
      fields: { owner: "bob", verified: true },
      comment: "Resolved cleanly",
    };
    const td2: SignedArtifact = {
      ...td2Unsigned,
      signatures: [await mustSignEd25519(founder, "founder", td2Unsigned)],
    };

    const alert1Unsigned = {
      format: 1 as const,
      kind: "alert" as const,
      bedstone_id: repoId,
      policy_ref: head0,
      parents: [head0],
      signed_at: T0 + 3000,
      severity: "high" as const,
      code: "KEY_ROTATION_DUE",
      message: "Rotate key soon",
      target_digests: [head0],
    };
    const alert1: SignedArtifact = {
      ...alert1Unsigned,
      signatures: [await mustSignEd25519(founder, "founder", alert1Unsigned)],
    };

    const mid = await verifyRepository({ artifacts: [inception, td1, td2, alert1] });
    if (!mid.ok) throw new Error(mid.error.message);
    const alert1Digest = mid.value.artifacts[3]!.digest;

    const alert2Unsigned = {
      format: 1 as const,
      kind: "alert" as const,
      bedstone_id: repoId,
      policy_ref: head0,
      parents: [head0],
      signed_at: T0 + 4000,
      severity: "info" as const,
      code: "KEY_ROTATED",
      message: "Key rotated",
      target_digests: [head0],
      resolves_alert: alert1Digest,
    };
    const alert2: SignedArtifact = {
      ...alert2Unsigned,
      signatures: [await mustSignEd25519(founder, "founder", alert2Unsigned)],
    };

    const finalRes = await verifyRepository({
      artifacts: [inception, td1, td2, alert1, alert2],
    });
    expect(finalRes.ok).toBe(true);
    if (!finalRes.ok) return;

    const ticket = finalRes.value.tickets["T-10"]!;
    expect(ticket.title).toBe("Audit policy");
    expect(ticket.status).toBe("resolved");
    expect(ticket.fields).toEqual({ priority: "p1", owner: "bob", verified: true });
    expect(ticket.comments).toHaveLength(2);
    expect(ticket.deltas).toHaveLength(2);

    expect(finalRes.value.alerts[alert1Digest]?.resolved).toBe(true);
    expect(finalRes.value.alerts[alert1Digest]?.resolvedByDigest).toBe(
      finalRes.value.artifacts[4]!.digest,
    );

    // Independent reduceProjections matches VerifiedRepoState
    const replayed = reduceProjections(finalRes.value.artifacts);
    expect(replayed.ok).toBe(true);
    if (!replayed.ok) return;
    expect(verifyProjectionIntegrity(replayed.value, finalRes.value).ok).toBe(true);

    // V7: Corrupted claimedProjection (tampered ticket status) -> CorruptProjection
    const corruptRes = await verifyRepository({
      artifacts: [inception, td1, td2, alert1, alert2],
      claimedProjection: {
        tickets: {
          "T-10": {
            ...ticket,
            status: "open", // tampered cached row!
          },
        },
      },
    });
    expect(corruptRes.ok).toBe(false);
    if (!corruptRes.ok) {
      expect(corruptRes.error.code).toBe("CorruptProjection");
      expect(corruptRes.error.field).toBe("tickets");
    }

    // V7: Corrupted trees projection -> CorruptProjection
    const corruptTreeRes = await verifyRepository({
      artifacts: [inception, td1, td2, alert1, alert2],
      claimedProjection: {
        trees: { main: {} }, // missing spec.md!
      },
    });
    expect(corruptTreeRes.ok).toBe(false);
    if (!corruptTreeRes.ok) {
      expect(corruptTreeRes.error.code).toBe("CorruptProjection");
      expect(corruptTreeRes.error.field).toBe("trees");
    }
  });
});
