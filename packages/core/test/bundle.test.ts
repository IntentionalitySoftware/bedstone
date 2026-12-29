import { describe, expect, it } from "vitest";
import {
  createMemoryBlobStore,
  decodeBundle,
  encodeBundle,
  utf8Encode,
  verifyRepository,
  type InceptionManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
} from "../src/index.js";
import {
  generateEd25519KeyPair,
  makeTreeWithBlobs,
  mustSignEd25519,
} from "./helpers.js";

const T0 = 1_767_200_000_000;

async function buildSampleBundleRepo() {
  const founder = await generateEd25519KeyPair();
  const agent = await generateEd25519KeyPair();

  const t0 = await makeTreeWithBlobs({
    "canon/a.md": "alpha content\n",
    "canon/b.md": "beta content\n",
  });
  const t1 = await makeTreeWithBlobs({
    "canon/a.md": "alpha v2\n",
    "canon/b.md": "beta content\n",
  });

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
          roles: ["promoter"],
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
    initial_tree: t0.tree,
    tree_digest: t0.treeDigest,
  };
  const inception: SignedArtifact = {
    ...inceptionUnsigned,
    signatures: [await mustSignEd25519(founder, "founder", inceptionUnsigned)],
  };

  const r0 = await verifyRepository({ artifacts: [inception] });
  if (!r0.ok) throw new Error(r0.error.message);

  const stageUnsigned: StageManifestUnsigned = {
    format: 1,
    kind: "stage",
    bedstone_id: r0.value.bedstoneId,
    policy_ref: r0.value.activePolicyDigest,
    stage_id: "s1",
    base_commit: r0.value.inceptionDigest,
    parents: [r0.value.inceptionDigest],
    signed_at: T0 + 1000,
    tree: t1.tree,
    tree_digest: t1.treeDigest,
    summary: "update alpha",
  };
  const stage: SignedArtifact = {
    ...stageUnsigned,
    signatures: [await mustSignEd25519(agent, "agent", stageUnsigned)],
  };

  const allBlobs = new Map<string, Uint8Array>([...t0.blobs, ...t1.blobs]);
  return {
    bedstoneId: r0.value.bedstoneId,
    artifacts: [inception, stage] as readonly SignedArtifact[],
    blobs: allBlobs,
  };
}

describe("Streaming NDJSON + Blob Store Bundle Codec", () => {
  it("encodes deterministically regardless of blob insertion order and round-trips via string, Uint8Array, and chunked stream", async () => {
    const sample = await buildSampleBundleRepo();

    const reversedBlobs = new Map(Array.from(sample.blobs.entries()).reverse());
    const enc1 = await encodeBundle({
      artifacts: sample.artifacts,
      blobs: sample.blobs,
    });
    const enc2 = await encodeBundle({
      artifacts: sample.artifacts,
      blobs: reversedBlobs,
    });
    expect(enc1.ok).toBe(true);
    expect(enc2.ok).toBe(true);
    if (!enc1.ok || !enc2.ok) return;
    expect(enc1.value).toBe(enc2.value);

    // Also test encoding directly from BlobStorePort
    const store = createMemoryBlobStore(sample.blobs);
    const enc3 = await encodeBundle({ artifacts: sample.artifacts, blobs: store });
    expect(enc3).toEqual(enc1);

    // Decode from string
    const decStr = await decodeBundle(enc1.value);
    expect(decStr.ok).toBe(true);
    if (!decStr.ok) return;
    expect(decStr.value.bedstoneId).toBe(sample.bedstoneId);
    expect(decStr.value.artifacts).toHaveLength(2);
    expect(decStr.value.blobs.size).toBe(sample.blobs.size);

    // Full offline verifyRepository with verifyBlobs: true
    const verified = await verifyRepository(
      {
        expectedBedstoneId: decStr.value.bedstoneId,
        artifacts: decStr.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      { ports: { blobs: decStr.value.blobStore }, verifyBlobs: true },
    );
    expect(verified.ok).toBe(true);

    // Decode from chunked Uint8Array AsyncIterable (tiny 17-byte chunks)
    const fullBytes = utf8Encode(enc1.value);
    async function* chunkedStream(): AsyncGenerator<Uint8Array> {
      for (let i = 0; i < fullBytes.length; i += 17) {
        yield fullBytes.subarray(i, Math.min(i + 17, fullBytes.length));
      }
    }
    const decStream = await decodeBundle(chunkedStream());
    expect(decStream.ok).toBe(true);
    if (decStream.ok) {
      expect(decStream.value.bedstoneId).toBe(sample.bedstoneId);
      expect(decStream.value.blobs.size).toBe(sample.blobs.size);
    }
  });

  it("rejects tampered JCS whitespace/key order, tampered artifact digest, or altered blob byte with DigestMismatch", async () => {
    const sample = await buildSampleBundleRepo();
    const enc = await encodeBundle({
      artifacts: sample.artifacts,
      blobs: sample.blobs,
    });
    if (!enc.ok) throw new Error(enc.error.message);
    const lines = enc.value.trimEnd().split("\n");

    // 1. Extra whitespace on artifact line -> DigestMismatch
    const wsLines = [...lines];
    wsLines[1] = wsLines[1]!.replace('":"', '" : "');
    const rWs = await decodeBundle(wsLines.join("\n") + "\n");
    expect(rWs.ok).toBe(false);
    if (!rWs.ok) expect(rWs.error.code).toBe("DigestMismatch");

    // 2. Non-canonical key order on header line -> DigestMismatch
    const orderLines = [...lines];
    orderLines[0] = `{"type":"bedstone_bundle","format":1,"bedstone_id":"${sample.bedstoneId}"}`;
    const rOrder = await decodeBundle(orderLines.join("\n") + "\n");
    expect(rOrder.ok).toBe(false);
    if (!rOrder.ok) expect(rOrder.error.code).toBe("DigestMismatch");

    // 3. Tampered blob byte (valid canonical JCS, same size, flipped payload byte) -> DigestMismatch
    const blobLineIdx = lines.findIndex((l) => l.includes('"type":"blob"'));
    const blobObj = JSON.parse(lines[blobLineIdx]!) as {
      type: "blob";
      sha256: string;
      size: number;
      bytes_b64u: string;
    };
    const flippedB64u =
      (blobObj.bytes_b64u[0] === "A" ? "B" : "A") + blobObj.bytes_b64u.slice(1);
    const tamperedBlobLines = [...lines];
    tamperedBlobLines[blobLineIdx] = JSON.stringify({
      bytes_b64u: flippedB64u,
      sha256: blobObj.sha256,
      size: blobObj.size,
      type: "blob",
    });
    const rBlob = await decodeBundle(tamperedBlobLines.join("\n") + "\n");
    expect(rBlob.ok).toBe(false);
    if (!rBlob.ok) expect(rBlob.error.code).toBe("DigestMismatch");

    // 4. Tampered artifact field (still canonical JCS, but digest mismatches) -> DigestMismatch
    const artObj = JSON.parse(lines[2]!) as {
      digest: string;
      manifest: Record<string, unknown>;
      type: "artifact";
    };
    artObj.manifest["summary"] = "tampered summary";
    const tamperedArtLines = [...lines];
    tamperedArtLines[2] = JSON.stringify(artObj);
    const rArt = await decodeBundle(tamperedArtLines.join("\n") + "\n");
    expect(rArt.ok).toBe(false);
    if (!rArt.ok) expect(rArt.error.code).toBe("DigestMismatch");
  });
});
