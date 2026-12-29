import { describe, expect, it } from "vitest";
import {
  canonicalizeJcs,
  computeTreeDigest,
  decodeBundle,
  digestManifest,
  encodeBundle,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  verifyRepository,
  type InceptionManifestUnsigned,
  type SignedArtifact,
} from "../src/index.js";

const FIXED_ED25519_PKCS8_HEX =
  "302e020100300506032b657004220420" +
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

function hexToU8(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

describe("Deterministic Parity Fixture (Node 24)", () => {
  it("produces deterministic JCS, SHA-256, Ed25519 signature, and bundle verification", async () => {
    const pkcs8 = hexToU8(FIXED_ED25519_PKCS8_HEX);
    const privKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8.buffer as ArrayBuffer,
      "Ed25519",
      true,
      ["sign"],
    );
    const jwk = await crypto.subtle.exportKey("jwk", privKey);
    expect(typeof jwk.x).toBe("string");

    const blob = utf8Encode("# Bedstone Parity Canon\n");
    const blobSha = await sha256Hex(blob);
    const tree = {
      "canon/parity.md": { sha256: blobSha, size: blob.byteLength, mode: "100644" },
    };
    const td = await computeTreeDigest(tree);
    expect(td.ok).toBe(true);
    if (!td.ok) return;

    const inceptionUnsigned: InceptionManifestUnsigned = {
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
            public_key: jwk.x!,
            roles: ["promoter", "steward", "contributor", "stage"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      initial_tree: tree,
      tree_digest: td.value,
    };

    const sig1 = await signArtifactEd25519(privKey, "founder", inceptionUnsigned);
    const sig2 = await signArtifactEd25519(privKey, "founder", inceptionUnsigned);
    expect(sig1.ok && sig2.ok).toBe(true);
    if (!sig1.ok || !sig2.ok) return;
    expect(sig1.value.signature).toBe(sig2.value.signature);

    const inception: SignedArtifact = { ...inceptionUnsigned, signatures: [sig1.value] };
    const digest = await digestManifest(inception as unknown as Record<string, unknown>);
    expect(digest.ok).toBe(true);

    const bundle = await encodeBundle({
      artifacts: [inception],
      blobs: new Map([[blobSha, blob]]),
    });
    expect(bundle.ok).toBe(true);
    if (!bundle.ok) return;

    const decoded = await decodeBundle(bundle.value);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;

    const verified = await verifyRepository(
      {
        expectedBedstoneId: decoded.value.bedstoneId,
        artifacts: decoded.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      { ports: { blobs: decoded.value.blobStore }, verifyBlobs: true },
    );
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;
    expect(canonicalizeJcs(verified.value).ok).toBe(true);
  });
});
