import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  canonicalizeJcs,
  computeTreeDigest,
  decodeBundle,
  digestManifest,
  encodeBundle,
  formatBedstoneId,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  verifyRepository,
  type InceptionManifestUnsigned,
  type SignedArtifact,
} from "@bedstone/core";
import { mintTestToken } from "./helpers.js";

// Canonical constants verified byte-for-byte identical in Node 24 & Bun (packages/core/scripts/cross-runtime-parity.mjs)
const EXPECTED_JCS_SHA256 =
  "9a4738be179e9f140cff1f74eb5af5127c80d8f810f5566754be16c5900298cb";
const EXPECTED_DET_INCEPTION_DIGEST =
  "f23abe5edd55d0b1f8ffd3755836b07a5a34fa70dc9379916daf0359c9084cea";
const EXPECTED_DET_BUNDLE_SHA256 =
  "a443fe69be5a63098a761cf046ff0c44ce5d98cc246b147ee8db4bd628243f61";
const EXPECTED_DET_VERIFIED_PROJECTION_SHA256 =
  "e749e212f52a2a90c523677f730e8e58b8829eae13cb2dd0884c9f96a891a1a6";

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

describe("Section 7.4 Cloudflare Workers (workerd) Cross-Runtime Parity", () => {
  it("matches Node 24 and Bun byte-for-byte on RFC 8785 JCS, Ed25519 inception, bundle SHA-256, and verified projection SHA-256", async () => {
    // 1. Canonical JCS RFC 8785 edge-case vector
    const jcsInput = {
      "\ufb33": "hebrew",
      "😀": "surrogate-pair",
      "€": "euro",
      "\u0080": "u80",
      "1": "one",
      "\r": "cr",
      nums: [
        0,
        -0,
        1e20,
        1e21,
        0.000001,
        0.0000001,
        333333333.33333329,
        1e30,
        4.5,
        2e-3,
        1e-27,
      ],
      controls: "\u0000\b\t\n\f\r\u001f\"\\/https://bedstone.dev",
    };
    const jcsRes = canonicalizeJcs(jcsInput);
    expect(jcsRes.ok).toBe(true);
    if (!jcsRes.ok) return;
    expect(await sha256Hex(jcsRes.value)).toBe(EXPECTED_JCS_SHA256);

    // 2. Deterministic RFC 8032 Ed25519 inception + bundle inside workerd
    const pkcs8 = hexToU8(FIXED_ED25519_PKCS8_HEX);
    const privKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8.buffer as ArrayBuffer,
      "Ed25519",
      true,
      ["sign"],
    );
    const jwk = (await crypto.subtle.exportKey("jwk", privKey)) as { x?: string };
    expect(typeof jwk.x).toBe("string");

    const blobBytes = utf8Encode("# Bedstone Parity Canon\n");
    const blobSha = await sha256Hex(blobBytes);
    const tree = {
      "canon/parity.md": {
        sha256: blobSha,
        size: blobBytes.byteLength,
        mode: "100644",
      },
    };
    const tdRes = await computeTreeDigest(tree);
    expect(tdRes.ok).toBe(true);
    if (!tdRes.ok) return;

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
      tree_digest: tdRes.value,
    };
    const sigRes = await signArtifactEd25519(privKey, "founder", inceptionUnsigned);
    expect(sigRes.ok).toBe(true);
    if (!sigRes.ok) return;

    const inception: SignedArtifact = {
      ...inceptionUnsigned,
      signatures: [sigRes.value],
    };
    const digestRes = await digestManifest(
      inception as unknown as Record<string, unknown>,
    );
    expect(digestRes.ok).toBe(true);
    if (!digestRes.ok) return;
    expect(digestRes.value).toBe(EXPECTED_DET_INCEPTION_DIGEST);

    const directBundle = await encodeBundle({
      artifacts: [inception],
      blobs: new Map([[blobSha, blobBytes]]),
    });
    expect(directBundle.ok).toBe(true);
    if (!directBundle.ok) return;
    expect(await sha256Hex(directBundle.value)).toBe(EXPECTED_DET_BUNDLE_SHA256);

    // 3. Round-trip through BedstoneDO inside workerd -> exportBundle() -> verifyRepository()
    const bedstoneId = formatBedstoneId(digestRes.value);
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("parity-do-repo"));
    const token = await mintTestToken(bedstoneId, ["read", "promote"]);

    const incRes = await stub.inception({
      artifact: inception,
      blobs: { [blobSha]: blobBytes },
      token,
    });
    expect(incRes.ok).toBe(true);

    const exported = await stub.exportBundle({ token });
    expect(exported.ok).toBe(true);
    if (!exported.ok) return;
    expect(exported.value.sha256).toBe(EXPECTED_DET_BUNDLE_SHA256);
    expect(exported.value.ndjson).toBe(directBundle.value);

    const decoded = await decodeBundle(exported.value.ndjson);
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

    const projJcs = canonicalizeJcs(verified.value);
    expect(projJcs.ok).toBe(true);
    if (!projJcs.ok) return;
    expect(await sha256Hex(projJcs.value)).toBe(
      EXPECTED_DET_VERIFIED_PROJECTION_SHA256,
    );
  });
});
