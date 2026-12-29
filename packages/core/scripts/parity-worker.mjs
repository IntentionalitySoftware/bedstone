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
} from "../dist/index.js";

// Fixed RFC 8032 test vector 1 Ed25519 seed wrapped in PKCS#8 DER (48 bytes)
const FIXED_ED25519_PKCS8_HEX =
  "302e020100300506032b657004220420" +
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

function hexToU8(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

const chunks = [];
for await (const chunk of process.stdin) {
  chunks.push(typeof chunk === "string" ? utf8Encode(chunk) : new Uint8Array(chunk));
}
let totalLen = 0;
for (const c of chunks) totalLen += c.byteLength;
const stdinBytes = new Uint8Array(totalLen);
let off = 0;
for (const c of chunks) {
  stdinBytes.set(c, off);
  off += c.byteLength;
}
const sharedBundleNdjson = new TextDecoder("utf-8", { fatal: true }).decode(stdinBytes);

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
if (!jcsRes.ok) throw new Error(jcsRes.error.message);
const jcsSha = await sha256Hex(jcsRes.value);

// 2. Deterministic Ed25519 signing + bundle encoding independently in this runtime
const pkcs8 = hexToU8(FIXED_ED25519_PKCS8_HEX);
const privKey = await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", true, ["sign"]);
const jwk = await crypto.subtle.exportKey("jwk", privKey);
const pubKeyBase64Url = jwk.x;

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
if (!tdRes.ok) throw new Error(tdRes.error.message);

const inceptionUnsigned = {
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
        public_key: pubKeyBase64Url,
        roles: ["promoter", "steward", "contributor", "stage"],
      },
    },
    promotionQuorum: { k: 1 },
  },
  initial_tree: tree,
  tree_digest: tdRes.value,
};
const sig = await signArtifactEd25519(privKey, "founder", inceptionUnsigned);
if (!sig.ok) throw new Error(sig.error.message);
const inception = { ...inceptionUnsigned, signatures: [sig.value] };
const inceptionDigest = await digestManifest(inception);
if (!inceptionDigest.ok) throw new Error(inceptionDigest.error.message);

const detBundle = await encodeBundle({
  artifacts: [inception],
  blobs: new Map([[blobSha, blobBytes]]),
});
if (!detBundle.ok) throw new Error(detBundle.error.message);
const detBundleSha = await sha256Hex(detBundle.value);

// 3. Decode & verify shared WebAuthn + Ed25519 exported bundle
const decoded = await decodeBundle(sharedBundleNdjson);
if (!decoded.ok) {
  throw new Error("decodeBundle failed: " + decoded.error.code + " " + decoded.error.message);
}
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
if (!verified.ok) {
  throw new Error("verifyRepository failed: " + verified.error.code + " " + verified.error.message);
}
const verifiedJcs = canonicalizeJcs(verified.value);
if (!verifiedJcs.ok) throw new Error(verifiedJcs.error.message);
const verifiedStateSha = await sha256Hex(verifiedJcs.value);

const report = canonicalizeJcs({
  jcs: jcsRes.value,
  jcsSha,
  inceptionDigest: inceptionDigest.value,
  detBundleSha,
  sharedBedstoneId: verified.value.bedstoneId,
  sharedArtifactDigests: verified.value.artifacts.map((a) => a.digest),
  verifiedStateSha,
});
if (!report.ok) throw new Error(report.error.message);
process.stdout.write(report.value);
