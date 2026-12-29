import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildWebAuthnChallenge,
  bytesToBase64Url,
  computeTreeDigest,
  createMemoryBlobStore,
  digestManifest,
  encodeBundle,
  exportEcdsaP256PublicKeyJwk,
  exportEd25519PublicKeyJwk,
  p1363ToDerSignature,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
} from "../dist/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = resolve(__dirname, "./parity-worker.mjs");

async function buildSharedWebAuthnBundle() {
  const ecPair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const ecPubJwk = await exportEcdsaP256PublicKeyJwk(ecPair.publicKey);
  const edPair = await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ]);
  const edPubJwk = await exportEd25519PublicKeyJwk(edPair.publicKey);

  const signWebAuthn = async (manifest, format = "der") => {
    const dRes = await digestManifest(manifest);
    if (!dRes.ok) throw new Error(dRes.error.message);
    const ch = buildWebAuthnChallenge(dRes.value);
    if (!ch.ok) throw new Error(ch.error.message);
    const rpIdHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", utf8Encode("bedstone.dev")),
    );
    const authData = new Uint8Array(37);
    authData.set(rpIdHash, 0);
    authData[32] = 0x05; // UP=1, UV=1, BE=0
    new DataView(authData.buffer).setUint32(33, 7, false);
    const clientData = utf8Encode(
      JSON.stringify({
        type: "webauthn.get",
        challenge: ch.value.base64url,
        origin: "https://bedstone.dev",
      }),
    );
    const clientHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", clientData),
    );
    const payload = new Uint8Array(authData.length + clientHash.length);
    payload.set(authData, 0);
    payload.set(clientHash, authData.length);
    const p1363 = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        ecPair.privateKey,
        payload,
      ),
    );
    const sigBytes =
      format === "der" ? p1363ToDerSignature(p1363).value : p1363;
    return {
      algorithm: "webauthn-es256",
      signer_id: "founder-passkey",
      authenticator_data: bytesToBase64Url(authData),
      client_data_json: bytesToBase64Url(clientData),
      signature: bytesToBase64Url(sigBytes),
    };
  };

  const b0 = utf8Encode("# SeedSpec v0\n");
  const b1 = utf8Encode("# SeedSpec v1 (promoted)\n");
  const sha0 = await sha256Hex(b0);
  const sha1 = await sha256Hex(b1);
  const tree0 = {
    "spec.md": { sha256: sha0, size: b0.byteLength, mode: "100644" },
  };
  const tree1 = {
    "spec.md": { sha256: sha1, size: b1.byteLength, mode: "100644" },
  };
  const td0 = (await computeTreeDigest(tree0)).value;
  const td1 = (await computeTreeDigest(tree1)).value;

  const incU = {
    format: 1,
    kind: "inception",
    signed_at: 1767000000000,
    rp_id: "bedstone.dev",
    allowed_origins: ["https://bedstone.dev"],
    policy: {
      signers: {
        "founder-passkey": {
          id: "founder-passkey",
          algorithm: "webauthn-es256",
          public_key: ecPubJwk,
          roles: ["promoter", "steward", "contributor"],
        },
        "agent-1": {
          id: "agent-1",
          algorithm: "ed25519",
          public_key: edPubJwk,
          roles: ["stage", "contributor"],
          notBefore: 1767000000000,
          notAfter: 1767003600000,
        },
      },
      promotionQuorum: { k: 1, distinctFromAuthor: true },
      deviceBoundOnly: true,
    },
    initial_tree: tree0,
    tree_digest: td0,
  };
  const inc = { ...incU, signatures: [await signWebAuthn(incU, "der")] };
  const incDigest = (await digestManifest(inc)).value;
  const bedstoneId = `bedstone:${incDigest}`;

  const stageU = {
    format: 1,
    kind: "stage",
    bedstone_id: bedstoneId,
    policy_ref: incDigest,
    stage_id: "parity-stage-1",
    base_commit: incDigest,
    parents: [incDigest],
    signed_at: 1767000001000,
    tree: tree1,
    tree_digest: td1,
    summary: "Parity SeedSpec update",
  };
  const stageSig = (
    await signArtifactEd25519(edPair.privateKey, "agent-1", stageU)
  ).value;
  const stage = { ...stageU, signatures: [stageSig] };
  const stageDigest = (await digestManifest(stage)).value;

  const promoU = {
    format: 1,
    kind: "promote",
    bedstone_id: bedstoneId,
    ref: "main",
    parents: [incDigest],
    policy_ref: incDigest,
    signed_at: 1767000002000,
    stage_digest: stageDigest,
    tree_digest: td1,
    message: "Promote parity stage",
  };
  const promo = { ...promoU, signatures: [await signWebAuthn(promoU, "der")] };

  const store = createMemoryBlobStore({ [sha0]: b0, [sha1]: b1 });
  const encoded = await encodeBundle({
    artifacts: [inc, stage, promo],
    blobs: store,
  });
  if (!encoded.ok) throw new Error(encoded.error.message);
  return encoded.value;
}

function runInRuntime(cmd, args, stdin) {
  const proc = spawnSync(cmd, args, {
    input: stdin,
    encoding: "utf8",
    maxBuffer: 10 * 1024 * 1024,
  });
  if (proc.status !== 0) {
    console.error(`[${cmd}] failed (exit ${proc.status}):\n${proc.stderr}`);
    process.exit(1);
  }
  return proc.stdout;
}

const sharedBundle = await buildSharedWebAuthnBundle();

const nodeOut = runInRuntime("node", [WORKER_PATH], sharedBundle);
const bunOut = runInRuntime("bun", [WORKER_PATH], sharedBundle);

if (nodeOut !== bunOut) {
  console.error("CROSS-RUNTIME PARITY FAILURE between Node 24 and Bun!");
  console.error("Node 24 output:", nodeOut);
  console.error("Bun output:    ", bunOut);
  process.exit(1);
}

const parsed = JSON.parse(nodeOut);
console.log("Cross-runtime parity PASSED (Node 24 === Bun byte-for-byte):");
console.log(`  JCS SHA-256:            ${parsed.jcsSha}`);
console.log(`  Det. Inception Digest:  ${parsed.inceptionDigest}`);
console.log(`  Det. Bundle SHA-256:    ${parsed.detBundleSha}`);
console.log(`  Shared Bedstone ID:     ${parsed.sharedBedstoneId}`);
console.log(`  Verified State SHA-256: ${parsed.verifiedStateSha}`);
