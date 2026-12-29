import {
  buildWebAuthnChallenge,
  bytesToBase64Url,
  computeTreeDigest,
  digestManifest,
  exportEcdsaP256PublicKeyJwk,
  generateEd25519KeyPair,
  p1363ToDerSignature,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  type EcdsaP256PublicKeyJwk,
  type Ed25519Signature,
  type FileEntry,
  type FileTree,
  type GeneratedEd25519KeyPair,
  type UnsignedArtifact,
  type WebAuthnEs256Signature,
} from "../../packages/core/dist/index.js";
import type { SeededPrng } from "./prng.js";

export interface GeneratedP256KeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicKeyJwk: EcdsaP256PublicKeyJwk;
}

export async function generateP256KeyPair(): Promise<GeneratedP256KeyPair> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const publicKeyJwk = await exportEcdsaP256PublicKeyJwk(pair.publicKey);
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyJwk,
  };
}

export interface WebAuthnSignOptions {
  readonly rpId: string;
  readonly signerId: string;
  readonly origin?: string;
  readonly up?: boolean;
  readonly uv?: boolean;
  readonly be?: boolean;
  readonly signCount?: number;
  readonly signatureFormat?: "der" | "p1363";
  readonly overrideChallenge?: string;
  readonly overrideType?: string;
}

export async function signArtifactWebAuthn(
  privateKey: CryptoKey,
  manifest: UnsignedArtifact | Record<string, unknown>,
  opts: WebAuthnSignOptions,
): Promise<WebAuthnEs256Signature> {
  const digestRes = await digestManifest(manifest as Record<string, unknown>);
  if (!digestRes.ok) throw new Error(digestRes.error.message);
  return signDigestWebAuthn(privateKey, digestRes.value, opts);
}

export async function signDigestWebAuthn(
  privateKey: CryptoKey,
  artifactDigest: string,
  opts: WebAuthnSignOptions,
): Promise<WebAuthnEs256Signature> {
  const challengeRes = buildWebAuthnChallenge(artifactDigest);
  if (!challengeRes.ok) throw new Error(challengeRes.error.message);

  const rpIdBytes = new Uint8Array(utf8Encode(opts.rpId));
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", rpIdBytes),
  );
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);

  let flags = 0;
  if (opts.up ?? true) flags |= 0x01;
  if (opts.uv ?? true) flags |= 0x04;
  if (opts.be ?? false) flags |= 0x08;
  authData[32] = flags;

  new DataView(authData.buffer).setUint32(33, opts.signCount ?? 1, false);

  const clientDataObj = {
    type: opts.overrideType ?? "webauthn.get",
    challenge: opts.overrideChallenge ?? challengeRes.value.base64url,
    origin: opts.origin ?? `https://${opts.rpId}`,
    crossOrigin: false,
  };
  const clientDataBytes = new Uint8Array(utf8Encode(JSON.stringify(clientDataObj)));
  const clientDataHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", clientDataBytes),
  );

  const payload = new Uint8Array(authData.length + clientDataHash.length);
  payload.set(authData, 0);
  payload.set(clientDataHash, authData.length);

  const sigP1363 = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      payload,
    ),
  );

  let finalSig: Uint8Array = sigP1363;
  if ((opts.signatureFormat ?? "der") === "der") {
    const der = p1363ToDerSignature(sigP1363);
    if (!der.ok) throw new Error(der.error.message);
    finalSig = der.value;
  }

  return {
    algorithm: "webauthn-es256",
    signer_id: opts.signerId,
    authenticator_data: bytesToBase64Url(authData),
    client_data_json: bytesToBase64Url(clientDataBytes),
    signature: bytesToBase64Url(finalSig),
  };
}

export async function mustSignEd25519(
  pair: GeneratedEd25519KeyPair,
  signerId: string,
  manifest: UnsignedArtifact | Record<string, unknown>,
): Promise<Ed25519Signature> {
  const res = await signArtifactEd25519(pair.privateKey, signerId, manifest);
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

export async function makeTreeWithBlobs(
  files: Record<string, string | Uint8Array>,
): Promise<{
  readonly tree: FileTree;
  readonly treeDigest: string;
  readonly blobs: Record<string, Uint8Array>;
}> {
  const tree: Record<string, FileEntry> = {};
  const blobs: Record<string, Uint8Array> = {};
  for (const [path, content] of Object.entries(files)) {
    const bytes = typeof content === "string" ? utf8Encode(content) : content;
    const sha256 = await sha256Hex(bytes);
    tree[path] = { sha256, size: bytes.byteLength, mode: "100644" };
    blobs[sha256] = bytes;
  }
  const tdRes = await computeTreeDigest(tree);
  if (!tdRes.ok) throw new Error(tdRes.error.message);
  return { tree, treeDigest: tdRes.value, blobs };
}

export function makeSyntheticTree(fileCount: number, prng: SeededPrng): FileTree {
  const tree: Record<string, FileEntry> = {};
  const dirs = ["canon", "specs", "policies", "observers", "packs", "reviews"];
  for (let i = 0; i < fileCount; i++) {
    const dir = dirs[i % dirs.length]!;
    const sub = `g${String(Math.floor(i / 50)).padStart(2, "0")}`;
    const path = `${dir}/${sub}/doc-${String(i).padStart(4, "0")}.md`;
    tree[path] = {
      sha256: prng.hex(64),
      size: prng.range(128, 32768),
      mode: i % 17 === 0 ? "100755" : "100644",
    };
  }
  return tree;
}

export function makeLargeTextBlob(label: string, minBytes: number): Uint8Array {
  const line = `# BedstoneEval[${label}] invariant=signed-dag-truth marker_${label} quorum=k-of-n\n`;
  const repeats = Math.ceil(minBytes / line.length) + 1;
  const full = utf8Encode(line.repeat(repeats));
  return full.subarray(0, minBytes);
}

export function encodeBlobMapBase64Url(
  blobs: Record<string, Uint8Array>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [sha, bytes] of Object.entries(blobs)) {
    out[sha] = bytesToBase64Url(bytes);
  }
  return out;
}

export { generateEd25519KeyPair };
