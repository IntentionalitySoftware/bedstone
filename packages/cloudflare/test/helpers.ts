import {
  buildWebAuthnChallenge,
  bytesToBase64Url,
  computeTreeDigest,
  digestManifest,
  generateEd25519KeyPair,
  p1363ToDerSignature,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  type FileEntry,
  type FileTree,
  type GeneratedEd25519KeyPair,
  type P256PublicKeyJwk,
  type UnsignedArtifact,
  type WebAuthnEs256Signature,
} from "@bedstone/core";
import { issueCapabilityTokenHs256 } from "../src/tokens.js";
import type { CapabilityScope } from "../src/types.js";

export const TEST_HMAC_SECRET = "bedstone-test-hmac-secret-key-v0-2026";

export interface GeneratedP256KeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicKeyRawBase64Url: string;
  readonly publicKeySpkiBase64Url: string;
  readonly publicKeyJwk: P256PublicKeyJwk;
}

export async function generateP256KeyPair(): Promise<GeneratedP256KeyPair> {
  const pair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey));
  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as {
    x?: string;
    y?: string;
  };
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyRawBase64Url: bytesToBase64Url(raw),
    publicKeySpkiBase64Url: bytesToBase64Url(spki),
    publicKeyJwk: {
      kty: "EC",
      crv: "P-256",
      x: jwk.x!,
      y: jwk.y!,
    },
  };
}

export interface WebAuthnSignOptions {
  readonly rpId: string;
  readonly signerId: string;
  readonly credentialId?: string;
  readonly origin?: string;
  readonly up?: boolean;
  readonly uv?: boolean;
  readonly be?: boolean;
  readonly signCount?: number;
  readonly signatureFormat?: "der" | "p1363";
}

export async function signArtifactWebAuthn(
  privateKey: CryptoKey,
  manifest: UnsignedArtifact,
  opts: WebAuthnSignOptions,
): Promise<WebAuthnEs256Signature> {
  const digestRes = await digestManifest(
    manifest as unknown as Record<string, unknown>,
  );
  if (!digestRes.ok) throw new Error(digestRes.error.message);
  const challengeRes = buildWebAuthnChallenge(digestRes.value);
  if (!challengeRes.ok) throw new Error(challengeRes.error.message);

  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", utf8Encode(opts.rpId)),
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
    type: "webauthn.get",
    challenge: challengeRes.value.base64url,
    origin: opts.origin ?? `https://${opts.rpId}`,
    crossOrigin: false,
  };
  const clientDataBytes = utf8Encode(JSON.stringify(clientDataObj));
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

  let finalSig = sigP1363;
  if ((opts.signatureFormat ?? "der") === "der") {
    const der = p1363ToDerSignature(sigP1363);
    if (!der.ok) throw new Error(der.error.message);
    finalSig = der.value;
  }

  return {
    algorithm: "webauthn-es256",
    signer_id: opts.signerId,
    ...(opts.credentialId ? { credential_id: opts.credentialId } : {}),
    authenticator_data: bytesToBase64Url(authData),
    client_data_json: bytesToBase64Url(clientDataBytes),
    signature: bytesToBase64Url(finalSig),
  };
}

export async function mustSignEd25519(
  pair: GeneratedEd25519KeyPair,
  signerId: string,
  manifest: UnsignedArtifact,
) {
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

export function makeLargeTextBlob(label: string, minBytes = 75_000): Uint8Array {
  const line = `# SeedSpec[${label}] invariant=strict-dag spillover-marker-${label}\n`;
  const repeats = Math.ceil(minBytes / line.length) + 1;
  return utf8Encode(line.repeat(repeats));
}

export async function mintTestToken(
  bedstoneId: string,
  scopes: readonly CapabilityScope[],
  opts?: { readonly keyId?: string; readonly ttlMs?: number; readonly nowMs?: number; readonly repoKey?: string },
): Promise<string> {
  const res = await issueCapabilityTokenHs256(
    {
      bedstoneId,
      scopes,
      keyId: opts?.keyId ?? "test-key",
      ttlMs: opts?.ttlMs ?? 30_000,
      nowMs: opts?.nowMs,
      ...(opts?.repoKey !== undefined ? { repoKey: opts.repoKey } : {}),
    },
    TEST_HMAC_SECRET,
  );
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

export { generateEd25519KeyPair };
