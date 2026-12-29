import {
  buildWebAuthnChallenge,
  bytesToBase64Url,
  digestManifest,
  generateEd25519KeyPair,
  p1363ToDerSignature,
  signArtifactEd25519,
  utf8Encode,
  type EcdsaP256PublicKeyJwk,
  type GeneratedEd25519KeyPair,
  type UnsignedArtifact,
  type WebAuthnEs256Signature,
} from "../../../packages/core/dist/index.js";
import { issueCapabilityTokenHs256 } from "../../../packages/cloudflare/dist/tokens.js";
import type { CapabilityScope } from "../../../packages/cloudflare/dist/types.js";

export const SCALE_HMAC_SECRET = "bedstone-seedspec-scale-eval-hmac-secret-2026";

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
  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as {
    x?: string;
    y?: string;
  };
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyJwk: {
      kty: "EC",
      crv: "P-256",
      x: jwk.x!,
      y: jwk.y!,
    },
  };
}

export async function signArtifactWebAuthn(
  privateKey: CryptoKey,
  manifest: UnsignedArtifact,
  opts: {
    readonly rpId: string;
    readonly signerId: string;
    readonly origin?: string;
    readonly signCount: number;
  },
): Promise<WebAuthnEs256Signature> {
  const digestRes = await digestManifest(
    manifest as unknown as Record<string, unknown>,
  );
  if (!digestRes.ok) throw new Error(digestRes.error.message);
  const challengeRes = buildWebAuthnChallenge(digestRes.value);
  if (!challengeRes.ok) throw new Error(challengeRes.error.message);

  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new Uint8Array(utf8Encode(opts.rpId))),
  );
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);
  // UP=1 (0x01), UV=1 (0x04), BE=0 (device-bound)
  authData[32] = 0x05;
  new DataView(authData.buffer).setUint32(33, opts.signCount, false);

  const clientDataObj = {
    type: "webauthn.get",
    challenge: challengeRes.value.base64url,
    origin: opts.origin ?? "https://" + opts.rpId,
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
  const der = p1363ToDerSignature(sigP1363);
  if (!der.ok) throw new Error(der.error.message);

  return {
    algorithm: "webauthn-es256",
    signer_id: opts.signerId,
    authenticator_data: bytesToBase64Url(authData),
    client_data_json: bytesToBase64Url(clientDataBytes),
    signature: bytesToBase64Url(der.value),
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

export async function mintToken(
  bedstoneId: string,
  scopes: readonly CapabilityScope[],
  opts: { readonly keyId: string; readonly ttlMs: number; readonly nowMs: number },
): Promise<string> {
  const res = await issueCapabilityTokenHs256(
    {
      bedstoneId,
      scopes,
      keyId: opts.keyId,
      ttlMs: opts.ttlMs,
      nowMs: opts.nowMs,
    },
    SCALE_HMAC_SECRET,
  );
  if (!res.ok) throw new Error(res.error.message);
  return res.value;
}

export { generateEd25519KeyPair };
