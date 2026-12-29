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
  type FileEntry,
  type FileTree,
  type GeneratedEd25519KeyPair,
  type UnsignedArtifact,
  type WebAuthnEs256Signature,
} from "../src/index.js";

export interface GeneratedP256KeyPair {
  readonly publicKey: CryptoKey;
  readonly privateKey: CryptoKey;
  readonly publicKeyJwk: EcdsaP256PublicKeyJwk;
  readonly publicKeyRawBase64Url: string;
  readonly publicKeySpkiBase64Url: string;
}

export async function generateP256KeyPair(): Promise<GeneratedP256KeyPair> {
  const pair = (await globalThis.crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const publicKeyJwk = await exportEcdsaP256PublicKeyJwk(pair.publicKey);
  const raw = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("raw", pair.publicKey),
  );
  const spki = new Uint8Array(
    await globalThis.crypto.subtle.exportKey("spki", pair.publicKey),
  );
  return {
    publicKey: pair.publicKey,
    privateKey: pair.privateKey,
    publicKeyJwk,
    publicKeyRawBase64Url: bytesToBase64Url(raw),
    publicKeySpkiBase64Url: bytesToBase64Url(spki),
  };
}

export interface WebAuthnSignOptions {
  readonly rpId: string;
  readonly signerId: string;
  readonly credentialId?: string;
  readonly origin?: string;
  readonly type?: string;
  readonly up?: boolean;
  readonly uv?: boolean;
  readonly be?: boolean;
  readonly bs?: boolean;
  readonly signCount?: number;
  readonly signatureFormat?: "der" | "p1363";
  readonly overrideChallenge?: string;
}

export async function buildWebAuthnAssertionForDigest(
  privateKey: CryptoKey,
  artifactDigest: string,
  opts: WebAuthnSignOptions,
): Promise<WebAuthnEs256Signature> {
  const challengeRes = buildWebAuthnChallenge(artifactDigest);
  if (!challengeRes.ok) {
    throw new Error(`Invalid digest in test helper: ${challengeRes.error.message}`);
  }

  const rpIdHash = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", utf8Encode(opts.rpId)),
  );
  const authData = new Uint8Array(37);
  authData.set(rpIdHash, 0);

  let flags = 0;
  if (opts.up ?? true) flags |= 0x01;
  if (opts.uv ?? true) flags |= 0x04;
  if (opts.be ?? false) flags |= 0x08;
  if (opts.bs ?? false) flags |= 0x10;
  authData[32] = flags;

  const view = new DataView(authData.buffer);
  view.setUint32(33, opts.signCount ?? 1, false);

  const clientDataObj = {
    type: opts.type ?? "webauthn.get",
    challenge: opts.overrideChallenge ?? challengeRes.value.base64url,
    origin: opts.origin ?? `https://${opts.rpId}`,
    crossOrigin: false,
  };
  const clientDataBytes = utf8Encode(JSON.stringify(clientDataObj));
  const clientDataHash = new Uint8Array(
    await globalThis.crypto.subtle.digest("SHA-256", clientDataBytes),
  );

  const signedPayload = new Uint8Array(authData.length + clientDataHash.length);
  signedPayload.set(authData, 0);
  signedPayload.set(clientDataHash, authData.length);

  const sigP1363 = new Uint8Array(
    await globalThis.crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      privateKey,
      signedPayload,
    ),
  );

  let finalSigBytes = sigP1363;
  if ((opts.signatureFormat ?? "der") === "der") {
    const derRes = p1363ToDerSignature(sigP1363);
    if (!derRes.ok) {
      throw new Error(derRes.error.message);
    }
    finalSigBytes = derRes.value;
  }

  return {
    algorithm: "webauthn-es256",
    signer_id: opts.signerId,
    ...(opts.credentialId ? { credential_id: opts.credentialId } : {}),
    authenticator_data: bytesToBase64Url(authData),
    client_data_json: bytesToBase64Url(clientDataBytes),
    signature: bytesToBase64Url(finalSigBytes),
  };
}

export async function signArtifactWebAuthn(
  privateKey: CryptoKey,
  manifest: UnsignedArtifact,
  opts: WebAuthnSignOptions,
): Promise<WebAuthnEs256Signature> {
  const digestRes = await digestManifest(
    manifest as unknown as Record<string, unknown>,
  );
  if (!digestRes.ok) {
    throw new Error(digestRes.error.message);
  }
  return buildWebAuthnAssertionForDigest(privateKey, digestRes.value, opts);
}

export async function makeBlobEntry(
  content: string | Uint8Array,
  mode = "100644",
): Promise<{ readonly bytes: Uint8Array; readonly entry: FileEntry }> {
  const bytes = typeof content === "string" ? utf8Encode(content) : content;
  const sha256 = await sha256Hex(bytes);
  return {
    bytes,
    entry: {
      sha256,
      size: bytes.byteLength,
      mode,
    },
  };
}

export async function makeTreeWithBlobs(
  files: Record<string, string | Uint8Array>,
): Promise<{
  readonly tree: FileTree;
  readonly treeDigest: string;
  readonly blobs: Map<string, Uint8Array>;
}> {
  const tree: Record<string, FileEntry> = {};
  const blobs = new Map<string, Uint8Array>();
  for (const [path, content] of Object.entries(files)) {
    const { bytes, entry } = await makeBlobEntry(content);
    tree[path] = entry;
    blobs.set(entry.sha256, bytes);
  }
  const tdRes = await computeTreeDigest(tree);
  if (!tdRes.ok) {
    throw new Error(tdRes.error.message);
  }
  return { tree, treeDigest: tdRes.value, blobs };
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

export { generateEd25519KeyPair };
