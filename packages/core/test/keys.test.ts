import { afterEach, describe, expect, it } from "vitest";
import { codeOf, core, kit, must } from "./world.js";

const SOFTWARE = ["ml-dsa-65", "ecdsa-p384", "ecdsa-p256", "ed25519"] as const;
const DIGEST = "ab".repeat(32);
const { subtle } = globalThis.crypto;

/** Replaces methods of WebCrypto until the test ends. */
function stub(methods: Record<string, unknown>): void {
  for (const [name, value] of Object.entries(methods)) Object.defineProperty(subtle, name, { value, configurable: true, writable: true });
}
afterEach(() => {
  for (const name of Object.getOwnPropertyNames(subtle)) delete (subtle as unknown as Record<string, unknown>)[name];
});

/** What a runtime without ML-DSA does (§21.4). */
function withoutMlDsa(): void {
  const importKey = subtle.importKey.bind(subtle) as (...args: unknown[]) => Promise<CryptoKey>;
  const generateKey = subtle.generateKey.bind(subtle) as (...args: unknown[]) => Promise<CryptoKeyPair>;
  const refuse = (algorithm: unknown): void => {
    if (JSON.stringify(algorithm).includes("ML-DSA")) throw new DOMException("Unrecognized algorithm", "NotSupportedError");
  };
  stub({
    supports: undefined,
    importKey: async (...args: unknown[]) => (refuse(args[2]), importKey(...args)),
    generateKey: async (...args: unknown[]) => (refuse(args[0]), generateKey(...args)),
  });
}

describe("software keys", () => {
  it.each(SOFTWARE)("generates, signs, and verifies with %s", async (type) => {
    const { publicKey, privateKey } = must(await core.generateKeyPair(type));
    const message = core.signingInput(DIGEST);
    const signature = must(await core.signMessage(type, privateKey, message));
    expect(must(await core.verifySignature({ keyType: type, publicKey, signature, message }))).toBe(true);
    expect(must(await core.verifySignature({ keyType: type, publicKey, signature, message: core.signingInput("cd".repeat(32)) }))).toBe(false);
  });

  it("signs an artifact that verifies, with a hybrid key", async () => {
    const primary = must(await core.generateKeyPair("ecdsa-p384"));
    const companion = must(await core.generateKeyPair("ml-dsa-65"));
    const keys: Record<string, core.KeyEntry> = {
      founder: { id: "founder", type: "ecdsa-p384", publicKey: primary.publicKey, companion: { type: "ml-dsa-65", publicKey: companion.publicKey }, roles: ["promoter"] },
    };
    const unsigned: core.Unsigned<core.InceptionArtifact> = {
      version: "0.3", kind: "inception", signedAt: 1, rpId: "example.com", allowedOrigins: ["https://example.com"],
      policy: { keys, promotionQuorum: { k: 1 } }, tree: {}, treeDigest: must(await core.digestJson({})), signers: [{ keyId: "founder" }],
    };
    const { artifact, digest } = must(await core.signManifest(unsigned, [core.createSigner(primary, companion)]));
    const state = must(await core.verifyRepository([{ artifact }]));
    expect(state.repoId).toBe(`bedstone:${digest}`);
    expect(must(await core.keyFingerprint(keys.founder!))).toMatch(/^ecdsa-p384\+ml-dsa-65:[0-9a-f]{64}$/);
  });

  it("writes the challenge for an authenticator", () => {
    const { bytes, base64url } = must(core.webauthnChallenge(DIGEST));
    expect(bytes).toEqual(new Uint8Array(32).fill(0xab));
    expect(base64url).toBe(core.bytesToBase64Url(bytes));
  });
});

describe("runtime support", () => {
  const all = { "ml-dsa-65": true, "ecdsa-p384": true, "ecdsa-p256": true, ed25519: true, "webauthn-es256": true };

  it("finds all five key types", async () => expect(await core.detectKeyTypeSupport()).toEqual(all));

  it("does not ask SubtleCrypto.supports", async () => {
    stub({ supports: () => { throw new TypeError("must not be called"); } });
    expect(await core.detectKeyTypeSupport()).toEqual(all);
    stub({ supports: undefined });
    expect(await core.detectKeyTypeSupport()).toEqual(all);
  });

  it("reports a missing algorithm as unsupported, never as a bad signature", async () => {
    const log = await kit.start({ keys: { founder: { profile: "ml-dsa-65", roles: ["promoter"] } } });
    withoutMlDsa();
    expect(await core.detectKeyTypeSupport()).toEqual({ ...all, "ml-dsa-65": false });
    const result = await core.verifyRepository(kit.items(log));
    expect(result).toMatchObject({ ok: false, error: { code: "UnsupportedAlgorithm", keyType: "ml-dsa-65", operation: "verify" } });
    expect(await core.generateKeyPair("ml-dsa-65")).toMatchObject({ ok: false, error: { code: "UnsupportedAlgorithm", operation: "generateKey" } });
    expect(core.errorClass("UnsupportedAlgorithm")).toBe("environment");
  });

  it("lets any other fault through", async () => {
    const log = await kit.start({ keys: { founder: { profile: "ecdsa-p256", roles: ["promoter"] } } });
    stub({ importKey: async () => { throw new DOMException("broken", "DataError"); } });
    await expect(core.verifyRepository(kit.items(log))).rejects.toThrow("broken");
  });
});

describe("DER conversion", () => {
  const signatures = async (type: "ecdsa-p256" | "ecdsa-p384"): Promise<Uint8Array[]> => {
    const { privateKey } = must(await core.generateKeyPair(type));
    return Promise.all(Array.from({ length: 24 }, async (_, i) => must(core.base64UrlToBytes(must(await core.signMessage(type, privateKey, Uint8Array.of(i)))))));
  };

  it.each(["ecdsa-p256", "ecdsa-p384"] as const)("round-trips %s", async (type) => {
    for (const raw of await signatures(type)) expect(must(core.ecdsaDerToP1363(must(core.ecdsaP1363ToDer(raw)), type))).toEqual(raw);
    const small = new Uint8Array(type === "ecdsa-p256" ? 64 : 96);
    small[small.length / 2 - 1] = 1;
    small[small.length - 1] = 128;
    const der = must(core.ecdsaP1363ToDer(small));
    expect([...der]).toEqual([0x30, 7, 2, 1, 1, 2, 2, 0, 128]);
    expect(must(core.ecdsaDerToP1363(der, type))).toEqual(small);
  });

  const ORDER = { "ecdsa-p256": "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", "ecdsa-p384": "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973" };
  it.each(["ecdsa-p256", "ecdsa-p384"] as const)("refuses malformed DER for %s", (type) => {
    const order = [0, ...must(core.hexToBytes(ORDER[type]))];
    const malformed = {
      empty: [], trailing: [0x30, 6, 2, 1, 1, 2, 1, 1, 0], "short length": [0x30, 5, 2, 1, 1, 2, 1, 1], "wrong tag": [0x31, 6, 2, 1, 1, 2, 1, 1],
      "long-form length": [0x30, 0x81, 6, 2, 1, 1, 2, 1, 1], "redundant zero": [0x30, 7, 2, 2, 0, 1, 2, 1, 1], negative: [0x30, 6, 2, 1, 0x80, 2, 1, 1],
      "zero r": [0x30, 6, 2, 1, 0, 2, 1, 1], "zero s": [0x30, 6, 2, 1, 1, 2, 1, 0], "empty integer": [0x30, 5, 2, 0, 2, 1, 1], "third integer": [0x30, 9, 2, 1, 1, 2, 1, 1, 2, 1, 1],
      "r equal to the order": [0x30, 5 + order.length, 2, order.length, ...order, 2, 1, 1],
    };
    for (const [name, bytes] of Object.entries(malformed)) expect([name, codeOf(core.ecdsaDerToP1363(Uint8Array.from(bytes), type))]).toEqual([name, "InvalidManifest"]);
  });
});
