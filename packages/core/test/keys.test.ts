import { afterEach, describe, expect, it } from "vitest";
import { codeOf, core, kit, must } from "./world.js";

const SOFTWARE = ["ml-dsa-65", "ecdsa-p384", "ecdsa-p256", "ed25519"] as const;
const DIGEST = "ab".repeat(32);
const { subtle } = globalThis.crypto;

/** Replaces methods of WebCrypto until the test ends. */
function stub(methods: Record<string, unknown>): void {
  for (const [name, value] of Object.entries(methods)) Object.defineProperty(subtle, name, { value, configurable: true, writable: true });
}
const nativeCrypto = Object.getOwnPropertyDescriptor(globalThis, "crypto")!;

/** What a page has that is not a secure context: `crypto` without `subtle`. */
function withoutSubtle(crypto: object | undefined): void {
  Object.defineProperty(globalThis, "crypto", { value: crypto, configurable: true, writable: true });
}
afterEach(() => {
  Object.defineProperty(globalThis, "crypto", nativeCrypto);
  core.setCryptoProvider(undefined);
  for (const name of Object.getOwnPropertyNames(subtle)) delete (subtle as unknown as Record<string, unknown>)[name];
});

/** What a runtime without ML-DSA does (§21.4). */
function withoutMlDsa(refusal: () => Error = () => new DOMException("Unrecognized algorithm", "NotSupportedError")): void {
  const importKey = subtle.importKey.bind(subtle) as (...args: unknown[]) => Promise<CryptoKey>;
  const generateKey = subtle.generateKey.bind(subtle) as (...args: unknown[]) => Promise<CryptoKeyPair>;
  const refuse = (algorithm: unknown): void => {
    if (JSON.stringify(algorithm).includes("ML-DSA")) throw refusal();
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

  const unsupported = (keyType: string) => ({ ok: false, error: { code: "UnsupportedAlgorithm", keyType, operation: "verify" } });
  const webIdlError = () => new TypeError("Failed to execute 'importKey' on 'SubtleCrypto': The provided value 'raw-public' is not a valid enum value of type KeyFormat.");

  it("reports a key format that the browser's WebIDL does not know as unsupported", async () => {
    const log = await kit.start({ keys: { founder: { profile: "ml-dsa-65", roles: ["promoter"] } } });
    const classical = await kit.start({ keys: { founder: { profile: "ecdsa-p384", roles: ["promoter"] } } });
    withoutMlDsa(webIdlError);
    expect(await core.detectKeyTypeSupport()).toEqual({ ...all, "ml-dsa-65": false });
    expect(await core.verifyRepository(kit.items(log))).toMatchObject(unsupported("ml-dsa-65"));
    expect(await core.verifyCandidate(undefined, log.entries[0].artifact)).toMatchObject(unsupported("ml-dsa-65"));
    expect(codeOf(await core.verifyRepository(kit.items(classical)))).toBe("ok");
  });

  it.each([["crypto without subtle", {}], ["no crypto at all", undefined]])("reports every key type as unsupported with %s", async (_, crypto) => {
    const logs = await Promise.all(SOFTWARE.map(async (profile) => [profile, await kit.start({ keys: { founder: { profile, roles: ["promoter"] } } })] as const));
    withoutSubtle(crypto);
    expect(await core.detectKeyTypeSupport()).toEqual(Object.fromEntries(Object.keys(all).map((type) => [type, false])));
    for (const [type, log] of logs) {
      expect(await core.verifyRepository(kit.items(log))).toMatchObject(unsupported(type));
      expect(await core.verifyCandidate(undefined, log.entries[0].artifact)).toMatchObject(unsupported(type));
    }
    expect(await core.generateKeyPair("ed25519")).toMatchObject({ ok: false, error: { code: "UnsupportedAlgorithm", operation: "generateKey" } });
  });

  it("hashes the same with and without WebCrypto", async () => {
    const inputs = [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000, 70_000].map((length) => Uint8Array.from({ length }, (_, i) => (i * 31 + length) & 255));
    const native = await Promise.all(inputs.map((input) => core.sha256Hex(input)));
    withoutSubtle({});
    expect(await Promise.all(inputs.map((input) => core.sha256Hex(input)))).toEqual(native);
    expect(await core.sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("lets any other fault through", async () => {
    const log = await kit.start({ keys: { founder: { profile: "ecdsa-p256", roles: ["promoter"] } } });
    stub({ importKey: async () => { throw new DOMException("broken", "DataError"); } });
    await expect(core.verifyRepository(kit.items(log))).rejects.toThrow("broken");
  });
});

describe("setCryptoProvider", () => {
  const start = (profile: string) => kit.start({ keys: { founder: { profile, roles: ["promoter"] } } });
  /** A provider that answers with the real WebCrypto, as it was before a test took it away. */
  const delegate = (calls: string[]): core.CryptoProvider => {
    const { importKey, verify } = subtle;
    return {
      async verify(keyType, publicKey, signature, message) {
        calls.push(keyType);
        const params = { "ml-dsa-65": ["raw-public", "ML-DSA-65", "ML-DSA-65"], "ecdsa-p256": ["raw", { name: "ECDSA", namedCurve: "P-256" }, { name: "ECDSA", hash: "SHA-256" }] } as Record<string, any[]>;
        const known = params[keyType];
        if (!known) return undefined;
        const key = await importKey.call(subtle, known[0], publicKey as BufferSource, known[1], false, ["verify"]);
        return verify.call(subtle, known[2], key, signature as BufferSource, message as BufferSource);
      },
    };
  };

  it("is not asked while WebCrypto can verify", async () => {
    const log = await start("ml-dsa-65");
    core.setCryptoProvider({ verify: () => { throw new Error("must not be called"); } });
    expect(codeOf(await core.verifyRepository(kit.items(log)))).toBe("ok");
    expect(await core.detectKeyTypeSupport()).toMatchObject({ "ml-dsa-65": true });
  });

  it("verifies the type that the runtime lacks, and only that", async () => {
    const log = await start("ecdsa-p384+ml-dsa-65");
    const calls: string[] = [];
    const provider = delegate(calls);
    withoutMlDsa();
    expect(codeOf(await core.verifyRepository(kit.items(log)))).toBe("UnsupportedAlgorithm");
    expect(core.setCryptoProvider(provider)).toBeUndefined();
    expect(core.setCryptoProvider(provider)).toBe(provider);
    expect(await core.detectKeyTypeSupport()).toMatchObject({ "ml-dsa-65": true });
    expect(codeOf(await core.verifyRepository(kit.items(log)))).toBe("ok");
    expect(new Set(calls)).toEqual(new Set(["ml-dsa-65"]));
  });

  it("turns a refused signature into SignatureInvalid, and no answer into UnsupportedAlgorithm", async () => {
    const log = await start("ml-dsa-65");
    withoutMlDsa();
    for (const [answer, code] of [[false, "SignatureInvalid"], [undefined, "UnsupportedAlgorithm"], [true, "ok"]] as const) {
      core.setCryptoProvider({ verify: () => answer });
      expect(codeOf(await core.verifyRepository(kit.items(log)))).toBe(code);
    }
    core.setCryptoProvider(undefined);
    expect(codeOf(await core.verifyRepository(kit.items(log)))).toBe("UnsupportedAlgorithm");
  });

  it("is never asked about a key or signature that fails a static check", async () => {
    withoutSubtle({});
    core.setCryptoProvider({ verify: () => true });
    const signature = core.bytesToBase64Url(new Uint8Array(64));
    for (const [keyType, length] of [["ed25519", 31], ["ecdsa-p256", 64], ["ml-dsa-65", 1951]] as const) {
      expect(codeOf(await core.verifySignature({ keyType, publicKey: core.bytesToBase64Url(new Uint8Array(length)), signature, message: new Uint8Array() }))).toBe("InvalidManifest");
    }
  });

  it("gets the bytes an authenticator signed for a passkey", async () => {
    const log = await start("webauthn-es256");
    const calls: string[] = [];
    const provider = delegate(calls);
    withoutSubtle({});
    expect(codeOf(await core.verifyRepository(kit.items(log)))).toBe("UnsupportedAlgorithm");
    core.setCryptoProvider(provider);
    expect(codeOf(await core.verifyRepository(kit.items(log)))).toBe("ok");
    expect(calls).toEqual(["ecdsa-p256"]);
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
