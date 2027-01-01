import { describe, expect, it } from "vitest";

const message = new TextEncoder().encode("bedstone workerd WebCrypto smoke test");

function flipFirstByte(bytes: ArrayBuffer | Uint8Array): Uint8Array {
  const flipped = new Uint8Array(bytes).slice();
  flipped[0]! ^= 0x01;
  return flipped;
}

// workers-types does not declare ML-DSA or the "raw-public" format yet.
const subtle = crypto.subtle as any;

describe("workerd WebCrypto with webcrypto_modern_algorithms", () => {
  it("runs inside workerd", () => {
    expect((globalThis as any).navigator.userAgent).toBe("Cloudflare-Workers");
  });

  it("generates, exports, signs, and verifies ML-DSA-65", async () => {
    const { publicKey, privateKey } = await subtle.generateKey({ name: "ML-DSA-65" }, true, ["sign", "verify"]);
    const rawPublic: ArrayBuffer = await subtle.exportKey("raw-public", publicKey);
    expect(rawPublic.byteLength).toBe(1_952);

    const signature: ArrayBuffer = await subtle.sign({ name: "ML-DSA-65" }, privateKey, message);
    expect(signature.byteLength).toBe(3_309);

    const imported = await subtle.importKey("raw-public", rawPublic, { name: "ML-DSA-65" }, true, ["verify"]);
    const verify = (sig: BufferSource, data: BufferSource): Promise<boolean> =>
      subtle.verify({ name: "ML-DSA-65" }, imported, sig, data);
    expect(await verify(signature, message)).toBe(true);
    expect(await verify(flipFirstByte(signature), message)).toBe(false);
    expect(await verify(signature, flipFirstByte(message))).toBe(false);
  });

  it("generates, exports, signs, and verifies ECDSA P-384 with SHA-384", async () => {
    const curve = { name: "ECDSA", namedCurve: "P-384" };
    const algorithm = { name: "ECDSA", hash: "SHA-384" };
    const { publicKey, privateKey } = await subtle.generateKey(curve, true, ["sign", "verify"]);
    const rawPublic: ArrayBuffer = await subtle.exportKey("raw", publicKey);
    expect(rawPublic.byteLength).toBe(97);
    expect(new Uint8Array(rawPublic)[0]).toBe(0x04);

    const signature: ArrayBuffer = await subtle.sign(algorithm, privateKey, message);
    expect(signature.byteLength).toBe(96);

    const imported = await subtle.importKey("raw", rawPublic, curve, true, ["verify"]);
    const verify = (sig: BufferSource, data: BufferSource): Promise<boolean> =>
      subtle.verify(algorithm, imported, sig, data);
    expect(await verify(signature, message)).toBe(true);
    expect(await verify(flipFirstByte(signature), message)).toBe(false);
    expect(await verify(signature, flipFirstByte(message))).toBe(false);
  });
});
