import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  bytesToBase64Url,
  canonicalizeJcs,
  digestManifest,
  sha256Hex,
} from "../src/index.js";

describe("RFC 8785 Canonical JSON (JCS)", () => {
  it("sorts object keys strictly by UTF-16 code units (RFC 8785 §3.2.3)", () => {
    // In UTF-16: \r (0x000D) < "1" (0x0031) < \u0080 (0x0080) < "€" (0x20AC)
    // < "😀" (surrogate pair 0xD83D 0xDE00) < \uFB33 (0xFB33)
    // Note: UTF-8 / code point order would incorrectly place \uFB33 before "😀"!
    const input = {
      "\ufb33": "hebrew-dagesh",
      "😀": "grinning-face",
      "€": "euro",
      "\u0080": "control-80",
      "1": "digit-one",
      "\r": "carriage-return",
    };

    const res = canonicalizeJcs(input);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value).toBe(
      '{"\\r":"carriage-return","1":"digit-one","\u0080":"control-80","€":"euro","😀":"grinning-face","\ufb33":"hebrew-dagesh"}',
    );
  });

  it("serializes ES6 numbers per RFC 8785 §3.2.2.3 test vectors", () => {
    const vectors: Array<[number, string]> = [
      [0, "0"],
      [-0, "0"],
      [1e20, "100000000000000000000"],
      [1e21, "1e+21"],
      [0.000001, "0.000001"],
      [0.0000001, "1e-7"],
      [333333333.33333329, "333333333.3333333"],
      [1e30, "1e+30"],
      [4.5, "4.5"],
      [2e-3, "0.002"],
      [0.000000000000000000000000001, "1e-27"],
      [Number.MAX_SAFE_INTEGER, "9007199254740991"],
      [-9007199254740991, "-9007199254740991"],
    ];

    for (const [num, expected] of vectors) {
      const res = canonicalizeJcs(num);
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.value).toBe(expected);
      }
    }
  });

  it("escapes control chars with lowercase hex and preserves literal / and Unicode", () => {
    const input = {
      slash: "https://bedstone.dev/a/b",
      controls: "\u0000\u0007\b\t\n\u000b\f\r\u001f",
      quotes: '"\\',
      unicode: "café 日本語 🚀",
    };
    const res = canonicalizeJcs(input);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.value).toBe(
      '{"controls":"\\u0000\\u0007\\b\\t\\n\\u000b\\f\\r\\u001f","quotes":"\\"\\\\","slash":"https://bedstone.dev/a/b","unicode":"café 日本語 🚀"}',
    );
  });

  it("omits undefined object properties while rejecting top-level/array undefined and non-finite numbers", () => {
    const withOpt = canonicalizeJcs({ b: 1, a: undefined, c: null });
    expect(withOpt).toEqual({ ok: true, value: '{"b":1,"c":null}' });

    for (const bad of [
      Number.NaN,
      Number.POSITIVE_INFINITY,
      Number.NEGATIVE_INFINITY,
      undefined,
      [1, undefined],
      { x: Number.NaN },
      { x: Number.POSITIVE_INFINITY },
      "\ud800",
      "\udc00",
      new Date(),
      BigInt(1),
    ]) {
      const res = canonicalizeJcs(bad);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe("InvalidManifest");
      }
    }

    const circular: Record<string, unknown> = { a: 1 };
    circular["self"] = circular;
    const circRes = canonicalizeJcs(circular);
    expect(circRes.ok).toBe(false);
    if (!circRes.ok) {
      expect(circRes.error.code).toBe("InvalidManifest");
    }
  });

  it("digestManifest strips signatures and equals sha256(utf8(jcs(unsigned)))", async () => {
    const unsigned = { z: 1, a: { d: true, b: [3, 2, 1] } };
    const signed = {
      ...unsigned,
      signatures: [{ algorithm: "ed25519", signer_id: "x", signature: "AA" }],
    };

    const d1 = await digestManifest(unsigned);
    const d2 = await digestManifest(signed);
    expect(d1.ok).toBe(true);
    expect(d2.ok).toBe(true);
    if (!d1.ok || !d2.ok) return;
    expect(d1.value).toBe(d2.value);

    const jcs = canonicalizeJcs(unsigned);
    expect(jcs.ok).toBe(true);
    if (!jcs.ok) return;
    expect(d1.value).toBe(await sha256Hex(jcs.value));
  });

  it("strictly round-trips base64url and rejects invalid padding/chars", () => {
    for (const len of [0, 1, 2, 3, 31, 32, 33, 64, 65]) {
      const bytes = new Uint8Array(len);
      for (let i = 0; i < len; i++) bytes[i] = (i * 37 + 13) & 0xff;
      const encoded = bytesToBase64Url(bytes);
      expect(encoded.includes("=")).toBe(false);
      const decoded = base64UrlToBytes(encoded);
      expect(decoded.ok).toBe(true);
      if (decoded.ok) {
        expect(decoded.value).toEqual(bytes);
      }
    }
    expect(base64UrlToBytes("abc=").ok).toBe(false);
    expect(base64UrlToBytes("a").ok).toBe(false);
    expect(base64UrlToBytes("ab+cd").ok).toBe(false);
  });
});
