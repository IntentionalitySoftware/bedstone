import { describe, expect, it } from "vitest";
import { codeOf, core, must } from "./world.js";

const { base64UrlToBytes, bytesToBase64Url, canonicalizeJcs, digestSigned, isDigest, isOriginForRpId, isRefName, isRpId, isTreePath, parseStrictJson, prefixCovers } = core;

describe("canonical JSON", () => {
  it.each([
    [{ b: 1, a: [true, null, "x"] }, '{"a":[true,null,"x"],"b":1}'],
    [{ "\u{1F600}": 1, "\uFF5E": 2 }, '{"\u{1F600}":1,"\uFF5E":2}'],
    [1424953923781206.25, "1424953923781206.2"],
    [[-0, 1e21, 1e-7, 0.1], "[0,1e+21,1e-7,0.1]"],
    ["\u0000\n\u007f\"\\", '"\\u0000\\n\u007f\\"\\\\"'],
  ])("writes %j", (value, text) => expect(must(canonicalizeJcs(value))).toBe(text));

  it("refuses what JSON cannot hold", () => {
    for (const value of [NaN, Infinity, undefined, () => 1, 1n, "\ud800", [undefined], new Date(0)]) expect(canonicalizeJcs(value).ok).toBe(false);
  });

  it("leaves out a member that is undefined", () => expect(must(canonicalizeJcs({ a: undefined, b: 1 }))).toBe('{"b":1}'));

  it("keeps a member named __proto__", () => {
    const value = must(parseStrictJson('{"__proto__":{"a":1}}'));
    expect(must(canonicalizeJcs(value))).toBe('{"__proto__":{"a":1}}');
  });

  it("leaves signatures out of a digest, and nothing else", async () => {
    const digest = must(await digestSigned({ a: 1, signatures: [1] }));
    expect(must(await digestSigned({ a: 1, signatures: [2] }))).toBe(digest);
    expect(must(await digestSigned({ a: 1, signers: [1] }))).not.toBe(digest);
  });
});

describe("strict JSON", () => {
  it.each(['{"a":1,"a":1}', '{"a":{"b":1,"\\u0062":2}}', '"\\ud800"', "1e999", "01", "[1,]", "{} x", "", "\t", '"\u0001"', "nul"])("refuses %s", (text) => expect(codeOf(parseStrictJson(text))).toBe("InvalidManifest"));
  it("accepts ordinary JSON", () => expect(must(parseStrictJson(' {"a":[1.5e3,"\\ud83d\\ude00",null]} '))).toEqual({ a: [1500, "\u{1F600}", null] }));
});

describe("base64url", () => {
  it("round-trips every length", () => {
    for (let length = 0; length < 70; length++) {
      const bytes = Uint8Array.from({ length }, (_, i) => (i * 37 + length) & 255);
      expect(must(base64UrlToBytes(bytesToBase64Url(bytes)))).toEqual(bytes);
    }
  });
  it.each(["AA==", "A", "A+", "A/", "A A", "AA\n", "AB", "AAB"])("refuses %j", (text) => expect(codeOf(base64UrlToBytes(text))).toBe("InvalidManifest"));
});

describe("identifiers", () => {
  it("checks refs, paths, and digests", () => {
    expect(["main", "release/2.4", "ab".repeat(32)].every(isRefName)).toBe(true);
    expect(["policy", "", "-a", "a".repeat(129), "a b"].some(isRefName)).toBe(false);
    expect(["a", "a/b", ".hidden", "a b"].every(isTreePath)).toBe(true);
    expect(["", "/a", "a/", "a//b", "a/../b", ".", "a\\b", "a/__proto__", "a\u0001"].some(isTreePath)).toBe(false);
    expect(isDigest("AB".repeat(32))).toBe(false);
  });

  it("matches prefixes by segment", () => {
    expect(prefixCovers("a", "a")).toBe(true);
    expect(prefixCovers("a", "a/b")).toBe(true);
    expect(prefixCovers("a", "ab")).toBe(false);
  });

  it("checks relying party IDs and origins", () => {
    expect(["example.com", "localhost", "127.0.0.1"].every(isRpId)).toBe(true);
    expect(["example.123", "123", "256.0.0.1", "01.0.0.1", ".a", "a..b", "A.com"].some(isRpId)).toBe(false);
    expect(isOriginForRpId("https://app.example.com:8443", "example.com")).toBe(true);
    for (const origin of ["http://example.com", "https://example.com:443", "https://example.com/", "https://badexample.com", "https://example.com:08443", "https://example.com:65536"]) {
      expect(isOriginForRpId(origin, "example.com")).toBe(false);
    }
    expect(isOriginForRpId("http://localhost:443", "localhost")).toBe(true);
    expect(isOriginForRpId("http://localhost:80", "localhost")).toBe(false);
  });
});
