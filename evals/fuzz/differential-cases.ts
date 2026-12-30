import {
  base64UrlToBytes,
  BEDSTONE_ERROR_CODES,
  bytesToBase64Url,
  canonicalizeJcs,
  decodeBundle,
  derToP1363Signature,
  digestManifest,
  parseStrictCanonicalJson,
  sha256Hex,
  utf8Encode,
} from "../../packages/core/dist/index.js";
import { SeededPrng } from "../shared/prng.js";
import {
  evaluateV02DifferentialCase,
  type V02DifferentialCase,
  type V02DifferentialSurface,
} from "./v02-differential-cases.js";

const VALID_ERROR_CODES = new Set<string>(BEDSTONE_ERROR_CODES);

export type DifferentialSurface =
  | "jcs"
  | "parse_jcs"
  | "der"
  | "bundle"
  | V02DifferentialSurface;

export interface DifferentialCase {
  readonly id: string;
  readonly surface: DifferentialSurface;
  readonly label: string;
  /** Payload encoded as JSON-safe descriptor so Node, Bun, and workerd receive identical inputs. */
  readonly payload: unknown;
}

export interface DifferentialOutcome {
  readonly id: string;
  readonly surface: DifferentialSurface;
  readonly ok: boolean;
  readonly code: string | null;
  readonly digest: string | null;
  readonly uncaught: string | null;
}

/**
 * Generates a deterministic corpus of tricky JCS, strict JCS parsing,
 * malformed ASN.1 DER, and weird NDJSON bundle framing cases.
 */
export function generateDifferentialCases(
  seed: number,
  randomCountPerSurface = 60,
): DifferentialCase[] {
  const prng = new SeededPrng(seed);
  const cases: DifferentialCase[] = [];

  // ── 1. Tricky JCS objects (UTF-16 surrogates, edge numbers, deep nesting, unusual keys) ──
  const staticJcsVectors: Array<{ label: string; payload: unknown }> = [
    {
      label: "rfc8785-utf16-key-order",
      payload: {
        kind: "raw",
        value: {
          "\r": "Carriage Return",
          "1": "One",
          "\u0080": "Control",
          "\ufb33": "Hebrew Letter Dalet With Dagesh",
          "😀": "Emoji Grinning Face (U+1F600)",
          "\ue000": "Private Use Area",
          "€": "Euro Sign",
          a: "ascii-a",
          A: "ascii-A",
          "": "empty-key",
        },
      },
    },
    {
      label: "edge-numbers",
      payload: {
        kind: "raw",
        value: [
          0,
          1,
          -1,
          Number.MAX_SAFE_INTEGER,
          Number.MIN_SAFE_INTEGER,
          Number.MAX_VALUE,
          Number.MIN_VALUE,
          1e20,
          1e21,
          1e-6,
          1e-7,
          1e-27,
          1e30,
          333333333.33333329,
          4.5,
          2e-3,
          0.000000000000000000000000001,
          123456789012345670000,
        ],
      },
    },
    { label: "negative-zero", payload: { kind: "neg_zero" } },
    { label: "nan-rejected", payload: { kind: "nan" } },
    { label: "pos-infinity-rejected", payload: { kind: "pos_inf" } },
    { label: "neg-infinity-rejected", payload: { kind: "neg_inf" } },
    { label: "lone-high-surrogate-value", payload: { kind: "lone_high_val" } },
    { label: "lone-low-surrogate-value", payload: { kind: "lone_low_val" } },
    { label: "lone-high-surrogate-key", payload: { kind: "lone_high_key" } },
    { label: "swapped-surrogate-pair", payload: { kind: "swapped_surrogate" } },
    {
      label: "valid-surrogate-pairs-and-controls",
      payload: {
        kind: "raw",
        value: {
          controls: "\u0000\u0001\b\t\n\f\r\u001f\"\\/https://bedstone.dev",
          astral: "𝄞🚀𠜎👨‍👩‍👧‍👦",
          bmp_high: "\uffff\ud7ff\ue000",
        },
      },
    },
    { label: "unusual-prototype-keys", payload: { kind: "proto_keys" } },
    { label: "deep-nesting-64", payload: { kind: "deep_nest", depth: 64 } },
    { label: "deep-nesting-127-accepted", payload: { kind: "deep_nest", depth: 127 } },
    { label: "deep-nesting-129-rejected", payload: { kind: "deep_nest", depth: 129 } },
    { label: "deep-nesting-256-rejected", payload: { kind: "deep_nest", depth: 256 } },
    { label: "deep-array-256-rejected", payload: { kind: "deep_array", depth: 256 } },
    { label: "undefined-property-omitted", payload: { kind: "undef_prop" } },
    { label: "undefined-in-array-rejected", payload: { kind: "undef_arr" } },
    { label: "circular-object-rejected", payload: { kind: "circular" } },
  ];

  for (let i = 0; i < staticJcsVectors.length; i++) {
    cases.push({
      id: "jcs-static-" + i,
      surface: "jcs",
      label: staticJcsVectors[i]!.label,
      payload: staticJcsVectors[i]!.payload,
    });
  }

  const weirdKeys = [
    "",
    "0",
    "-0",
    "a",
    "A",
    "__proto__",
    "constructor",
    "toString",
    "valueOf",
    "hasOwnProperty",
    "\u0000",
    "\u001f",
    "\t\n\r",
    "€",
    "😀",
    "𝄞",
    "\ue000",
    "\ufb33",
    "\\",
    "\"",
  ];
  for (let i = 0; i < randomCountPerSurface; i++) {
    const entries: Array<[string, unknown]> = [];
    const seenKeys = new Set<string>();
    const keyCount = prng.range(2, 10);
    for (let k = 0; k < keyCount; k++) {
      const key = prng.bool(0.6)
        ? prng.pick(weirdKeys)
        : prng.ident("k_", prng.range(1, 8));
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      const choice = prng.int(7);
      let val: unknown;
      if (choice === 0) {
        val = prng.next() * Math.pow(10, prng.range(-25, 25)) * (prng.bool() ? 1 : -1);
      } else if (choice === 1) {
        val = prng.range(-1_000_000, 1_000_000);
      } else if (choice === 2) {
        val = prng.pick(["", "😀", "\u0000\b\t\n\f\r", "\"\\/", prng.ident("v_", 12)]);
      } else if (choice === 3) {
        val = prng.bool();
      } else if (choice === 4) {
        val = null;
      } else if (choice === 5) {
        val = [prng.range(-100, 100), prng.pick(weirdKeys), null, true];
      } else {
        val = { nested: prng.range(0, 999), tag: prng.pick(weirdKeys) };
      }
      entries.push([key, val]);
    }
    cases.push({
      id: "jcs-rand-" + i,
      surface: "jcs",
      label: "random-jcs-" + i,
      payload: { kind: "entries", entries },
    });
  }

  // ── 2. Strict JCS JSON parsing edge cases ──
  const parseJcsStrings = [
    '{"a":1,"b":2}',
    '{"b":2,"a":1}',
    '{ "a": 1 }',
    '{"a":1,"a":2}',
    '{"a":-0}',
    '{"a":1.0}',
    '{"a":1e2}',
    '{"a":"\\u0041"}',
    '{"a":"\\uD800"}',
    '{"a":"\\uD83D\\uDE00"}',
    '{"😀":1,"€":2}',
    '{"€":2,"😀":1}',
    '{"__proto__":{"polluted":true}}',
    '{"a":1}\n',
    '{"a":1} trailing',
    "",
    "null",
    "[]",
    '{"a":1e309}',
    '{"a":01}',
    '{"a":'.repeat(129) + "1" + "}".repeat(129),
    '{"a":'.repeat(2500) + "1" + "}".repeat(2500),
  ];
  for (let i = 0; i < parseJcsStrings.length; i++) {
    cases.push({
      id: "parse-jcs-" + i,
      surface: "parse_jcs",
      label: "parse-jcs-" + i,
      payload: parseJcsStrings[i]!,
    });
  }

  // ── 3. Malformed & boundary ASN.1 DER signatures ──
  const nHex = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
  const nMinus1Hex = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";
  const nPlus1Hex = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632552";
  const hexToU8 = (h: string): Uint8Array => {
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(h.slice(i * 2, i * 2 + 2), 16);
    return out;
  };
  const wrapDer = (rHex: string, sHex: string, extraHex = ""): Uint8Array => {
    const r = hexToU8(rHex);
    const s = hexToU8(sHex);
    const extra = extraHex ? hexToU8(extraHex) : new Uint8Array(0);
    const seqLen = 2 + r.length + 2 + s.length + extra.length;
    const out = new Uint8Array(2 + seqLen);
    out[0] = 0x30;
    out[1] = seqLen;
    out[2] = 0x02;
    out[3] = r.length;
    out.set(r, 4);
    out[4 + r.length] = 0x02;
    out[5 + r.length] = s.length;
    out.set(s, 6 + r.length);
    out.set(extra, 6 + r.length + s.length);
    return out;
  };

  const staticDerVectors: Array<{ label: string; bytes: Uint8Array }> = [
    { label: "empty", bytes: new Uint8Array(0) },
    { label: "minimal-valid-1-1", bytes: wrapDer("01", "01") },
    { label: "valid-max-n-minus-1", bytes: wrapDer("00" + nMinus1Hex, "00" + nMinus1Hex) },
    { label: "reject-r-equals-n", bytes: wrapDer("00" + nHex, "01") },
    { label: "reject-s-equals-n", bytes: wrapDer("01", "00" + nHex) },
    { label: "reject-r-equals-n-plus-1", bytes: wrapDer("00" + nPlus1Hex, "01") },
    { label: "reject-r-zero", bytes: wrapDer("00", "01") },
    { label: "reject-s-zero", bytes: wrapDer("01", "00") },
    { label: "reject-negative-r", bytes: wrapDer("80", "01") },
    { label: "reject-negative-s", bytes: wrapDer("01", "ff") },
    { label: "reject-non-minimal-pad-r", bytes: wrapDer("0001", "01") },
    { label: "reject-non-minimal-pad-s", bytes: wrapDer("01", "007f") },
    { label: "valid-minimal-pad-0x80", bytes: wrapDer("0080", "00ff") },
    { label: "reject-trailing-zero-byte", bytes: wrapDer("01", "01", "00") },
    { label: "reject-trailing-extra-outside-seq", bytes: new Uint8Array([...wrapDer("01", "01"), 0x00]) },
    { label: "reject-truncated-seq", bytes: wrapDer("01", "01").slice(0, -1) },
    { label: "reject-indefinite-length", bytes: new Uint8Array([0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00, 0x00]) },
    { label: "reject-long-form-seq-len", bytes: new Uint8Array([0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]) },
    { label: "reject-raw-p1363-64-bytes", bytes: prng.bytes(64) },
    { label: "reject-33-byte-unsigned-int", bytes: wrapDer("0001" + "00".repeat(32), "01") },
    { label: "reject-wrong-outer-tag", bytes: new Uint8Array([0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]) },
    { label: "reject-wrong-r-tag", bytes: new Uint8Array([0x30, 0x06, 0x03, 0x01, 0x01, 0x02, 0x01, 0x01]) },
    { label: "reject-zero-len-int", bytes: new Uint8Array([0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01]) },
  ];

  for (let i = 0; i < staticDerVectors.length; i++) {
    cases.push({
      id: "der-static-" + i,
      surface: "der",
      label: staticDerVectors[i]!.label,
      payload: bytesToBase64Url(staticDerVectors[i]!.bytes),
    });
  }

  for (let i = 0; i < randomCountPerSurface; i++) {
    let bytes: Uint8Array;
    if (prng.bool(0.5)) {
      const rLen = prng.range(1, 33);
      const sLen = prng.range(1, 33);
      const r = prng.bytes(rLen);
      const s = prng.bytes(sLen);
      const total = 2 + rLen + 2 + sLen;
      bytes = new Uint8Array(2 + total);
      bytes[0] = prng.bool(0.9) ? 0x30 : prng.int(256);
      bytes[1] = prng.bool(0.85) ? total : prng.int(256);
      bytes[2] = prng.bool(0.9) ? 0x02 : prng.int(256);
      bytes[3] = prng.bool(0.85) ? rLen : prng.int(256);
      bytes.set(r, 4);
      bytes[4 + rLen] = prng.bool(0.9) ? 0x02 : prng.int(256);
      bytes[5 + rLen] = prng.bool(0.85) ? sLen : prng.int(256);
      bytes.set(s, 6 + rLen);
    } else {
      bytes = prng.bytes(prng.range(0, 90));
    }
    cases.push({
      id: "der-rand-" + i,
      surface: "der",
      label: "random-der-" + i,
      payload: bytesToBase64Url(bytes),
    });
  }

  // ── 4. Weird NDJSON bundle framing ──
  const dummyHash = "a".repeat(64);
  const dummyBedstoneId = "bedstone:" + dummyHash;
  const validHeader = JSON.stringify({
    bedstone_id: dummyBedstoneId,
    format: 1,
    type: "bedstone_bundle",
  });
  const staticBundleVectors: Array<{ label: string; bytes: Uint8Array }> = [
    { label: "empty-bundle", bytes: new Uint8Array(0) },
    { label: "only-newlines", bytes: utf8Encode("\n\n\n") },
    { label: "crlf-header-only", bytes: utf8Encode(validHeader + "\r\n") },
    { label: "utf8-bom-prefix", bytes: new Uint8Array([0xef, 0xbb, 0xbf, ...utf8Encode(validHeader + "\n")]) },
    { label: "invalid-utf8-bytes", bytes: new Uint8Array([0xff, 0xfe, 0x80, 0x0a]) },
    { label: "duplicate-header", bytes: utf8Encode(validHeader + "\n" + validHeader + "\n") },
    {
      label: "non-canonical-header-keys",
      bytes: utf8Encode('{"type":"bedstone_bundle","format":1,"bedstone_id":"' + dummyBedstoneId + '"}\n'),
    },
    {
      label: "header-extra-key",
      bytes: utf8Encode('{"bedstone_id":"' + dummyBedstoneId + '","extra":1,"format":1,"type":"bedstone_bundle"}\n'),
    },
    { label: "unknown-record-type", bytes: utf8Encode(validHeader + '\n{"type":"bogus"}\n') },
    {
      label: "blob-before-header",
      bytes: utf8Encode('{"bytes_b64u":"","sha256":"' + dummyHash + '","size":0,"type":"blob"}\n'),
    },
    {
      label: "blob-size-mismatch",
      bytes: utf8Encode(validHeader + '\n{"bytes_b64u":"QQ","sha256":"' + dummyHash + '","size":99,"type":"blob"}\n'),
    },
    {
      label: "blob-digest-mismatch",
      bytes: utf8Encode(validHeader + '\n{"bytes_b64u":"QQ","sha256":"' + dummyHash + '","size":1,"type":"blob"}\n'),
    },
    {
      label: "blob-bad-base64url",
      bytes: utf8Encode(validHeader + '\n{"bytes_b64u":"!!!","sha256":"' + dummyHash + '","size":2,"type":"blob"}\n'),
    },
    {
      label: "truncated-json-line",
      bytes: utf8Encode(validHeader + '\n{"type":"artifact","digest":"' + dummyHash),
    },
    { label: "nul-byte-line", bytes: utf8Encode(validHeader + "\n\u0000\n") },
    { label: "whitespace-padded-header", bytes: utf8Encode("  " + validHeader + "  \n") },
    { label: "array-json-line", bytes: utf8Encode("[1,2,3]\n") },
    { label: "primitive-json-line", bytes: utf8Encode("42\n") },
  ];

  for (let i = 0; i < staticBundleVectors.length; i++) {
    cases.push({
      id: "bundle-static-" + i,
      surface: "bundle",
      label: staticBundleVectors[i]!.label,
      payload: bytesToBase64Url(staticBundleVectors[i]!.bytes),
    });
  }

  for (let i = 0; i < Math.floor(randomCountPerSurface / 2); i++) {
    const mode = prng.int(4);
    let bytes: Uint8Array;
    if (mode === 0) {
      bytes = prng.bytes(prng.range(1, 200));
    } else if (mode === 1) {
      const junkLine = JSON.stringify({
        type: prng.pick(["bedstone_bundle", "artifact", "blob", "other"]),
        format: prng.pick([0, 1, 2, "1"]),
        bedstone_id: prng.bool() ? dummyBedstoneId : "invalid",
        sha256: prng.hex(prng.pick([32, 64, 65])),
        size: prng.range(-5, 50),
        bytes_b64u: prng.ident("", prng.range(0, 20)),
      });
      bytes = utf8Encode(validHeader + "\n" + junkLine + "\n");
    } else if (mode === 2) {
      const raw = utf8Encode(validHeader + "\n" + validHeader);
      const cut = prng.range(1, raw.length - 1);
      bytes = raw.slice(0, cut);
    } else {
      const line = utf8Encode(validHeader + "\n");
      const mut = new Uint8Array(line);
      const idx = prng.int(mut.length);
      mut[idx] = (mut[idx] ?? 0) ^ (1 << prng.int(8));
      bytes = mut;
    }
    cases.push({
      id: "bundle-rand-" + i,
      surface: "bundle",
      label: "random-bundle-" + i,
      payload: bytesToBase64Url(bytes),
    });
  }

  return cases;
}

function materializeJcsPayload(descriptor: unknown): unknown {
  if (typeof descriptor !== "object" || descriptor === null) return descriptor;
  const d = descriptor as Record<string, unknown>;
  switch (d["kind"]) {
    case "raw":
      return d["value"];
    case "entries": {
      const obj: Record<string, unknown> = {};
      for (const [k, v] of d["entries"] as Array<[string, unknown]>) {
        Object.defineProperty(obj, k, {
          value: v,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      return obj;
    }
    case "neg_zero":
      return { z: -0, arr: [-0, 0] };
    case "nan":
      return { x: Number.NaN };
    case "pos_inf":
      return { x: Number.POSITIVE_INFINITY };
    case "neg_inf":
      return { x: Number.NEGATIVE_INFINITY };
    case "lone_high_val":
      return { s: String.fromCharCode(0xd800) };
    case "lone_low_val":
      return { s: String.fromCharCode(0xdc00) };
    case "lone_high_key": {
      const obj: Record<string, string> = {};
      obj[String.fromCharCode(0xd83d)] = "bad";
      return obj;
    }
    case "swapped_surrogate":
      return { s: String.fromCharCode(0xdc00, 0xd800) };
    case "proto_keys": {
      const obj: Record<string, unknown> = Object.create(null);
      obj["__proto__"] = { a: 1 };
      obj["constructor"] = "ctor";
      obj["toString"] = "str";
      obj["hasOwnProperty"] = true;
      obj["a"] = 0;
      return obj;
    }
    case "deep_nest": {
      const depth = Number(d["depth"] ?? 64);
      let cur: Record<string, unknown> = { leaf: 1 };
      for (let i = 0; i < depth; i++) {
        cur = { n: cur, i };
      }
      return cur;
    }
    case "deep_array": {
      const depth = Number(d["depth"] ?? 64);
      let cur: unknown = [1];
      for (let i = 0; i < depth; i++) {
        cur = [cur];
      }
      return cur;
    }
    case "undef_prop":
      return { a: 1, b: undefined, c: 2 };
    case "undef_arr":
      return [1, undefined, 2];
    case "circular": {
      const obj: Record<string, unknown> = { a: 1 };
      obj["self"] = obj;
      return obj;
    }
    default:
      return descriptor;
  }
}

export async function evaluateDifferentialCases(
  cases: readonly DifferentialCase[],
): Promise<DifferentialOutcome[]> {
  const outcomes: DifferentialOutcome[] = [];

  for (const c of cases) {
    try {
      if (c.surface === "jcs") {
        const val = materializeJcsPayload(c.payload);
        const res = canonicalizeJcs(val);
        if (res.ok) {
          const digest = await sha256Hex(res.value);
          let manifestDigest = digest;
          if (val !== null && typeof val === "object" && !Array.isArray(val)) {
            const dm = await digestManifest(val as Record<string, unknown>);
            if (dm.ok) manifestDigest = dm.value;
          }
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: true,
            code: null,
            digest: digest + ":" + manifestDigest,
            uncaught: null,
          });
        } else {
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: false,
            code: VALID_ERROR_CODES.has(res.error.code) ? res.error.code : "UNKNOWN:" + res.error.code,
            digest: null,
            uncaught: null,
          });
        }
      } else if (c.surface === "parse_jcs") {
        const res = parseStrictCanonicalJson(String(c.payload));
        if (res.ok) {
          const canon = canonicalizeJcs(res.value);
          const digest = canon.ok ? await sha256Hex(canon.value) : null;
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: true,
            code: null,
            digest,
            uncaught: null,
          });
        } else {
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: false,
            code: VALID_ERROR_CODES.has(res.error.code) ? res.error.code : "UNKNOWN:" + res.error.code,
            digest: null,
            uncaught: null,
          });
        }
      } else if (c.surface === "der") {
        const bytesRes = base64UrlToBytes(String(c.payload));
        if (!bytesRes.ok) {
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: false,
            code: bytesRes.error.code,
            digest: null,
            uncaught: null,
          });
          continue;
        }
        const res = derToP1363Signature(bytesRes.value);
        if (res.ok) {
          const digest = await sha256Hex(res.value);
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: true,
            code: null,
            digest,
            uncaught: null,
          });
        } else {
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: false,
            code: VALID_ERROR_CODES.has(res.error.code) ? res.error.code : "UNKNOWN:" + res.error.code,
            digest: null,
            uncaught: null,
          });
        }
      } else if (c.surface === "bundle") {
        const bytesRes = base64UrlToBytes(String(c.payload));
        if (!bytesRes.ok) {
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: false,
            code: bytesRes.error.code,
            digest: null,
            uncaught: null,
          });
          continue;
        }
        const res = await decodeBundle(bytesRes.value);
        if (res.ok) {
          const digest = await sha256Hex(res.value.bedstoneId + ":" + res.value.artifacts.length);
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: true,
            code: null,
            digest,
            uncaught: null,
          });
        } else {
          outcomes.push({
            id: c.id,
            surface: c.surface,
            ok: false,
            code: VALID_ERROR_CODES.has(res.error.code) ? res.error.code : "UNKNOWN:" + res.error.code,
            digest: null,
            uncaught: null,
          });
        }
      } else if (
        c.surface === "v02_delegation" ||
        c.surface === "v02_revocation" ||
        c.surface === "v02_approval_gates" ||
        c.surface === "v02_checkpoint_ticket"
      ) {
        outcomes.push(
          await evaluateV02DifferentialCase(c as unknown as V02DifferentialCase),
        );
      }
    } catch (e) {
      outcomes.push({
        id: c.id,
        surface: c.surface,
        ok: false,
        code: null,
        digest: null,
        uncaught: e instanceof Error ? e.name + ": " + e.message : String(e),
      });
    }
  }

  return outcomes;
}
