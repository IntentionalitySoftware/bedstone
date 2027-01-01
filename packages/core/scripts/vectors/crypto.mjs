import { readFileSync } from "node:fs";
import { BE, BS, ORIGIN, RP_ID, UP, UV, b64, isHighS, malleate, sha256Hex, unb64 } from "../kit.mjs";

const read = (name) => JSON.parse(readFileSync(new URL(`../../../../conformance/v0.3/keys/${name}`, import.meta.url), "utf8"));
const VALID = { valid: true };
const FAILS = { valid: false };
const MALFORMED = "InvalidManifest";

const SHORT = { "ml-dsa-65": "mldsa65", "ecdsa-p384": "p384", "ecdsa-p256": "p256", ed25519: "ed25519" };

/** Vector ID and expected value, from §3, for each case of the interoperability probe. */
const EDGE = {
  "ml-dsa-65": {
    control: ["mldsa65-verify", VALID],
    "1-bit flip sig c_tilde[0]": ["neg-mldsa65-tampered-sig-challenge", FAILS],
    "1-bit flip sig z[mid]": ["neg-mldsa65-tampered-sig-response", FAILS],
    "1-bit flip sig hint area first byte": ["neg-mldsa65-tampered-sig-hint", FAILS],
    "1-bit flip sig hint last byte": ["neg-mldsa65-tampered-sig-hint-last-byte", FAILS],
    "1-bit flip pubkey rho": ["neg-mldsa65-tampered-key", FAILS],
    "1-bit flip pubkey t1": ["neg-mldsa65-tampered-key-t1", FAILS],
    "sig truncated 3308": ["neg-mldsa65-sig-3308-bytes", MALFORMED],
    "sig extended 3310": ["neg-mldsa65-sig-3310-bytes", MALFORMED],
    "sig empty": ["neg-mldsa65-sig-empty", MALFORMED],
    "pubkey 1951": ["neg-mldsa65-key-1951-bytes", MALFORMED],
    "pubkey 1953": ["neg-mldsa65-key-1953-bytes", MALFORMED],
    "pubkey empty": ["neg-mldsa65-key-empty", MALFORMED],
    "pubkey 1952 all-zero": ["mldsa65-all-zero-key-imports-and-fails", FAILS],
    "spki bytes as raw-public": ["neg-mldsa65-key-spki-1974-bytes", MALFORMED],
    "raw bytes as spki": ["mldsa65-key-raw-bytes-from-spki-case", VALID],
    "spki control": ["neg-mldsa65-key-spki-control", MALFORMED],
    "spki trailing byte": ["neg-mldsa65-key-spki-trailing-byte", MALFORMED],
    "spki with NULL params": ["neg-mldsa65-key-spki-null-params", MALFORMED],
    "spki ML-DSA-44 OID": ["neg-mldsa65-key-spki-other-oid", MALFORMED],
    "spki unused-bits=1": ["neg-mldsa65-key-spki-unused-bits", MALFORMED],
    "ctx sig, right ctx": ["neg-mldsa65-wrong-context", FAILS],
    "ctx sig, no ctx": ["neg-mldsa65-wrong-context-omitted", FAILS],
    "ctx 256 bytes": ["mldsa65-context-is-not-an-input", VALID],
  },
  ecdsa: {
    control: ["verify", VALID],
    "low-S form": ["low-s-accepted", VALID],
    "high-S form": ["high-s-accepted", VALID],
    "1-bit flip sig": ["tampered-sig", FAILS],
    "sig short by 1": ["sig-short", MALFORMED],
    "sig long by 1": ["sig-long", MALFORMED],
    "r=0": ["r-zero", FAILS],
    "s=0": ["s-zero", FAILS],
    "s=n": ["s-equals-n", FAILS],
    "DER passed as sig": ["der-signature", MALFORMED],
    "compressed pubkey": ["compressed-key", MALFORMED],
    "hybrid 06/07 pubkey": ["hybrid-point-encoding", MALFORMED],
    "off-curve pubkey": ["off-curve", MALFORMED],
    "infinity pubkey 00": ["key-infinity", MALFORMED],
    "bare X||Y pubkey": ["key-bare-xy", MALFORMED],
    "pubkey trailing byte": ["key-trailing-byte", MALFORMED],
    "pubkey y+p overflow-length": ["key-y-replaced", MALFORMED],
  },
  ed25519: {
    control: ["ed25519-verify", VALID],
    "1-bit flip sig": ["neg-ed25519-tampered-sig", FAILS],
    "non-canonical S (S+L)": ["neg-ed25519-s-not-reduced", FAILS],
    "small-order A=identity, R=identity, S=0": ["neg-ed25519-identity-key-and-r", MALFORMED],
    "non-canonical identity A (y=p+1)": ["neg-ed25519-noncanonical-y", MALFORMED],
    "order-4 A, R=identity, S=0": ["neg-ed25519-order-4-key-identity-r", MALFORMED],
    "sig 63 bytes": ["neg-ed25519-sig-63-bytes", MALFORMED],
  },
};
const ECDSA_LENGTHS = { "ecdsa-p384": ["sig-95-bytes", "sig-97-bytes"], "ecdsa-p256": ["sig-63-bytes", "sig-65-bytes"] };

const SMALL_ORDER = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
];
const NONCANONICAL_SMALL_ORDER_R = {
  "identity-sign-bit": "0100000000000000000000000000000000000000000000000000000000000080",
  "y-equals-p": "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "y-equals-p-plus-1": "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
};

function edgeVector({ case: name, keyType }) {
  const short = name.slice(name.indexOf(" | ") + 3);
  if (!keyType.startsWith("ecdsa")) return EDGE[keyType][short];
  const [id, expect] = EDGE.ecdsa[short];
  const [shorter, longer] = ECDSA_LENGTHS[keyType];
  const suffix = id === "sig-short" ? shorter : id === "sig-long" ? longer : id;
  return [`${expect === VALID ? "" : "neg-"}${SHORT[keyType]}-${suffix}`, expect];
}

export async function cryptoVectors(suite) {
  const { kit, core } = suite;
  const probe = read("interop-probe.json");
  const known = read("known-answers.json");
  const add = (id, description, input, expect) => suite.add(id, "crypto", description, { input, expect });
  const pick = ({ keyType, publicKey, signature, message }) => ({ keyType, publicKey, signature, message });

  for (const set of probe.interop) {
    await add(`interop-${set.signer}-${set.keyType}`, `A ${set.keyType} signature made by ${set.signer}`, pick(set), VALID);
    if (!set.contextSignature) continue;
    const { emptyContextSignature, contextSignature } = set;
    await add(`interop-${set.signer}-${set.keyType}-empty-context`, `A signature ${set.signer} made with an explicit empty context`, { ...pick(set), signature: emptyContextSignature }, VALID);
    await add(`neg-interop-${set.signer}-${set.keyType}-context`, `A signature ${set.signer} made with a non-empty context`, { ...pick(set), signature: contextSignature }, FAILS);
  }
  for (const seed of probe.edgeCases) {
    const [id, expect] = edgeVector(seed);
    await add(id, `Interoperability probe: ${seed.case}`, pick(seed), expect);
  }
  for (const seed of probe.craftedEd25519) {
    const name = seed.case;
    const [id, expect] =
      name === "honest control" ? ["ed25519-crafted-control", VALID]
      : name.startsWith("honest A, R=identity") ? ["neg-ed25519-honest-key-identity-r", FAILS]
      : name.startsWith("mixed-order A") ? [`ed25519-mixed-order-key-${name.slice(-2)}`, MIXED_KEY_VALID.has(Number(name.slice(-2))) ? VALID : FAILS]
      : [`ed25519-mixed-order-r-${name.slice(-1)}`, FAILS];
    await add(id, `Crafted Ed25519 case: ${name}`, pick(seed), expect);
  }

  for (const kat of known.mldsa65) {
    const source = kat.source.toLowerCase().replace(/^nist acvp .*tgid (\d+) tcid (\d+)$/, "acvp-$1-$2").replace(/^wycheproof.*tcid (\d+)$/, "wycheproof-$1");
    const id = kat.variant === "hash-ml-dsa" ? `neg-mldsa65-hash-ml-dsa-${source}` : `mldsa65-kat-${kat.valid ? "valid" : "invalid"}-${source}`;
    await add(id, `${kat.source}: ${kat.note}`, { keyType: "ml-dsa-65", ...kat.source && { publicKey: kat.publicKey, signature: kat.signature, message: kat.message } }, { valid: kat.valid });
  }
  for (const kat of known.classical) {
    await add(`${SHORT[kat.keyType]}-kat-valid`, kat.source, pick(kat), VALID);
  }

  const digest = sha256Hex("bedstone v0.3 crypto vectors");
  const ed = await kit.key("crypto", "ed25519");
  const p256 = await kit.key("crypto", "ecdsa-p256");
  const p384 = await kit.key("crypto", "ecdsa-p384");
  const ml = await kit.key("crypto", "ml-dsa-65");
  const signed = async (key) => ({ keyType: key.type, publicKey: key.material.publicKey, signature: (await key.signEntry(digest)).sig, digest });
  const edCase = await signed(ed);
  for (const key of [ed, p256, p384, ml]) {
    await add(`${SHORT[key.type]}-signing-input`, `A ${key.type} signature over the signing input of a digest`, await signed(key), VALID);
  }
  await add("neg-ed25519-other-digest", "A signature over the signing input of another digest", { ...edCase, digest: sha256Hex("another") }, FAILS);

  await add("neg-base64url-padding", "A signature with a padding character", { ...edCase, signature: `${edCase.signature}=` }, MALFORMED);
  for (const [name, character] of [["plus", "+"], ["slash", "/"], ["space", " "], ["line-feed", "\n"]]) {
    await add(`neg-base64url-non-alphabet-${name}`, "A signature with a character outside the base64url alphabet", { ...edCase, signature: `A${character}${edCase.signature.slice(2)}` }, MALFORMED);
  }
  await add("neg-base64url-length-remainder-1", "A public key of 45 characters, which encodes no whole number of bytes", { ...edCase, publicKey: `${edCase.publicKey}AA` }, MALFORMED);
  const spareBit = (text) => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    return text.slice(0, -1) + alphabet[alphabet.indexOf(text.at(-1)) | 1];
  };
  for (const [size, key, member] of [[1952, ml, "publicKey"], [97, p384, "publicKey"], [65, p256, "publicKey"], [64, ed, "signature"], [32, ed, "publicKey"]]) {
    const input = await signed(key);
    await add(`neg-base64url-trailing-bits-${size}`, `A ${size}-byte ${member} whose final character has a non-zero spare bit`, { ...input, [member]: spareBit(input[member]) }, MALFORMED);
  }

  for (const [name, key, p] of [["p256", p256, 2n ** 256n - 2n ** 224n + 2n ** 192n + 2n ** 96n - 1n], ["p384", p384, 2n ** 384n - 2n ** 128n - 2n ** 96n + 2n ** 32n - 1n]]) {
    const input = await signed(key);
    const point = unb64(input.publicKey);
    const size = (point.length - 1) / 2;
    const withX = new Uint8Array(point);
    withX.set(Buffer.from(p.toString(16).padStart(2 * size, "0"), "hex"), 1);
    await add(`neg-${name}-coordinate-not-below-p`, "A point whose X is the field prime", { ...input, publicKey: b64(withX) }, MALFORMED);
    const raw = unb64(input.signature);
    const twin = malleate(key.type, raw);
    const [high, low] = isHighS(key.type, raw) ? [raw, twin] : [twin, raw];
    await add(`${name}-high-s-twin`, "The high-S form of a signature over a digest", { ...input, signature: b64(high) }, VALID);
    await add(`${name}-low-s-twin`, "The low-S form of the same signature", { ...input, signature: b64(low) }, VALID);
  }
  await add("neg-p384-sha256-digest", "A P-384 signature made with SHA-256 in place of SHA-384", { ...(await signed(p384)), signature: b64(await p384.signWithHash(core.signingInput(digest), "SHA-256")) }, FAILS);

  for (const [i, encoding] of SMALL_ORDER.entries()) {
    const point = Buffer.from(encoding, "hex");
    await add(`neg-ed25519-torsion-key-${i + 1}`, `The small-order public key ${encoding}`, { ...edCase, publicKey: b64(point) }, MALFORMED);
    await add(`neg-ed25519-small-order-r-${i + 1}`, `An honest key and a signature whose R is ${encoding}`, { ...edCase, signature: b64(Buffer.concat([point, unb64(edCase.signature).subarray(32)])) }, FAILS);
  }
  for (const [name, encoding] of Object.entries(NONCANONICAL_SMALL_ORDER_R)) {
    const r = Buffer.from(encoding, "hex");
    await add(`neg-ed25519-noncanonical-small-order-r-${name}`, `An honest key and a signature whose R is the non-canonical encoding ${encoding}`, { ...edCase, signature: b64(Buffer.concat([r, unb64(edCase.signature).subarray(32)])) }, FAILS);
  }

  await webauthnVectors(suite, digest);
}

/**
 * The messages for which a mixed-order key A = aB + T8 satisfies [S]B = R + [k]A. The torsion part
 * vanishes exactly when k is a multiple of 8, so about one message in eight verifies.
 */
const MIXED_KEY_VALID = new Set([19]);

async function webauthnVectors(suite, digest) {
  const passkey = await suite.kit.key("passkey", "webauthn-es256");
  const add = async (id, description, options, expect, context = {}) => {
    const { sig, authenticatorData, clientDataJson } = await passkey.signEntry(digest, options);
    const input = { keyType: "webauthn-es256", publicKey: passkey.material.publicKey, signature: sig, digest, authenticatorData, clientDataJson, rpId: RP_ID, allowedOrigins: [ORIGIN], ...context };
    return suite.add(id, "crypto", description, { input, expect });
  };
  const text = (edit) => ({ clientDataText: (members) => edit(JSON.stringify(members), members) });
  const inject = (member) => text((json) => `${json.slice(0, -1)},${member}}`);

  await add("webauthn-verify", "An honest assertion", {}, VALID);
  await add("webauthn-client-data-extra-members-ignored", "Client data with other members, one of them null", { clientMembers: { other_keys_can_be_added_here: { a: [null] }, topOrigin: null } }, VALID);
  await add("webauthn-client-data-leading-bom", "Client data that starts with a byte-order mark, which is signed", text((json) => `\uFEFF${json}`), VALID);
  await add("webauthn-cross-origin-false", "crossOrigin is false", { clientMembers: { crossOrigin: false } }, VALID);
  await add("webauthn-authenticator-data-1024-bytes", "The longest authenticatorData", { extraData: new Uint8Array(1024 - 37) }, VALID);
  await add("webauthn-backup-eligible-without-device-bound-only", "A synced passkey where device-bound keys are not required", { flags: UP | UV | BE | BS }, VALID);

  await add("neg-webauthn-p1363-signature", "A 64-byte r || s signature", { signature: (_, raw) => raw }, MALFORMED);
  await add("neg-webauthn-der-trailing-bytes", "DER with a byte after the sequence", { signature: (der) => Buffer.concat([der, Buffer.from([0])]) }, MALFORMED);
  await add("neg-webauthn-der-nonminimal", "DER with a redundant leading zero byte in r", {
    signature: (der) => Buffer.concat([Buffer.from([0x30, der[1] + 1, 0x02, der[3] + 1, 0x00]), der.subarray(4)]),
  }, MALFORMED);
  await add("neg-webauthn-der-negative", "DER whose r is negative", {
    signature: (der) => { const copy = new Uint8Array(der); copy[der[3] === 33 ? 5 : 4] |= 0x80; return der[3] === 33 ? Buffer.concat([Buffer.from([0x30, der[1] - 1, 0x02, 32]), copy.subarray(5)]) : copy; },
  }, MALFORMED);

  await add("neg-webauthn-client-data-duplicate-challenge", "Client data that repeats challenge", text((json, { challenge }) => json.replace("{", `{"challenge":"${challenge}",`)), MALFORMED);
  await add("neg-webauthn-client-data-duplicate-nested", "A repeated name inside an ignored member", inject('"other":{"a":1,"a":2}'), MALFORMED);
  await add("neg-webauthn-client-data-number-1e999", "A number beyond the range of a double in an ignored member", inject('"other":1e999'), MALFORMED);
  await add("neg-webauthn-client-data-lone-surrogate", "An unpaired surrogate escape in an ignored member", inject('"other":"\\ud800"'), MALFORMED);
  await add("neg-webauthn-client-data-not-object", "Client data that is an array", text((json) => `[${json}]`), MALFORMED);
  const nested = (depth) => `"other":${"[".repeat(depth)}${"]".repeat(depth)}`;
  await add("webauthn-client-data-depth-32", "Client data with a value at depth 32", inject(nested(32)), VALID);
  await add("neg-webauthn-client-data-depth-33", "Client data with a value at depth 33", inject(nested(33)), MALFORMED);
  await add("neg-webauthn-client-data-over-4096-bytes", "Client data of 4,097 bytes", text((json) => json.padEnd(4097)), MALFORMED);
  await add("webauthn-client-data-4096-bytes", "Client data of 4,096 bytes", text((json) => json.padEnd(4096)), VALID);
  await add("neg-webauthn-client-data-type-not-string", "Client data whose type is a number", { type: 1 }, MALFORMED);
  await add("neg-webauthn-authenticator-data-36-bytes", "authenticatorData of 36 bytes", { authenticatorData: new Uint8Array(36) }, MALFORMED);
  await add("neg-webauthn-authenticator-data-over-1024-bytes", "authenticatorData of 1,025 bytes", { extraData: new Uint8Array(1025 - 37) }, MALFORMED);
  await add("neg-webauthn-bs-without-be", "The backup state flag without backup eligibility", { flags: UP | UV | BS }, MALFORMED);

  await add("neg-webauthn-wrong-origin", "An origin that is valid for the rpId and is not allowed", { origin: `https://other.${RP_ID}` }, "SignatureInvalid");
  await add("neg-webauthn-wrong-challenge", "The challenge of another digest", { challenge: b64(Buffer.alloc(32)) }, "SignatureInvalid");
  await add("neg-webauthn-wrong-type", "A webauthn.create ceremony", { type: "webauthn.create" }, "SignatureInvalid");
  await add("neg-webauthn-rpid-hash", "authenticatorData for another relying party", { rpId: "other.example" }, "SignatureInvalid");
  await add("neg-webauthn-cross-origin-true", "crossOrigin is true", { clientMembers: { crossOrigin: true } }, "SignatureInvalid");
  await add("neg-webauthn-tampered-signature", "A well-formed DER signature of other bytes", {
    signature: (der) => { const copy = new Uint8Array(der); copy[copy.length - 1] ^= 1; return copy; },
  }, "SignatureInvalid");
  await add("neg-webauthn-uv-clear", "User verification is missing", { flags: UP }, "UserVerificationRequired");
  await add("neg-webauthn-up-clear", "User presence is missing", { flags: UV }, "UserVerificationRequired");
  await add("neg-webauthn-backup-eligible", "A synced passkey where device-bound keys are required", { flags: UP | UV | BE }, "DeviceBoundKeyRequired", { deviceBoundOnly: true });
}
