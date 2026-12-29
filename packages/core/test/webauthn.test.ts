import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  buildWebAuthnChallenge,
  bytesToBase64Url,
  derToP1363Signature,
  generateEd25519KeyPair,
  p1363ToDerSignature,
  sha256Hex,
  signEd25519,
  verifyEd25519,
  verifyWebAuthnAssertion,
} from "../src/index.js";
import { buildWebAuthnAssertionForDigest, generateP256KeyPair } from "./helpers.js";

describe("WebAuthn ECDSA P-256 Assertion Verification (V5) & JWK Keys", () => {
  it("verifies valid ASN.1 DER assertions with JWK { kty: EC, crv: P-256, x, y }, raw 65-byte, SPKI, and CryptoKey", async () => {
    const key = await generateP256KeyPair();
    const digest = await sha256Hex("bedstone-webauthn-der-test");
    const sig = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      up: true,
      uv: true,
      be: false,
      signCount: 42,
      signatureFormat: "der",
    });

    for (const pubKey of [
      key.publicKeyJwk,
      key.publicKeyRawBase64Url,
      key.publicKeySpkiBase64Url,
      key.publicKey,
    ]) {
      const res = await verifyWebAuthnAssertion({
        artifactDigest: digest,
        rpId: "bedstone.dev",
        allowedOrigins: ["https://bedstone.dev", "https://app.bedstone.dev"],
        publicKey: pubKey,
        authenticatorData: sig.authenticator_data,
        clientDataJSON: sig.client_data_json,
        signature: sig.signature,
        deviceBoundOnly: true,
        expectedOrigin: "https://bedstone.dev",
        signerId: "founder-1",
      });
      expect(res.ok).toBe(true);
      if (res.ok) {
        expect(res.value.signCount).toBe(42);
        expect(res.value.origin).toBe("https://bedstone.dev");
        expect(res.value.flags).toEqual({ up: true, uv: true, be: false, bs: false });
      }
    }
  });

  it("verifies Ed25519 signatures using JWK { kty: OKP, crv: Ed25519, x }, raw, and SPKI", async () => {
    const pair = await generateEd25519KeyPair();
    const spki = bytesToBase64Url(
      new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)),
    );
    const sig = await signEd25519(pair.privateKey, "bedstone-ed25519-jwk");
    expect(sig.ok).toBe(true);
    if (!sig.ok) return;

    for (const pub of [pair.publicKeyJwk, pair.publicKeyBase64Url, spki, pair.publicKey]) {
      const ver = await verifyEd25519(pub, "bedstone-ed25519-jwk", sig.value);
      expect(ver.ok && ver.value).toBe(true);
    }
  });

  it("rejects non-DER / malformed DER WebAuthn signatures with InvalidManifest (§7.1)", async () => {
    const key = await generateP256KeyPair();
    const digest = await sha256Hex("bedstone-webauthn-malformed-der-test");

    // 1. Raw 64-byte IEEE P1363 (non-DER) -> InvalidManifest
    const rawP1363Sig = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      signatureFormat: "p1363",
    });
    const rP1363 = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: key.publicKeyJwk,
      authenticatorData: rawP1363Sig.authenticator_data,
      clientDataJSON: rawP1363Sig.client_data_json,
      signature: rawP1363Sig.signature,
    });
    expect(rP1363.ok).toBe(false);
    if (!rP1363.ok) expect(rP1363.error.code).toBe("InvalidManifest");

    // 2. Valid DER with trailing byte appended -> InvalidManifest
    const validDer = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      signatureFormat: "der",
    });
    const validDerBytes = base64UrlToBytes(validDer.signature);
    if (!validDerBytes.ok) throw new Error("unexpected");
    const trailing = new Uint8Array(validDerBytes.value.length + 1);
    trailing.set(validDerBytes.value);
    trailing[trailing.length - 1] = 0x00;

    const rTrailing = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: key.publicKeyJwk,
      authenticatorData: validDer.authenticator_data,
      clientDataJSON: validDer.client_data_json,
      signature: bytesToBase64Url(trailing),
    });
    expect(rTrailing.ok).toBe(false);
    if (!rTrailing.ok) expect(rTrailing.error.code).toBe("InvalidManifest");

    // 3. Non-minimal DER length / zero component / negative component -> InvalidManifest
    const malformedDers = [
      // Long-form non-minimal sequence length 0x81 0x06
      new Uint8Array([0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01]),
      // Non-minimal leading zero in r
      new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]),
      // Negative r (high bit set without 0x00)
      new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]),
      // Zero component r = 0
      new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01]),
      // Trailing byte inside SEQUENCE (seqLen includes extra byte)
      new Uint8Array([0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00]),
    ];
    for (const bad of malformedDers) {
      expect(derToP1363Signature(bad).ok).toBe(false);
      const res = await verifyWebAuthnAssertion({
        artifactDigest: digest,
        rpId: "bedstone.dev",
        allowedOrigins: ["https://bedstone.dev"],
        publicKey: key.publicKeyJwk,
        authenticatorData: validDer.authenticator_data,
        clientDataJSON: validDer.client_data_json,
        signature: bytesToBase64Url(bad),
      });
      expect(res.ok).toBe(false);
      if (!res.ok) expect(res.error.code).toBe("InvalidManifest");
    }
  });

  it("rejects wrong or disallowed clientDataJSON.origin with BindingMismatch (§7.1)", async () => {
    const key = await generateP256KeyPair();
    const digest = await sha256Hex("bedstone-webauthn-origin-test");

    // Origin from evil domain
    const evilOrigin = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      origin: "https://evil.example",
      signerId: "founder-1",
    });
    const rEvil = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: key.publicKeyJwk,
      authenticatorData: evilOrigin.authenticator_data,
      clientDataJSON: evilOrigin.client_data_json,
      signature: evilOrigin.signature,
    });
    expect(rEvil.ok).toBe(false);
    if (!rEvil.ok) {
      expect(rEvil.error.code).toBe("BindingMismatch");
      expect(rEvil.error.field).toBe("clientDataJSON.origin");
    }

    // Subdomain valid for rp_id, but NOT listed in allowedOrigins -> BindingMismatch
    const unlistedSub = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      origin: "https://unlisted.bedstone.dev",
      signerId: "founder-1",
    });
    const rUnlisted = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: key.publicKeyJwk,
      authenticatorData: unlistedSub.authenticator_data,
      clientDataJSON: unlistedSub.client_data_json,
      signature: unlistedSub.signature,
    });
    expect(rUnlisted.ok).toBe(false);
    if (!rUnlisted.ok) {
      expect(rUnlisted.error.code).toBe("BindingMismatch");
      expect(rUnlisted.error.field).toBe("clientDataJSON.origin");
    }
  });

  it("round-trips P1363 <-> ASN.1 DER and rejects malformed DER encodings", () => {
    const p1363 = new Uint8Array(64);
    p1363[0] = 0x80; // forces leading 0x00 in DER
    p1363[31] = 0x01;
    p1363[32] = 0x00; // leading zero trimmed in DER
    p1363[33] = 0x7f;
    p1363[63] = 0x99;

    const der = p1363ToDerSignature(p1363);
    expect(der.ok).toBe(true);
    if (!der.ok) return;
    const back = derToP1363Signature(der.value);
    expect(back.ok).toBe(true);
    if (back.ok) {
      expect(back.value).toEqual(p1363);
    }

    // Trailing garbage byte
    const withTrailing = new Uint8Array(der.value.length + 1);
    withTrailing.set(der.value);
    expect(derToP1363Signature(withTrailing).ok).toBe(false);

    // Non-minimal zero padding: 0x30 0x07 0x02 0x02 0x00 0x01 0x02 0x01 0x01
    expect(
      derToP1363Signature(
        new Uint8Array([0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01]),
      ).ok,
    ).toBe(false);

    // Negative integer (high bit set without 0x00 prefix)
    expect(
      derToP1363Signature(
        new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01]),
      ).ok,
    ).toBe(false);
  });

  it("refuses UV = 0 and UP = 0 with UserVerificationRequired", async () => {
    const key = await generateP256KeyPair();
    const digest = await sha256Hex("uv-zero-test");

    const uvZero = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      up: true,
      uv: false,
    });
    const r1 = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: uvZero.authenticator_data,
      clientDataJSON: uvZero.client_data_json,
      signature: uvZero.signature,
    });
    expect(r1.ok).toBe(false);
    if (!r1.ok) expect(r1.error.code).toBe("UserVerificationRequired");

    const upZero = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      up: false,
      uv: true,
    });
    const r2 = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: upZero.authenticator_data,
      clientDataJSON: upZero.client_data_json,
      signature: upZero.signature,
    });
    expect(r2.ok).toBe(false);
    if (!r2.ok) expect(r2.error.code).toBe("UserVerificationRequired");
  });

  it("enforces BE = 0 under deviceBoundOnly: true (DeviceBoundKeyRequired)", async () => {
    const key = await generateP256KeyPair();
    const digest = await sha256Hex("be-flag-test");
    const syncedPasskey = await buildWebAuthnAssertionForDigest(
      key.privateKey,
      digest,
      {
        rpId: "bedstone.dev",
        signerId: "founder-1",
        be: true,
        bs: true,
      },
    );

    const allowed = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: syncedPasskey.authenticator_data,
      clientDataJSON: syncedPasskey.client_data_json,
      signature: syncedPasskey.signature,
      deviceBoundOnly: false,
    });
    expect(allowed.ok).toBe(true);

    const refused = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: syncedPasskey.authenticator_data,
      clientDataJSON: syncedPasskey.client_data_json,
      signature: syncedPasskey.signature,
      deviceBoundOnly: true,
    });
    expect(refused.ok).toBe(false);
    if (!refused.ok) expect(refused.error.code).toBe("DeviceBoundKeyRequired");
  });

  it("rejects wrong type, challenge, rpId, origin, or tampered signature with BindingMismatch", async () => {
    const key = await generateP256KeyPair();
    const digest = await sha256Hex("binding-checks");
    const otherDigest = await sha256Hex("other-artifact");

    const wrongType = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      type: "webauthn.create",
    });
    const rType = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: wrongType.authenticator_data,
      clientDataJSON: wrongType.client_data_json,
      signature: wrongType.signature,
    });
    expect(rType.ok).toBe(false);
    if (!rType.ok) expect(rType.error.code).toBe("BindingMismatch");

    const valid = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
    });

    // Wrong challenge (verifying against different artifactDigest)
    const rChallenge = await verifyWebAuthnAssertion({
      artifactDigest: otherDigest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: valid.authenticator_data,
      clientDataJSON: valid.client_data_json,
      signature: valid.signature,
    });
    expect(rChallenge.ok).toBe(false);
    if (!rChallenge.ok) expect(rChallenge.error.code).toBe("BindingMismatch");

    // Wrong rpId
    const rRp = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "evil.example",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: valid.authenticator_data,
      clientDataJSON: valid.client_data_json,
      signature: valid.signature,
    });
    expect(rRp.ok).toBe(false);
    if (!rRp.ok) expect(rRp.error.code).toBe("BindingMismatch");

    // Tampered signature byte
    const sigBytes = base64UrlToBytes(valid.signature);
    if (!sigBytes.ok) throw new Error("unexpected");
    const tampered = new Uint8Array(sigBytes.value);
    tampered[tampered.length - 1] = tampered[tampered.length - 1]! ^ 0xff;
    const rTamper = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: valid.authenticator_data,
      clientDataJSON: valid.client_data_json,
      signature: bytesToBase64Url(tampered),
    });
    expect(rTamper.ok).toBe(false);
    if (!rTamper.ok) expect(rTamper.error.code).toBe("BindingMismatch");

    // buildWebAuthnChallenge rejects malformed digest
    const badChallenge = buildWebAuthnChallenge("not-a-sha256");
    expect(badChallenge.ok).toBe(false);
    if (!badChallenge.ok) expect(badChallenge.error.code).toBe("InvalidManifest");
  });
});
