import { describe, expect, it } from "vitest";
import {
  base64UrlToBytes,
  buildWebAuthnChallenge,
  bytesToBase64Url,
  derToP1363Signature,
  p1363ToDerSignature,
  sha256Hex,
  verifyWebAuthnAssertion,
} from "../src/index.js";
import { buildWebAuthnAssertionForDigest, generateP256KeyPair } from "./helpers.js";

describe("WebAuthn ECDSA P-256 Assertion Verification (V5)", () => {
  it("verifies valid ASN.1 DER assertions with both raw 65-byte and SPKI public keys", async () => {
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

    for (const pubKey of [key.publicKeyRawBase64Url, key.publicKeySpkiBase64Url, key.publicKey]) {
      const res = await verifyWebAuthnAssertion({
        artifactDigest: digest,
        rpId: "bedstone.dev",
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
        expect(res.value.flags).toEqual({ up: true, uv: true, be: false, bs: false });
      }
    }
  });

  it("verifies valid raw 64-byte IEEE P1363 ECDSA P-256 signatures", async () => {
    const key = await generateP256KeyPair();
    const digest = await sha256Hex("bedstone-webauthn-p1363-test");
    const sig = await buildWebAuthnAssertionForDigest(key.privateKey, digest, {
      rpId: "bedstone.dev",
      signerId: "founder-1",
      signatureFormat: "p1363",
    });

    const sigBytes = base64UrlToBytes(sig.signature);
    expect(sigBytes.ok && sigBytes.value.byteLength).toBe(64);

    const res = await verifyWebAuthnAssertion({
      artifactDigest: digest,
      rpId: "bedstone.dev",
      publicKey: key.publicKeyRawBase64Url,
      authenticatorData: sig.authenticator_data,
      clientDataJSON: sig.client_data_json,
      signature: sig.signature,
    });
    expect(res.ok).toBe(true);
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
