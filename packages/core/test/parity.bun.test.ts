import { describe, expect, it } from "bun:test";
import {
  buildUnsignedCheckpoint,
  buildWebAuthnChallenge,
  bytesToBase64Url,
  canonicalPublicKeyFingerprint,
  canonicalizeJcs,
  importEcdsaP256PublicKey,
  importEd25519PublicKey,
  validateSignerPublicKey,
  computeTreeDigest,
  createMemoryBlobStore,
  decodeBundle,
  diffTrees,
  createFixedClock,
  digestManifest,
  encodeBundle,
  evaluateStageGates,
  exportEcdsaP256PublicKeyJwk,
  generateEd25519KeyPair,
  p1363ToDerSignature,
  sha256Hex,
  signArtifactEd25519,
  signArtifactWithDelegation,
  signCheckpoint,
  signDelegationCertificate,
  utf8Encode,
  verifyArtifact,
  verifyCheckpoint,
  verifyEd25519,
  verifyRepository,
  verifyWebAuthnAssertion,
  type InceptionManifestUnsigned,
  type PolicyManifestUnsigned,
  type PromoteManifestUnsigned,
  type SignedArtifact,
  type StageManifestUnsigned,
  type TicketDeltaManifestUnsigned,
} from "../src/index.js";

const T0 = 1_767_000_000_000;

describe("@bedstone/core Bun runtime parity & verification suite", () => {
  it("runs RFC 8785 JCS UTF-16 key ordering and ES6 number serialization identically in Bun", () => {
    const res = canonicalizeJcs({
      "\ufb33": 1,
      "😀": 2,
      "€": 3,
      "\r": 4,
      negZero: -0,
      sci: 1e21,
    });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value).toBe(
        '{"\\r":4,"negZero":0,"sci":1e+21,"€":3,"😀":2,"\ufb33":1}',
      );
    }
    expect(canonicalizeJcs(Number.NaN).ok).toBe(false);
    expect(canonicalizeJcs(Number.POSITIVE_INFINITY).ok).toBe(false);
  });

  it("verifies WebAuthn DER & P1363 assertions, UV/BE refusals, V2 SelfAuthorization, and bundle round-trip in Bun", async () => {
    const ecPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const ecPubJwk = await exportEcdsaP256PublicKeyJwk(ecPair.publicKey);
    const agent = await generateEd25519KeyPair();

    const signWa = async (
      digest: string,
      opts?: { uv?: boolean; be?: boolean; origin?: string; fmt?: "der" | "p1363" },
    ) => {
      const ch = buildWebAuthnChallenge(digest);
      if (!ch.ok) throw new Error(ch.error.message);
      const rpIdHash = new Uint8Array(
        await crypto.subtle.digest("SHA-256", utf8Encode("bedstone.dev")),
      );
      const authData = new Uint8Array(37);
      authData.set(rpIdHash, 0);
      authData[32] =
        0x01 | ((opts?.uv ?? true) ? 0x04 : 0) | ((opts?.be ?? false) ? 0x08 : 0);
      const clientData = utf8Encode(
        JSON.stringify({
          type: "webauthn.get",
          challenge: ch.value.base64url,
          origin: opts?.origin ?? "https://bedstone.dev",
        }),
      );
      const cHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData));
      const payload = new Uint8Array(authData.length + cHash.length);
      payload.set(authData, 0);
      payload.set(cHash, authData.length);
      const p1363 = new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          ecPair.privateKey,
          payload,
        ),
      );
      const sigBytes =
        (opts?.fmt ?? "der") === "der"
          ? (() => {
              const d = p1363ToDerSignature(p1363);
              if (!d.ok) throw new Error(d.error.message);
              return d.value;
            })()
          : p1363;
      return {
        algorithm: "webauthn-es256" as const,
        signer_id: "founder",
        authenticator_data: bytesToBase64Url(authData),
        client_data_json: bytesToBase64Url(clientData),
        signature: bytesToBase64Url(sigBytes),
      };
    };

    const blob0 = utf8Encode("hello v0\n");
    const blob1 = utf8Encode("hello v1\n");
    const sha0 = await sha256Hex(blob0);
    const sha1 = await sha256Hex(blob1);
    const tree0 = { "a.md": { sha256: sha0, size: blob0.byteLength, mode: "100644" } };
    const tree1 = { "a.md": { sha256: sha1, size: blob1.byteLength, mode: "100644" } };
    const td0 = await computeTreeDigest(tree0);
    const td1 = await computeTreeDigest(tree1);
    if (!td0.ok || !td1.ok) throw new Error("tree digest failed");

    const diff = diffTrees(tree0, tree1);
    expect(diff.stats.modified).toBe(1);

    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: T0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "webauthn-es256",
            public_key: ecPubJwk,
            roles: ["promoter"],
          },
          agent: {
            id: "agent",
            algorithm: "ed25519",
            public_key: agent.publicKeyJwk,
            roles: ["stage"],
            notBefore: T0,
            notAfter: T0 + 3_600_000,
          },
        },
        promotionQuorum: { k: 1, distinctFromAuthor: true },
        deviceBoundOnly: true,
      },
      initial_tree: tree0,
      tree_digest: td0.value,
    };
    const incDigestRes = await digestManifest(incU as unknown as Record<string, unknown>);
    if (!incDigestRes.ok) throw new Error(incDigestRes.error.message);

    // Check UV=0, BE=1, wrong origin, and malformed non-DER directly
    const uv0 = await signWa(incDigestRes.value, { uv: false });
    const uv0Res = await verifyWebAuthnAssertion({
      artifactDigest: incDigestRes.value,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: ecPubJwk,
      authenticatorData: uv0.authenticator_data,
      clientDataJSON: uv0.client_data_json,
      signature: uv0.signature,
    });
    expect(uv0Res.ok).toBe(false);
    if (!uv0Res.ok) expect(uv0Res.error.code).toBe("UserVerificationRequired");

    const be1 = await signWa(incDigestRes.value, { be: true });
    const be1Res = await verifyWebAuthnAssertion({
      artifactDigest: incDigestRes.value,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: ecPubJwk,
      authenticatorData: be1.authenticator_data,
      clientDataJSON: be1.client_data_json,
      signature: be1.signature,
      deviceBoundOnly: true,
    });
    expect(be1Res.ok).toBe(false);
    if (!be1Res.ok) expect(be1Res.error.code).toBe("DeviceBoundKeyRequired");

    const badOrigin = await signWa(incDigestRes.value, { origin: "https://evil.example" });
    const badOriginRes = await verifyWebAuthnAssertion({
      artifactDigest: incDigestRes.value,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: ecPubJwk,
      authenticatorData: badOrigin.authenticator_data,
      clientDataJSON: badOrigin.client_data_json,
      signature: badOrigin.signature,
    });
    expect(badOriginRes.ok).toBe(false);
    if (!badOriginRes.ok) expect(badOriginRes.error.code).toBe("BindingMismatch");

    const rawNonDer = await signWa(incDigestRes.value, { fmt: "p1363" });
    const rawNonDerRes = await verifyWebAuthnAssertion({
      artifactDigest: incDigestRes.value,
      rpId: "bedstone.dev",
      allowedOrigins: ["https://bedstone.dev"],
      publicKey: ecPubJwk,
      authenticatorData: rawNonDer.authenticator_data,
      clientDataJSON: rawNonDer.client_data_json,
      signature: rawNonDer.signature,
    });
    expect(rawNonDerRes.ok).toBe(false);
    if (!rawNonDerRes.ok) expect(rawNonDerRes.error.code).toBe("InvalidManifest");

    // Valid DER inception + Ed25519 JWK stage + DER promote
    const inc: SignedArtifact = {
      ...incU,
      signatures: [await signWa(incDigestRes.value, { fmt: "der" })],
    };
    const bedstoneId = `bedstone:${incDigestRes.value}`;

    const stageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: bedstoneId,
      policy_ref: incDigestRes.value,
      stage_id: "s1",
      base_commit: incDigestRes.value,
      parents: [incDigestRes.value],
      signed_at: T0 + 1000,
      tree: tree1,
      tree_digest: td1.value,
      summary: "bun stage",
    };
    const stageSig = await signArtifactEd25519(agent.privateKey, "agent", stageU);
    if (!stageSig.ok) throw new Error(stageSig.error.message);
    const stage: SignedArtifact = { ...stageU, signatures: [stageSig.value] };
    const stageDigest = await digestManifest(stage as unknown as Record<string, unknown>);
    if (!stageDigest.ok) throw new Error(stageDigest.error.message);

    const promoU: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [incDigestRes.value],
      policy_ref: incDigestRes.value,
      signed_at: T0 + 2000,
      stage_digest: stageDigest.value,
      tree_digest: td1.value,
    };
    const promoDigest = await digestManifest(promoU as unknown as Record<string, unknown>);
    if (!promoDigest.ok) throw new Error(promoDigest.error.message);
    const promo: SignedArtifact = {
      ...promoU,
      signatures: [await signWa(promoDigest.value, { fmt: "der" })],
    };

    const encoded = await encodeBundle({
      artifacts: [inc, stage, promo],
      blobs: createMemoryBlobStore({ [sha0]: blob0, [sha1]: blob1 }),
    });
    expect(encoded.ok).toBe(true);
    if (!encoded.ok) return;

    const decoded = await decodeBundle(encoded.value);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;

    const verified = await verifyRepository(
      {
        expectedBedstoneId: bedstoneId,
        artifacts: decoded.value.records.map((r) => ({
          rawJson: r.rawJson,
          expectedDigest: r.digest,
        })),
      },
      {
        mode: "offline",
        ports: {
          blobs: decoded.value.blobStore,
          clock: createFixedClock(T0 + 3_600_000 + 10 * 86_400_000),
        },
        verifyBlobs: true,
      },
    );
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;

    // V2 SelfAuthorization refusal in Bun
    const roguePolU: PolicyManifestUnsigned = {
      format: 1,
      kind: "policy",
      bedstone_id: bedstoneId,
      ref: "main",
      parents: [verified.value.refs["main"]!],
      policy_ref: verified.value.activePolicyDigest,
      signed_at: T0 + 3000,
      policy: {
        ...verified.value.activePolicy,
        signers: {
          ...verified.value.activePolicy.signers,
          agent: {
            ...verified.value.activePolicy.signers["agent"]!,
            roles: ["stage", "promoter"],
          },
        },
      },
    };
    const rogueSig = await signArtifactEd25519(agent.privateKey, "agent", roguePolU);
    if (!rogueSig.ok) throw new Error(rogueSig.error.message);
    const rogueRes = await verifyArtifact({
      artifact: { ...roguePolU, signatures: [rogueSig.value] },
      state: verified.value,
    });
    expect(rogueRes.ok).toBe(false);
    if (!rogueRes.ok) expect(rogueRes.error.code).toBe("SelfAuthorization");
  });

  it("M-3: agrees with Node 24 and workerd on canonical vs non-canonical P-256 and Ed25519 SPKI probe variants", async () => {
    const p256 = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const raw = new Uint8Array(await crypto.subtle.exportKey("raw", p256.publicKey));
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", p256.publicKey));
    const x = raw.subarray(1, 33);
    const y = raw.subarray(33, 65);
    const algId = spki.subarray(2, 23);
    const cat = (...parts: Uint8Array[]) => {
      const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
      let off = 0;
      for (const p of parts) {
        out.set(p, off);
        off += p.length;
      }
      return out;
    };
    const hybrid = cat(Uint8Array.of(0x06 | (y[31]! & 1)), x, y);
    const compressed = cat(Uint8Array.of(0x02 | (y[31]! & 1)), x);
    const fpJwk = canonicalPublicKeyFingerprint("webauthn-es256", {
      kty: "EC",
      crv: "P-256",
      x: bytesToBase64Url(x),
      y: bytesToBase64Url(y),
    });
    const fpStd = canonicalPublicKeyFingerprint("webauthn-es256", bytesToBase64Url(spki));
    expect(fpJwk.ok && fpStd.ok && fpJwk.value === fpStd.value).toBe(true);
    expect((await importEcdsaP256PublicKey(bytesToBase64Url(spki))).ok).toBe(true);

    const badVariants = [
      cat(Uint8Array.of(0x30, 0x59), algId, Uint8Array.of(0x03, 0x42, 0x00), hybrid),
      cat(Uint8Array.of(0x30, 0x81, 0x59), algId, Uint8Array.of(0x03, 0x42, 0x00), raw),
      cat(Uint8Array.of(0x30, 0x5a), algId, Uint8Array.of(0x03, 0x81, 0x42, 0x00), raw),
      cat(spki, new Uint8Array(8)),
      cat(Uint8Array.of(0x30, 0x39), algId, Uint8Array.of(0x03, 0x22, 0x00), compressed, new Uint8Array(30)),
    ];
    for (const bad of badVariants) {
      const b64 = bytesToBase64Url(bad);
      expect(validateSignerPublicKey("webauthn-es256", b64, "pk").ok).toBe(false);
      expect(canonicalPublicKeyFingerprint("webauthn-es256", b64).ok).toBe(false);
      expect((await importEcdsaP256PublicKey(b64)).ok).toBe(false);
    }

    const ed = await generateEd25519KeyPair();
    const edSpki = new Uint8Array(await crypto.subtle.exportKey("spki", ed.publicKey));
    expect(validateSignerPublicKey("ed25519", bytesToBase64Url(edSpki), "pk").ok).toBe(true);
    const badEd = cat(edSpki, new Uint8Array(4));
    expect(validateSignerPublicKey("ed25519", bytesToBase64Url(badEd), "pk").ok).toBe(false);
    expect((await importEd25519PublicKey(bytesToBase64Url(badEd))).ok).toBe(false);
  });

  it("R3-H-2: Bun 1.4.4 rejects all Ed25519 small-order torsion & non-canonical keys identically to Node 24 and workerd", async () => {
    const fromHex = (hex: string) =>
      Uint8Array.from(hex.match(/.{2}/g)!, (h) => Number.parseInt(h, 16));
    const edSpkiPrefix = Uint8Array.from([
      0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    const wrapSpki = (raw32: Uint8Array) => {
      const out = new Uint8Array(44);
      out.set(edSpkiPrefix, 0);
      out.set(raw32, 12);
      return bytesToBase64Url(out);
    };

    const identity = fromHex("01" + "00".repeat(31));
    const B = fromHex("5866666666666666666666666666666666666666666666666666666666666666");
    const sigRB = new Uint8Array(64);
    sigRB.set(B, 0);
    sigRB[32] = 1;
    const sigId = new Uint8Array(64);
    sigId.set(identity, 0);

    const vectors: ReadonlyArray<Uint8Array> = [
      identity,
      fromHex("00".repeat(32)),
      fromHex("00".repeat(31) + "80"),
      fromHex("ec" + "ff".repeat(30) + "7f"),
      fromHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"),
      fromHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"),
      fromHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"),
      fromHex("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"),
      fromHex("ed" + "ff".repeat(30) + "7f"),
      fromHex("01" + "00".repeat(30) + "80"),
    ];

    for (const raw of vectors) {
      const b64 = bytesToBase64Url(raw);
      const spki = wrapSpki(raw);
      const jwk = { kty: "OKP" as const, crv: "Ed25519" as const, x: b64 };
      for (const k of [b64, spki, jwk] as const) {
        const v = validateSignerPublicKey("ed25519", k, "public_key");
        expect(v.ok).toBe(false);
        if (!v.ok) expect(v.error.code).toBe("InvalidManifest");
        const fp = canonicalPublicKeyFingerprint("ed25519", k);
        expect(fp.ok).toBe(false);
        if (!fp.ok) expect(fp.error.code).toBe("InvalidManifest");
        const imp = await importEd25519PublicKey(k);
        expect(imp.ok).toBe(false);
        if (!imp.ok) expect(imp.error.code).toBe("InvalidManifest");
        for (const sig of [sigRB, sigId]) {
          const ver = await verifyEd25519(k, "any-digest", bytesToBase64Url(sig));
          expect(ver.ok).toBe(false);
          if (!ver.ok) expect(ver.error.code).toBe("InvalidManifest");
        }
      }
    }

    const forgedInc: SignedArtifact = {
      format: 1,
      kind: "inception",
      signed_at: T0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          ghost: {
            id: "ghost",
            algorithm: "ed25519",
            public_key: bytesToBase64Url(identity),
            roles: ["promoter", "steward", "contributor"],
          },
        },
        promotionQuorum: { k: 1 },
      },
      signatures: [
        {
          algorithm: "ed25519",
          signer_id: "ghost",
          signature: bytesToBase64Url(sigId),
        },
      ],
    };
    const verified = await verifyRepository({ artifacts: [forgedInc] }, { verifyBlobs: true });
    expect(verified.ok).toBe(false);
    if (!verified.ok) expect(verified.error.code).toBe("InvalidManifest");
  });

  it("Phase 2: verifies 1-hop delegated signing and monotonic emergency revocation identically in Bun", async () => {
    const promoter = await generateEd25519KeyPair();
    const issuer = await generateEd25519KeyPair();
    const steward = await generateEd25519KeyPair();
    const delegate = await generateEd25519KeyPair();
    const T0 = 1_750_000_000_000;

    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: T0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          promoter: {
            id: "promoter",
            algorithm: "ed25519",
            public_key: promoter.publicKeyBase64Url,
            roles: ["promoter"],
          },
          issuer: {
            id: "issuer",
            algorithm: "ed25519",
            public_key: issuer.publicKeyBase64Url,
            roles: ["stage"],
            delegation: {
              allowedKinds: ["note"],
              maxTtlMs: 60_000,
            },
          },
          steward: {
            id: "steward",
            algorithm: "ed25519",
            public_key: steward.publicKeyBase64Url,
            roles: ["steward"],
          },
        },
        promotionQuorum: { k: 1 },
        emergencyRevocation: { k: 1, roles: ["steward"] },
      },
    };
    const incSig = await signArtifactEd25519(promoter.privateKey, "promoter", incU);
    if (!incSig.ok) throw new Error(incSig.error.message);
    const inc: SignedArtifact = { ...incU, signatures: [incSig.value] };
    const incDigest = await digestManifest(inc as unknown as Record<string, unknown>);
    if (!incDigest.ok) throw new Error(incDigest.error.message);
    const bedstoneId = `bedstone:${incDigest.value}`;

    const certRes = await signDelegationCertificate(issuer.privateKey, {
      format: 1,
      type: "delegation_cert",
      bedstone_id: bedstoneId,
      issuer_id: "issuer",
      policy_ref: incDigest.value,
      delegate_id: "bun-del-1",
      delegate_algorithm: "ed25519",
      delegate_public_key: delegate.publicKeyBase64Url,
      allowed_kinds: ["note"],
      issued_at: T0 + 100,
      not_before: T0 + 100,
      not_after: T0 + 30_000,
      claims: { runtime: "bun" },
    });
    expect(certRes.ok).toBe(true);
    if (!certRes.ok) return;

    const noteU = {
      format: 1 as const,
      kind: "note" as const,
      bedstone_id: bedstoneId,
      policy_ref: incDigest.value,
      parents: [incDigest.value],
      signed_at: T0 + 200,
      body: "Bun delegated note",
    };
    const noteSig = await signArtifactWithDelegation(delegate.privateKey, certRes.value, noteU);
    if (!noteSig.ok) throw new Error(noteSig.error.message);
    const noteArt: SignedArtifact = { ...noteU, signatures: [noteSig.value] };

    const revPolicyU = {
      format: 1 as const,
      kind: "policy" as const,
      bedstone_id: bedstoneId,
      ref: "policy",
      parents: [incDigest.value],
      policy_ref: incDigest.value,
      signed_at: T0 + 300,
      policy: {
        ...incU.policy,
        signers: {
          ...incU.policy.signers,
          issuer: {
            ...incU.policy.signers["issuer"]!,
            revoked: true,
            revokedAt: T0 + 300,
          },
        },
      },
    };
    const revSig = await signArtifactEd25519(steward.privateKey, "steward", revPolicyU);
    if (!revSig.ok) throw new Error(revSig.error.message);
    const revArt: SignedArtifact = { ...revPolicyU, signatures: [revSig.value] };

    const verified = await verifyRepository({ artifacts: [inc, noteArt, revArt] });
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;
    expect(verified.value.notes[0]?.delegation?.claims?.["runtime"]).toBe("bun");
    expect(verified.value.activePolicy.signers["issuer"]?.revoked).toBe(true);
  });

  it("Phase 3: enforces scoped approval gates, WebAuthn BE=0 per-gate requirement, evaluateStageGates, and steward executor identically in Bun", async () => {
    const founder = await generateEd25519KeyPair();
    const steward = await generateEd25519KeyPair();
    const stager = await generateEd25519KeyPair();
    const waPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const waPub = await exportEcdsaP256PublicKeyJwk(waPair.publicKey);
    const emptyTd = await computeTreeDigest({});
    if (!emptyTd.ok) throw new Error(emptyTd.error.message);

    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: T0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: { id: "founder", algorithm: "ed25519", public_key: founder.publicKeyBase64Url, roles: ["promoter"] },
          steward: { id: "steward", algorithm: "ed25519", public_key: steward.publicKeyBase64Url, roles: ["steward"] },
          stager: { id: "stager", algorithm: "ed25519", public_key: stager.publicKeyBase64Url, roles: ["stage"] },
          wa1: { id: "wa1", algorithm: "webauthn-es256", public_key: waPub, roles: ["approver"], approvalScopes: ["security++"] },
        },
        promotionQuorum: { k: 1, roles: ["promoter"] },
        policyQuorum: { k: 1, roles: ["promoter"] },
        deviceBoundOnly: false,
        approvalGateExecutorRoles: ["steward"],
        approvalGates: [
          { scope: "security++", k: 1, requireWebAuthn: true, deviceBoundOnly: true, distinctFromAuthor: true },
        ],
      },
    };
    const incSig = await signArtifactEd25519(founder.privateKey, "founder", incU);
    if (!incSig.ok) throw new Error(incSig.error.message);
    const incRes = await verifyArtifact({ artifact: { ...incU, signatures: [incSig.value] } });
    expect(incRes.ok).toBe(true);
    if (!incRes.ok) return;
    let state = incRes.value.state;

    const stageU: StageManifestUnsigned = {
      format: 1,
      kind: "stage",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      stage_id: "bun-p3",
      base_commit: state.refs["main"]!,
      parents: [state.refs["main"]!],
      signed_at: T0 + 100,
      tree: {},
      tree_digest: emptyTd.value,
      summary: "Bun Phase 3 stage",
      target_ref: "main",
    };
    const stageSig = await signArtifactEd25519(stager.privateKey, "stager", stageU);
    if (!stageSig.ok) throw new Error(stageSig.error.message);
    const stageRes = await verifyArtifact({ artifact: { ...stageU, signatures: [stageSig.value] }, state });
    expect(stageRes.ok).toBe(true);
    if (!stageRes.ok) return;
    state = stageRes.value.state;
    const stageDigest = stageRes.value.entry.digest;

    const signWaApp = async (manifest: Record<string, unknown>, be: boolean) => {
      const d = await digestManifest(manifest);
      if (!d.ok) throw new Error(d.error.message);
      const ch = buildWebAuthnChallenge(d.value);
      if (!ch.ok) throw new Error(ch.error.message);
      const rpIdHash = new Uint8Array(await crypto.subtle.digest("SHA-256", utf8Encode("bedstone.dev")));
      const authData = new Uint8Array(37);
      authData.set(rpIdHash, 0);
      authData[32] = 0x01 | 0x04 | (be ? 0x08 : 0);
      const clientData = utf8Encode(JSON.stringify({
        type: "webauthn.get",
        challenge: ch.value.base64url,
        origin: "https://bedstone.dev",
      }));
      const cHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientData));
      const payload = new Uint8Array(authData.length + cHash.length);
      payload.set(authData, 0);
      payload.set(cHash, authData.length);
      const p1363 = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, waPair.privateKey, payload));
      const der = p1363ToDerSignature(p1363);
      if (!der.ok) throw new Error(der.error.message);
      return {
        algorithm: "webauthn-es256" as const,
        signer_id: "wa1",
        credential_id: "cred-wa1",
        authenticator_data: bytesToBase64Url(authData),
        client_data_json: bytesToBase64Url(clientData),
        signature: bytesToBase64Url(der.value),
      };
    };

    const syncedAppU = {
      format: 1 as const,
      kind: "approval" as const,
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.refs["main"]!],
      signed_at: T0 + 200,
      target_digest: stageDigest,
      decision: "approved" as const,
      scope: "security++",
    };
    const syncedRes = await verifyArtifact({
      artifact: { ...syncedAppU, signatures: [await signWaApp(syncedAppU, true)] },
      state,
    });
    expect(syncedRes.ok).toBe(true);
    if (!syncedRes.ok) return;
    state = syncedRes.value.state;

    const evSynced = evaluateStageGates(state, stageDigest);
    expect(evSynced.ok && evSynced.value.ready === false).toBe(true);

    const badPromoU: PromoteManifestUnsigned = {
      format: 1,
      kind: "promote",
      bedstone_id: state.bedstoneId,
      ref: "main",
      parents: [state.refs["main"]!],
      policy_ref: state.activePolicyDigest,
      signed_at: T0 + 250,
      stage_digest: stageDigest,
      approval_digests: [syncedRes.value.entry.digest],
      tree_digest: emptyTd.value,
    };
    const badPromoSig = await signArtifactEd25519(steward.privateKey, "steward", badPromoU);
    if (!badPromoSig.ok) throw new Error(badPromoSig.error.message);
    const badPromoRes = await verifyArtifact({ artifact: { ...badPromoU, signatures: [badPromoSig.value] }, state });
    expect(badPromoRes.ok).toBe(false);
    if (!badPromoRes.ok) expect(badPromoRes.error.code).toBe("DeviceBoundKeyRequired");

    const boundAppU = { ...syncedAppU, signed_at: T0 + 300 };
    const boundRes = await verifyArtifact({
      artifact: { ...boundAppU, signatures: [await signWaApp(boundAppU, false)] },
      state,
    });
    expect(boundRes.ok).toBe(true);
    if (!boundRes.ok) return;
    state = boundRes.value.state;

    const evBound = evaluateStageGates(state, stageDigest);
    expect(evBound.ok && evBound.value.ready === true).toBe(true);

    const okPromoU: PromoteManifestUnsigned = {
      ...badPromoU,
      signed_at: T0 + 350,
      approval_digests: [boundRes.value.entry.digest],
    };
    const okPromoSig = await signArtifactEd25519(steward.privateKey, "steward", okPromoU);
    if (!okPromoSig.ok) throw new Error(okPromoSig.error.message);
    const okPromoRes = await verifyArtifact({ artifact: { ...okPromoU, signatures: [okPromoSig.value] }, state });
    expect(okPromoRes.ok).toBe(true);
  });

  it("Phase 4: verifies GC-safe TUF checkpoints, bundle trailing checkpoint line, client pins, and prev_ticket_delta chaining identically in Bun", async () => {
    const founder = await generateEd25519KeyPair();
    const witness = await generateEd25519KeyPair();
    const T0 = 1_767_000_000_000;

    const incU: InceptionManifestUnsigned = {
      format: 1,
      kind: "inception",
      signed_at: T0,
      rp_id: "bedstone.dev",
      allowed_origins: ["https://bedstone.dev"],
      policy: {
        signers: {
          founder: {
            id: "founder",
            algorithm: "ed25519",
            public_key: founder.publicKeyBase64Url,
            roles: ["promoter", "contributor"],
          },
          witness: {
            id: "witness",
            algorithm: "ed25519",
            public_key: witness.publicKeyBase64Url,
            roles: ["observer"],
          },
        },
        promotionQuorum: { k: 1 },
        checkpointPolicy: { signerIds: ["witness"], k: 1 },
      },
    };
    const incSig = await signArtifactEd25519(founder.privateKey, "founder", incU);
    if (!incSig.ok) throw new Error(incSig.error.message);
    const incArt: SignedArtifact = { ...incU, signatures: [incSig.value] };
    const r0 = await verifyRepository({ artifacts: [incArt] });
    expect(r0.ok).toBe(true);
    if (!r0.ok) return;
    let state = r0.value;

    const d1U: TicketDeltaManifestUnsigned = {
      format: 1,
      kind: "ticket_delta",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.inceptionDigest],
      signed_at: T0 + 100,
      ticket_id: "BUN-1",
      title: "Bun ticket",
      status: "open",
    };
    const d1Sig = await signArtifactEd25519(founder.privateKey, "founder", d1U);
    if (!d1Sig.ok) throw new Error(d1Sig.error.message);
    const d1Art: SignedArtifact = { ...d1U, signatures: [d1Sig.value] };
    const r1 = await verifyArtifact({ artifact: d1Art, state });
    expect(r1.ok).toBe(true);
    if (!r1.ok) return;
    state = r1.value.state;

    const d2U: TicketDeltaManifestUnsigned = {
      format: 1,
      kind: "ticket_delta",
      bedstone_id: state.bedstoneId,
      policy_ref: state.activePolicyDigest,
      parents: [state.inceptionDigest],
      signed_at: T0 + 200,
      ticket_id: "BUN-1",
      prev_ticket_delta: r1.value.entry.digest,
      status: "resolved",
    };
    const d2Sig = await signArtifactEd25519(founder.privateKey, "founder", d2U);
    if (!d2Sig.ok) throw new Error(d2Sig.error.message);
    const d2Art: SignedArtifact = { ...d2U, signatures: [d2Sig.value] };
    const r2 = await verifyArtifact({ artifact: d2Art, state });
    expect(r2.ok).toBe(true);
    if (!r2.ok) return;
    state = r2.value.state;
    expect(state.tickets["BUN-1"]?.lastDeltaDigest).toBe(r2.value.entry.digest);

    const cp1U = await buildUnsignedCheckpoint(state, {
      checkpointVersion: 1,
      signedAt: T0 + 300,
    });
    expect(cp1U.ok).toBe(true);
    if (!cp1U.ok) return;
    const cp1 = await signCheckpoint(cp1U.value, "witness", witness.privateKey);
    expect(cp1.ok).toBe(true);
    if (!cp1.ok) return;

    const encoded = await encodeBundle({
      artifacts: [incArt, d1Art, d2Art],
      checkpoint: cp1.value,
    });
    expect(encoded.ok).toBe(true);
    if (!encoded.ok) return;
    const decoded = await decodeBundle(encoded.value);
    expect(decoded.ok).toBe(true);
    if (!decoded.ok) return;
    expect(decoded.value.checkpoint).toEqual(cp1.value);

    const verified = await verifyCheckpoint({
      state,
      checkpoint: decoded.value.checkpoint!,
    });
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;
    expect(verified.value.nextPin.checkpointVersion).toBe(1);
  });
});
