import { b64, malleate, unb64 } from "../kit.mjs";
import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

const PQ = "ml-dsa-65";
const flip = (text) => {
  const bytes = unb64(text);
  bytes[bytes.length - 1] ^= 1;
  return b64(bytes);
};

export async function signerVectors(suite) {
  const { kit } = suite;
  const log = await base(kit);
  const record = (id, description, options, expect, body = {}) => suite.append(id, description, log, ["record", log.recordBody(body), options], expect);

  const sitting = (id, description, rpId, origin, expect) => base(kit, { rpId, allowedOrigins: [origin] }).then((other) => suite.verify(id, description, other, expect));
  await sitting("origin-http-localhost-port-443-valid", "443 is not the default port of http", "localhost", "http://localhost:443", { toSeq: 1 });
  await sitting("neg-origin-https-default-port", "An origin that spells out the default port of https", "bedstone.example", "https://bedstone.example:443", "InvalidManifest");
  await sitting("neg-rpid-numeric-last-label", "An rpId whose last label is all digits and that is not an IPv4 address", "example.123", "https://example.123", "InvalidManifest");
  await sitting("rpid-ipv4-valid", "An IPv4 loopback rpId over http", "127.0.0.1", "http://127.0.0.1:8080", { toSeq: 1 });

  await record("neg-signing-input-without-prefix", "A signature over the 64 characters of the digest without the prefix", {
    sign: async (_, digest) => [{ type: "ed25519", sig: await log.keys.founder.signBytes(new TextEncoder().encode(digest)) }],
  }, "SignatureInvalid");
  await record("neg-signature-type-mismatch", "An ecdsa-p256 signature entry for an ed25519 key", { sign: ([{ sig }]) => [{ type: "ecdsa-p256", sig }] }, "BindingMismatch");
  await suite.append("neg-duplicate-material-in-policy", "Two key IDs with one public key", log, ["policy", await log.clone().policyBody({ keys: { twin: { key: kit.key("founder"), roles: [] } } })], "InvalidManifest");

  const many = await base(kit, { keys: Object.fromEntries(["ml-dsa-65", "ecdsa-p384", "ecdsa-p256", "webauthn-es256", "ecdsa-p384+ml-dsa-65", "ecdsa-p256+ml-dsa-65", "ed25519+ml-dsa-65", "webauthn-es256+ml-dsa-65"].map((profile) => [`k-${profile.replace("+", ".")}`, { profile, roles: ["observer"] }])) });
  await many.record({}, { by: ["founder", ...Object.keys(many.policy.keys).filter((id) => id.startsWith("k-"))] });
  await suite.verify("signers-of-all-nine-profiles", "One record signed by a key of each profile", many, { toSeq: 2 });

  const at = log.now + 1000;
  const lists = log.clone();
  for (const by of ["founder", "deputy", ["founder", "deputy"], ["deputy", "founder"]]) await lists.record({}, { by, at });
  await suite.verify("signer-list-is-part-of-digest", "Four records with one body and four signer lists are four artifacts", lists, { toSeq: 5, artifactCount: 5 });

  const pair = { by: ["founder", "deputy"] };
  await record("neg-signatures-length-differs-from-signers", "Two signers and one signature", { ...pair, sign: ([first]) => [first] }, "InvalidManifest");
  await record("neg-duplicate-key-id-in-signers", "One key listed twice", { by: ["founder", "founder"] }, "InvalidManifest");
  await record("neg-signers-empty", "No signer", { by: [] }, "InvalidManifest");
  await record("neg-signers-65", "65 signers", { by: Array.from({ length: 65 }, (_, i) => ({ keyId: `k${i}`, key: log.keys.founder })) }, "InvalidManifest");
  await record("neg-key-id-inside-signature-entry", "A signature entry with a keyId", { sign: ([entry]) => [{ ...entry, keyId: "founder" }] }, "InvalidManifest");
  await record("neg-delegation-inside-signature-entry", "A signature entry with a delegation", { sign: ([entry]) => [{ ...entry, delegation: "a".repeat(64) }] }, "InvalidManifest");

  const { artifact: both } = await log.make("record", log.recordBody(), pair);
  const reuse = (signers, signatures) => ({ at: both.signedAt, by: signers, sign: () => signatures });
  const [first, second] = both.signatures;
  await record("neg-signer-stripped", "An artifact of two signers, resubmitted with one of them and that signer's original signature", reuse(["deputy"], [second]), "SignatureInvalid");
  await record("neg-signer-reordered", "The two signers and their original signatures in reverse order", reuse(["deputy", "founder"], [second, first]), "SignatureInvalid");
  await record("neg-signer-added", "A third signer who signed the digest of the two-signer artifact", {
    at: both.signedAt,
    by: ["founder", "deputy", "auditor"],
    sign: async () => [first, second, await log.keys.auditor.signEntry(await suite.core.digestSigned(both).then(kit.must))],
  }, "SignatureInvalid");

  const delegations = log.clone();
  const one = await delegations.delegate();
  const two = await delegations.delegate({ issuer: "deputy" });
  const original = await delegations.make("stage", await delegations.stageBody(), { by: delegated(one) });
  await suite.append("neg-delegation-pointer-swapped", "A delegated stage re-pointed at another delegation of the same delegate key", delegations, [
    "stage", await delegations.stageBody(), { by: delegated(two), at: original.artifact.signedAt, sign: () => original.artifact.signatures },
  ], "SignatureInvalid");
  const attributed = delegations.clone();
  await attributed.record({}, { by: delegated(one) });
  await attributed.record({}, { by: delegated(two) });
  await suite.add("two-delegations-same-delegate-key", "timeline", "One delegate key under two delegations: each record is attributed to its own issuer", {
    fixture: await suite.log("two-delegations-same-delegate-key", attributed),
    input: { kind: "record" },
    expect: { entries: [
      { authorKeyIds: ["agent"], delegation: { delegationDigest: one, issuerKeyId: "founder", delegateKeyId: "agent" } },
      { authorKeyIds: ["agent"], delegation: { delegationDigest: two, issuerKeyId: "deputy", delegateKeyId: "agent" } },
    ] },
  });

  const signedTwice = async (id, description, sign) => {
    const copy = await base(kit, { keys: { curve: { profile: "ecdsa-p256", roles: ["observer"] } } });
    await copy.record({}, { by: "curve" });
    const { digest, artifact } = copy.entries.at(-1);
    copy.add({ digest, artifact: { ...artifact, signatures: [await sign(copy.keys.curve, digest, artifact.signatures[0])] } });
    await suite.verify(id, description, copy, "DuplicateArtifact");
  };
  await signedTwice("neg-duplicate-artifact-resigned", "An artifact that is logged, signed again with other signature bytes", (key, digest) => key.signEntry(digest));
  await signedTwice("neg-duplicate-artifact-high-s-twin", "An artifact that is logged, with the other form of its ECDSA signature", (key, _, entry) => ({ ...entry, sig: b64(malleate("ecdsa-p256", unb64(entry.sig))) }));

  const attested = await base(kit, { checkpointPolicy: { keyIds: ["witness", "founder"] } });
  const checkpoint = await kit.checkpoint(attested, { by: ["witness", "founder"] });
  const stripped = await kit.checkpoint(attested, { by: ["founder"], sign: () => [checkpoint.artifact.signatures[1]] });
  await suite.add("checkpoint-signers-in-digest", "checkpoint", "A checkpoint with two signers", {
    fixture: await suite.log("checkpoint-signers-in-digest", attested, { checkpoints: [checkpoint] }),
    input: { atSeq: 1 },
    expect: { checkpointDigest: checkpoint.digest, verifiedSigners: ["witness", "founder"] },
  });
  await suite.add("neg-checkpoint-signer-stripped", "checkpoint", "The same checkpoint with one signer and that signer's original signature", {
    fixture: await suite.log("neg-checkpoint-signer-stripped", attested, { checkpoints: [stripped] }),
    input: { atSeq: 1 },
    expect: "SignatureInvalid",
  });

  const tampered = ([entry, ...rest]) => [{ ...entry, sig: flip(entry.sig) }, ...rest];
  await record("check-order-cheap-checks-before-crypto", "The first signature is invalid and the second signer is not registered", { by: ["founder", "stranger"], sign: tampered }, "InsufficientRole");
  await record("check-order-signature-before-references", "An invalid signature and an unresolved target", { sign: tampered }, "SignatureInvalid", { targets: ["a".repeat(64)] });
  const passkeys = await base(kit, { keys: { phone: { profile: "webauthn-es256", roles: ["observer"] } } });
  await passkeys.revoke({ keyIds: ["phone"] });
  await suite.append("check-order-schema-before-state", "Malformed DER in a signature by a revoked key", passkeys, [
    "record", passkeys.recordBody(), { by: { keyId: "phone", assertion: { signature: (der) => Buffer.concat([der, Buffer.from([0])]) } } },
  ], "InvalidManifest");
  await record("neg-one-bad-signature-rejects-artifact", "Two signers, of which the second signature is invalid, where one signer is enough", { ...pair, sign: ([a, b]) => [a, { ...b, sig: flip(b.sig) }] }, "SignatureInvalid");
}

export async function keyPolicyVectors(suite) {
  const { kit } = suite;
  const hybrids = { webauthn: "webauthn-es256", p256: "ecdsa-p256", p384: "ecdsa-p384", ed25519: "ed25519" };
  for (const [name, type] of Object.entries(hybrids)) {
    const log = await kit.start({ keys: { founder: { profile: `${type}+${PQ}`, roles: ["promoter", "steward"] } } });
    await log.record();
    await suite.verify(`hybrid-${name}-mldsa-verify`, `A repository governed by one ${type}+${PQ} key`, log, { toSeq: 2 });
  }

  const log = await base(kit, { keys: { officer: { profile: `ecdsa-p384+${PQ}`, roles: ["promoter", "steward"] } } });
  const signedBy = (id, description, by, sign, expect) => suite.append(id, description, log, ["record", log.recordBody(), { by, sign }], expect);
  await signedBy("neg-hybrid-missing-companion", "A hybrid key with its classical signature alone", "officer", ([{ companion, ...entry }]) => [entry], "BindingMismatch");
  await signedBy("neg-hybrid-companion-on-standalone-key", "A standalone key with a companion signature", "founder", async ([entry], digest) => {
    const [{ companion }] = [await log.keys.officer.signEntry(digest)];
    return [{ ...entry, companion }];
  }, "BindingMismatch");
  await signedBy("neg-hybrid-bad-classical", "A hybrid signature whose classical component is invalid", "officer", ([entry]) => [{ ...entry, sig: flip(entry.sig) }], "SignatureInvalid");
  await signedBy("neg-hybrid-bad-post-quantum", "A hybrid signature whose ML-DSA-65 component is invalid", "officer", ([entry]) => {
    const bytes = unb64(entry.companion.sig);
    bytes[100] ^= 1;
    return [{ ...entry, companion: { ...entry.companion, sig: b64(bytes) } }];
  }, "SignatureInvalid");
  const registering = async (id, description, entry) => {
    const body = await log.clone().policyBody({});
    body.policy.keys = { ...body.policy.keys, odd: { id: "odd", roles: [], ...entry } };
    await suite.append(id, description, log, ["policy", body], "InvalidManifest");
  };
  const [curve, pq, pq2] = await Promise.all([kit.key("odd", "ecdsa-p256"), kit.key("odd", PQ), kit.key("odd 2", PQ)]);
  await registering("neg-hybrid-two-classical", "A hybrid key whose companion is classical", { ...(await kit.key("odd")).material, companion: curve.material });
  await registering("neg-hybrid-pq-primary", "A hybrid key whose primary component is ML-DSA-65", { ...pq.material, companion: pq2.material });

  const seats = await base(kit, { keys: { officer: { profile: `ecdsa-p384+${PQ}`, roles: ["promoter"] } }, promotionQuorum: { k: 2 }, policyQuorum: { k: 1, roles: ["steward"] } });
  const proposal = await seats.stage();
  await suite.append("hybrid-counts-one-seat", "One hybrid key signs a promotion that needs two keys", seats, ["promote", await seats.promoteBody(proposal), { by: "officer" }], {
    errorCode: "QuorumNotMet", reason: "insufficient_signatures", required: 2, achieved: 1, stageDigest: proposal,
  });

  const strong = { next: { profile: "ecdsa-p384", roles: ["promoter", "steward"] }, checker: { profile: "ecdsa-p384", roles: ["approver"], approvalScopes: ["security"] } };
  const tightened = await base(kit, { keys: strong });
  await tightened.record();
  await tightened.setPolicy({ allowedKeyTypes: ["ecdsa-p384"] });
  await tightened.record({}, { by: "next" });
  await suite.verify("allowed-key-types-historical-still-valid", "Ed25519 artifacts, then a policy that allows only P-384", tightened, { toSeq: 4 });
  await suite.append("neg-allowed-key-types-new-write", "An Ed25519 key signs after the policy stopped allowing its type", tightened, ["record", tightened.recordBody()], "KeyTypeNotAllowed");

  /** A gated or an ungated promotion that relies on an approval made before the policy was tightened. */
  const lateChange = async (id, description, change, gated) => {
    const world = await base(kit, { keys: { ...strong, reviewer: { roles: ["approver", "promoter"], approvalScopes: ["security"] } }, ...(gated ? { approvalGates: [SECURITY_GATE] } : { promotionQuorum: { k: 2 }, policyQuorum: { k: 1, roles: ["steward"] } }) });
    const stage = await world.stage();
    const approval = await world.approve(stage, gated ? { scope: "security" } : {});
    await world.setPolicy(change);
    await suite.append(id, description, world, ["promote", await world.promoteBody(stage, { approvals: [approval] }), { by: "next" }], {
      errorCode: "QuorumNotMet", stageDigest: stage, evaluatedPolicy: world.policyDigest,
      ...(gated ? { reason: "unmet_gates", required: 1, achieved: 0 } : { reason: "insufficient_signatures", required: 2, achieved: 1 }),
    });
  };
  await lateChange("neg-allowed-key-types-cited-approval-ignored", "A cited approval by a key whose type is no longer allowed", { allowedKeyTypes: ["ecdsa-p384"] }, true);
  const onlyApprovals = { allowedKeyTypesByKind: { approval: ["ecdsa-p384"] } };
  await lateChange("neg-by-kind-approval-tightened-old-approval-ignored", "An approval whose profile is no longer allowed for approvals does not count toward a gate", onlyApprovals, true);
  await lateChange("neg-by-kind-approval-tightened-old-approval-fills-no-seat", "An approval whose profile is no longer allowed for approvals fills no seat", onlyApprovals, false);

  const plain = await base(kit);
  const refuse = async (id, description, changes, expect = "InvalidManifest") => suite.append(id, description, plain, ["policy", await plain.clone().policyBody(changes)], expect);
  await refuse("neg-allowed-key-types-unsatisfiable-quorum", "A policy that allows only a profile nobody has", { allowedKeyTypes: [PQ] });
  await refuse("neg-by-kind-profile-not-in-allowed-key-types", "allowedKeyTypesByKind names a profile that allowedKeyTypes leaves out", { allowedKeyTypes: ["ed25519"], allowedKeyTypesByKind: { record: ["ed25519", "ecdsa-p384"] } });
  await refuse("neg-by-kind-unknown-kind-name", "allowedKeyTypesByKind for a kind that does not exist", { allowedKeyTypesByKind: { note: ["ed25519"] } });
  await refuse("neg-by-kind-empty-list", "allowedKeyTypesByKind with an empty list", { allowedKeyTypesByKind: { record: [] } });
  await refuse("neg-by-kind-unsatisfiable-policy-quorum", "No policy key may sign a policy", { allowedKeyTypesByKind: { policy: ["ecdsa-p384"] } });
  await refuse("neg-by-kind-unsatisfiable-gate", "No key that can satisfy the gate may sign an approval", { approvalGates: [SECURITY_GATE], allowedKeyTypesByKind: { approval: ["ecdsa-p384"] } });
  await refuse("neg-by-kind-unsatisfiable-revocation-quorum", "No policy key may sign a revocation", { allowedKeyTypesByKind: { revocation: ["ecdsa-p384"] } });

  const hybrid = `ecdsa-p384+${PQ}`;
  const release = await base(kit, {
    keys: { officer: { profile: hybrid, roles: ["promoter"] }, pq: { profile: PQ, roles: ["promoter"] }, other: { profile: `ecdsa-p256+${PQ}`, roles: ["promoter"] } },
    allowedKeyTypesByKind: { promote: [hybrid] },
  });
  const candidate = await release.stage();
  const promotedBy = async (id, description, by, expect) => suite.append(id, description, release, ["promote", await release.promoteBody(candidate), { by }], expect);
  await promotedBy("by-kind-promote-hybrid-ok", "Promotions need a P-384 hybrid key, and have one", "officer");
  await promotedBy("neg-by-kind-promote-standalone-pq", "Promotions need a P-384 hybrid key, and the signer is a standalone ML-DSA-65 key", "pq", "KeyTypeNotAllowed");
  await promotedBy("neg-by-kind-promote-wrong-classical", "Promotions need a P-384 hybrid key, and the signer is a P-256 hybrid key", "other", "KeyTypeNotAllowed");

  const attested = await base(kit, { keys: { strong: { profile: "ecdsa-p384", roles: [] } }, checkpointPolicy: { keyIds: ["witness", "strong"] }, allowedKeyTypesByKind: { checkpoint: ["ecdsa-p384"] } });
  await suite.add("neg-by-kind-checkpoint", "checkpoint", "A checkpoint by a listed key whose profile is not allowed for checkpoints", {
    fixture: await suite.log("neg-by-kind-checkpoint", attested, { checkpoints: [await kit.checkpoint(attested)] }),
    input: { atSeq: 1 },
    expect: "KeyTypeNotAllowed",
  });

  const narrow = await base(kit, { keys: strong, allowedKeyTypesByKind: { stage: ["ecdsa-p384"] } });
  const agent = await narrow.delegate();
  await suite.append("neg-by-kind-delegate-key-for-stage", "A delegate key whose profile is not allowed for stages", narrow, ["stage", await narrow.stageBody(), { by: delegated(agent) }], "KeyTypeNotAllowed");
  const issuer = await base(kit, { keys: strong });
  const granted = await issuer.delegate();
  await issuer.setPolicy({ allowedKeyTypesByKind: { delegation: ["ecdsa-p384"] } });
  await suite.append("neg-by-kind-issuer-key-for-delegation", "A delegation whose issuer key has a profile that is no longer allowed for delegations", issuer, ["stage", await issuer.stageBody(), { by: delegated(granted) }], "KeyTypeNotAllowed");
}
