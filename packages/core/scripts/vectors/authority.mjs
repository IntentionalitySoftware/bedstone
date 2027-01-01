import { T0 } from "../kit.mjs";
import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

export async function delegationVectors(suite) {
  const { kit } = suite;
  /** A log with one delegation, and a way to submit what its delegate signs. */
  const grant = async (bounds = {}, policy = {}) => {
    const log = await base(kit, policy);
    const id = await log.delegate(typeof bounds === "function" ? await bounds(log) : bounds);
    return { log, id, by: delegated(id) };
  };
  const uses = async (id, description, { log, by }, kind, body, expect, options = {}) => suite.append(id, description, log, [kind, body, { by, ...options }], expect);

  const open = await grant();
  await uses("delegation-stage-valid", "A delegate signs a stage", open, "stage", await open.log.stageBody());
  await uses("delegation-record-valid", "A delegate signs a record", open, "record", open.log.recordBody());
  const hybrid = await grant({ id: "hybrid-agent", delegate: kit.key("hybrid-agent", "ed25519+ml-dsa-65") });
  await uses("delegation-hybrid-delegate", "A delegate with a hybrid key signs a stage", hybrid, "stage", await hybrid.log.stageBody(), undefined, { by: delegated(hybrid.id, "hybrid-agent", kit.key("hybrid-agent", "ed25519+ml-dsa-65")) });

  const { log } = open;
  const stage = await log.stage();
  const forbidden = {
    approval: log.approvalBody(stage),
    promote: await log.promoteBody(stage),
    commit: await log.commitBody(),
    policy: await log.policyBody({}),
    delegation: await log.delegationBody({ id: "other" }),
    revocation: { delegations: [open.id] },
  };
  for (const [kind, body] of Object.entries(forbidden)) await uses(`neg-delegation-forbidden-kind-${kind}`, `A delegated signer on a ${kind}`, open, kind, body, "InvalidManifest");
  await uses("neg-delegation-two-signers", "A delegated signer next to a second signer", open, "stage", await log.stageBody(), "InvalidManifest", { by: [delegated(open.id), "founder"] });
  await uses("neg-delegation-redelegation", "A delegate issues a delegation of its own", open, "delegation", await log.delegationBody({ issuer: "agent", id: "other" }), "InvalidManifest");
  await suite.append("neg-delegation-signed-by-non-issuer", "A delegation signed by a key other than its issuer", log, ["delegation", await log.delegationBody({ id: "other" }), { by: "deputy" }], "InvalidManifest");
  await suite.append("neg-delegation-webauthn-delegate-key", "A delegation to a WebAuthn key", log, ["delegation", await log.delegationBody({ id: "phone", delegate: kit.key("phone", "webauthn-es256") })], "InvalidManifest");
  await suite.append("neg-delegation-lifetime-over-protocol-limit", "A delegation that lasts one millisecond more than 31,536,000,000", log, ["delegation", await log.delegationBody({ id: "other", ttl: 31_536_000_001 })], "InvalidManifest");

  const exceeds = async (id, description, bounds, kind, body, policy) => {
    const world = await grant(bounds, policy);
    await uses(id, description, world, kind, await body(world.log), "DelegationScopeExceeded");
  };
  const aStage = (rest) => (world) => world.stageBody(rest);
  const aRecord = (rest) => (world) => world.recordBody(rest);
  await exceeds("neg-delegation-kind-not-allowed", "A stage under a delegation for records", { kinds: ["record"] }, "stage", aStage());
  await exceeds("neg-delegation-ref-not-allowed", "A stage for a ref that allowedRefs leaves out", { allowedRefs: ["topic"] }, "stage", aStage());
  await exceeds("neg-delegation-base-not-in-target-digests", "A stage on a base that targetDigests leaves out", { targetDigests: ["ab".repeat(32)] }, "stage", aStage());
  await exceeds("neg-delegation-source-stage-not-in-target-digests", "An integrated stage with a source that targetDigests leaves out", (world) => ({ targetDigests: [world.heads.main] }), "stage", async (world) => world.stageBody({ sources: [await world.stage()] }));
  await exceeds("neg-delegation-record-target-not-allowed", "A record that targets an artifact that targetDigests leaves out", (world) => ({ targetDigests: [world.heads.main] }), "record", (world) => world.recordBody({ targets: [world.heads.main, world.entries[1].digest] }));
  await exceeds("neg-delegation-record-empty-targets", "A record without targets under a delegation with targetDigests", (world) => ({ targetDigests: [world.heads.main] }), "record", aRecord());
  await exceeds("neg-delegation-path-escape", "A stage that adds a path outside allowedPathPrefixes", { allowedPathPrefixes: ["docs"] }, "stage", aStage({ files: { "README.md": "# Example\n", "docs/a": "1", "docsx/b": "2" } }));
  await exceeds("neg-delegation-path-escape-deletion", "A stage that removes a path outside allowedPathPrefixes", { allowedPathPrefixes: ["docs"] }, "stage", aStage({ files: { "docs/a": "1" } }));
  const inside = await grant({ allowedPathPrefixes: ["docs"] });
  await uses("delegation-path-inside-prefix", "A stage that changes only paths under allowedPathPrefixes", inside, "stage", await inside.log.stageBody({ files: { "README.md": "# Example\n", "docs/a": "1" } }));
  await exceeds("neg-delegation-log-stage-with-path-bound", "A log-mode stage under a delegation with allowedPathPrefixes", { allowedPathPrefixes: ["docs"] }, "stage", aStage({ ref: "events" }), { refModes: { events: "log" } });
  await exceeds("neg-delegation-topic-not-allowed", "A record on a topic that allowedTopics leaves out", { allowedTopics: ["note"] }, "record", aRecord({ topic: "alert" }));
  await exceeds("neg-delegation-stage-ttl-missing", "A stage without ttlMs under maxStageTtlMs", { maxStageTtlMs: 1000 }, "stage", aStage());
  await exceeds("neg-delegation-stage-ttl-too-long", "A stage with a ttlMs above maxStageTtlMs", { maxStageTtlMs: 1000 }, "stage", aStage({ ttlMs: 1001 }));
  await exceeds("neg-delegation-issuer-lacks-kind-role", "A delegated stage whose issuer may not sign stages", {}, "stage", aStage(), { kindRoles: { stage: ["stage"] } });

  const window = await grant({ notBefore: T0 + 50_000, expiresAt: T0 + 60_000 });
  const atTime = async (id, description, at, expect) => uses(id, description, window, "record", window.log.recordBody(), expect, { at });
  await atTime("neg-delegation-before-not-before", "A record signed one millisecond before notBefore", T0 + 49_999, "DelegationExpired");
  await atTime("delegation-at-not-before", "A record signed at notBefore", T0 + 50_000);
  await atTime("neg-delegation-at-expires-at", "A record signed at expiresAt", T0 + 60_000, "DelegationExpired");
  const leaving = await grant({ issuer: "lead" }, { keys: { lead: { roles: ["steward"], notAfter: T0 + 50_000 } } });
  await uses("neg-delegation-issuer-window", "A record signed after the issuer's window ended", leaving, "record", leaving.log.recordBody(), "DelegationExpired", { at: T0 + 50_001 });

  const lead = { keys: { lead: ["steward"] } };
  const ended = async (id, description, end, expect) => {
    const world = await grant({ issuer: "lead" }, lead);
    await world.log.record({}, { by: world.by });
    await end(world.log, world.id);
    await suite.append(id, description, world.log, ["record", world.log.recordBody(), { by: world.by }], expect);
    return world.log;
  };
  const revoked = await ended("neg-delegation-revoked", "A record under a delegation that was revoked", (world, id) => world.revoke({ delegations: [id] }), "DelegationRevoked");
  await suite.verify("delegation-artifacts-before-revocation-still-valid", "A delegated record, and then the revocation of its delegation", revoked, { toSeq: 4 });
  await ended("neg-delegation-issuer-revoked-cascade", "A record under a delegation whose issuer key was revoked", (world) => world.revoke({ keyIds: ["lead"] }), "DelegationRevoked");
  await ended("neg-delegation-delegate-key-revoked", "The delegate key was registered in the policy and then revoked there", async (world) => {
    await world.setPolicy({ keys: { robot: { key: kit.key("agent"), roles: [] } } });
    await world.revoke({ keyIds: ["robot"] });
  }, "DelegationRevoked");
  await ended("neg-delegation-issuer-rotated", "The issuer's key ID now names another key", (world) => world.setPolicy({ keys: { lead: { key: kit.key("lead 2"), roles: ["steward"] } } }), "DelegationInvalid");
  await ended("neg-delegation-issuer-lost-delegation-role", "The issuer key no longer has a delegation role", (world) => world.setPolicy({ keys: { lead: ["observer"] } }), "DelegationInvalid");
  const without = (world) => { const { lead: _, ...keys } = world.policy.keys; return world.push("policy", { policy: { ...world.policy, keys } }); };
  await ended("neg-delegation-issuer-removed", "The policy no longer registers the issuer key", without, "DelegationInvalid");
  await ended("delegation-usable-again-after-issuer-restored", "A policy removes the issuer key and a later one restores it", async (world) => {
    await without(world);
    await world.setPolicy(lead);
  });

  const issues = async (id, description, body, expect, policy = {}) => {
    const world = await base(kit, policy);
    await suite.append(id, description, world, ["delegation", await world.delegationBody(body)], expect);
  };
  await issues("neg-delegation-delegate-id-collides", "A delegate ID that a policy key has", { id: "auditor", delegate: kit.key("agent") }, "DelegationInvalid");
  await issues("neg-delegation-delegate-material-collides", "A delegate key that is a policy key", { delegate: kit.key("auditor") }, "DelegationInvalid");
  await issues("neg-delegation-ttl-over-policy", "A delegation that lasts longer than maxDelegationTtlMs", { ttl: 1001 }, "DelegationInvalid", { maxDelegationTtlMs: 1000 });
  await issues("neg-delegation-delegate-key-type-not-allowed", "A delegate key with a profile that allowedKeyTypes leaves out", { delegate: kit.key("agent", "ecdsa-p256") }, "KeyTypeNotAllowed", { allowedKeyTypes: ["ed25519"] });
  const fresh = await grant();
  await uses("neg-delegation-signer-not-delegate-key-id", "The delegate key signs under an ID that the delegation does not name", fresh, "record", fresh.log.recordBody(), "DelegationInvalid", { by: delegated(fresh.id, "someone", kit.key("agent")) });
  await uses("neg-delegation-unresolved", "A signer that names a delegation that is not in the log", fresh, "record", fresh.log.recordBody(), { errorCode: "ReferenceUnresolved", digest: "ab".repeat(32) }, { by: delegated("ab".repeat(32)) });
  const foreign = await kit.start({ keys: { founder: ["promoter", "steward"] } });
  await suite.append("neg-delegation-wrong-repo", "A delegation made for another repository", fresh.log, ["delegation", await fresh.log.delegationBody({ id: "other" }), { edit: (unsigned) => ({ ...unsigned, repoId: foreign.repoId }) }], "BindingMismatch");
}

export async function revocationVectors(suite) {
  const { kit } = suite;
  const plain = await base(kit);
  const revokes = async (id, description, log, body, options, expect) => suite.append(id, description, log, ["revocation", body, options], expect);

  await revokes("revocation-quorum-valid", "Two policy signers revoke a key", await withQuorum(kit), { keyIds: ["auditor"] }, { by: ["founder", "deputy"] });
  const emergency = await base(kit, { keys: { guard: ["observer"] }, emergencyRevocation: { k: 1, roles: ["observer"] } });
  await revokes("revocation-emergency-valid", "An emergency signer revokes an operational key", emergency, { keyIds: ["builder"] }, { by: "guard" });
  const issuer = await base(kit, { kindRoles: { delegation: ["observer"] } });
  const own = await issuer.delegate({ issuer: "auditor" });
  await revokes("revocation-issuer-withdraws-delegation", "An issuer without a policy role withdraws its own delegation", issuer, { delegations: [own] }, { by: "auditor" });
  await revokes("neg-revocation-of-another-issuers-delegation", "A key without a policy role revokes a delegation it did not issue", issuer, { delegations: [own] }, { by: "reviewer" }, "InsufficientRole");

  await revokes("neg-revocation-emergency-promoter", "An emergency signer revokes a promoter", emergency, { keyIds: ["deputy"] }, { by: "guard" }, "InsufficientRole");
  const lockout = { errorCode: "QuorumNotMet", reason: "lockout" };
  const gated = await base(kit, { approvalGates: [SECURITY_GATE], emergencyRevocation: { k: 1, roles: ["observer"] } });
  await revokes("neg-revocation-gate-lockout", "Revokes the only key that can satisfy a gate", gated, { keyIds: ["reviewer"] }, { by: "auditor" }, lockout);
  await revokes("neg-revocation-quorum-lockout", "Revokes one of the two keys that the policy quorum needs", await withQuorum(kit), { keyIds: ["deputy"] }, { by: ["founder", "deputy"] }, lockout);
  const groups = await withQuorum(kit, { keys: { guard: ["observer"] }, emergencyRevocation: { k: 2, roles: ["observer"] } });
  await revokes("neg-revocation-groups-not-added", "One policy signer and one emergency signer, where each group needs two", groups, { keyIds: ["builder"] }, { by: ["founder", "guard"] }, { errorCode: "QuorumNotMet", reason: "insufficient_signatures", required: 2, achieved: 1 });
  await revokes("neg-revocation-unknown-key", "Revokes a key ID that the policy does not register", plain, { keyIds: ["stranger"] }, {}, "BindingMismatch");

  const done = plain.clone();
  await done.revoke({ keyIds: ["builder"] });
  await revokes("neg-revocation-already-revoked-key", "Revokes a key a second time", done, { keyIds: ["builder"] }, {}, "BindingMismatch");
  const twice = await base(kit, { keys: { lead: ["steward"] } });
  const delegation = await twice.delegate({ issuer: "lead" });
  const direct = twice.clone();
  await direct.revoke({ delegations: [delegation] });
  await revokes("neg-revocation-delegation-already-revoked-directly", "Revokes a delegation a second time", direct, { delegations: [delegation] }, {}, "BindingMismatch");
  await twice.revoke({ keyIds: ["lead"] });
  await revokes("neg-revocation-delegation-already-revoked-by-cascade", "Revokes a delegation whose issuer key is revoked", twice, { delegations: [delegation] }, {}, "BindingMismatch");

  // A classical key is revoked, and its public key is then registered again as half of a hybrid key.
  const half = await base(kit, { keys: { classic: { key: kit.key("half"), roles: ["observer"] } } });
  await half.revoke({ keyIds: ["classic"] });
  const { classic, ...others } = half.policy.keys;
  const whole = await kit.key("half", "ed25519+ml-dsa-65");
  await half.push("policy", { policy: { ...half.policy, keys: { ...others, whole: { id: "whole", ...whole.material, roles: ["observer"] } } } });
  await half.revoke({ keyIds: ["whole"] });
  await suite.verify("revocation-hybrid-key-one-material-already-revoked", "Revokes a hybrid key whose classical public key is already revoked", half, { toSeq: 4 });
  const rest = { publicKey: whole.material.companion.publicKey, type: "ml-dsa-65" };
  await half.push("policy", { policy: { ...half.policy, keys: { ...others, rest: { id: "rest", ...rest, roles: ["observer"] } } } });
  const companion = { signEntry: async (digest) => (await whole.signEntry(digest)).companion };
  await suite.append("neg-revocation-hybrid-key-revokes-remaining-material", "The ML-DSA-65 half of that hybrid key signs alone afterwards", half, ["record", half.recordBody(), { by: { keyId: "rest", key: companion } }], "KeyRevoked");

  await revokes("neg-revocation-empty-key-ids", "keyIds is an empty array", plain, { keyIds: [] }, {}, "InvalidManifest");
  await revokes("neg-revocation-empty-delegations", "delegations is an empty array", plain, { keyIds: ["builder"], delegations: [] }, {}, "InvalidManifest");

  const history = plain.clone();
  await history.stage();
  await history.revoke({ keyIds: ["builder"] }, { at: T0 + 50_000 });
  await suite.verify("revocation-history-still-valid", "A stage, and then the revocation of the key that signed it", history, { toSeq: 3 });
  await suite.append("neg-revoked-key-backdated-signed-at", "A revoked key signs with a signedAt before the revocation", history, ["stage", await history.stageBody(), { by: "builder", at: T0 + 2000 }], "KeyRevoked");
  const again = plain.clone();
  await again.revoke({ keyIds: ["builder"] });
  const { builder, ...remaining } = plain.policy.keys;
  await again.push("policy", { policy: { ...plain.policy, keys: { ...remaining, renamed: { ...builder, id: "renamed" } } } });
  await suite.append("neg-revoked-material-reregistered", "A revoked public key is registered under a new ID and signs", again, ["stage", await again.stageBody(), { by: { keyId: "renamed", key: kit.key("builder") } }], "KeyRevoked");

  const crowd = Object.fromEntries(Array.from({ length: 64 }, (_, i) => [`officer-${i}`, { profile: "ecdsa-p256+ml-dsa-65", roles: ["steward"] }]));
  const officers = Object.keys(crowd);
  const council = await kit.start({ keys: { ...crowd, promoter: ["promoter"], target: ["observer"] }, policyQuorum: { k: 64, roles: ["steward"] } }, { by: officers });
  await revokes("revocation-64-hybrid-signers", "64 hybrid keys revoke one key", council, { keyIds: ["target"] }, { by: officers });
}

/** A repository whose policy quorum is exactly its two stewards. */
function withQuorum(kit, { keys = {}, ...policy } = {}) {
  return base(kit, { keys, policyQuorum: { k: 2, roles: ["steward"] }, ...policy }, { by: ["founder", "deputy"] });
}
