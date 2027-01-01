import { T0 } from "../kit.mjs";
import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

const MISSING = "ab".repeat(32);

export async function policyVectors(suite) {
  const { kit } = suite;
  const log = await base(kit);
  const replace = async (id, description, changes, expect = "InvalidManifest", options = {}) =>
    suite.append(id, description, log, ["policy", await log.clone().policyBody(changes), options], expect);

  for (const kind of ["inception", "policy", "promote", "commit", "revocation", "unknown"]) {
    await replace(`neg-kind-roles-${kind}`, `kindRoles with a member named ${kind}`, { kindRoles: { [kind]: ["steward"] } });
  }
  const observers = await base(kit, { kindRoles: { stage: ["observer"], approval: ["observer"], record: ["observer"], delegation: ["observer"] } });
  const stage = await observers.stage({}, { by: "auditor" });
  await observers.approve(stage, { by: "auditor" });
  await observers.record({}, { by: "auditor" });
  await observers.delegate({ issuer: "auditor" });
  await suite.verify("kind-roles-stage-approval-record-delegation", "kindRoles gives the observer role all four kinds", observers, { toSeq: 5 });
  await suite.append("neg-kind-roles-replace-the-default", "A contributor signs a stage where kindRoles gives stages to observers", observers, ["stage", await observers.stageBody(), { by: "builder" }], "InsufficientRole");

  const topics = await base(kit, { topicRoles: { audit: ["approver"] } });
  await suite.append("topic-roles-override", "topicRoles lets an approver write a topic that the default roles would not", topics, ["record", topics.recordBody({ topic: "audit" }), { by: "reviewer" }]);
  await suite.append("neg-topic-roles-denied", "topicRoles keeps an observer from a topic that the default roles would allow", topics, ["record", topics.recordBody({ topic: "audit" }), { by: "auditor" }], "InsufficientRole");

  const gains = {
    "policy-signer": { keys: { auditor: ["observer", "steward", "promoter"] } },
    "emergency-signer": { emergencyRevocation: { k: 1, roles: ["observer"] } },
    executor: { approvalGates: [SECURITY_GATE], approvalGateExecutorRoles: ["observer"] },
    "checkpoint-key": { checkpointPolicy: { keyIds: ["auditor"] } },
  };
  for (const [name, changes] of Object.entries(gains)) {
    await replace(`neg-policy-signer-authorized-only-by-new-policy-${name}`, `A policy signed by a key that only the new policy gives authority to, as ${name}`, changes, "InsufficientRole", { by: "auditor" });
  }
  await suite.append("neg-policy-with-parents-member", "A policy artifact with parents", log, ["policy", { ...(await log.policyBody({})), parents: [log.heads.main] }], "InvalidManifest");

  const moved = log.clone();
  const stalePolicy = await moved.make("policy", await moved.policyBody({ deviceBoundOnly: false }), { at: T0 + 9000 });
  const staleStage = await moved.make("stage", await moved.stageBody(), { by: "builder", at: T0 + 9000 });
  await moved.setPolicy({ protectedRefs: ["release"] });
  for (const [name, made] of [["policy", stalePolicy], ["stage", staleStage]]) {
    await suite.accept(`neg-stale-policy-ref-${name}-live`, `A ${name} that names the replaced policy, submitted live`, moved, made, T0 + 10_000, "PolicyRefStale", { name: "policy-replaced-once" });
    const copy = moved.clone();
    copy.add(made);
    await suite.verify(`neg-stale-policy-ref-${name}`, `A ${name} that names the replaced policy`, copy, "PolicyRefStale");
  }
  const race = log.clone();
  const [winner, loser] = await Promise.all([{ reason: "first" }, { reason: "second" }].map((body) => log.clone().policyBody(body).then((full) => log.make("policy", full, { at: T0 + 5000 }))));
  race.add(winner);
  race.add(loser);
  await suite.verify("neg-policy-race-second-loses", "Two policies that replace the same policy", race, "PolicyRefStale");

  const revoked = log.clone();
  await revoked.revoke({ keyIds: ["deputy"] });
  await suite.append("neg-policy-lockout-after-revocation", "A policy that needs two stewards, when one of the two registered is revoked", revoked, ["policy", await revoked.clone().policyBody({ policyQuorum: { k: 2, roles: ["steward"] } })], { errorCode: "QuorumNotMet", reason: "lockout" });

  await replace("neg-checkpoint-policy-k-65", "checkpointPolicy.k of 65", { checkpointPolicy: { keyIds: ["witness"], k: 65 } });
  await replace("neg-checkpoint-policy-k-exceeds-eligible", "checkpointPolicy.k of 2 with one key", { checkpointPolicy: { keyIds: ["witness"], k: 2 } });
  await replace("neg-emergency-k-exceeds-eligible", "emergencyRevocation.k of 2 with one observer", { emergencyRevocation: { k: 2, roles: ["observer"] } });
  await replace("neg-duplicate-role-in-array", "A role listed twice", { keys: { auditor: ["observer", "observer"] } });
  await replace("neg-path-rules-257", "257 path rules", { pathRules: Array.from({ length: 257 }, (_, i) => ({ prefix: `p${i}`, allowedRoles: [] })) });

  const rules = await base(kit, { pathRules: [{ prefix: "src", allowedRoles: ["steward"] }] });
  const touching = (path) => rules.commitBody({ ref: "topic", files: { "README.md": "# Example\n", [path]: "x" } });
  await suite.append("path-rules-segment-matching", "The rule for src does not cover srcs/a or src.md", rules, ["commit", await rules.commitBody({ ref: "topic", files: { "README.md": "# Example\n", "srcs/a": "x", "src.md": "y" } }), { by: "builder" }]);
  await suite.append("neg-path-rule-denied", "A contributor adds src/a, which only a steward may change", rules, ["commit", await touching("src/a"), { by: "builder" }], "InsufficientRole");
  await suite.append("neg-path-rule-denied-exact-path", "A contributor adds the path that the prefix names", rules, ["commit", await touching("src"), { by: "builder" }], "InsufficientRole");

  const gated = await base(kit, { approvalGates: [SECURITY_GATE] });
  await suite.append("neg-commit-on-gated-ref", "A direct commit to a ref with an approval gate", gated, ["commit", await gated.commitBody()], "InsufficientRole");
  const two = await base(kit, { promotionQuorum: { k: 2 }, policyQuorum: { k: 1 } });
  await suite.append("commit-protected-ref-needs-quorum", "One signer commits to main, where two are needed", two, ["commit", await two.commitBody()], { errorCode: "QuorumNotMet", reason: "insufficient_signatures", required: 2, achieved: 1 });
  await suite.append("commit-protected-ref-quorum-met", "Two signers commit to main, where two are needed", two, ["commit", await two.commitBody(), { by: ["founder", "deputy"] }]);
  const stewards = await base(kit, { keys: { keeper: ["steward"], releaser: ["promoter"] }, promotionQuorum: { k: 1, roles: ["steward"] } });
  await suite.append("commit-protected-ref-uses-promotion-quorum-roles", "A steward commits to main, where promotionQuorum.roles is steward", stewards, ["commit", await stewards.commitBody(), { by: "keeper" }]);
  await suite.append("neg-commit-protected-ref-promoter-without-quorum-role", "A promoter commits to main, where promotionQuorum.roles is steward", stewards, ["commit", await stewards.commitBody(), { by: "releaser" }], "InsufficientRole");
  const distinct = await base(kit, { promotionQuorum: { k: 1, distinctFromAuthor: true } });
  await suite.append("neg-commit-protected-ref-distinct-from-author", "A direct commit to main under distinctFromAuthor", distinct, ["commit", await distinct.commitBody()], "InsufficientRole");
  await suite.append("commit-unprotected-ref-distinct-from-author-ok", "A direct commit to an unprotected ref under distinctFromAuthor", distinct, ["commit", await distinct.commitBody({ ref: "topic" }), { by: "builder" }]);
  const closed = await base(kit, { commitRolesByRef: { frozen: [] } });
  await suite.append("neg-commit-roles-by-ref-empty", "A commit to a ref whose commit roles are empty", closed, ["commit", await closed.commitBody({ ref: "frozen" })], "InsufficientRole");

  const empty = new kit.Log();
  empty.repoId = log.repoId;
  await suite.verify("neg-empty-log", "A bundle without artifacts", empty, "InvalidManifest");
  await references(suite, log);
}

/** One vector per reference type (§5.13) for causal order, resolution, and kind. */
async function references(suite, log) {
  const LATE = T0 + 1_000_000;
  const EARLY = T0 + 5000;
  const world = log.clone();
  const commit = await world.commit({ ref: "late" }, { at: LATE });
  const stage = await world.stage({}, { by: "builder", at: LATE });
  const approval = await world.approve(stage, { at: LATE });
  const onTime = await world.stage({ summary: "on time" }, { by: "builder", at: T0 + 2000 });
  const record = await world.record({ series: "s" }, { at: LATE });
  const delegation = await world.delegate({ notBefore: T0, expiresAt: LATE + 1_000_000 }, { at: LATE });
  const inception = world.entries[0].digest;

  const cases = {
    delegation: [async (digest) => ["stage", await world.stageBody(), { by: delegated(digest) }], delegation, inception],
    "commit-parents": [async (digest) => ["commit", await world.commitBody({ ref: "late", parents: [digest] })], commit, stage],
    "promote-parents": [async (digest) => ["promote", await world.promoteBody(onTime, { parents: [digest] })], commit, stage],
    "stage-base-commit": [async (digest) => ["stage", await world.stageBody({ base: digest }), { by: "builder" }], commit, stage],
    "stage-source-stages": [async (digest) => ["stage", await world.stageBody({ sources: [digest] }), { by: "builder" }], stage, inception],
    "approval-target": [async (digest) => ["approval", world.approvalBody(digest), { by: "reviewer" }], stage, approval],
    "promote-source-stages": [async (digest) => ["promote", { ...(await world.promoteBody(onTime)), sourceStages: [digest] }], stage, inception],
    "promote-approval-digests": [async (digest) => ["promote", await world.promoteBody(onTime, { approvals: [digest] })], approval, stage],
    "record-target-digests": [async (digest) => ["record", world.recordBody({ targets: [digest] })], stage, undefined],
    "record-prev": [async (digest) => ["record", world.recordBody({ series: "s", prev: digest })], record, stage],
    "revocation-delegations": [async (digest) => ["revocation", { delegations: [digest] }], delegation, inception],
  };
  for (const [name, [build, late, wrong]] of Object.entries(cases)) {
    const at = async (digest) => { const [kind, body, options] = await build(digest); return [kind, body, { ...options, at: EARLY }]; };
    await suite.append(`neg-causal-order-${name}`, `An artifact signed before the artifact it references as ${name}`, world, await at(late), "BindingMismatch");
    const later = async (digest) => { const [kind, body, options] = await build(digest); return [kind, body, { ...options, at: LATE + 1000 }]; };
    await suite.append(`neg-reference-unresolved-${name}`, `A reference as ${name} to a digest that is not in the log`, world, await later(MISSING), { errorCode: "ReferenceUnresolved", digest: MISSING });
    if (wrong) await suite.append(`neg-reference-wrong-kind-${name}`, `A reference as ${name} to an artifact of a kind that is not permitted there`, world, await later(wrong), "BindingMismatch");
  }
  const governed = log.clone();
  await governed.setPolicy({ protectedRefs: ["release"] }, { at: LATE });
  await suite.append("neg-causal-order-policy-ref", "An artifact signed before its governing policy", governed, ["record", governed.recordBody(), { at: EARLY }], "BindingMismatch");
}
