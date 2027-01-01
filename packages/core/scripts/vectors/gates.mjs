import assert from "node:assert/strict";
import { BE, UP, UV } from "../kit.mjs";
import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

const LEGAL_GATE = { scope: "legal", k: 1 };
const scopes = (...approvalScopes) => ({ roles: ["approver"], approvalScopes });
const digestsOf = (list) => list.map((digest) => ({ digest }));

/** The evaluation of one gate. */
const gate = (achieved, approvals = [], rejections = [], rest = {}) => ({
  required: 1, achieved, satisfied: achieved >= 1, approvals: digestsOf(approvals), rejections: digestsOf(rejections), ...rest,
});
const SATISFIED = (approval) => ({ ready: true, rejected: false, missingScopes: [], gates: [gate(1, [approval])] });
const UNMET = { ready: false, rejected: false, missingScopes: ["security"], gates: [gate(0)] };
const REJECTED = (rejection) => ({ ready: false, rejected: true, missingScopes: ["security"], gates: [gate(0, [], [rejection])] });
const REQUEST = [{ kind: "request_approval", scope: "security" }];

/** One key under two profiles is one key, for its approvals and for its rejections (§6.3, §8.4). */
async function keyIdentityVectors(suite) {
  const { kit } = suite;
  const scoped = { scope: "security" };
  const standalone = { reviewer: { key: kit.key("reviewer"), ...scopes("security", "legal") } };
  const hybrid = { reviewer: { key: kit.key("reviewer", "ed25519+ml-dsa-65"), ...scopes("security", "legal") } };
  const log = await base(kit, { approvalGates: [SECURITY_GATE] });
  const stage = await log.stage();

  const masked = log.clone();
  const approval = await masked.approve(stage, scoped);
  await masked.setPolicy({ keys: hybrid });
  const veto = await masked.reject(stage, scoped);
  await masked.setPolicy({ keys: standalone });
  await suite.gates("gates-rejection-under-another-profile-supersedes-approval", "A key approves, rejects as half of a hybrid key, and is registered alone again", masked, stage, REJECTED(veto), { status: "rejected", nextActions: [] });
  await suite.promoteError("neg-gated-promote-rejection-under-another-profile", "A promotion cites the approval of that key", masked, await masked.make("promote", await masked.promoteBody(stage, { approvals: [approval] })), { reason: "unmet_gates", required: 1, achieved: 0, stageDigest: stage });

  const upgraded = log.clone();
  const rejection = await upgraded.reject(stage, scoped);
  await upgraded.setPolicy({ keys: hybrid });
  await suite.gates("gates-rejection-survives-hybrid-upgrade", "A key rejects and is then paired with a post-quantum companion", upgraded, stage, REJECTED(rejection), { status: "rejected" });
  const lifted = await upgraded.approve(stage, scoped);
  await suite.gates("gates-hybrid-approval-lifts-standalone-rejection", "The same key approves as a hybrid key", upgraded, stage, SATISFIED(lifted), { status: "ready_to_promote" });

  const open = await base(kit);
  const proposal = await open.stage();
  const objection = await open.reject(proposal, { by: "deputy" });
  await open.setPolicy({ keys: { deputy: { key: kit.key("deputy", "ed25519+ml-dsa-65"), roles: ["promoter", "steward"] } } });
  await suite.gates("ungated-rejection-survives-hybrid-upgrade", "On a ref without a gate, a promoter rejects and is then paired with a companion", open, proposal, { ready: false, rejected: true, gates: [], missingScopes: [], implicitGate: { required: 1, achieved: 0, rejections: [{ digest: objection, keyId: "deputy" }] } });

  const lapsed = await base(kit, { approvalGates: [SECURITY_GATE], keys: { spare: { profile: "ecdsa-p384", ...scopes("security") } } });
  const withdrawn = await lapsed.stage();
  const first = await lapsed.reject(withdrawn, scoped);
  await lapsed.approve(withdrawn, scoped);
  await lapsed.setPolicy({ allowedKeyTypesByKind: { approval: ["ecdsa-p384"] } });
  await suite.gates("gates-withdrawn-rejection-active-again", "A key rejects and then approves, and a policy stops counting its approval", lapsed, withdrawn, REJECTED(first), { status: "rejected" });
}

export async function gateVectors(suite) {
  await keyIdentityVectors(suite);
  const { kit } = suite;
  const start = async (policy = {}, options) => {
    const log = await base(kit, { approvalGates: [SECURITY_GATE], ...policy });
    return { log, stage: await log.stage({}, options) };
  };
  const scoped = { scope: "security" };
  const refused = (log, stage, approvals, options) => log.promoteBody(stage, approvals.length > 0 ? { approvals } : {}).then((body) => log.make("promote", body, options));
  const unmet = (stageDigest, rest = {}) => ({
    reason: "unmet_gates", required: 1, achieved: 0, stageDigest,
    unmetGates: [{ scope: "security", required: 1, achieved: 0, distinctFromAuthor: false, ...rest }],
    nextActions: REQUEST,
  });

  {
    const { log, stage } = await start();
    await suite.gates("gates-unapproved", "A gate without a decision", log, stage, UNMET, { status: "awaiting_approval", nextActions: REQUEST });
    await suite.promoteError("promote-error-enriched-quorum-not-met", "A promotion without the approval its gate needs", log, await refused(log, stage, []), { ...unmet(stage), evaluatedPolicy: log.policyDigest });
    const approval = await log.approve(stage, scoped);
    await suite.gates("gates-approved", "A gate with the approval it needs", log, stage, SATISFIED(approval), { status: "ready_to_promote", nextActions: [{ kind: "promote", stageDigest: stage, ref: "main" }] });
    const rejection = await log.reject(stage, scoped);
    await suite.gates("gates-approved-then-rejected", "A key approves and then rejects", log, stage, REJECTED(rejection), { status: "rejected", nextActions: [] });
    await suite.promoteError("neg-gated-promote-uncited-later-rejection", "A promotion cites an approval and leaves out the same key's later rejection", log, await refused(log, stage, [approval]), unmet(stage));
    const again = await log.approve(stage, scoped);
    await suite.gates("gates-rejected-then-reapproved", "A key rejects and then approves again", log, stage, SATISFIED(again), { status: "ready_to_promote" });
    await suite.promoteError("neg-gated-promote-cites-superseded-approval", "A key approves, rejects, and approves again, and the promotion cites the first approval", log, await refused(log, stage, [approval]), unmet(stage));
    await suite.append("gated-promote-cites-latest-approval-after-rejection", "The same promotion cites the last approval", log, ["promote", await log.promoteBody(stage, { approvals: [again] })]);
  }

  {
    const { log, stage } = await start();
    const unscoped = await log.reject(stage);
    await suite.gates("gates-unscoped-rejection", "An unscoped rejection blocks a scoped gate", log, stage, REJECTED(unscoped), { status: "rejected" });
  }

  {
    // The same two decisions in both arrival orders.
    const { log, stage } = await start({ keys: { reviewer: { roles: ["approver", "promoter"], approvalScopes: ["security"] } } });
    const approval = await log.make("approval", log.approvalBody(stage, scoped), { by: "reviewer", at: log.now + 1000 });
    const rejection = await log.make("approval", log.approvalBody(stage, { ...scoped, decision: "rejected" }), { by: "reviewer", at: log.now + 2000 });
    const results = [];
    for (const [name, order] of [["in-order", [approval, rejection]], ["reversed", [rejection, approval]]]) {
      const arrived = log.clone();
      order.forEach((made) => arrived.add(made));
      const asOfMs = log.now + 10_000;
      const shared = { name: `gates-decision-order-${name}`, asOfMs };
      const evaluated = await suite.gates(`gates-decision-order-independent-of-log-order-${name}`, `An approval and a later rejection by one key, logged ${name}`, arrived, stage, REJECTED(rejection.digest), shared);
      const outcome = await suite.promoteError(`neg-promote-decision-order-independent-of-log-order-${name}`, `A promotion that cites the approval, where both decisions were logged ${name}`, arrived, await refused(arrived, stage, [approval.digest], { at: asOfMs }), unmet(stage), shared);
      results.push([evaluated, outcome]);
    }
    assert.deepEqual(results[0], results[1]);

    const late = log.clone();
    const first = await late.reject(stage, { ...scoped, at: log.now + 5000 });
    await late.approve(stage, { ...scoped, at: log.now + 1000 });
    await suite.gates("gates-backdated-approval-does-not-override-rejection", "An approval logged after a rejection, with an earlier signedAt", late, stage, REJECTED(first), { status: "rejected" });
  }

  {
    const { log, stage } = await start();
    const at = log.now + 1000;
    const rejection = await log.make("approval", log.approvalBody(stage, { ...scoped, decision: "rejected" }), { by: "reviewer", at });
    const found = {};
    for (let i = 0; !(found.higher && found.lower); i++) {
      const approval = await log.make("approval", log.approvalBody(stage, { ...scoped, comment: String(i) }), { by: "reviewer", at });
      found[approval.digest > rejection.digest ? "higher" : "lower"] ??= approval;
    }
    for (const [name, approval] of Object.entries(found).sort()) {
      const tied = log.clone();
      tied.add(approval);
      tied.add(rejection);
      await suite.gates(`gates-decision-order-tie-broken-by-digest-approval-${name}`, `An approval and a rejection with one signedAt, where the approval has the ${name} digest`, tied, stage, name === "higher" ? SATISFIED(approval.digest) : REJECTED(rejection.digest));
    }
  }

  {
    const { log, stage } = await start({ keys: { counsel: scopes("legal") } });
    await log.reject(stage, { by: "counsel", scope: "security" });
    await suite.gates("neg-gates-rejection-by-key-without-scope", "A scoped rejection by a key that does not hold the scope", log, stage, UNMET, { status: "awaiting_approval" });
    await log.reject(stage, { by: "counsel" });
    await suite.gates("neg-gates-unscoped-rejection-by-key-without-scope", "An unscoped rejection by a key that does not hold the gate's scope", log, stage, UNMET);
  }

  {
    const { log, stage } = await start({ keys: { counsel: scopes("legal") }, approvalGates: [SECURITY_GATE, LEGAL_GATE] });
    await suite.gates("gates-missing-scopes", "Two unsatisfied gates, in policy order", log, stage, { ready: false, rejected: false, missingScopes: ["security", "legal"], gates: [gate(0, [], [], { scope: "security" }), gate(0, [], [], { scope: "legal" })] }, {
      status: "awaiting_approval", nextActions: [...REQUEST, { kind: "request_approval", scope: "legal" }],
    });
    const veto = await log.reject(stage, { by: "counsel" });
    await suite.gates("gates-unscoped-rejection-vetoes-held-scopes-only", "An unscoped rejection by a key that holds one of two scopes", log, stage, { ready: false, rejected: true, gates: [gate(0, [], [], { scope: "security" }), gate(0, [], [veto], { scope: "legal" })] });
  }

  {
    const passkey = { phone: { profile: "webauthn-es256", ...scopes("security") } };
    const { log, stage } = await start({ keys: passkey, approvalGates: [{ ...SECURITY_GATE, requireWebAuthn: true }] });
    await log.approve(stage, scoped);
    await suite.gates("gates-require-webauthn-other-key", "An Ed25519 approval for a gate that requires WebAuthn", log, stage, { ...UNMET, gates: [gate(0, [], [], { requireWebAuthn: true, deviceBoundOnly: false })] });
    const veto = await log.reject(stage, scoped);
    await suite.gates("gates-rejection-by-non-webauthn-key-active-on-webauthn-gate", "An Ed25519 rejection for a gate that requires WebAuthn", log, stage, REJECTED(veto));
    const approval = await log.approve(stage, { ...scoped, by: "phone" });
    await suite.gates("gates-require-webauthn", "A WebAuthn approval satisfies the gate, and the other key's rejection is still reported", log, stage, {
      ready: true, rejected: false, missingScopes: [],
      gates: [{ ...gate(1, [], [veto]), approvals: [{ digest: approval, keyId: "phone", profile: "webauthn-es256", deviceBound: true }] }],
    });

    const bound = await start({ keys: passkey, approvalGates: [{ ...SECURITY_GATE, deviceBoundOnly: true }] });
    const synced = await bound.log.approve(bound.stage, { ...scoped, by: { keyId: "phone", assertion: { flags: UP | UV | BE } } });
    await suite.gates("gates-device-bound-only-synced-passkey", "An approval by a synced passkey for a device-bound gate", bound.log, bound.stage, { ...UNMET, gates: [gate(0, [], [], { requireWebAuthn: true, deviceBoundOnly: true })] });
    await suite.promoteError("neg-gated-promote-synced-passkey", "A promotion that only the device-bound rule stops", bound.log, await refused(bound.log, bound.stage, [synced]), "DeviceBoundKeyRequired");
    const good = await bound.log.approve(bound.stage, { ...scoped, by: "phone" });
    await suite.gates("gates-device-bound-only", "An approval by a device-bound passkey for a device-bound gate", bound.log, bound.stage, { ready: true, gates: [{ achieved: 1, approvals: [{ digest: good, deviceBound: true }] }] });

    const policyWide = await base(kit, { keys: { phone: { profile: "webauthn-es256", roles: ["promoter", "approver"] } }, deviceBoundOnly: true });
    await suite.append("neg-device-bound-only-policy-rejects-synced-assertion", "Any assertion by a synced passkey under Policy.deviceBoundOnly", policyWide, ["record", policyWide.recordBody(), { by: { keyId: "phone", assertion: { flags: UP | UV | BE } } }], "DeviceBoundKeyRequired");
  }

  {
    const distinct = { approvalGates: [{ ...SECURITY_GATE, distinctFromAuthor: true }], keys: { lead: { roles: ["steward", "approver", "stage"], approvalScopes: ["security"] } } };
    const own = await start(distinct, { by: "lead" });
    await own.log.approve(own.stage, { ...scoped, by: "lead" });
    await suite.gates("gates-distinct-from-author", "The author of a stage approves it under distinctFromAuthor", own.log, own.stage, UNMET);
    const log = await base(kit, distinct);
    const delegation = await log.delegate({ issuer: "lead" });
    const stage = await log.stage({}, { by: delegated(delegation) });
    await log.approve(stage, { ...scoped, by: "lead" });
    await suite.gates("gates-distinct-from-author-issuer", "The issuer of the delegation that a stage was signed through approves it", log, stage, UNMET);
    await log.setPolicy({ keys: { robot: { key: kit.key("agent"), ...scopes("security") } } });
    await log.approve(stage, { ...scoped, by: "robot" });
    await suite.gates("gates-distinct-from-author-delegate", "The delegate key, since registered under another ID, approves its own stage", log, stage, UNMET);
    const other = await log.approve(stage, scoped);
    await suite.gates("gates-distinct-from-author-other-key", "A key that wrote nothing approves", log, stage, { ready: true, gates: [gate(1, [other], [], { distinctFromAuthor: true })] });
  }

  {
    const { log, stage } = await start({ approvalGateExecutorRoles: ["observer"] });
    const approval = await log.approve(stage, scoped);
    await suite.append("gated-promote-by-executor", "An executor without a promotion role promotes an approved stage", log, ["promote", await log.promoteBody(stage, { approvals: [approval] }), { by: "auditor" }]);
    await suite.promoteError("neg-gated-promote-by-executor-unapproved", "An executor promotes a stage whose gate is unsatisfied", log, await refused(log, stage, [], { by: "auditor" }), unmet(stage));
    const open = await log.stage({ ref: "topic" });
    await suite.append("neg-ungated-promote-by-executor", "An executor promotes onto a ref without a gate", log, ["promote", await log.promoteBody(open), { by: "auditor" }], "InsufficientRole");
    const crowd = await start({ promotionQuorum: { k: 2 }, policyQuorum: { k: 1 } });
    const yes = await crowd.log.approve(crowd.stage, scoped);
    await suite.promoteError("neg-gated-promote-below-promotion-quorum", "A promotion whose gate is satisfied and that has one of two promoters", crowd.log, await refused(crowd.log, crowd.stage, [yes]), {
      reason: "insufficient_signatures", required: 2, achieved: 1, stageDigest: crowd.stage, unmetGates: [], nextActions: [{ kind: "promote", stageDigest: crowd.stage, ref: "main" }],
    });
  }

  {
    const spare = { spare: { profile: "ecdsa-p384", ...scopes("security") } };
    const { log, stage } = await start({ keys: spare });
    const rejection = await log.reject(stage, scoped);
    const tightened = log.clone();
    await tightened.setPolicy({ allowedKeyTypesByKind: { approval: ["ecdsa-p384"] } });
    await suite.gates("gates-rejection-survives-key-type-tightening", "A rejection by a key whose profile may no longer sign approvals", tightened, stage, REJECTED(rejection), { status: "rejected" });
    const removed = log.clone();
    const { reviewer, ...keys } = removed.policy.keys;
    await removed.push("policy", { policy: { ...removed.policy, keys } });
    await suite.gates("gates-rejection-lapses-on-key-removal", "A rejection by a key that the policy no longer registers", removed, stage, UNMET, { status: "awaiting_approval" });
    const revoked = log.clone();
    await revoked.revoke({ keyIds: ["reviewer"] });
    await suite.gates("gates-rejection-lapses-on-key-revocation", "A rejection by a key that was revoked", revoked, stage, UNMET);
  }

  {
    const { log, stage } = await start();
    await log.approve(stage, scoped);
    const { reviewer, ...others } = log.policy.keys;
    const critic = await log.keyEntries({ critic: { key: kit.key("reviewer"), ...scopes("security") } });
    await log.push("policy", { policy: { ...log.policy, keys: { ...others, ...critic } } });
    await log.reject(stage, { ...scoped, by: "critic" });
    await log.push("policy", { policy: { ...log.policy, keys: { ...others, reviewer } } });
    await suite.gates("gates-rejection-under-another-key-id-supersedes-approval", "A key approves, rejects under another key ID, and is registered under the first ID again", log, stage, UNMET, { status: "awaiting_approval", nextActions: REQUEST });
  }

  {
    const { log, stage } = await start();
    await suite.append("neg-approval-two-signers", "An approval with two signers", log, ["approval", log.approvalBody(stage, scoped), { by: ["reviewer", "founder"] }], "InvalidManifest");
    const delegation = await log.delegate();
    await suite.append("neg-approval-delegated", "An approval signed through a delegation", log, ["approval", log.approvalBody(stage, scoped), { by: delegated(delegation) }], "InvalidManifest");
    const other = log.clone();
    const commit = await other.commit({ ref: "side" });
    const kinds = {
      inception: other.entries[0].digest,
      commit,
      stage: await other.stage(),
      delegation,
      record: await other.record({ targets: [commit] }),
    };
    kinds.approval = await other.approve(kinds.stage, scoped);
    kinds.promote = await other.promote(kinds.stage, { approvals: [kinds.approval] });
    kinds.revocation = await other.revoke({ delegations: [delegation] });
    kinds.policy = await other.setPolicy({ pathRules: undefined });
    const { stage: landed, ...rest } = kinds;
    for (const [kind, digest] of Object.entries(rest)) {
      await suite.append(`neg-approval-of-${kind}`, `An approval of a ${kind} artifact. Only a stage can be approved`, other, ["approval", other.approvalBody(digest, scoped), { by: "reviewer" }], "BindingMismatch");
    }
    await suite.append("approval-of-promoted-stage", "An approval of a stage that was promoted already", other, ["approval", other.approvalBody(landed, scoped), { by: "reviewer" }]);
    await suite.append("record-attests-commit", "A judgment about a commit is a record", other, ["record", other.recordBody({ topic: "audit", targets: [commit], payload: { verdict: "reviewed" } }), { by: "auditor" }]);
    const approval = await log.approve(stage, scoped);
    const promoted = log.clone();
    await promoted.promote(stage, { approvals: [approval] });
    await suite.gates("neg-gates-unknown-stage", "A digest that is not in the log", promoted, "ab".repeat(32), "NotFound", { name: "gates-promoted-stage" });
    await suite.gates("neg-gates-stage-digest-not-a-digest", "A string that is not a digest names no artifact, as in every read of core", promoted, "main", "NotFound", { name: "gates-promoted-stage" });
    await suite.gates("neg-gates-not-a-stage", "The digest of an approval", promoted, approval, "InvalidManifest", { name: "gates-promoted-stage" });
    await suite.gates("neg-gates-promoted-stage", "A stage that was promoted", promoted, stage, "BindingMismatch", { name: "gates-promoted-stage" });
  }

  await ungatedVectors(suite);
}

async function ungatedVectors(suite) {
  const { kit } = suite;
  const start = async (ref = "main", policy = {}) => {
    const log = await base(kit, policy);
    return { log, stage: await log.stage({ ref }) };
  };
  const implicit = (ready, approvals, rejections) => ({
    ready, rejected: !ready, missingScopes: [], gates: [],
    implicitGate: { required: 1, achieved: approvals.length, satisfied: approvals.length > 0, requireWebAuthn: false, deviceBoundOnly: false, distinctFromAuthor: false, approvals: digestsOf(approvals), rejections: digestsOf(rejections) },
  });
  const ready = { status: "ready_to_promote" };

  const plain = await start();
  await suite.gates("gates-implicit-gate-shape", "A stage for a ref without a gate", plain.log, plain.stage, (result) => {
    assert.deepEqual(Object.keys(result).sort(), ["asOfMs", "evaluatedPolicy", "gates", "implicitGate", "missingScopes", "ok", "ready", "rejected", "repoId", "stageDigest", "targetRef"]);
    assert.ok(!("scope" in result.implicitGate));
    return result.ready && !result.rejected && result.gates.length === 0;
  }, ready);

  const approverOnly = await start();
  await approverOnly.log.reject(approverOnly.stage);
  await suite.gates("gates-ungated-rejection-approver-only", "An approver without a promotion role cannot reject a stage for a ref without a gate", approverOnly.log, approverOnly.stage, implicit(true, [], []), ready);
  await suite.append("ungated-rejection-approver-only-promoted", "The stage that only an approver rejected is promoted", approverOnly.log, ["promote", await approverOnly.log.promoteBody(approverOnly.stage)]);

  const ignored = await start("main", { keys: { deputy: { roles: ["promoter", "steward"], approvalScopes: ["security"] } } });
  await ignored.log.reject(ignored.stage, { by: "deputy", scope: "security" });
  await suite.gates("gates-ungated-rejection-scoped-ignored", "A scoped rejection by a promoter has no effect on a ref without a gate", ignored.log, ignored.stage, implicit(true, [], []), ready);

  const active = await start();
  const rejection = await active.log.reject(active.stage, { by: "deputy" });
  await suite.gates("gates-ungated-rejection-active", "An unscoped rejection by a promoter on a ref without a gate", active.log, active.stage, implicit(false, [], [rejection]), { status: "rejected", nextActions: [] });
  await suite.promoteError("promote-error-ungated-rejection", "A promotion over an active rejection on a ref without a gate", active.log, await active.log.make("promote", await active.log.promoteBody(active.stage)), {
    reason: "active_rejection", required: 1, achieved: 0, stageDigest: active.stage, evaluatedPolicy: active.log.policyDigest, unmetGates: [], nextActions: [],
  });
  const outvoted = active.log.clone();
  const yes = await outvoted.approve(active.stage, { by: "founder" });
  await suite.gates("gates-ungated-rejection-outvoted", "Another promoter's approval satisfies the implicit gate, and the rejection no longer blocks", outvoted, active.stage, implicit(true, [yes], [rejection]), ready);
  const again = await active.log.approve(active.stage, { by: "deputy" });
  await suite.gates("gates-ungated-rejection-reapproved", "The same promoter's later approval lifts the rejection", active.log, active.stage, implicit(true, [again], []), ready);

  const unborn = await start("release");
  const early = await unborn.log.reject(unborn.stage, { by: "deputy" });
  await suite.gates("gates-ungated-rejection-new-ref", "A rejection of a stage for a ref that does not exist yet", unborn.log, unborn.stage, implicit(false, [], [early]), { status: "rejected" });

  const seats = await start("main", { promotionQuorum: { k: 2 }, policyQuorum: { k: 1 } });
  const own = await seats.log.approve(seats.stage, { by: "founder" });
  await suite.promoteError("ungated-seat-key-signs-promote-and-approval-counts-once", "One key signs the promotion and a cited approval, where two seats are needed", seats.log, await seats.log.make("promote", await seats.log.promoteBody(seats.stage, { approvals: [own] })), {
    reason: "insufficient_signatures", required: 2, achieved: 1, stageDigest: seats.stage, unmetGates: [], nextActions: [{ kind: "collect_quorum_signatures", required: 2, achieved: 1, roles: ["promoter"] }],
  });
  const guarded = await base(kit, {
    keys: { writer: ["stage", "approver", "promoter"] },
    promotionQuorum: { k: 2, distinctFromAuthor: true },
    policyQuorum: { k: 1 },
    pathRules: [{ prefix: "docs", allowedRoles: ["steward"] }],
  });
  const draft = await guarded.stage({ files: { "README.md": "# Example\n", "docs/a.md": "a" } }, { by: "writer" });
  const self = await guarded.approve(draft, { by: "writer" });
  await suite.promoteError("promote-error-author-approval-outside-path-rules", "The cited approval of an author, who may not change the paths either", guarded, await guarded.make("promote", await guarded.promoteBody(draft, { approvals: [self] })), {
    reason: "insufficient_signatures", required: 2, achieved: 1, stageDigest: draft,
  });
  const other = await seats.log.approve(seats.stage, { by: "deputy" });
  await suite.append("ungated-seat-filled-by-cited-approval", "A second key fills the second seat with an unscoped approval", seats.log, ["promote", await seats.log.promoteBody(seats.stage, { approvals: [other] })]);
}
