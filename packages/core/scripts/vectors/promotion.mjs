import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

export async function promotionVectors(suite) {
  const { kit } = suite;
  const log = await base(kit);
  const stage = await log.stage();
  const promoted = log.clone();
  await promoted.promote(stage);
  await suite.verify("promote-fast-forward", "A stage on the head of main is promoted", promoted, { toSeq: 3, refs: [{ ref: "main", mode: "tree", head: promoted.heads.main }] });

  const created = await base(kit);
  await created.promote(await created.stage({ ref: "release" }));
  await suite.verify("promote-creates-ref", "A promotion creates the ref its stage targets", created, { toSeq: 3, refs: [{ ref: "main", mode: "tree" }, { ref: "release", mode: "tree", head: created.heads.release }] });

  const brief = await base(kit);
  const short = await brief.stage({ ttlMs: 60_000 });
  const expiry = brief.get(short).signedAt + 60_000;
  await suite.append("promote-before-expiry", "A promotion signed one millisecond before the stage expires", brief, ["promote", await brief.promoteBody(short), { at: expiry - 1 }]);
  await suite.append("neg-promote-at-expiry", "A promotion signed when the stage expires", brief, ["promote", await brief.promoteBody(short), { at: expiry }], "BindingMismatch");

  await suite.append("neg-promote-twice-same-ref", "A stage that was promoted, promoted again onto the new head", promoted, ["promote", await promoted.promoteBody(stage)], "BindingMismatch");
  const other = log.clone();
  const second = await other.stage({ summary: "second" });
  const pair = await other.promoteBody([stage, second]);
  await suite.append("neg-promote-tree-two-stages", "A tree-mode promotion of two stages", other, ["promote", pair], "InvalidManifest");
  await suite.append("neg-promote-twice-in-one-promote", "A promotion that lists one stage twice", other, ["promote", await other.promoteBody([stage, stage])], "InvalidManifest");
  const branch = log.clone();
  const side = await branch.commit({ ref: "side" });
  await suite.append("neg-promote-tree-two-parents", "A tree-mode promotion with two parents", branch, ["promote", await branch.promoteBody(stage, { parents: [branch.heads.main, side] })], "InvalidManifest");
  await suite.append("neg-promote-with-tree-member", "A promotion that carries a tree", log, ["promote", await log.promoteBody(stage, { tree: log.get(stage).tree })], "InvalidManifest");
  await suite.append("neg-promote-target-ref-mismatch", "A stage for main promoted onto another ref", log, ["promote", await log.promoteBody(stage, { ref: "release" })], "BindingMismatch");
  await suite.append("neg-promote-tree-digest-differs-from-stage", "A promotion whose treeDigest is not the stage's", log, ["promote", await log.promoteBody(stage, { treeDigest: log.entries[0].artifact.treeDigest })], "BindingMismatch");

  const stale = log.clone();
  await stale.commit();
  await suite.append("neg-promote-stale-base", "A promotion on the head of a stage whose base is an earlier commit", stale, ["promote", await stale.promoteBody(stage)], "HeadMismatch");
  const spent = brief.clone();
  await spent.promote(short);
  await suite.append("head-mismatch-precedes-expiry-and-reuse", "A promotion on an old head of a stage that is promoted and expired", spent, ["promote", await spent.promoteBody(short, { parents: [spent.entries[0].digest] }), { at: expiry }], "HeadMismatch");

  const stolen = log.clone();
  await stolen.revoke({ keyIds: ["builder"] });
  await suite.append("neg-promote-stage-signer-revoked", "The key that signed the stage was revoked after it", stolen, ["promote", await stolen.promoteBody(stage)], "KeyRevoked");
  const agent = await base(kit);
  const delegation = await agent.delegate();
  const proposal = await agent.stage({}, { by: delegated(delegation) });
  await agent.revoke({ delegations: [delegation] });
  await suite.append("neg-promote-stage-delegation-revoked", "The delegation the stage was signed through was revoked after it", agent, ["promote", await agent.promoteBody(proposal)], "DelegationRevoked");
  const granted = async () => {
    const world = await base(kit, { keys: { lead: ["steward"] } });
    const signed = await world.stage({}, { by: delegated(await world.delegate({ issuer: "lead" })) });
    return { world, signed };
  };
  const seized = await granted();
  await seized.world.setPolicy({ keys: { robot: { key: kit.key("agent"), roles: ["observer"] } } });
  await seized.world.revoke({ keyIds: ["robot"] });
  await suite.append("neg-promote-stage-delegate-key-revoked", "The delegate key that signed the stage was registered and revoked after it", seized.world, ["promote", await seized.world.promoteBody(seized.signed)], "DelegationRevoked");
  const cascaded = await granted();
  await cascaded.world.revoke({ keyIds: ["lead"] });
  await suite.append("neg-promote-stage-issuer-key-revoked", "The issuer key of the delegation the stage was signed through was revoked after it", cascaded.world, ["promote", await cascaded.world.promoteBody(cascaded.signed)], "DelegationRevoked");

  await integrationVectors(suite);
  await lineageRevocationVectors(suite);
  await authorVectors(suite);
}

/** Step 5 of §8.2 reaches every stage in the lineage. */
async function lineageRevocationVectors(suite) {
  const { kit } = suite;
  const founder = { by: "founder" };
  const refused = async (id, description, log, stage, code) => suite.append(id, description, log, ["promote", await log.promoteBody(stage)], code);
  const log = await base(kit);
  const source = await log.stage();
  const merged = await log.stage({ sources: [source] }, founder);
  const outer = await log.stage({ sources: [merged] }, founder);
  await log.revoke({ keyIds: ["builder"] });
  await refused("neg-promote-lineage-signer-revoked", "The key that signed a source stage was revoked, and the integrated stage was signed by another key", log, merged, "KeyRevoked");
  await refused("neg-promote-lineage-signer-revoked-two-levels", "The revoked key signed a source of a source stage", log, outer, "KeyRevoked");

  const agent = await base(kit);
  const delegation = await agent.delegate();
  const proposal = await agent.stage({}, { by: delegated(delegation) });
  const integrated = await agent.stage({ sources: [proposal] }, founder);
  const own = await agent.stage();
  const signed = await agent.stage({ sources: [own] }, { by: delegated(delegation) });
  await agent.revoke({ delegations: [delegation] });
  await refused("neg-promote-lineage-delegation-revoked", "The delegation that a source stage was signed through was revoked", agent, integrated, "DelegationRevoked");
  await agent.revoke({ keyIds: ["builder"] });
  await refused("neg-promote-lineage-key-revoked-precedes-delegation-revoked", "The promoted stage was signed through a revoked delegation, and its source stage by a revoked key", agent, signed, "KeyRevoked");
}

/** Under distinctFromAuthor no author executes a promotion, in any role (§8.3). */
async function authorVectors(suite) {
  const { kit } = suite;
  const distinct = { k: 1, distinctFromAuthor: true };
  const gated = (policy) => base(kit, {
    promotionQuorum: distinct, approvalGates: [SECURITY_GATE], approvalGateExecutorRoles: ["observer"],
    keys: { auditor: ["observer", "stage"], clerk: ["observer"], lead: ["steward", "stage", "observer"] }, ...policy,
  });
  const approved = async (log, stage) => log.promoteBody(stage, { approvals: [await log.approve(stage, { scope: "security" })] });
  const executed = (stageDigest) => ({ errorCode: "QuorumNotMet", reason: "distinct_from_author", required: 1, achieved: 0, stageDigest, unmetGates: [], nextActions: [{ kind: "promote", stageDigest, ref: "main" }] });
  const log = await gated();
  const stage = await log.stage({}, { by: "auditor" });
  const body = await approved(log, stage);
  await suite.append("neg-gated-promote-author-executor", "An executor promotes an approved stage that it wrote", log, ["promote", body, { by: "auditor" }], executed(stage));
  await suite.append("gated-promote-author-and-independent-executor", "The author and another executor sign the same promotion", log, ["promote", body, { by: ["auditor", "clerk"] }]);

  const lineage = await gated();
  const merged = await lineage.stage({ sources: [await lineage.stage({}, { by: "auditor" })] });
  await suite.append("neg-gated-promote-lineage-author-executor", "An executor promotes an integrated stage whose source stage it wrote", lineage, ["promote", await approved(lineage, merged), { by: "auditor" }], executed(merged));

  const issued = await gated();
  const proposal = await issued.stage({}, { by: delegated(await issued.delegate({ issuer: "lead" })) });
  await suite.append("neg-gated-promote-delegation-issuer-executor", "An executor promotes a stage that its delegate wrote", issued, ["promote", await approved(issued, proposal), { by: "lead" }], executed(proposal));

  const plain = await gated({ approvalGates: undefined, approvalGateExecutorRoles: undefined });
  const mine = await plain.stage({}, { by: "founder" });
  await suite.append("neg-ungated-promote-author", "A promoter promotes its own stage on a ref without a gate", plain, ["promote", await plain.promoteBody(mine)], { errorCode: "QuorumNotMet", reason: "distinct_from_author", required: 1, achieved: 0, stageDigest: mine });

  const lax = await gated({ promotionQuorum: { k: 1 } });
  const allowed = await lax.stage({}, { by: "auditor" });
  await suite.append("gated-promote-author-executor-without-distinct-from-author", "An executor promotes its own approved stage where distinctFromAuthor is not set", lax, ["promote", await approved(lax, allowed), { by: "auditor" }]);
}

async function integrationVectors(suite) {
  const { kit } = suite;
  const files = (...names) => Object.fromEntries(["README.md", ...names].map((name) => [name, `${name}\n`]));
  /** Two stages on an old base, and a head that has moved on. */
  const start = async (policy) => {
    const log = await base(kit, policy);
    const a = await log.stage({ files: files("a") });
    const b = await log.stage({ files: files("b") }, { by: "founder" });
    return { log, a, b };
  };

  const { log, a, b } = await start();
  await log.commit({ files: files("c") });
  const merged = await log.stage({ files: files("a", "b", "c"), sources: [a, b] });
  await suite.add("integrated-stage-open-lineage", "explain", "An integrated stage that is not promoted names its source stages", {
    fixture: await suite.log("integrated-stage-open", log),
    input: { subject: { digest: merged }, asOfMs: log.now + 1000 },
    expect: { status: "ready_to_promote", subject: { sourceStages: [a, b] } },
  });
  const landed = log.clone();
  const promote = await landed.promote(merged);
  await suite.verify("integrated-stage-two-sources-promoted", "Two stages on an old base, integrated on the head and promoted", landed, { toSeq: 6, refs: [{ ref: "main", mode: "tree", head: promote }] });
  await suite.add("integrated-stage-marks-sources-integrated", "explain", "A source stage of a promoted integrated stage", {
    fixture: await suite.log("integrated-stage-two-sources-promoted", landed),
    input: { subject: { digest: a }, asOfMs: landed.now + 1000 },
    expect: { status: "integrated", durable: true, nextActions: [], basis: { integratedBy: promote, evaluation: "open_stage" } },
  });

  const gated = await start({ approvalGates: [SECURITY_GATE] });
  const gatedMerge = await gated.log.stage({ files: files("a", "b"), sources: [gated.a, gated.b] });
  await suite.append("neg-integrated-stage-on-gated-ref-unapproved", "An integrated stage is promoted on a gated ref without an approval", gated.log, ["promote", await gated.log.promoteBody(gatedMerge)], {
    errorCode: "QuorumNotMet", reason: "unmet_gates", required: 1, achieved: 0, stageDigest: gatedMerge,
  });
  const approval = await gated.log.approve(gatedMerge, { scope: "security" });
  await gated.log.promote(gatedMerge, { approvals: [approval] });
  await suite.verify("integrated-stage-on-gated-ref", "An integrated stage collects its approval and is promoted", gated.log, { toSeq: 6 });

  const deep = (await start()).log;
  const [first, next] = deep.entries.slice(1).map(({ digest }) => digest);
  const inner = await deep.stage({ files: files("a", "b"), sources: [first, next] });
  const c = await deep.stage({ files: files("c") });
  const outer = await deep.stage({ files: files("a", "b", "c"), sources: [inner, c] });
  await deep.promote(outer);
  await suite.verify("integrated-stage-of-integrated-stage", "A promoted integrated stage whose lineage has two levels", deep, { toSeq: 7, fingerprint: { durableCount: 7 } });

  const plain = await start();
  const elsewhere = await plain.log.stage({ ref: "release" });
  const integrate = async (id, description, sources, expect) => suite.append(id, description, plain.log, ["stage", await plain.log.stageBody({ files: files("a"), sources }), { by: "builder" }], expect);
  await integrate("neg-integrated-stage-source-other-ref", "A source stage that targets another ref", [plain.a, elsewhere], "BindingMismatch");
  await integrate("neg-integrated-stage-source-not-stage", "A source that is not a stage", [plain.a, plain.log.heads.main], "BindingMismatch");
  await integrate("neg-integrated-stage-duplicate-source", "A source stage listed twice", [plain.a, plain.a], "InvalidManifest");
  await integrate("neg-integrated-stage-65-sources", "65 source stages", Array.from({ length: 65 }, (_, i) => i.toString(16).padStart(64, "0")), "InvalidManifest");
  const stream = await base(kit, { refModes: { events: "log" } });
  const entry = await stream.stage({ ref: "events" });
  await suite.append("neg-integrated-stage-log-mode", "A log-mode stage with sourceStages", stream, ["stage", { ...(await stream.stageBody({ ref: "events" })), sourceStages: [entry] }, { by: "builder" }], "InvalidManifest");

  const wide = await base(kit);
  const body = await wide.stageBody({ files: files("a") });
  const leaves = [];
  for (let i = 0; i < 253; i++) leaves.push(await wide.push("stage", { ...body, summary: String(i) }, { by: "builder" }));
  const inners = [];
  for (let i = 0; i < 4; i++) inners.push(await wide.push("stage", { ...body, sourceStages: leaves.slice(63 * i, 63 * i + 63) }, { by: "builder" }));
  await suite.append("integrated-stage-lineage-of-256", "An integrated stage with 256 stages in its lineage", wide, ["stage", { ...body, sourceStages: inners }, { by: "builder" }]);
  await suite.append("neg-integrated-stage-lineage-over-256", "An integrated stage with 257 stages in its lineage", wide, ["stage", { ...body, sourceStages: [...inners, leaves[252]] }, { by: "builder" }], "BindingMismatch");

  const separate = await start({
    keys: { builder: { roles: ["stage", "approver"], approvalScopes: ["security"] } },
    approvalGates: [{ ...SECURITY_GATE, distinctFromAuthor: true }],
  });
  const assembled = await separate.log.stage({ files: files("a", "b"), sources: [separate.a, separate.b] }, { by: "deputy" });
  const own = await separate.log.approve(assembled, { by: "builder", scope: "security" });
  await suite.append("neg-integrated-stage-lineage-author-approves", "The author of a source stage approves the integrated stage under distinctFromAuthor", separate.log, ["promote", await separate.log.promoteBody(assembled, { approvals: [own] })], {
    errorCode: "QuorumNotMet", reason: "unmet_gates", required: 1, achieved: 0, unmetGates: [{ scope: "security", required: 1, achieved: 0, distinctFromAuthor: true }],
  });

  const alone = await start({ promotionQuorum: { k: 1, distinctFromAuthor: true } });
  const mine = await alone.log.stage({ files: files("a", "b"), sources: [alone.a] }, { by: "founder" });
  await suite.append("neg-integrated-stage-integrator-promotes-alone", "The integrator signs the promotion of the integrated stage under distinctFromAuthor", alone.log, ["promote", await alone.log.promoteBody(mine)], {
    errorCode: "QuorumNotMet", reason: "distinct_from_author", required: 1, achieved: 0, stageDigest: mine,
    nextActions: [{ kind: "collect_quorum_signatures", required: 1, achieved: 0, roles: ["promoter"] }],
  });
  await suite.append("integrated-stage-promoted-by-another-key", "Another key signs the promotion of the same integrated stage", alone.log, ["promote", await alone.log.promoteBody(mine), { by: "deputy" }]);
}
