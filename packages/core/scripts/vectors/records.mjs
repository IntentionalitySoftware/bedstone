import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

export async function recordVectors(suite) {
  const { kit } = suite;
  const log = await base(kit);
  const commit = await log.commit();
  const writes = async (id, description, body, expect, options = {}, world = log) => suite.append(id, description, world, ["record", world.recordBody(body), options], expect);

  await writes("record-standalone", "A record without targets or a series", { payload: { title: "x", nothing: null }, schema: "example/1" }, undefined, { by: "auditor" });
  await writes("record-targets", "A record that targets a commit", { targets: [commit] }, undefined, { by: "auditor" });
  await writes("record-empty-targets-in-lane", "The first record of a lane, without targets", { series: "tracker" });
  await writes("record-attachments", "A record with two attachments", { attachments: [{ ...log.blob("one"), name: "one.txt", type: "text/plain" }, log.blob("two")] });
  await writes("record-lane-create", "The first record of a lane", { series: "s", targets: [commit] });

  const lane = log.clone();
  const first = await lane.record({ series: "s" });
  const second = await lane.record({ series: "s", prev: first });
  await suite.verify("record-lane-append", "The second record of a lane", lane, { toSeq: 4 });
  const extend = async (id, description, body, expect) => writes(id, description, body, expect, {}, lane);
  await extend("neg-record-lane-fork", "A record that follows an earlier record than the head of its lane", { series: "s", prev: first }, "HeadMismatch");
  await extend("neg-record-lane-missing-prev", "A record of an existing lane without a predecessor", { series: "s" }, "HeadMismatch");
  const genesis = log.clone();
  await genesis.record({ series: "s" });
  await writes("neg-record-lane-second-genesis", "A second first record of a lane", { series: "s" }, "HeadMismatch", {}, genesis);
  await extend("neg-record-prev-other-lane", "A predecessor in another lane", { series: "t", prev: second }, "BindingMismatch");
  await extend("neg-record-prev-other-topic", "A predecessor with the same series and another topic", { topic: "alert", series: "s", prev: second }, "BindingMismatch");
  await extend("neg-record-prev-without-series", "A predecessor without a series", { prev: second }, "InvalidManifest");
  await extend("neg-record-prev-not-record", "A predecessor that is a commit", { series: "s", prev: commit }, "BindingMismatch");
  await writes("neg-record-target-missing", "A target that is not in the log", { targets: ["ab".repeat(32)] }, { errorCode: "ReferenceUnresolved", digest: "ab".repeat(32) });

  const attach = async (id, description, attachment, expect) => {
    const { artifact } = await log.make("record", log.recordBody({ attachments: [attachment] }));
    await suite.add(id, "accept", description, { fixture: await suite.log("record-attachment-log", log), input: { candidate: artifact, nowMs: artifact.signedAt, verifyBlobs: true }, expect });
  };
  const absent = { sha256: "ab".repeat(32), size: 3 };
  const readme = log.entries[0].artifact.tree["README.md"];
  await attach("neg-record-attachment-missing", "An attachment whose blob cannot be obtained", absent, { errorCode: "BlobUnavailable", sha256: absent.sha256 });
  await attach("neg-record-attachment-tampered", "An attachment whose size is not the length of its blob", { sha256: readme.sha256, size: readme.size + 1 }, "DigestMismatch");

  const noted = log.clone();
  await noted.record({ topic: "tag", targets: [commit], payload: { name: "release-2.4" } });
  await noted.record({ topic: "amend", targets: [commit], payload: { message: "Corrected description" } });
  await suite.verify("record-tag-and-amend-leave-commit-unchanged", "A tag and an amendment of a commit, which stays the head of main", noted, { toSeq: 4, refs: [{ ref: "main", mode: "tree", head: commit }] });
  const moving = log.clone();
  const tag = { topic: "tag", series: "release/stable", payload: { name: "stable" } };
  const placed = await moving.record({ ...tag, targets: [moving.entries[0].digest] });
  await moving.record({ ...tag, targets: [commit], prev: placed });
  await suite.verify("record-moving-tag-lane", "A tag that moves from one commit to another in a lane", moving, { toSeq: 4 });

  await pinVectors(suite);
}

async function pinVectors(suite) {
  const { kit } = suite;
  const log = await base(kit);
  const stage = await log.stage();
  const approval = await log.approve(stage, { scope: "security" });
  await log.reject(stage, { scope: "legal" });
  const pins = async (id, description, targets, expect, options = {}, world = log) => suite.append(id, description, world, ["record", world.recordBody({ targets }), options], expect);

  await pins("record-pins-stage", "A promoter pins a stage, and its two decisions become durable with it", [stage], { toSeq: 5, fingerprint: { durableCount: 5 } });
  await pins("record-pins-approval-and-its-stage", "A promoter pins an approval, and its stage and the other decision become durable with it", [approval], { toSeq: 5, fingerprint: { durableCount: 5 } });
  await pins("neg-record-pin-by-observer", "An observer pins a stage", [stage], "InsufficientRole", { by: "auditor" });
  await pins("neg-record-pin-by-contributor", "A contributor pins a stage", [stage], "InsufficientRole", { by: "builder" });
  const nobody = await base(kit, { pinRoles: [] });
  await pins("neg-record-pin-roles-empty", "A promoter pins a stage where pinRoles is empty", [await nobody.stage()], "InsufficientRole", {}, nobody);

  const lineage = await base(kit);
  const sources = [await lineage.stage(), await lineage.stage()];
  const merged = await lineage.stage({ sources });
  await lineage.stage({ summary: "unrelated" });
  await pins("record-pins-integrated-stage-and-lineage", "A promoter pins an integrated stage, and its two source stages become durable with it", [merged], { toSeq: 6, fingerprint: { durableCount: 5 } }, {}, lineage);

  const promoted = log.clone();
  await promoted.promote(stage);
  await pins("record-targets-durable-stage-by-observer", "An observer targets a promoted stage and its approval, which are already durable", [stage, approval], undefined, { by: "auditor" }, promoted);

  const many = await base(kit);
  const body = await many.stageBody();
  const stages = [];
  for (let i = 0; i < 33; i++) stages.push(await many.push("stage", { ...body, summary: String(i) }, { by: "builder" }));
  await pins("neg-record-33-pins", "A record with 33 pins", stages, "BindingMismatch", {}, many);
  await many.record({ targets: stages.slice(0, 32) });
  await suite.verify("record-32-pins", "A record with 32 pins", many, { toSeq: 35, fingerprint: { durableCount: 34 } });
  await pins("record-33-targets-one-pin", "A record with 33 targets, of which 32 are already durable", stages, { toSeq: 36, fingerprint: { durableCount: 36 } }, {}, many);

  const listed = log.clone();
  const delegation = await listed.delegate({ targetDigests: [stage] });
  await pins("delegation-record-pin-listed-digest", "A delegate pins a stage that its delegation lists", [stage], undefined, { by: delegated(delegation) }, listed);
  const open = log.clone();
  await pins("neg-delegation-record-pin-without-target-digests", "A delegate pins a stage under a delegation without targetDigests", [stage], "DelegationScopeExceeded", { by: delegated(await open.delegate()) }, open);
  const keeper = await base(kit, { keys: { keeper: ["steward"] } });
  const kept = await keeper.stage();
  await pins("neg-delegation-record-pin-issuer-lacks-pin-role", "A delegate pins a listed stage, and its issuer has no pin role", [kept], "DelegationScopeExceeded", { by: delegated(await keeper.delegate({ issuer: "keeper", targetDigests: [kept] })) }, keeper);
}

const EVENTS = { refModes: { events: "log" } };

export async function refModeVectors(suite) {
  const { kit } = suite;
  const plain = await base(kit);
  const declared = plain.clone();
  await declared.setPolicy(EVENTS);
  await suite.verify("refmode-policy-declares-log", "A later policy declares a log ref, which has no head yet", declared, { toSeq: 2, refs: [{ ref: "events", mode: "log", head: undefined }, { ref: "main", mode: "tree" }] });
  await suite.append("refmode-first-commit-establishes-tree", "The first commit on an undeclared ref", plain, ["commit", await plain.commitBody({ ref: "topic" }), { by: "builder" }], { refs: [{ ref: "main" }, { ref: "topic", mode: "tree" }] });
  const proposal = plain.clone();
  const stage = await proposal.stage({ ref: "topic" });
  await suite.append("refmode-first-promote-establishes-tree", "The first promotion onto an undeclared ref", proposal, ["promote", await proposal.promoteBody(stage)], { refs: [{ ref: "main" }, { ref: "topic", mode: "tree" }] });

  const stream = await base(kit, EVENTS);
  const logCommit = await stream.commitBody({ ref: "events" });
  const logStage = await stream.stageBody({ ref: "events" });
  const treeCommit = await plain.commitBody({ ref: "events" });
  const treeStage = await plain.stageBody({ ref: "events" });
  const onto = (id, description, log, kind, body, expect, options) => suite.append(id, description, log, [kind, body, options], expect);
  const MISMATCH = "RefModeMismatch";
  for (const [from, to] of [[plain, stream], [stream, plain]]) for (const content of from.blobs.values()) to.blob(content);
  await onto("neg-refmode-log-commit-on-undeclared-ref", "A contributor's first commit on an undeclared ref is a log commit", plain, "commit", logCommit, MISMATCH, { by: "builder" });
  await onto("neg-refmode-commit-mismatch", "A tree commit on a log ref", stream, "commit", { ...treeCommit, parents: [stream.heads.main] }, MISMATCH);
  await onto("neg-refmode-stage-mismatch", "A tree stage for a log ref", stream, "stage", { ...treeStage, baseCommit: stream.heads.main }, MISMATCH, { by: "builder" });
  const pending = stream.clone();
  const entry = await pending.push("stage", logStage, { by: "builder" });
  await onto("neg-refmode-promote-mismatch", "A tree promotion on a log ref", pending, "promote", { ref: "events", refMode: "tree", parents: [pending.heads.main], sourceStages: [entry], treeDigest: pending.entries[0].artifact.treeDigest }, MISMATCH);
  const changed = plain.clone();
  const tree = await changed.stage({ ref: "events" });
  await changed.setPolicy(EVENTS);
  await onto("neg-refmode-source-stage-mismatch", "A tree stage for a ref that a later policy declared as a log", changed, "promote", { ref: "events", refMode: "log", parents: [], sourceStages: [tree], entriesDigest: logCommit.entriesDigest, logLength: 1 }, MISMATCH);
  await onto("neg-refmode-policy-redeclares", "A policy declares an established log ref as a tree", stream, "policy", await stream.policyBody({ refModes: { events: "tree" } }), MISMATCH);
  const topic = plain.clone();
  await topic.commit({ ref: "topic" });
  await onto("neg-refmode-policy-declares-log-for-ref-with-head", "A policy declares a tree ref with a head as a log", topic, "policy", await topic.policyBody({ refModes: { topic: "log" } }), MISMATCH);
  await onto("neg-refmode-main-log", "A policy declares main as a log", plain, "policy", await plain.policyBody({ refModes: { main: "log" } }), "InvalidManifest");
  await onto("neg-refmode-body-mismatch", "A log commit with a tree", stream, "commit", { ...logCommit, tree: {}, treeDigest: await kit.digestOf({}) }, "InvalidManifest");
  await onto("refmode-stays-when-policy-omits-it", "A log commit after a policy that no longer mentions the ref", await omitted(stream), "commit", logCommit);

  const appended = stream.clone();
  await appended.commit({ ref: "events" });
  await onto("log-commit-append", "Two commits on a log ref", appended, "commit", await appended.commitBody({ ref: "events" }));
  const three = stream.clone();
  const stages = [];
  for (const count of [1, 2, 1]) stages.push(await three.stage({ ref: "events", entries: Array.from({ length: count }, (_, i) => three.blob(`${stages.length}-${i}`)) }));
  const landing = three.clone();
  const head = await landing.commit({ ref: "events" });
  await suite.append("log-promote-three-stages-concatenated", "One promotion lands three stages with four entries", three, ["promote", await three.promoteBody([stages[2], stages[0], stages[1]], { logLength: 4 })]);
  await suite.append("log-stage-not-stale-after-head-moves", "A log stage is promoted after the head of its ref moved", landing, ["promote", await landing.promoteBody(stages[0], { parents: [head], logLength: 2 })]);
  const elsewhere = stream.clone();
  const side = await elsewhere.commit({ ref: "topic" });
  const anchored = await elsewhere.stage({ ref: "events", base: side });
  await suite.append("log-stage-base-on-other-ref", "A log stage whose base is a commit on a tree ref", elsewhere, ["promote", await elsewhere.promoteBody(anchored)]);

  await onto("neg-log-length-wrong", "A log commit with a wrong logLength", stream, "commit", { ...logCommit, logLength: 2 }, "BindingMismatch");
  await onto("neg-log-first-artifact-with-parent", "The first commit on a log ref names a parent", stream, "commit", { ...logCommit, parents: [stream.heads.main] }, "BindingMismatch");
  await onto("neg-log-entries-digest-wrong", "A log commit whose entriesDigest is not the digest of its entries", stream, "commit", { ...logCommit, entriesDigest: "0".repeat(64) }, "DigestMismatch");
  await onto("neg-log-two-parents", "A log commit with two parents", elsewhere, "commit", { ...logCommit, parents: [elsewhere.heads.main, side] }, "InvalidManifest");
  await onto("neg-log-promote-entries-digest-wrong", "A log promotion whose entriesDigest is not the digest of what it lands", pending, "promote", { ...(await pending.promoteBody(entry)), entriesDigest: "0".repeat(64) }, "BindingMismatch");
  const long = stream.clone();
  const half = [];
  for (const count of [2048, 2049]) half.push(await long.stage({ ref: "events", entries: Array.from({ length: count }, () => long.blob("x")) }));
  await onto("neg-log-promote-over-4096-entries", "A promotion that lands 4,097 entries", long, "promote", await long.promoteBody(half), "BindingMismatch");

  const gated = await base(kit, { ...EVENTS, approvalGates: [{ ...SECURITY_GATE, refs: ["events"] }] });
  const proposals = [await gated.stage({ ref: "events" }), await gated.stage({ ref: "events" })];
  const approvals = [await gated.approve(proposals[0], { scope: "security" })];
  await suite.append("neg-log-gated-promote-second-stage-unapproved", "A promotion of two log stages, of which the second has no approval", gated, ["promote", await gated.promoteBody(proposals, { approvals })], {
    errorCode: "QuorumNotMet", reason: "unmet_gates", required: 1, achieved: 0, stageDigest: proposals[1],
  });
  approvals.push(await gated.approve(proposals[1], { scope: "security" }));
  await suite.append("log-gated-promote-each-stage-approved", "A promotion of two log stages, each with its approval", gated, ["promote", await gated.promoteBody(proposals, { approvals })]);

  const full = await base(kit, { refModes: declare(0, 256) });
  for (const [from, to] of [[256, 512], [512, 768], [768, 1023]]) await full.setPolicy({ refModes: declare(from, to) });
  await suite.verify("refs-at-1024", "A repository with 1,024 established refs", full, (result) => result.ok && result.refs.length === 1024);
  await onto("neg-refs-over-1024-by-commit", "A commit that would create the 1,025th ref", full, "commit", await full.commitBody({ ref: "one-more" }), "BindingMismatch");
  await onto("neg-refs-over-1024-by-policy", "A policy that would declare the 1,025th ref", full, "policy", await full.policyBody({ refModes: { "one-more": "log" } }), "BindingMismatch");
}

const declare = (from, to) => Object.fromEntries(Array.from({ length: to - from }, (_, i) => [`r${from + i}`, "log"]));

async function omitted(stream) {
  const log = stream.clone();
  const { refModes, ...policy } = log.policy;
  await log.push("policy", { policy });
  return log;
}
