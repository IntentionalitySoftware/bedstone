import assert from "node:assert/strict";
import { T0, sha256Hex } from "../kit.mjs";
import { base } from "./worlds.mjs";

/** A log with a stage that is promoted, one that is pinned, and one that nothing makes durable. */
async function lifecycle(kit) {
  const log = await base(kit);
  const d = { inception: log.entries[0].digest };
  d.promoted = await log.stage();
  d.approval = await log.approve(d.promoted, { scope: "security" });
  d.open = await log.stage({ summary: "open" });
  d.openApproval = await log.approve(d.open, { scope: "security" });
  d.promote = await log.promote(d.promoted);
  d.late = await log.reject(d.promoted, { scope: "legal" });
  d.pinned = await log.stage({ summary: "pinned" });
  d.pin = await log.record({ targets: [d.pinned] });
  d.note = await log.record({ targets: [d.promote] });
  return { log, d };
}

export async function durabilityVectors(suite) {
  const { kit } = suite;
  const { log, d } = await lifecycle(kit);
  const fixture = await suite.log("lifecycle", log);
  const durable = (id, description, input, durableOrder, path = fixture) => suite.add(id, "durable", description, { fixture: path, input, expect: { durableCount: durableOrder.length, durableOrder } });
  const whole = [d.inception, d.promoted, d.approval, d.promote, d.late, d.pinned, d.pin, d.note];

  const permanent = await base(kit);
  await permanent.setPolicy({ protectedRefs: ["release"] });
  await permanent.commit();
  await permanent.stage();
  const delegation = await permanent.delegate();
  await permanent.record();
  await permanent.revoke({ delegations: [delegation] });
  await durable("durable-base", "Permanent kinds are durable when they are logged, and an open stage is not", {}, permanent.entries.filter(({ artifact }) => artifact.kind !== "stage").map(({ digest }) => digest), await suite.log("durable-base", permanent));

  await durable("durable-promoted-source-stages", "A promotion makes its source stage durable", { atSeq: 6 }, whole.slice(0, 4));
  await durable("durable-approvals-follow-stage", "An approval is durable exactly when its target is", {}, whole);
  await durable("durable-record-pins-stage", "A record that targets a stage makes it durable", { atSeq: 9 }, whole.slice(0, 7));
  await durable("durable-order-stage-and-approvals-precede-promote", "The stage and then its approval precede the promotion", { atSeq: 6 }, whole.slice(0, 4));
  await durable("durable-order-late-approval-appended", "A decision on a stage that is already durable is appended when it is logged", { atSeq: 7 }, whole.slice(0, 5));
  await durable("durable-order-at-seq", "Before its promotion, a stage is not in the durable order", { atSeq: 5 }, whole.slice(0, 1));

  const nested = await base(kit);
  const sources = [await nested.stage(), await nested.stage()];
  const inner = await nested.stage({ sources });
  const vote = await nested.approve(sources[1], { scope: "security" });
  const outer = await nested.stage({ sources: [inner] });
  const landed = await nested.promote(outer);
  const nestedFixture = await suite.log("durable-lineage", nested);
  await durable("durable-lineage-follows-integrated-stage", "A promotion makes the whole lineage of its stage durable, stages first in log order and then their approvals", {}, [nested.entries[0].digest, ...sources, inner, outer, vote, landed], nestedFixture);
  await durable("gc-collects-stages-that-integrate-a-collected-stage", "Collecting a source stage takes the stages that integrate it, and leaves the durable order as it was", { atSeq: 6, collect: [sources[0]] }, [nested.entries[0].digest], await suite.log("durable-lineage-open", nested.upTo(6)));

  const input = { collect: [d.open] };
  assert.deepEqual(
    await durable("gc-unpromoted-stage-and-approvals", "Collecting an open stage and its approval changes neither the durable order nor the fingerprint", input, whole),
    await suite.evaluate({ category: "durable", fixture, input: {} }),
  );
  for (const { seq } of log.entries) {
    const before = await suite.evaluate({ category: "durable", fixture, input: { atSeq: seq } });
    const after = await durable(`gc-unpromoted-stage-and-approvals-at-${seq}`, `The durable order and fingerprint at position ${seq} after the same collection`, { atSeq: seq, ...input }, before.durableOrder);
    assert.deepEqual(after, before);
  }
  const collected = log.without(d.open, d.openApproval);
  await suite.verify("gc-keeps-promoted-source-stages-and-blobs", "The log without the collected stage still holds the promoted stage, its approval, and their blobs", collected, { artifactCount: 8, toSeq: 10 }, { input: { verifyBlobs: true } });
  const missing = { errorCode: "ReferenceUnresolved", digest: d.open };
  await suite.append("neg-approval-of-collected-stage", "An approval of a stage that was collected", collected, ["approval", log.approvalBody(d.open), { by: "reviewer" }], missing);
  await suite.append("neg-promote-of-collected-stage", "A promotion of a stage that was collected", collected, ["promote", await log.promoteBody(d.open)], missing);
}

export const chain = (repoId, type, digests) => {
  const steps = [JSON.stringify({ repoId, type, version: "0.3" })];
  for (const digest of digests) steps.push(`["sha256:${sha256Hex(steps.at(-1))}","${digest}"]`);
  return steps;
};

export async function fingerprintVectors(suite) {
  const { kit } = suite;
  const at = (id, description, fixture, atSeq, expect = {}) => suite.add(id, "fingerprint", description, { fixture, input: atSeq === undefined ? {} : { atSeq }, expect });
  const PROJECTIONS = ["governanceDigest", "refsDigest", "recordsDigest"];
  const changedIn = (a, b) => PROJECTIONS.filter((name) => a[name] !== b[name]);

  const one = await base(kit);
  const [{ digest: inception }] = one.entries;
  const head = { repoId: one.repoId, type: "bedstone.refs", version: "0.3", refs: [{ head: inception, mode: "tree", ref: "main" }] };
  const empty = (type) => `sha256:${sha256Hex(chain(one.repoId, type, [])[0])}`;
  await at("fingerprint-base", "The fingerprint of a repository with only its inception artifact", await suite.log("fingerprint-base", one), undefined, {
    version: "0.3", repoId: one.repoId, durableCount: 1,
    durableOrderDigest: `sha256:${sha256Hex(chain(one.repoId, "bedstone.durable-order", [inception]).at(-1))}`,
    governanceDigest: empty("bedstone.governance"), recordsDigest: empty("bedstone.records"), refsDigest: `sha256:${sha256Hex(kit.jcs(head))}`,
  });

  const three = one.clone();
  await three.record();
  await three.record();
  const steps = chain(three.repoId, "bedstone.durable-order", three.entries.map(({ digest }) => digest));
  steps.slice(1).forEach((step) => assert.equal(step.length, 142));
  await at("fingerprint-running-digest-known-answer", `Three steps of durableOrderDigest. run_0 is the SHA-256 of ${steps[0]}. ${steps.slice(1).map((step, i) => `run_${i + 1} = sha256:${sha256Hex(step)} is the SHA-256 of the 142 bytes ${step}`).join(". ")}`,
    await suite.log("fingerprint-running-digest", three), undefined, { durableCount: 3, durableOrderDigest: `sha256:${sha256Hex(steps.at(-1))}` });

  // Each artifact after the first two changes the fingerprint.
  const log = await base(kit);
  const order = ["start"];
  const then = async (name, append) => { await append; order.push(name); };
  let stage;
  await then("open-stage", log.stage().then((digest) => { stage = digest; }));
  await then("open-approval", log.approve(stage, { scope: "security" }));
  await then("promote", log.promote(stage));
  await then("durable-approval", log.approve(stage, { scope: "legal" }));
  await then("record", log.record());
  await then("delegation", log.delegate());
  await then("revocation", log.revoke({ keyIds: ["auditor"] }));
  await then("declared-ref", log.setPolicy({ refModes: { events: "log" } }));
  await then("commit", log.commit());
  const fixture = await suite.log("fingerprint-changes", log);
  const PROJECTED = { promote: ["refsDigest"], record: ["recordsDigest"], delegation: ["governanceDigest"], revocation: ["governanceDigest"], "declared-ref": ["governanceDigest", "refsDigest"], commit: ["refsDigest"] };
  let previous = await at("fingerprint-changes-start", "The log that the next vectors extend by one artifact each", fixture, 1);
  for (const [i, name] of order.entries()) {
    if (i === 0) continue;
    const open = name.startsWith("open-");
    const id = open ? `fingerprint-invariant-under-${name}` : `fingerprint-changes-on-${name}`;
    const next = await at(id, open ? "The fingerprint is the one at the position before" : "The fingerprint differs from the one at the position before", fixture, i + 1);
    assert.equal(next.stateFingerprint === previous.stateFingerprint, open, id);
    assert.deepEqual(changedIn(previous, next), PROJECTED[name] ?? [], id);
    previous = next;
  }
  const alone = { governance: 7, refs: 10, records: 6 };
  for (const [name, seq] of Object.entries(alone)) {
    const after = await at(`fingerprint-each-projection-changes-alone-${name}`, `Of the three projections, only ${name}Digest differs from the one at position ${seq - 1}`, fixture, seq);
    assert.deepEqual(changedIn(await suite.evaluate({ category: "fingerprint", fixture, input: { atSeq: seq - 1 } }), after), [`${name}Digest`]);
  }

  const { log: life, d } = await lifecycle(kit);
  const lifeFixture = await suite.log("lifecycle", life);
  const full = await suite.evaluate({ category: "fingerprint", fixture: lifeFixture, input: {} });
  await at("fingerprint-invariant-under-gc", "The fingerprint after an open stage and its approval were collected", await suite.log("gc-keeps-promoted-source-stages-and-blobs", life.without(d.open, d.openApproval)), undefined, full);
  const renumbered = life.clone();
  renumbered.entries = renumbered.entries.map((entry) => ({ ...entry, seq: entry.seq * 7 }));
  await at("fingerprint-invariant-under-seq-renumbering", "The same log with every seq multiplied by 7", await suite.log("fingerprint-renumbered", renumbered), undefined, full);
  const curve = await base(kit, { keys: { curve: { profile: "ecdsa-p256", roles: ["observer"] } } });
  await curve.record({}, { by: "curve" });
  const copy = curve.clone();
  const { digest, artifact } = copy.entries.pop();
  copy.entries.push({ seq: 2, digest, artifact: { ...artifact, signatures: [await curve.keys.curve.signEntry(digest)] } });
  const original = await at("fingerprint-invariant-under-resigned-copy-original", "A log that the next vector holds with other signature bytes", await suite.log("fingerprint-signed-once", curve));
  assert.deepEqual(await at("fingerprint-invariant-under-resigned-copy", "The same log, where one artifact carries another valid signature over the same digest", await suite.log("fingerprint-signed-again", copy)), original);

  const made = [await one.make("record", one.recordBody({ payload: { n: 1 } })), await one.make("record", one.recordBody({ payload: { n: 2 } }))];
  const results = [];
  for (const [name, list] of [["first-order", made], ["second-order", [...made].reverse()]]) {
    const ordered = one.clone();
    list.forEach((record) => ordered.add(record));
    results.push(await at(`fingerprint-differs-when-durable-order-differs-${name}`, `Two records accepted in the ${name.replace("-", " ")}`, await suite.log(`fingerprint-${name}`, ordered)));
  }
  assert.notEqual(results[0].stateFingerprint, results[1].stateFingerprint);

  const past = await at("fingerprint-at-seq", "The fingerprint at position 3 of a log whose stage at position 2 is promoted at position 6. It is not the one that the artifacts durable today with a seq of at most 3 would give", lifeFixture, 3, { durableCount: 1 });
  const shortcut = chain(life.repoId, "bedstone.durable-order", [d.inception, d.promoted, d.approval]);
  assert.notEqual(past.durableOrderDigest, `sha256:${sha256Hex(shortcut.at(-1))}`);

  const aging = await base(kit, { keys: { brief: { roles: ["observer"], notAfter: T0 + 10_000 } } });
  await aging.delegate({ ttl: 10_000 });
  await aging.stage({}, { by: "builder", at: T0 + 1_000_000 });
  const aged = await suite.log("fingerprint-aged", aging);
  const young = await at("fingerprint-independent-of-time-before", "A log with a delegation and a key that expire within ten seconds", aged, 2);
  assert.deepEqual(await at("fingerprint-independent-of-time", "The same log after a stage that was signed long after both expired", aged, 3), young);
}
