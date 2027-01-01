import assert from "node:assert/strict";
import { sha256Hex } from "../kit.mjs";
import { chain } from "./durability.mjs";
import { base, delegated, syncFrom } from "./worlds.mjs";

const OBSERVER = { by: "auditor" };

/** Records that live exactly as long as the stages they target (§11.7). */
export async function ephemeralVectors(suite) {
  const { kit } = suite;
  const log = await base(kit, { keys: { keeper: ["steward"] } });
  const [{ digest: inception }] = log.entries;
  const stage = await log.stage();
  const about = (targets, rest) => ({ targets, ephemeral: true, ...rest });
  const writes = (id, description, body, expect, options = OBSERVER, world = log) => suite.append(id, description, world, ["record", world.recordBody(body), options], expect);

  await writes("record-ephemeral-on-open-stage", "An observer without a pin role comments on an open stage", about([stage]), { toSeq: 3, fingerprint: { durableCount: 1 } });
  await writes("neg-record-ephemeral-false", "ephemeral is false", about([stage], { ephemeral: false }), "InvalidManifest");
  await writes("neg-record-ephemeral-with-series", "An ephemeral record in a lane", about([stage], { series: "s" }), "InvalidManifest");
  const lane = log.clone();
  const first = await lane.record({ series: "s" });
  await writes("neg-record-ephemeral-with-prev", "An ephemeral record that follows another in a lane", about([stage], { series: "s", prev: first }), "InvalidManifest", OBSERVER, lane);
  await writes("neg-record-ephemeral-no-targets", "An ephemeral record without targets", about([]), "InvalidManifest");
  await writes("neg-record-ephemeral-33-targets", "An ephemeral record with 33 targets", about(Array.from({ length: 33 }, (_, i) => i.toString(16).padStart(64, "0"))), "InvalidManifest");
  await writes("neg-record-ephemeral-target-not-stage", "An ephemeral record that targets the inception artifact", about([stage, inception]), "BindingMismatch");
  await writes("neg-record-ephemeral-without-role", "An ephemeral record by a key without a role", about([stage]), "InsufficientRole", { by: "witness" });
  const granted = log.clone();
  const delegation = await granted.delegate({ issuer: "keeper" });
  await writes("delegation-record-ephemeral", "A delegate of a key without a pin role comments on a stage, under a delegation without targetDigests", about([stage]), undefined, { by: delegated(delegation) }, granted);
  const many = await base(kit);
  const body = await many.stageBody();
  const stages = [];
  for (let i = 0; i < 32; i++) stages.push(await many.push("stage", { ...body, summary: String(i) }, { by: "builder" }));
  await writes("record-ephemeral-32-targets", "An ephemeral record with 32 targets", about(stages), undefined, OBSERVER, many);

  // The stage is promoted after an ordinary record that is logged later than the comment.
  const comment = await log.record(about([stage]), OBSERVER);
  await writes("neg-record-targets-open-ephemeral-record", "A record targets an ephemeral record that is not durable", { targets: [comment] }, "BindingMismatch", { by: "founder" });
  await suite.append("neg-approval-of-open-ephemeral-record", "An approval of an ephemeral record that is not durable", log, ["approval", log.approvalBody(comment), { by: "reviewer" }], "BindingMismatch");
  const note = await log.record();
  const vote = await log.approve(stage, { scope: "security" });
  const open = log.clone();
  const promote = await log.promote(stage);
  await writes("record-targets-durable-ephemeral-record", "A record targets an ephemeral record that became durable", { targets: [comment] }, { toSeq: 7 });

  const fixture = await suite.log("ephemeral-lifecycle", log);
  const durable = (id, description, input, durableOrder, path = fixture) => suite.add(id, "durable", description, { fixture: path, input, expect: { durableCount: durableOrder.length, durableOrder } });
  const landed = [inception, note, stage, vote, promote, comment];
  await durable("durable-ephemeral-absent-while-stage-open", "Before the promotion, neither the stage nor what is about it is durable", { atSeq: 5 }, landed.slice(0, 2));
  await durable("durable-ephemeral-follows-promote", "The promotion is followed by the ephemeral record that it made durable", {}, landed);
  const late = log.clone();
  const after = await late.record(about([stage]), OBSERVER);
  await durable("durable-ephemeral-on-durable-stage", "An ephemeral record about a stage that is already durable is durable on arrival", {}, [...landed, after], await suite.log("ephemeral-on-durable-stage", late));
  const pinned = open.clone();
  const pin = await pinned.record({ targets: [stage] });
  await durable("durable-ephemeral-follows-pin", "The record that pins the stage is followed by the ephemeral record", {}, [inception, note, stage, vote, pin, comment], await suite.log("ephemeral-pinned", pinned));
  await durable("gc-collects-ephemeral-records", "Collecting the stage takes its approval and its ephemeral record", { collect: [stage] }, landed.slice(0, 2), await suite.log("ephemeral-open", open));

  const two = await base(kit);
  const [{ digest: root }] = two.entries;
  const [a, b] = [await two.stage(), await two.stage({ summary: "other" })];
  const shared = await two.record(about([a, b]), OBSERVER);
  const landing = await two.promote(a);
  const half = await suite.log("ephemeral-half-durable", two);
  await durable("durable-ephemeral-waits-for-every-target", "An ephemeral record about two stages, of which one is promoted", {}, [root, a, landing], half);
  await durable("gc-collects-ephemeral-record-with-first-collected-target", "Collecting the other stage takes the ephemeral record about both", { collect: [b] }, [root, a, landing], half);
  const keep = await two.record({ targets: [b] });
  await durable("durable-ephemeral-after-last-target", "The same record after the other stage was pinned", {}, [root, a, landing, b, keep, shared], await suite.log("ephemeral-both-durable", two));

  const at = (id, description, atSeq, expect) => suite.add(id, "fingerprint", description, { fixture, input: { atSeq }, expect });
  const before = await suite.evaluate({ category: "fingerprint", fixture, input: { atSeq: 2 } });
  assert.deepEqual(await at("fingerprint-invariant-under-ephemeral-record", "The fingerprint is the one before the ephemeral record", 3, { durableCount: 1 }), JSON.parse(JSON.stringify(before)));
  await at("fingerprint-records-digest-in-durable-order", "An ephemeral record enters recordsDigest after a record that was logged later and was durable first", 6, { recordsDigest: `sha256:${sha256Hex(chain(log.repoId, "bedstone.records", [note, comment]).at(-1))}` });

  await syncFrom(suite, "sync-delta-with-prerequisite-ephemeral-record", "A replica without a stage and the ephemeral record about it, which the delta makes durable", log, log.upTo(4).without(stage, comment), 4, { appliedCount: 4, fingerprint: { durableCount: 6 } });
  await syncFrom(suite, "sync-delta-with-prerequisite-for-ephemeral-record", "A replica without the stage that an ephemeral record in the delta is about", log.upTo(3), log.upTo(2).without(stage), 2, { appliedCount: 2, fingerprint: { durableCount: 1 } });
  await suite.add("explain-record-ephemeral", "explain", "An ephemeral record about an open stage", {
    fixture: await suite.log("ephemeral-open", open),
    input: { subject: { digest: comment }, asOfMs: open.now + 1000 },
    expect: { status: "recorded", durable: false, details: { ephemeral: true, targetDigests: [stage], pinned: [] } },
  });
}
