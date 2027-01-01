import assert from "node:assert/strict";
import { base } from "./worlds.mjs";

const WITNESSED = { checkpointPolicy: { keyIds: ["witness"] } };

export async function checkpointVectors(suite) {
  const { kit } = suite;
  const ZERO = `sha256:${"0".repeat(64)}`;
  /** A `checkpoint` vector. The fixture is `log` and `checkpoint`, which need not fit each other. */
  const check = async (id, description, log, checkpoint, expect, { name = id, ...input } = {}) =>
    suite.add(id, "checkpoint", description, {
      fixture: await suite.log(name, log, { checkpoints: [checkpoint] }),
      input: { atSeq: checkpoint.atSeq, ...input },
      expect: expect ?? { checkpointDigest: checkpoint.digest, checkpointVersion: checkpoint.artifact.checkpointVersion, nextPin: kit.pinOf(checkpoint) },
    });

  const log = await base(kit, WITNESSED);
  const v1 = await kit.checkpoint(log);
  await check("checkpoint-v1", "The first checkpoint", log, v1, { checkpointDigest: v1.digest, checkpointVersion: 1, verifiedSigners: ["witness"], nextPin: kit.pinOf(v1) });
  await log.commit();
  const v2 = await kit.checkpoint(log, { previous: v1 });
  await log.record();
  const v3 = await kit.checkpoint(log, { previous: v2 });
  await log.record();
  const v4 = await kit.checkpoint(log, { previous: v3 });
  const pin = kit.pinOf(v1);
  await check("checkpoint-v1-to-v2-valid", "Version 2 against a pin of version 1", log, v2, undefined, { pinnedCheckpoint: pin });
  await check("checkpoint-lagging-at-seq", "A checkpoint of position 2 in a log of four artifacts", log, v2, undefined, { name: "checkpoint-v1-to-v2-valid" });
  await check("checkpoint-same-version-as-pin", "A checkpoint against a pin of itself", log, v2, undefined, { name: "checkpoint-v1-to-v2-valid", pinnedCheckpoint: kit.pinOf(v2) });
  await check("neg-checkpoint-pin-rollback", "Version 1 against a pin of version 2", log, v1, "HeadMismatch", { pinnedCheckpoint: kit.pinOf(v2) });
  const rival = await kit.checkpoint(log, { previous: v1, atSeq: 2, at: v2.artifact.signedAt + 1 });
  await check("neg-checkpoint-equivocation", "Another version 2 than the one that is pinned", log, rival, "BindingMismatch", { pinnedCheckpoint: kit.pinOf(v2) });
  const broken = await kit.checkpoint(log, { previous: { ...v1, digest: "ab".repeat(32) }, atSeq: 2 });
  await check("neg-checkpoint-broken-chain", "Version 2 whose prevCheckpointDigest is not the pinned digest", log, broken, "BindingMismatch", { pinnedCheckpoint: pin });

  const pinned = { name: "checkpoint-v1-to-v3-with-intermediate", pinnedCheckpoint: pin };
  await check("checkpoint-v1-to-v3-with-intermediate", "Version 3 against a pin of version 1, with version 2", log, v3, undefined, { ...pinned, intermediates: [v2.artifact] });
  await check("neg-checkpoint-v1-to-v3-without-intermediate", "Version 3 against a pin of version 1, without version 2", log, v3, "CheckpointRequired", pinned);
  await check("neg-checkpoint-v1-to-v3-wrong-intermediate", "Version 3 against a pin of version 1, with another version 2", log, v3, "BindingMismatch", { ...pinned, intermediates: [rival.artifact] });
  const v3b = await kit.checkpoint(log, { previous: rival, atSeq: 3 });
  const v4b = await kit.checkpoint(log, { previous: v3b });
  await check("checkpoint-v1-to-v4-with-intermediates", "Version 4 against a pin of version 1, with versions 2 and 3", log, v4, undefined, { ...pinned, name: "checkpoint-v4", intermediates: [v2.artifact, v3.artifact] });
  await check("neg-checkpoint-v1-to-v4-one-link-broken", "Version 4 against a pin of version 1, where version 3 does not link to the version 2 that is given", log, v4b, "BindingMismatch", { ...pinned, name: "checkpoint-v4-other-chain", intermediates: [v2.artifact, v3b.artifact] });

  const whenPinned = { ...pinned, name: "checkpoint-v1-to-v3-with-intermediate" };
  const canonical = kit.jcs(v2.artifact);
  await check("checkpoint-intermediates-as-text", "The same intermediate as raw text, with one that the chain does not need", log, v3, undefined, { ...whenPinned, intermediates: [canonical, v4.artifact] });
  const malformed = async (name, description, intermediates, expect = "InvalidManifest", options = {}) => check(`neg-checkpoint-intermediate-${name}`, description, log, v3, expect, { ...whenPinned, intermediates, ...options });
  await malformed("fractional-version", "An intermediate with checkpointVersion 2.5", [v2.artifact, { ...v2.artifact, checkpointVersion: 2.5 }]);
  await malformed("duplicate-member", "An intermediate whose text has a member twice", [v2.artifact, `${canonical.slice(0, -1)},"checkpointVersion":9}`]);
  await malformed("not-canonical", "An intermediate whose text has a space", [canonical.replace(",", ", ")], "DigestMismatch");
  await malformed("not-an-object", "An intermediate that is a number", [v2.artifact, 2]);
  await malformed("malformed-outside-chain", "A malformed intermediate with a version that the chain does not need", [v2.artifact, { ...v4.artifact, signedAt: -1 }]);
  await malformed("malformed-at-pinned-version", "A malformed intermediate for a checkpoint that is itself pinned", [{ ...v2.artifact, signedAt: -1 }], "InvalidManifest", { pinnedCheckpoint: kit.pinOf(v3) });
  await malformed("repeated", "One intermediate given twice", [v2.artifact, canonical], "CheckpointRequired");

  const voted = await base(kit, WITNESSED);
  const stage = await voted.stage();
  const approval = await voted.approve(stage, { scope: "security" });
  const rejection = await voted.reject(stage, { scope: "legal" });
  await voted.promote(stage);
  const record = await voted.record();
  const last = await voted.record({ payload: { last: true } });
  const whole = await kit.checkpoint(voted);
  for (const [name, digest] of Object.entries({ "durable-approval": approval, "durable-rejection": rejection, record })) {
    await check(`neg-checkpoint-${name}-removed`, `The log lacks a ${name.replace("-", " ")} that the checkpoint covers`, voted.without(digest), whole, "DigestMismatch");
  }
  const reordered = voted.clone();
  const [a, b] = [record, last].map((digest) => reordered.entries.find((entry) => entry.digest === digest));
  reordered.entries.splice(-2, 2, { ...b, seq: a.seq }, { ...a, seq: b.seq });
  await check("neg-checkpoint-durable-order-reordered", "The log holds two records in the other order", reordered, whole, "DigestMismatch");

  const altered = (edit) => kit.checkpoint(voted, { edit: (unsigned) => ({ ...unsigned, ...edit(unsigned) }) });
  await check("neg-checkpoint-fingerprint-mismatch", "A signed checkpoint with a wrong recordsDigest", voted, await altered(({ fingerprint }) => ({ fingerprint: { ...fingerprint, recordsDigest: ZERO } })), "DigestMismatch");
  await check("neg-checkpoint-refs-mismatch", "A signed checkpoint with a wrong head", voted, await altered(({ refs }) => ({ refs: { ...refs, main: stage } })), "BindingMismatch");
  await check("neg-checkpoint-policy-ref-mismatch", "A signed checkpoint that names another policy", voted, await altered(() => ({ policyRef: stage })), "BindingMismatch");
  await check("neg-checkpoint-signed-before-policy", "A checkpoint signed before the active policy", voted, await kit.checkpoint(voted, { at: voted.entries[0].artifact.signedAt - 1 }), "BindingMismatch");
  await check("neg-checkpoint-signer-not-listed", "A checkpoint signed by a policy key that checkpointPolicy does not list", voted, await kit.checkpoint(voted, { by: ["founder"] }), "InsufficientRole");
  const lapsed = await base(kit, WITNESSED);
  const before = lapsed.clone();
  await lapsed.setPolicy({ checkpointPolicy: undefined });
  const claimed = await kit.checkpoint(before, { at: lapsed.now, edit: (unsigned) => ({ ...unsigned, policyRef: lapsed.policyDigest }) });
  await check("neg-checkpoint-without-checkpoint-policy", "A checkpoint of a repository whose policy defines no checkpointPolicy", lapsed, { ...claimed, atSeq: 2 }, "BindingMismatch");

  await suite.verify("neg-checkpoint-at-seq-zero", "A checkpoint record with atSeq 0", log, "BindingMismatch", { checkpoints: [{ ...v1, atSeq: 0 }] });
  const shifted = log.clone();
  shifted.entries = shifted.entries.map((entry) => ({ ...entry, seq: entry.seq + 2 }));
  await suite.verify("neg-checkpoint-at-seq-before-inception", "A checkpoint record placed before the inception artifact, whose seq is 3", shifted, "BindingMismatch", { checkpoints: [{ ...v1, atSeq: 2 }] });

  const two = await base(kit, { checkpointPolicy: { keyIds: ["witness", "founder"], k: 2 } });
  await check("neg-checkpoint-quorum", "One signer where checkpointPolicy.k is 2", two, await kit.checkpoint(two), { errorCode: "QuorumNotMet", reason: "insufficient_signatures", required: 2, achieved: 1 });

  const strong = { profile: "webauthn-es256+ml-dsa-65", roles: [] };
  const hybrid = await base(kit, { keys: { w1: strong, w2: strong }, checkpointPolicy: { keyIds: ["w1", "w2"], k: 2 } });
  await check("checkpoint-hybrid-signers", "Two hybrid passkeys sign a checkpoint", hybrid, await kit.checkpoint(hybrid, { by: ["w1", "w2"] }));

  const keys = Object.fromEntries(Array.from({ length: 64 }, (_, i) => [`officer-${i}`, { profile: "ecdsa-p256+ml-dsa-65", roles: [] }]));
  const officers = Object.keys(keys);
  const large = await kit.start({ keys: { founder: ["promoter", "steward"], ...keys }, files: {}, checkpointPolicy: { keyIds: officers, k: 64 } });
  const body = await large.commitBody({ ref: "r0", files: {}, message: "" });
  for (let i = 0; i < 1023; i++) await large.push("commit", { ...body, ref: `r${i}` });
  const all = await kit.checkpoint(large, { by: officers });
  await check("checkpoint-64-hybrid-signers-1024-refs", "64 hybrid keys sign a checkpoint of 1,024 refs", large, all);
}

export async function syncVectors(suite) {
  const { kit } = suite;
  const logId = kit.logIdOf("sync");
  const fingerprintAt = async (log, seq) => (await suite.core.stateAt(await kit.stateOf(log), seq).then(suite.core.computeStateFingerprint)).stateFingerprint;

  /** A `sync` vector: a replica that holds `held`, with its cursor at `seq`, applies `lines`. */
  const sync = async (id, description, held, seq, delta, expect, { name = id, base: baseName = `${id}-replica`, heldBlobs = "all", cursor, ...input } = {}) =>
    suite.add(id, "sync", description, {
      fixture: suite.fixture(name, delta),
      input: { baseFixture: await suite.log(baseName, held, { logId, toSeq: seq, blobs: heldBlobs }), cursor: { logId, seq, ...cursor }, ...input },
      expect,
    });
  /** The records of a bundle with some replaced. The end record follows the others. */
  const edited = (text, edit) => {
    const records = edit(text.trimEnd().split("\n").map((line) => JSON.parse(line)));
    const count = (type) => records.filter((record) => record.type === type).length;
    const end = { ...records.at(-1), artifactCount: count("artifact"), blobCount: count("blob"), checkpointCount: count("checkpoint") };
    return [...records.slice(0, -1), end].map(kit.jcs);
  };
  const text = (bundle) => (typeof bundle === "string" ? bundle : new TextDecoder().decode(bundle));
  const cut = async (log, since, options = {}) => text(await kit.delta(log, { logId, since, ...options }));

  const log = await base(kit, WITNESSED);
  const stage = await log.stage();
  const approval = await log.approve(stage, { scope: "security" });
  const idle = await log.stage({ summary: "idle" });
  const promote = await log.promote(stage, { approvals: [approval] });
  const record = await log.record();
  const since3 = await cut(log, 3);
  const replica = { base: "sync-replica-at-3" };
  const end = await fingerprintAt(log, 6);
  const applied = { cursor: { logId, seq: 6 }, fingerprint: { stateFingerprint: end }, attestedThroughSeq: 0 };
  await sync("sync-delta-apply", "A delta with a stage, a promotion, and a record", log.upTo(3), 3, since3, { ...applied, appliedCount: 3 }, replica);
  await sync("sync-empty-delta", "A delta that starts and ends at the cursor", log.upTo(3), 3, await cut(log.upTo(3), 3), { cursor: { logId, seq: 3 }, appliedCount: 0 }, replica);
  await sync("sync-delta-after-origin-gc", "The origin collected a stage that the delta would have held", log.upTo(3), 3, await cut(log.without(idle), 3), { ...applied, appliedCount: 2 }, replica);

  const bare = { base: "sync-replica-at-3-collected" };
  const without = log.upTo(3).without(stage, approval);
  await sync("sync-delta-with-prerequisite-stage", "A replica without the stage and the approval that the delta promotes", without, 3, since3, applied, { ...bare, name: "sync-delta-apply" });
  await sync("sync-delta-with-prerequisite-for-approval", "A replica without the stage that the delta approves", log.upTo(2).without(stage), 2, await cut(log.upTo(3), 2), { cursor: { logId, seq: 3 } });
  const contested = log.upTo(1);
  await contested.stage({ base: log.entries[0].digest, summary: "rival" });
  await sync("neg-sync-prerequisite-seq-taken", "A prerequisite has the seq of another stage that the replica holds", contested, 3, since3, "DigestMismatch", { name: "sync-delta-apply" });
  const sided = await base(kit, WITNESSED);
  const behind = await sided.stage();
  const content = "only the replica has this\n";
  await sided.commit({ ref: "side", files: { "side.txt": content } });
  await sided.promote(behind);
  const held = sided.upTo(3).without(behind);
  await sync("sync-held-blobs-not-verified-again", "A replica without blobs inserts a prerequisite before a commit it holds. The blobs of that commit are not asked for, and those of the delta are checked", held, 3, await cut(sided, 3), { cursor: { logId, seq: 4 }, appliedCount: 2 }, { heldBlobs: "none", verifyBlobs: true });
  const shared = await base(kit, WITNESSED);
  await shared.commit({ ref: "side", files: { "side.txt": content } });
  await shared.commit({ ref: "other", files: { "copy.txt": content } });
  const bloblessDelta = await cut(shared, 2, { blobs: "none" });
  const fromReplica = { name: "sync-verify-blobs-from-replica", verifyBlobs: true };
  await sync("sync-verify-blobs-from-replica", "A delta without blobs, whose commit names a blob that the replica has", shared.upTo(2), 2, bloblessDelta, { cursor: { logId, seq: 3 }, appliedCount: 1 }, fromReplica);
  await sync("neg-sync-verify-blobs-unavailable", "The same delta and a replica without blobs", shared.upTo(2), 2, bloblessDelta, { errorCode: "BlobUnavailable", sha256: shared.blob(content).sha256 }, { ...fromReplica, heldBlobs: "none" });

  const spaced = await base(kit, WITNESSED);
  const early = await spaced.stage();
  const beside = await spaced.stage({ summary: "beside" });
  await spaced.promote(early);
  const moved = edited(await cut(spaced, 3), (records) => records.map((record) => (record.digest === early ? { ...record, seq: 3 } : record)));
  await sync("neg-sync-prerequisite-held-at-another-seq", "A prerequisite that the replica holds at seq 2 is offered at seq 3, which is free", spaced.upTo(3).without(beside), 3, moved, "DigestMismatch");
  await sync("neg-sync-prerequisite-held-at-another-seq-taken", "A prerequisite that the replica holds at seq 2 is offered at seq 3, where the replica holds another artifact", spaced.upTo(3), 3, moved, "DigestMismatch", { name: "neg-sync-prerequisite-held-at-another-seq" });

  const split = await base(kit, { ...WITNESSED, keys: { third: ["promoter"] }, promotionQuorum: { k: 2 }, policyQuorum: { k: 1 } });
  const disputed = await split.stage();
  const no = await split.reject(disputed, { by: "deputy" });
  const remark = await split.record({ ephemeral: true, targets: [disputed] }, { by: "auditor" });
  const collected = split.upTo(4).without(disputed, no, remark);
  const yes = await split.approve(disputed, { by: "third" });
  const attempt = await split.make("promote", await split.promoteBody(disputed, { approvals: [yes] }), { by: "founder" });
  const asOfMs = split.now + 1000;
  const reads = [
    { category: "gates", input: { stageDigest: disputed, asOfMs } },
    { category: "explain", input: { subject: { digest: disputed }, asOfMs } },
    { category: "accept", input: { candidate: attempt.artifact, nowMs: attempt.artifact.signedAt } },
    { category: "timeline", input: { targetDigest: disputed } },
  ];
  const standing = [
    { ok: true, rejected: true, ready: false },
    { ok: true, status: "rejected" },
    { ok: false, errorCode: "QuorumNotMet" },
    { ok: true, entries: [{ digest: no }, { digest: remark }, { digest: yes }] },
  ];
  const disputes = { name: "sync-delta-with-prerequisite-rejection", reads };
  const answers = [
    await sync("sync-delta-with-prerequisite-rejection", "The range approves an open stage that the replica collected. The replica also receives the rejection of it, and answers like the origin", collected, 4, await cut(split, 4), { appliedCount: 4, reads: standing }, disputes),
    await sync("sync-delta-open-stage-held", "The same delta and a replica that holds the stage, the rejection, and the ephemeral record", split.upTo(4), 4, await cut(split, 4), { appliedCount: 1, reads: standing }, disputes),
  ];
  assert.deepEqual(answers[0]?.reads, answers[1]?.reads);

  /** An `export` vector: the artifact records of the delta after `sinceSeq` have exactly these digests, in this order. */
  const exported = async (id, description, whole, sinceSeq, digests, mode = "delta") =>
    suite.add(id, "export", description, {
      fixture: await suite.log(id, whole, { logId }),
      input: { sinceSeq },
      expect: {
        bundle: (lines) => {
          const [header, ...records] = lines.trimEnd().split("\n").map((line) => JSON.parse(line));
          assert.equal(header.mode, mode);
          assert.deepEqual(records.slice(0, -1).map(({ digest }) => digest), digests);
        },
      },
    });
  const aside = await split.stage({ summary: "aside" });
  await split.reject(aside, { by: "deputy" });
  await split.record();
  await exported("export-prerequisite-rejection-of-open-stage", "An approval after the cursor brings its open stage, and every earlier decision on and ephemeral record of that stage", split.upTo(5), 4, [disputed, no, remark, yes]);
  await exported("export-leaves-out-untouched-stage", "An open stage that nothing after the cursor names is not a prerequisite, and neither is its rejection", split, 7, [split.entries.at(-1).digest]);
  await suite.verify("neg-verify-expected-id-malformed", "expectedId is not a repository ID, so it is not this one", split, "DigestMismatch", { input: { expectedId: "main" } });
  await exported("export-since-seq-0", "A cursor of 0 is before every artifact, so the answer is a full bundle", split, 0, split.entries.map(({ digest }) => digest), "full");
  // The replica of "sync-delta-with-prerequisite-stage": its log ends at seq 3, and collection left only seq 1 of it.
  const collectedTail = await suite.log(bare.base, without, { logId, toSeq: 3, blobs: "all" });
  const afterCollectedTail = (id, description, sinceSeq, mode = "delta") =>
    suite.add(id, "export", description, {
      fixture: collectedTail,
      input: { sinceSeq },
      expect: {
        bundle: (lines) => {
          const [header, ...records] = lines.trimEnd().split("\n").map((line) => JSON.parse(line));
          assert.deepEqual([header.mode, header.fromSeq, header.toSeq], [mode, sinceSeq, 3]);
          assert.deepEqual(records.map(({ seq }) => seq), mode === "full" ? [1, undefined] : [undefined]);
          assert.equal(records.at(-1).toSeq, 3);
        },
      },
    });
  await afterCollectedTail("export-collected-tail-from-last-artifact", "The log ends at seq 3 and its artifacts after seq 1 were collected. A delta from seq 1 is empty and still ends at seq 3", 1);
  await afterCollectedTail("export-collected-tail-from-end", "The same log from a cursor at its end, which is after its last artifact: an empty delta, and not a stale cursor", 3);
  await afterCollectedTail("export-collected-tail-full", "The same log as a full bundle, which ends at seq 3 as well", 0, "full");
  await suite.add("neg-export-cursor-after-collected-tail", "export", "A cursor after the end of that log is stale", { fixture: collectedTail, input: { sinceSeq: 4 }, expect: "CursorStale" });
  const woven = await base(kit, WITNESSED);
  const [left, right] = [await woven.stage({ summary: "left" }), await woven.stage({ summary: "right" }), await woven.stage({ summary: "lone" })];
  const against = await woven.reject(left, { scope: "security" });
  const merged = await woven.stage({ sources: [left] });
  const linking = await woven.record({ ephemeral: true, targets: [merged, right] }, { by: "auditor" });
  const favour = await woven.approve(right, { scope: "legal" });
  const latest = await woven.approve(merged, { scope: "security" });
  await exported("export-prerequisites-are-closed", "The approved stage brings its lineage with the decisions on it, its ephemeral record, the other target of that record, and the decisions on that", woven, 8, [left, right, against, merged, linking, favour, latest]);

  const nested = await base(kit, WITNESSED);
  const inner = await nested.stage({ sources: [await nested.stage()] });
  await nested.stage({ sources: [inner] });
  await sync("sync-delta-with-prerequisite-lineage", "A replica without the lineage of a stage that the delta integrates", nested.upTo(1), 3, await cut(nested, 3), { cursor: { logId, seq: 4 }, fingerprint: { durableCount: 1 } });

  const dropping = (...digests) => edited(since3, (records) => records.filter(({ digest }) => !digests.includes(digest)));
  await sync("neg-sync-prerequisite-missing", "The delta lacks the prerequisites that its promotion needs", without, 3, dropping(stage, approval).filter((line) => !line.includes('"blob"')).map((line) => line.replace('"blobs":"all"', '"blobs":"none"').replace(/"blobCount":\d+/, '"blobCount":0')), { errorCode: "ReferenceUnresolved", digest: stage }, bare);
  const noted = await base(kit, WITNESSED);
  await noted.record();
  const note = noted.entries[1];
  await noted.record();
  await sync("neg-sync-prerequisite-is-a-record", "A record before the cursor is offered as a prerequisite", noted.upTo(2), 2, edited(await cut(noted, 2), ([header, ...rest]) => [header, { type: "artifact", seq: 2, digest: note.digest, manifest: note.artifact }, ...rest]), "InvalidManifest");

  const late = await base(kit, WITNESSED);
  const landed = await late.stage();
  await late.promote(landed);
  const vote = await late.approve(landed, { scope: "security" });
  await late.record();
  const unaware = late.without(vote);
  const withVote = edited(await cut(unaware, 4), ([header, ...rest]) => [header, { type: "artifact", seq: 4, digest: vote, manifest: late.get(vote) }, ...rest]);
  await sync("neg-sync-prerequisite-durable-before-cursor", "An approval of a promoted stage is offered as a prerequisite, and the base fingerprint leaves it out", unaware.upTo(4), 4, withVote, "DigestMismatch");

  const same = { ...replica, name: "sync-delta-apply" };
  await sync("neg-sync-log-id-mismatch", "The cursor names another logId", log.upTo(3), 3, since3, "CursorStale", { ...same, cursor: { logId: "0".repeat(32) } });
  await sync("neg-sync-cursor-mismatch", "The delta starts after the cursor", log.upTo(3), 3, await cut(log, 4), "CursorStale", replica);
  await sync("neg-sync-base-fingerprint-mismatch", "The base fingerprint is not that of the replica", log.upTo(3), 3, edited(since3, ([header, ...rest]) => [{ ...header, baseStateFingerprint: `sha256:${"0".repeat(64)}` }, ...rest]), "CursorStale", replica);
  await sync("neg-sync-head-fingerprint-mismatch", "The head fingerprint is not that of the result", log.upTo(3), 3, edited(since3, ([header, ...rest]) => [{ ...header, headStateFingerprint: `sha256:${"0".repeat(64)}` }, ...rest]), "DigestMismatch", replica);
  const truncated = async (id, description, content) => sync(id, description, log.upTo(3), 3, content, "BundleTruncated", replica);
  const lines = since3.trimEnd().split("\n");
  await truncated("neg-sync-truncated-no-end", "A delta without its end record", lines.slice(0, -1));
  await truncated("neg-sync-end-count-mismatch", "An end record that counts one artifact too many", [...lines.slice(0, -1), lines.at(-1).replace(/"artifactCount":(\d+)/, (_, n) => `"artifactCount":${Number(n) + 1}`)]);
  await truncated("neg-sync-no-final-line-feed", "A delta without its final line feed", since3.slice(0, -1));
  await truncated("neg-sync-cut-mid-line", "A delta cut in the middle of a record", since3.slice(0, since3.indexOf(promote) + 20));

  const governed = await base(kit, WITNESSED);
  const granted = await governed.delegate();
  const revocation = await governed.revoke({ keyIds: ["auditor"] });
  const dropped = await governed.record();
  await governed.record();
  const attested = await kit.checkpoint(governed);
  for (const [name, digest] of Object.entries({ revocation, record: dropped, delegation: granted })) {
    await suite.verify(`neg-sync-withheld-${name}-with-checkpoint`, `A full bundle that omits a ${name}, with a checkpoint of the whole log`, governed.without(digest), "DigestMismatch", { checkpoints: [attested], input: { requireCheckpoint: true } });
  }
  const hidden = governed.without(revocation);
  const missing = await cut(hidden, 2);
  const at2 = { base: "sync-replica-at-2" };
  await sync("neg-sync-withheld-revocation-from-delta", "A delta that omits a revocation, with a checkpoint of the whole log", governed.upTo(2), 2, edited(missing, (records) => [...records.slice(0, -1), { type: "checkpoint", atSeq: 5, digest: attested.digest, checkpoint: attested.artifact }, records.at(-1)]), "DigestMismatch", { ...at2, requireCheckpoint: true });
  await sync("sync-withheld-revocation-without-checkpoint", "A delta that omits a revocation is accepted when nothing attests to the whole log", governed.upTo(2), 2, missing, { attestedThroughSeq: 0, cursor: { logId, seq: 5 } }, at2);
  const trueHead = await fingerprintAt(governed, 5);
  await sync("neg-sync-withheld-revocation-expected-head-fingerprint", "The same delta against a trusted head fingerprint", governed.upTo(2), 2, missing, "DigestMismatch", { ...at2, name: "sync-withheld-revocation-without-checkpoint", expectedHeadFingerprint: trueHead });
  await sync("sync-expected-head-fingerprint", "A complete delta against a trusted head fingerprint", governed.upTo(2), 2, await cut(governed, 2), { attestedThroughSeq: 5 }, { ...at2, expectedHeadFingerprint: trueHead });
  await sync("neg-sync-checkpoint-required-absent", "The replica requires a checkpoint and the delta has none", log.upTo(3), 3, since3, "CheckpointRequired", { ...same, requireCheckpoint: true });

  const v1 = await kit.checkpoint(log, { atSeq: 1 });
  const v2 = await kit.checkpoint(log, { atSeq: 5, previous: v1 });
  const v3 = await kit.checkpoint(log, { previous: v2 });
  const pinned = { ...replica, pinnedCheckpoint: kit.pinOf(v1), requireCheckpoint: true };
  await sync("sync-checkpoint-chain-with-intermediates", "A replica pinned to version 1 gets versions 2 and 3", log.upTo(3), 3, await cut(log, 3, { checkpoints: [v2, v3] }), { ...applied, attestedThroughSeq: 6, checkpoint: { atSeq: 6, checkpointVersion: 3, nextPin: kit.pinOf(v3) } }, pinned);
  await sync("neg-sync-checkpoint-chain-gap", "A replica pinned to version 1 gets version 3 alone", log.upTo(3), 3, await cut(log, 3, { checkpoints: [v3] }), "CheckpointRequired", pinned);
  await sync("sync-attested-through-seq-lagging-checkpoint", "A checkpoint of position 5 in a delta that ends at 6", log.upTo(3), 3, await cut(log, 3, { checkpoints: [v2] }), { ...applied, attestedThroughSeq: 5 }, pinned);

  const whole = await kit.bundleLines(log, { logId });
  const blobs = whole.filter((line) => line.includes('"type":"blob"'));
  const full = (id, description, content, expect = "InvalidManifest") => suite.add(id, "verify", description, { fixture: suite.fixture(id, content), expect });
  const artifactLine = (seq) => whole.findIndex((line) => line.startsWith("{\"digest\"") && JSON.parse(line).seq === seq);
  const swapped = [...whole];
  const [x, y] = [artifactLine(3), artifactLine(4)];
  [swapped[x], swapped[y]] = [swapped[y], swapped[x]];
  await full("neg-bundle-seq-not-increasing", "Two artifact records in the wrong order", swapped);
  await full("neg-bundle-blobs-out-of-order", "Blob records in descending order", [...whole.filter((line) => !blobs.includes(line) && !line.includes('"type":"end"')), ...[...blobs].reverse(), whole.at(-1)]);
  await full("neg-bundle-false-header-repo-id", "A header that names another repository than the artifacts, verified without an expectedId", edited(`${whole.join("\n")}\n`, ([header, ...rest]) => [{ ...header, repoId: `bedstone:${"0".repeat(64)}` }, ...rest]), "BindingMismatch");
  await full("neg-bundle-bad-line-precedes-missing-line-feed", "A bundle with an empty line and without its final line feed", [whole[0], "", ...whole.slice(1)].join("\n"), "DigestMismatch");
  const extra = log.clone().blob("nobody names this");
  await full("neg-bundle-unreferenced-blob", "A blob that no artifact names", edited(`${whole.join("\n")}\n`, (records) => {
    const all = [...records.filter(({ type }) => type === "blob"), { type: "blob", ...extra, bytes: Buffer.from("nobody names this").toString("base64url") }].sort((p, q) => (p.sha256 < q.sha256 ? -1 : 1));
    return [...records.filter(({ type }) => type === "bundle" || type === "artifact"), ...all, records.at(-1)];
  }));
  const [lost] = blobs.map((line) => JSON.parse(line).sha256);
  await full("neg-bundle-blobs-all-missing-blob", "A bundle with blobs all that lacks one", await kit.bundleLines(log, { logId, omitBlobs: [lost] }), { errorCode: "BlobUnavailable", sha256: lost });
  const [lower, higher] = ["one", "two"].map((content) => ({ content, ...log.clone().blob(content) })).sort((p, q) => (p.sha256 < q.sha256 ? -1 : 1));
  const pair = await base(kit, { files: { a: higher.content, b: lower.content } });
  await full("neg-bundle-blobs-all-missing-two-blobs", "A bundle with blobs all that lacks two, where the tree names the one with the higher digest first", await kit.bundleLines(pair, { logId, omitBlobs: [lower.sha256, higher.sha256] }), { errorCode: "BlobUnavailable", sha256: lower.sha256 });
  await sync("neg-bundle-full-verified-as-delta", "A full bundle applied as a delta", log.upTo(3), 3, whole, "InvalidManifest", replica);
  await suite.add("neg-bundle-delta-verified-as-full", "verify", "A delta verified as a full bundle", { fixture: suite.fixture("sync-delta-apply", since3), expect: "InvalidManifest" });
}
