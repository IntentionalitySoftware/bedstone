import assert from "node:assert/strict";
import { SECURITY_GATE, base, delegated } from "./worlds.mjs";

const EVENTS = { refModes: { events: "log" } };
const REQUEST = [{ kind: "request_approval", scope: "security" }];

export async function explainVectors(suite) {
  const explain = async (id, description, log, subject, expect, { name = `${id}-log`, asOfMs = log.now + 1000, bundle, ...input } = {}) =>
    suite.add(id, "explain", description, {
      fixture: await suite.log(name, log, bundle),
      input: { subject: typeof subject === "string" ? { digest: subject } : subject, asOfMs, ...input },
      expect,
    });
  await lifecycleVectors(suite, explain);
  await historyVectors(suite, explain);
  await changeVectors(suite, explain);
  await kindVectors(suite, explain);
  await delegationStatusVectors(suite, explain);
}

/** The eleven lifecycle fixtures of v0.2 in v0.3 form, and what explain says at each. */
async function lifecycleVectors(suite, explain) {
  const { kit } = suite;
  const log = await base(kit);
  await log.setPolicy({ reason: "No path rules yet", pathRules: [] });
  await log.setPolicy({ reason: "Protect release", protectedRefs: ["release"] });
  await log.setPolicy({ reason: "Shorter delegations", maxDelegationTtlMs: 86_400_000 });
  const lifecycle = (name, description, world, options) => suite.verify(`lifecycle-${name}`, description, world, { toSeq: world.entries.at(-1).seq }, { name, input: { verifyBlobs: true }, ...options });
  await lifecycle("base", "An inception artifact and three policies", log);
  const inception = log.entries[0].digest;
  await explain("explain-base-main", "main, whose head is the inception artifact", log, { ref: "main" }, { schemaVersion: 2, status: "historical", durable: true, subject: { kind: "inception", digest: inception, requestedRef: "main" }, basis: { evaluation: "artifact", expectedIdMatched: null, checkpoint: "absent", freshness: "unknown" } }, { name: "base" });

  const stage = await log.stage({ files: { "README.md": "# Example\n", "limits.json": '{"limit":500}' } });
  await lifecycle("staged", "A stage for a ref without a gate", log);
  const open = (status, nextActions) => ({ status, nextActions, basis: { evaluation: "open_stage", baseCommit: inception, head: inception, headMatchesBase: true, evaluatedPolicy: log.policyDigest } });
  const promoteAction = [{ kind: "promote", stageDigest: stage, ref: "main" }];
  await explain("explain-staged", "A stage for a ref without a gate", log, stage, { ...open("ready_to_promote", promoteAction), implicitGate: { required: 1 }, gates: [], changes: [{ path: "limits.json", pointer: "", after: { limit: 500 } }] }, { name: "staged" });

  await log.setPolicy({ approvalGates: [{ ...SECURITY_GATE, distinctFromAuthor: true }] });
  for (const [name, description] of [["gated", "A policy adds a gate after the stage"], ["blocked", "The same log, as a host exports it after it refused a promotion"], ["blocked-gc", "The same log after a collection that had nothing to collect"]]) await lifecycle(name, description, log);
  await explain("explain-gated", "The stage after the gate was added", log, stage, { ...open("awaiting_approval", REQUEST), gates: [{ scope: "security", required: 1, achieved: 0, distinctFromAuthor: true }] }, { name: "gated" });
  await explain("neg-explain-expected-id-mismatch", "expectedId names another repository", log, stage, "DigestMismatch", { name: "gated", expectedId: `bedstone:${"0".repeat(64)}` });
  await explain("neg-explain-expected-id-malformed", "expectedId is not a repository ID, so it is not this one", log, stage, "DigestMismatch", { name: "gated", expectedId: "main" });
  await explain("explain-expected-id-matched", "expectedId names this repository", log, stage, { basis: { expectedIdMatched: true } }, { name: "gated", expectedId: log.repoId });

  const rejected = log.clone();
  const rejection = await rejected.reject(stage, { scope: "security", comment: "Not yet" });
  await lifecycle("rejected", "The approver rejects the stage", rejected);
  await explain("explain-rejected-stage", "A rejected stage", rejected, stage, { ...open("rejected", []), durable: false }, { name: "rejected" });
  await explain("explain-rejected-decision", "The rejection", rejected, rejection, { status: "rejected", durable: false, decision: { verdict: "rejected", scope: "security", targetDigest: stage, targetKind: "stage", targetStatus: "rejected", comment: "Not yet", approverKeyId: "reviewer", profile: "ed25519", deviceBound: false } }, { name: "rejected" });
  const collected = rejected.without(stage, rejection);
  await lifecycle("rejected-gc", "The same log after the stage and its rejection were collected", collected);
  await explain("neg-explain-collected-decision", "A rejection that was collected with its stage", collected, rejection, "NotFound", { name: "rejected-gc" });
  await explain("neg-explain-collected-stage", "A stage that was collected", collected, stage, "NotFound", { name: "rejected-gc" });

  const approval = await log.approve(stage, { scope: "security" });
  await lifecycle("approved", "The approver approves the stage", log);
  await explain("explain-approved-stage", "An approved stage", log, stage, open("ready_to_promote", promoteAction), { name: "approved" });
  const promote = await log.promote(stage, { approvals: [approval] });
  await lifecycle("promoted", "The stage is promoted", log);
  await lifecycle("promoted-gc", "The same log after a collection that had nothing to collect", log);
  const promotion = { promoteDigest: promote, resultingRef: "main", sourceStages: [stage], stageAuthorKeyIds: ["builder"], executorKeyIds: ["founder"], approvalDigests: [approval] };
  const history = { status: "promoted", durable: true, nextActions: [], promotion, basis: { evaluation: "historical_promotion", head: promote }, gates: [{ achieved: 1, satisfied: true, approvals: [{ digest: approval }] }] };
  await explain("explain-promoted-ref-main", "main after the promotion", log, { ref: "main" }, { ...history, subject: { kind: "promote", digest: promote, requestedRef: "main" } }, { name: "promoted" });
  await explain("explain-promoted-by-stage-digest", "The promoted stage", log, stage, { ...history, subject: { kind: "stage", digest: stage } }, { name: "promoted-gc" });

  const witnessed = await base(kit, { checkpointPolicy: { keyIds: ["witness"] } });
  await witnessed.setPolicy({ protectedRefs: ["release"] });
  const checkpoint = await kit.checkpoint(witnessed);
  await lifecycle("checkpointed", "Two policies and a checkpoint", witnessed, { checkpoints: [checkpoint], input: { requireCheckpoint: true } });
  await explain("explain-checkpointed-policy", "The active policy of a repository whose checkpoint the caller verified", witnessed, witnessed.policyDigest, { status: "active", basis: { checkpoint: "verified", checkpointDigest: checkpoint.digest, checkpointVersion: 1, freshness: "unpinned" } }, {
    name: "checkpointed", bundle: { checkpoints: [checkpoint] }, checkpoint: { status: "verified", digest: checkpoint.digest, version: 1, pinned: false },
  });
}

async function historyVectors(suite, explain) {
  const { kit } = suite;
  const log = await base(kit);
  const stage = await log.stage();
  const other = await log.stage({ summary: "other" });
  const unrelated = await log.stage({ ref: "topic" });
  const openVote = await log.approve(unrelated, { scope: "security" });
  const promote = await log.promote(stage);
  const head = log.heads.main;
  const restage = [{ kind: "restage", ref: "main", head }];
  const subjects = { promote, stage };
  const now = log.now + 1000;
  const before = {};
  for (const [name, digest] of Object.entries(subjects)) before[name] = await explain(`explain-historical-promotion-${name}`, `A promotion, asked for by its ${name}`, log, digest, { status: "promoted", implicitGate: { achieved: 0 } }, { name: "explain-history", asOfMs: now });
  await explain("explain-superseded", "A stage whose base another promotion has used", log, other, { status: "superseded", nextActions: restage }, { name: "explain-history" });

  const same = (name, later) => { const strip = ({ basis: { stateFingerprint, ...basis }, ...rest }) => ({ ...rest, basis }); assert.deepEqual(strip(later), strip(before[name])); };
  const stricter = log.clone();
  await stricter.setPolicy({ approvalGates: [SECURITY_GATE] });
  const objected = log.clone();
  await objected.reject(stage, { by: "deputy" });
  for (const [name, digest] of Object.entries(subjects)) {
    same(name, await explain(`explain-historical-promotion-unaffected-by-later-policy-${name}`, "The same promotion after a policy added a gate", stricter, digest, { status: "promoted" }, { name: "explain-history-later-policy", asOfMs: now }));
    same(name, await explain(`explain-historical-promotion-unaffected-by-later-decisions-${name}`, "The same promotion after a promoter rejected its stage", objected, digest, { status: "promoted" }, { name: "explain-history-later-decision", asOfMs: now }));
  }
  assert.deepEqual(await explain("explain-invariant-under-gc", "The same promotion after an open stage and its approval were collected", log.without(unrelated, openVote), promote, { status: "promoted" }, { name: "explain-history-gc", asOfMs: now }), before.promote);

  const moved = await base(kit);
  const stale = await moved.stage();
  const commit = await moved.commit();
  await explain("explain-head-advanced", "A stage whose base is no longer the head", moved, stale, { status: "head_advanced", nextActions: [{ kind: "restage", ref: "main", head: commit }], basis: { headMatchesBase: false, head: commit } });
  await explain("explain-commit", "A commit", moved, commit, { status: "committed", nextActions: [], basis: { evaluation: "historical_commit", head: commit }, changes: [{ path: "README.md" }] }, { name: "explain-head-advanced-log" });
  const brief = await base(kit);
  const short = await brief.stage({ ttlMs: 60_000 });
  const expiry = brief.get(short).signedAt + 60_000;
  await explain("explain-stage-before-expiry", "One millisecond before the stage expires", brief, short, { status: "ready_to_promote" }, { name: "explain-stage-with-ttl", asOfMs: expiry - 1 });
  await explain("explain-stage-expired", "When the stage expires", brief, short, { status: "expired", nextActions: [{ kind: "restage", ref: "main", head: brief.heads.main }] }, { name: "explain-stage-with-ttl", asOfMs: expiry });
  const unborn = await base(kit);
  const first = await unborn.stage({ ref: "topic", ttlMs: 60_000 });
  await explain("explain-stage-for-unborn-ref", "A stage for a ref without a head, after it expired", unborn, first, (result) => {
    assert.ok(!("head" in result.basis));
    return result.status === "expired" && result.basis.headMatchesBase === false && JSON.stringify(result.nextActions) === '[{"kind":"restage","ref":"topic"}]';
  }, { asOfMs: unborn.now + 60_000 });

  const merging = await base(kit);
  const sources = [await merging.stage(), await merging.stage({}, { by: "deputy" })];
  const merged = await merging.stage({ sources }, { by: "founder" });
  const landed = await merging.promote(merged, { by: "deputy" });
  await explain("explain-stage-integrated", "A source stage of a promoted integrated stage", merging, sources[1], { status: "integrated", durable: true, nextActions: [], basis: { integratedBy: landed } }, { name: "explain-integrated" });
  await explain("explain-integrated-stage-promotion-lineage", "The promotion of an integrated stage", merging, landed, { status: "promoted", promotion: { sourceStages: [merged], stageAuthorKeyIds: ["founder"], lineage: sources, executorKeyIds: ["deputy"] } }, { name: "explain-integrated" });

  const missing = { name: "explain-head-advanced-log" };
  await explain("neg-explain-unknown-digest", "A digest that is not in the log", moved, "ab".repeat(32), "NotFound", missing);
  await explain("neg-explain-unknown-ref", "A ref that does not exist", moved, { ref: "none" }, "NotFound", missing);
  await explain("neg-explain-unborn-ref", "A declared ref without a head", await base(kit, EVENTS), { ref: "events" }, "NotFound");
  await suite.add("neg-explain-string-subject", "explain", "A subject that is a string", { fixture: await suite.log(missing.name, moved), input: { subject: "main", asOfMs: moved.now }, expect: "InvalidManifest" });
}

async function changeVectors(suite, explain) {
  const { kit } = suite;
  const BINARY = [new Uint8Array([0, 1]), new Uint8Array([0, 2])];
  const log = await base(kit, { files: { "config.json": '{"a/b":{"x~y":1},"list":[1,2,3],"same":true}', "image.bin": BINARY[0], "notes.txt": "one\ntwo\nthree\n", "old.json": '{"gone":1}', "run.sh": "echo\n" } });
  const stage = await log.stage({ files: { "added.txt": "hi\n", "config.json": '{"a/b":{"x~y":2},"list":[1,5,3],"new":null,"same":true}', "image.bin": BINARY[1], "notes.txt": "one\n2\nthree\n", "run.sh": { content: "echo\n", mode: "100755" } } });
  const hash = (content) => log.blob(content).sha256;
  const starts = (header, ...lines) => (patch) => patch.startsWith(header) && lines.every((line) => patch.includes(line));
  const changes = [
    { path: "added.txt", afterSha256: hash("hi\n"), patch: starts("@@ -1,0 +1,1 @@", "+hi") },
    { path: "config.json", pointer: "/a~1b/x~0y", before: 1, after: 2 },
    { path: "config.json", pointer: "/list/1", before: 2, after: 5 },
    { path: "config.json", pointer: "/new", after: null },
    { path: "image.bin", beforeSha256: hash(BINARY[0]), afterSha256: hash(BINARY[1]), omittedReason: "binary" },
    { path: "notes.txt", patch: starts("@@ -1,3 +1,3 @@", "-two", "+2") },
    { path: "old.json", pointer: "", before: { gone: 1 } },
    { path: "run.sh", beforeSha256: hash("echo\n"), afterSha256: hash("echo\n"), beforeMode: "100644", afterMode: "100755" },
  ];
  const rich = { name: "explain-rich-diffs" };
  await explain("explain-rich-diffs-full", "JSON, text, binary, removed, and mode changes in one stage", log, stage, { changes, truncated: false, evidenceGaps: [] }, rich);
  await explain("explain-rich-diffs-bounded-max-changes", "The same stage with maxChanges of 2", log, stage, { changes: changes.slice(0, 2), truncated: true }, { ...rich, bounds: { maxChanges: 2 } });
  await explain("explain-rich-diffs-metadata-only", "The same stage without blobs", log, stage, (result) => {
    const reasons = Object.fromEntries(result.changes.map(({ path, omittedReason }) => [path, omittedReason]));
    assert.deepEqual(reasons, { "added.txt": "blob_unavailable", "config.json": "blob_unavailable", "image.bin": "blob_unavailable", "notes.txt": "blob_unavailable", "old.json": "blob_unavailable", "run.sh": undefined });
    return result.truncated === false && result.evidenceGaps.every(({ code }) => code === "blob_unavailable");
  }, { name: "explain-rich-diffs-metadata-only", bundle: { blobs: "none" } });
  await explain("neg-explain-max-changes-0", "maxChanges of 0", log, stage, "InvalidManifest", { ...rich, bounds: { maxChanges: 0 } });

  const edit = async (id, description, path, before, after, change, input = {}) => {
    const world = await base(kit, { files: { [path]: before } });
    return explain(id, description, world, await world.stage({ files: { [path]: after } }), { changes: Array.isArray(change) ? change : [{ path, ...change }], ...input.expect }, input.options);
  };
  await edit("explain-final-line-feed-only", "A change of the final line feed alone has a hunk of context lines", "notes.txt", "one\ntwo\n", "one\ntwo", { patch: "@@ -1,2 +1,2 @@\n one\n two" });
  const long = new Uint8Array(100);
  await edit("explain-oversized-not-read", "A binary file over its size limit", "blob.bin", long, new Uint8Array(101), { omittedReason: "oversized" }, { expect: { truncated: true }, options: { bounds: { maxTextPatchBytes: 50 } } });
  await edit("explain-invalid-utf8-is-binary", "A file that is not UTF-8", "a.txt", new Uint8Array([0xff]), "text", { omittedReason: "binary" }, { expect: { truncated: false } });
  await edit("explain-json-duplicate-member-as-text", "A JSON file that repeats a member name is compared as text", "a.JSON", '{"a":1}\n', '{"a":1,"a":2}\n', { patch: starts("@@ -1,1 +1,1 @@") });
  await edit("explain-json-unsafe-number-as-text", "A JSON file with an integer above 2^53 - 1 is compared as text", "a.json", '{"a":1}\n', '{"a":9007199254740993}\n', { patch: starts("@@ -1,1 +1,1 @@") });
  await edit("explain-json-equal-values", "Two JSON texts with one value are compared as text", "a.json", '{"a":1}\n', '{ "a": 1.0 }\n', { patch: starts("@@ -1,1 +1,1 @@") });
  await edit("explain-json-byte-order-mark-only", "Two JSON texts that differ only by a byte-order mark", "a.json", '{"a":1}', '\uFEFF{"a":1}', { pointer: "", before: { a: 1 }, after: { a: 1 } });
  const nested = (depth) => `${"[".repeat(depth)}${"]".repeat(depth)}`;
  await edit("explain-json-nested-over-32", "A JSON file with a value at depth 33", "a.json", "[]", nested(34), { omittedReason: "oversized" }, { expect: { truncated: true } });
  const list = (length, last) => JSON.stringify([...Array(length - 1).fill(0), last]);
  await edit("explain-json-array-of-64", "Arrays of 64 items are compared item by item", "a.json", list(64, 1), list(64, 2), { pointer: "/63", before: 1, after: 2 });
  await edit("explain-json-array-of-65", "An array of 65 items is one change", "a.json", list(65, 1), list(65, 2), { pointer: "", before: JSON.parse(list(65, 1)), after: JSON.parse(list(65, 2)) });
}

async function kindVectors(suite, explain) {
  const { kit } = suite;
  const stream = await base(kit, EVENTS);
  await stream.commit({ ref: "events" });
  const entries = [{ ...stream.blob("a"), type: "text/plain" }, stream.blob("b")];
  const stage = await stream.stage({ ref: "events", entries });
  const streamed = { name: "explain-log-ref" };
  const snapshot = stream.clone();
  await explain("explain-log-stage", "An open stage for a log ref", snapshot, stage, (result) => {
    assert.ok(result.entries.every((entry) => !("index" in entry)));
    return result.status === "ready_to_promote" && result.entries.length === 2 && result.entries[0].type === "text/plain" && result.changes.length === 0;
  });
  const promote = await stream.promote(stage);
  await explain("explain-log-promote", "A promotion onto a log ref", stream, promote, { status: "promoted", changes: [], entries: entries.map((entry, i) => ({ index: i + 1, ...entry })), promotion: { refMode: "log", resultingRef: "events" } }, streamed);

  const fresh = await base(kit, EVENTS);
  const opening = await fresh.stage({ ref: "events" });
  const landing = await fresh.promote(opening);
  const began = { name: "explain-log-first-promote" };
  await explain("explain-log-first-promote", "The promotion that creates a log ref has no parent", fresh, landing, { status: "promoted", basis: { head: landing, baseCommit: undefined } }, began);
  await explain("explain-log-first-promote-stage", "The stage of that promotion is based on the head of main", fresh, opening, { status: "promoted", basis: { head: landing, baseCommit: fresh.heads.main } }, began);
  await explain("explain-source-remote", "The source is the one the caller states", fresh, landing, { basis: { source: "remote" } }, { ...began, source: "remote" });

  const log = await base(kit, { keys: { lead: ["steward"] } });
  const proposal = await log.stage();
  const first = await log.record({ topic: "tag", series: "s", schema: "example/1", targets: [proposal], attachments: [log.blob("file")] });
  const second = await log.record({ topic: "tag", series: "s", prev: first, targets: [proposal] });
  const delegations = [await log.delegate({ issuer: "lead", id: "a1" }), await log.delegate({ issuer: "lead", id: "a2" })].sort();
  const revocation = await log.revoke({ keyIds: ["lead"] });
  const original = log.policyDigest;
  const policy = await log.push("policy", { policy: { ...log.policy, allowedKeyTypes: ["ed25519"], allowedKeyTypesByKind: { record: ["ed25519"] } } });
  const kinds = { name: "explain-kinds" };
  await explain("explain-record-pinned", "A record that pins a stage, first in its lane", log, first, { status: "recorded", durable: true, subject: { topic: "tag", series: "s" }, details: { schema: "example/1", targetDigests: [proposal], pinned: [proposal], attachments: [log.blob("file")], lane: { head: second, length: 2, position: 1 } } }, kinds);
  await explain("explain-record-lane", "The second record of the lane, whose target is already durable", log, second, { status: "recorded", details: { pinned: [], lane: { head: second, length: 2, position: 2 } } }, kinds);
  await explain("explain-revocation-cascade", "The revocation of a key that had issued two delegations", log, revocation, { status: "recorded", details: { keyIds: ["lead"], delegations: [], cascadedDelegations: delegations } }, kinds);
  const keyIds = ["auditor", "builder", "deputy", "founder", "lead", "reviewer", "witness"];
  await explain("explain-policy-historical", "A policy that was replaced", log, original, { status: "historical", details: { keyIds, revokedKeyIds: ["lead"], replacedBy: policy } }, kinds);
  await explain("explain-policy-active", "The active policy", log, policy, { status: "active", details: { allowedKeyTypes: ["ed25519"], allowedKeyTypesByKind: { record: ["ed25519"] } } }, kinds);
}

async function delegationStatusVectors(suite, explain) {
  const { kit } = suite;
  const lead = { lead: ["steward"] };
  const grant = async (body = {}, keys = lead) => {
    const log = await base(kit, { keys: { ...keys, spare: { profile: "ecdsa-p384", roles: ["promoter", "steward"] } } });
    return { log, id: await log.delegate({ issuer: "lead", claims: { run: "7" }, ...body }) };
  };
  const status = async (name, description, { log, id }, expect, options) => explain(`explain-delegation-${name}`, description, log, id, expect, options);
  const inactive = (inactiveReason) => ({ status: "inactive", nextActions: [], details: { issuerKeyId: "lead", inactiveReason } });

  const open = await grant();
  await status("active", "A delegation that can be used", open, { status: "active", details: { issuerKeyId: "lead", delegateKeyId: "agent", delegateProfile: "ed25519", allowedKinds: ["stage", "record"], claims: { run: "7" }, inactiveReason: undefined, revokedBy: undefined } });
  const { expiresAt } = open.log.get(open.id);
  await status("expired", "A delegation at expiresAt", open, { status: "expired" }, { name: "explain-delegation-active-log", asOfMs: expiresAt });
  const signed = open.log.clone();
  const by = delegated(open.id);
  const attribution = { delegationDigest: open.id, issuerKeyId: "lead", delegateKeyId: "agent", claims: { run: "7" } };
  const stage = await signed.stage({}, { by });
  const record = await signed.record({}, { by });
  await explain("explain-delegated-stage", "A stage signed through a delegation", signed, stage, { status: "ready_to_promote", subject: { authorKeyIds: ["agent"], delegation: attribution } }, { name: "explain-delegated" });
  await explain("explain-delegated-record", "A record signed through a delegation", signed, record, { status: "recorded", subject: { authorKeyIds: ["agent"], delegation: attribution } }, { name: "explain-delegated" });

  const revoked = await grant();
  const revocation = await revoked.log.revoke({ keyIds: ["lead"] });
  await status("revoked", "A delegation whose issuer key was revoked", revoked, { status: "revoked", details: { revokedBy: revocation } });
  const reused = await grant();
  await reused.log.setPolicy({ keys: { twin: { key: kit.key("agent"), roles: ["observer"] } } });
  const cut = await reused.log.revoke({ keyIds: ["twin"] });
  await reused.log.revoke({ keyIds: ["lead"] });
  const twin = { name: "explain-delegation-revoked-by-delegate-key" };
  await status("revoked-by-delegate-key", "A delegation whose delegate key was revoked as a policy key, and whose issuer key was revoked later", reused, { status: "revoked", details: { revokedBy: cut } }, twin);
  await explain("explain-revocation-cascade-delegate-key", "The revocation of that policy key", reused.log, cut, { status: "recorded", details: { keyIds: ["twin"], delegations: [], cascadedDelegations: [reused.id] } }, twin);
  for (const [name, checkpoint] of Object.entries({
    status: { status: "trusted" },
    digest: { status: "verified", digest: "ABC" },
    version: { status: "verified", version: 1.5 },
    pinned: { status: "verified", pinned: "yes" },
    "unknown-member": { status: "verified", atSeq: 2 },
    "without-status": { version: 1 },
  })) {
    await explain(`neg-explain-checkpoint-${name}`, `A malformed checkpoint input: ${name}`, reused.log, cut, "InvalidManifest", { ...twin, checkpoint });
  }
  const changed = async (name, description, reason, change) => {
    const world = await grant();
    await change(world.log);
    await status(`inactive-${name}`, description, world, inactive(reason));
  };
  await changed("issuer-missing", "The policy no longer registers the issuer key", "issuer_missing", (log) => {
    const { lead: _, ...keys } = log.policy.keys;
    return log.push("policy", { policy: { ...log.policy, keys } });
  });
  await changed("issuer-rotated", "The issuer's key ID names another key", "issuer_rotated", (log) => log.setPolicy({ keys: { lead: { key: kit.key("lead 2"), roles: ["steward"] } } }));
  await changed("delegation-role-removed", "The issuer key lost its delegation role", "delegation_role_removed", (log) => log.setPolicy({ keys: { lead: ["observer"] } }));
  await changed("key-type-not-allowed", "The issuer key's profile is no longer allowed for delegations", "key_type_not_allowed", (log) => log.setPolicy({ allowedKeyTypesByKind: { delegation: ["ecdsa-p384"] } }));
  await changed("delegate-key-type-not-allowed", "The delegate key's profile is no longer allowed for either kind", "key_type_not_allowed", (log) => log.setPolicy({ allowedKeyTypesByKind: { stage: ["ecdsa-p384"], record: ["ecdsa-p384"] } }));
  const limited = await grant({}, { lead: { roles: ["steward"], notAfter: open.log.now + 10_000 } });
  await status("inactive-issuer-outside-window", "The issuer key's window has ended", limited, inactive("issuer_outside_window"), { asOfMs: limited.log.now + 20_000 });
  const future = await grant({ notBefore: open.log.now + 50_000 });
  await status("inactive-not-yet-valid", "A delegation before notBefore", future, inactive("not_yet_valid"));
}
