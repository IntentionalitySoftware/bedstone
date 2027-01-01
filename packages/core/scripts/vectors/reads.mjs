import { base, delegated } from "./worlds.mjs";

const EVENTS = { refModes: { events: "log" } };

export async function timelineVectors(suite) {
  const { kit } = suite;
  const log = await base(kit, EVENTS);
  const inception = log.heads.main;
  const stage = await log.stage();
  const approval = await log.approve(stage, { scope: "security" });
  const promote = await log.promote(stage, { approvals: [approval] });
  const delegation = await log.delegate({ claims: { run: "7" } });
  const first = await log.record({ topic: "alert", series: "s", targets: [promote] }, { by: "auditor" });
  await log.record({ topic: "alert", series: "s", prev: first, targets: [promote, stage] }, { by: delegated(delegation) });
  await log.commit({ ref: "events" });
  await log.record({ topic: "note" }, { by: ["auditor", "founder"] });
  await log.revoke({ delegations: [delegation] });
  const fixture = await suite.log("timeline", log);
  const filter = (id, description, input, seqs, rest = {}) => suite.add(id, "timeline", description, {
    fixture, input, expect: (result) => { if (result.nextSinceSeq !== rest.nextSinceSeq || result.nextBeforeSeq !== rest.nextBeforeSeq) return false; return JSON.stringify(result.entries?.map(({ seq }) => seq)) === JSON.stringify(seqs); },
  });

  await suite.add("timeline-all", "timeline", "Every entry of a log that has each kind but a policy", {
    fixture,
    input: {},
    expect: {
      repoId: log.repoId,
      entries: [
        { seq: 1, kind: "inception", durable: true, authorKeyIds: ["founder"], links: [] },
        { seq: 2, kind: "stage", durable: true, authorKeyIds: ["builder"], ref: "main", refMode: "tree", links: [inception] },
        { seq: 3, kind: "approval", durable: true, decision: "approved", scope: "security", links: [stage] },
        { seq: 4, kind: "promote", ref: "main", refMode: "tree", links: [inception, stage, approval] },
        { seq: 5, kind: "delegation", links: [] },
        { seq: 6, kind: "record", topic: "alert", series: "s", links: [promote] },
        { seq: 7, kind: "record", authorKeyIds: ["agent"], delegation: (value) => JSON.stringify(Object.keys(value).sort()) === '["delegateKeyId","delegationDigest","issuerKeyId"]', links: [promote, stage, first] },
        { seq: 8, kind: "commit", ref: "events", refMode: "log", links: [] },
        { seq: 9, kind: "record", authorKeyIds: ["auditor", "founder"], links: [] },
        { seq: 10, kind: "revocation", links: [delegation] },
      ],
    },
  });
  await filter("timeline-filter-ref", "Entries on main", { ref: "main" }, [2, 4]);
  await filter("timeline-filter-kind", "Records", { kind: "record" }, [6, 7, 9]);
  await filter("timeline-filter-topic", "Records on one topic", { topic: "alert" }, [6, 7]);
  await filter("timeline-filter-series", "Records of one series", { series: "s" }, [6, 7]);
  await filter("timeline-filter-author-key-id", "Artifacts signed by one key", { authorKeyId: "auditor" }, [6, 9]);
  await filter("timeline-filter-target-digest", "Artifacts that point at the promotion", { targetDigest: promote }, [6, 7]);
  await filter("timeline-filter-since-seq", "Artifacts after a position", { sinceSeq: 8 }, [9, 10]);
  await filter("timeline-combined-filters", "Records on one topic by one key", { kind: "record", topic: "alert", authorKeyId: "auditor" }, [6]);
  await filter("timeline-pagination", "The first page of two records", { kind: "record", limit: 2 }, [6, 7], { nextSinceSeq: 7 });
  await filter("timeline-pagination-last-page", "The page after it", { kind: "record", limit: 2, sinceSeq: 7 }, [9]);
  await filter("timeline-pagination-exact-page", "A page that holds every match has no successor", { kind: "record", limit: 3 }, [6, 7, 9]);
  const DESC = { order: "desc" };
  await filter("timeline-descending", "Every entry, newest first", DESC, [10, 9, 8, 7, 6, 5, 4, 3, 2, 1]);
  await filter("timeline-descending-pagination", "The newest two records", { ...DESC, kind: "record", limit: 2 }, [9, 7], { nextBeforeSeq: 7 });
  await filter("timeline-descending-pagination-last-page", "The page after it", { ...DESC, kind: "record", limit: 2, beforeSeq: 7 }, [6]);
  await filter("timeline-before-seq", "Artifacts before a position, in ascending order", { beforeSeq: 3 }, [1, 2]);
  await filter("timeline-since-and-before-seq", "Artifacts between two positions, newest first", { ...DESC, sinceSeq: 3, beforeSeq: 7 }, [6, 5, 4]);
  await externalTargetVectors(suite);
  const refused = (id, description, input) => suite.add(id, "timeline", description, { fixture, input, expect: "InvalidManifest" });
  await refused("neg-timeline-unknown-filter", "A filter that does not exist", { author: "auditor" });
  await refused("neg-timeline-limit-0", "A limit of 0", { limit: 0 });
  await refused("neg-timeline-limit-1001", "A limit of 1,001", { limit: 1001 });
  await refused("neg-timeline-unknown-order", "An order that does not exist", { order: "newest" });
  await refused("neg-timeline-external-target-malformed", "An external target without a repository", { externalTarget: { digest: inception } });
  await refused("neg-timeline-malformed-value", "A kind that does not exist", { kind: "note" });
}

async function externalTargetVectors(suite) {
  const { kit } = suite;
  const log = await base(kit);
  const [one, two] = ["1", "2"].map((n) => `bedstone:${n.repeat(64)}`);
  const [a, b] = ["a", "b"].map((n) => n.repeat(64));
  await log.record({ externalTargets: [{ repoId: one, digest: a }] });
  await log.record({ externalTargets: [{ repoId: two, digest: a }, { repoId: one, digest: b }] });
  await log.record({ targets: [log.heads.main] });
  const fixture = await suite.log("timeline-external-targets", log);
  const filter = (id, description, externalTarget, seqs) => suite.add(id, "timeline", description, { fixture, input: { externalTarget }, expect: { entries: seqs.map((seq) => ({ seq })) } });
  await filter("timeline-external-target-repo", "Records about any artifact of another repository", { repoId: one }, [2, 3]);
  await filter("timeline-external-target-digest", "Records about one artifact of another repository", { repoId: one, digest: a }, [2]);
}

/** Content changes between any two trees (§18.4). */
export async function changesVectors(suite) {
  const { kit } = suite;
  const log = await base(kit, { files: { "config.json": '{"limit":1}', "notes.txt": "one\n", same: "s" }, ...EVENTS });
  const from = log.heads.main;
  const to = await log.commit({ files: { "config.json": '{"limit":2}', "new.txt": "n\n", same: "s" } });
  const left = await log.stage({ files: { "a.txt": "left\n" } });
  const right = await log.stage({ ref: "topic", files: { "a.txt": "right\n" } }, { by: "deputy" });
  const record = await log.record();
  const entry = await log.commit({ ref: "events" });
  const changes = async (id, description, a, b, expect, { bounds, blobs = "all" } = {}) =>
    suite.add(id, "changes", description, { fixture: await suite.log(blobs === "all" ? "changes" : "changes-without-blobs", log, { blobs }), input: { from: a, to: b, ...(bounds ? { bounds } : {}) }, expect });
  const whole = [
    { path: "config.json", pointer: "/limit", before: 1, after: 2 },
    { path: "new.txt", patch: "@@ -1,0 +1,1 @@\n+n" },
    { path: "notes.txt", patch: "@@ -1,1 +1,0 @@\n-one" },
  ];
  await changes("changes-between-commits", "A commit against the inception artifact", from, to, { from, to, changes: whole, evidenceGaps: [], truncated: false });
  await changes("changes-between-unrelated-stages", "Two stages for different refs", left, right, { changes: [{ path: "a.txt", patch: "@@ -1,1 +1,1 @@\n-left\n+right" }], truncated: false });
  await changes("changes-same-artifact", "An artifact against itself", to, to, { from: to, to, changes: [], evidenceGaps: [], truncated: false });
  await changes("changes-truncated", "The two commits with maxChanges of 1", from, to, { changes: whole.slice(0, 1), truncated: true }, { bounds: { maxChanges: 1 } });
  await changes("changes-without-blobs", "The two commits without blobs", from, to, (result) =>
    result.truncated === false && result.evidenceGaps.length === 4 && result.changes.every(({ omittedReason }) => omittedReason === "blob_unavailable"), { blobs: "none" });
  await changes("neg-changes-unknown-digest", "An artifact that carries no tree against a digest that is not in the log", record, "ab".repeat(32), "NotFound");
  await changes("neg-changes-malformed-digest", "A digest in upper case, which resolves to nothing", from, to.toUpperCase(), "NotFound");
  await changes("neg-changes-not-content", "A log commit against a record", entry, record, "InvalidManifest");
  await changes("neg-changes-log-artifact", "A tree artifact against a log artifact", to, entry, "RefModeMismatch");
  await changes("neg-changes-bad-bounds", "maxChanges of 0 and a digest that is not in the log", "ab".repeat(32), to, "InvalidManifest", { bounds: { maxChanges: 0 } });
}

export async function diffVectors(suite) {
  const { kit } = suite;
  const log = await base(kit, { files: { "README.md": "# Example\n", "run.sh": "echo\n", old: "x" }, ...EVENTS });
  const from = log.heads.main;
  const commit = await log.commit({ files: { "README.md": "# Changed\n", "run.sh": { content: "echo\n", mode: "100755" }, new: "y" } });
  const stage = await log.stage({ files: { "README.md": "# Changed\n" } });
  const approval = await log.approve(stage, { scope: "security" });
  const one = await log.commit({ ref: "events", entries: [log.blob("0"), log.blob("1")] });
  const two = await log.commit({ ref: "events", entries: [{ ...log.blob("2"), type: "text/plain" }, log.blob("3"), log.blob("4")] });
  const proposal = await log.stage({ ref: "events", entries: [log.blob("5")] });
  const fixture = await suite.log("diff", log);
  const diff = (id, description, a, b, expect, bounds) => suite.add(id, "diff", description, { fixture, input: { from: a, to: b, ...(bounds ? { bounds } : {}) }, expect });
  const blob = (text) => { const { sha256, size } = log.blob(text); return { sha256, size }; };

  await diff("diff-tree-added-modified-deleted", "A commit against the inception artifact", from, commit, {
    mode: "tree", from, to: commit,
    added: [{ path: "new", ...blob("y"), mode: "100644" }],
    modified: [{ path: "README.md", before: blob("# Example\n"), after: blob("# Changed\n") }, { path: "run.sh", before: { mode: "100644" }, after: { mode: "100755" } }],
    deleted: [{ path: "old", ...blob("x") }],
    stats: { added: 1, modified: 2, deleted: 1, unchanged: 0 },
  });
  const modes = await base(kit, { files: { "run.sh": "echo\n", same: "x" } });
  const executable = await modes.commit({ files: { "run.sh": { content: "echo\n", mode: "100755" }, same: "x" } });
  await suite.add("diff-tree-mode-change", "diff", "Only the mode of a file changes", {
    fixture: await suite.log("diff-tree-mode-change", modes),
    input: { from: modes.entries[0].digest, to: executable },
    expect: { added: [], deleted: [], modified: [{ path: "run.sh", before: { ...blob("echo\n"), mode: "100644" }, after: { ...blob("echo\n"), mode: "100755" } }], stats: { added: 0, modified: 1, deleted: 0, unchanged: 1 } },
  });
  await diff("diff-tree-stage-vs-base", "A stage against its base", commit, stage, { deleted: [{ path: "new" }, { path: "run.sh" }], stats: { added: 0, modified: 0, deleted: 2, unchanged: 1 } });
  const appended = [{ index: 2, ...blob("2"), type: "text/plain", appendedBy: two }, { index: 3, ...blob("3"), appendedBy: two }, { index: 4, ...blob("4"), appendedBy: two }];
  await diff("diff-log-range", "Two commits on a log ref", one, two, { mode: "log", ref: "events", fromLength: 2, toLength: 5, truncated: false, appended });
  await diff("diff-log-same-artifact", "A log commit against itself", two, two, { fromLength: 5, toLength: 5, truncated: false, appended: [] });
  await diff("diff-log-stage", "A log stage against a commit on its ref", one, proposal, { fromLength: 2, toLength: 3, truncated: false, appended: [{ index: 2, ...blob("5"), appendedBy: proposal }] });
  await diff("diff-log-truncated", "The same range with maxEntries of 2", one, two, { toLength: 5, truncated: true, appended: appended.slice(0, 2) }, { maxEntries: 2 });
  await diff("neg-diff-mixed-modes", "A tree artifact against a log artifact", commit, one, "RefModeMismatch");
  await diff("neg-diff-log-not-ancestor", "A log commit against an earlier one", two, one, "BindingMismatch");
  await diff("neg-diff-unknown-digest", "A digest that is not in the log", commit, "ab".repeat(32), "NotFound");
  await diff("neg-diff-malformed-digest", "The name of a ref in place of a digest", commit, "main", "NotFound");
  await diff("neg-diff-not-content", "An approval", commit, approval, "InvalidManifest");
  await diff("neg-diff-max-entries-0", "maxEntries of 0", one, two, "InvalidManifest", { maxEntries: 0 });
}

export async function blameVectors(suite) {
  const { kit } = suite;
  const HEXREF = "ab".repeat(32);
  const world = { files: { "README.md": "r0", a: "a0", "docs/x": "x0", "docs/y": "y0" } };
  const log = await base(kit, { ...world, ...EVENTS });
  const inception = log.heads.main;
  const at = async (files) => ({ files: { "README.md": "r0", a: "a0", "docs/x": "x0", "docs/y": "y0", ...files } });
  const commit = await log.commit(await at({ a: "a1" }), { by: "deputy" });
  const delegation = await log.delegate({ claims: { run: "7" } });
  const stage = await log.stage(await at({ a: "a1", "docs/x": "x1" }), { by: "builder" });
  const promote = await log.promote(stage);
  const agentStage = await log.stage(await at({ a: "a1", "docs/x": "x1", b: "b1" }), { by: delegated(delegation) });
  const agentPromote = await log.promote(agentStage, { by: "deputy" });
  const branch = await log.commit({ ...(await at({ a: "a1", "docs/x": "x1", b: "b1", t: "t1" })), ref: HEXREF }, { by: "builder" });
  const fixture = await suite.log("blame-tree", log);
  const blame = (id, description, subject, pathOrRange, expect, bounds, path = fixture) => suite.add(id, "blame", description, { fixture: path, input: { subject, pathOrRange, ...(bounds ? { bounds } : {}) }, expect });
  const main = { ref: "main" };

  await blame("blame-tree-commit", "A file last changed by a commit", main, "a", { mode: "tree", subject: agentPromote, ref: "main", truncated: false, lines: [{ path: "a", origin: { digest: commit, kind: "commit", seq: 2, ref: "main" }, sourceStages: [], authorKeyIds: ["deputy"] }] });
  await blame("blame-tree-promote-stage-author", "A file last changed by a promoted stage", main, "docs/x", { lines: [{ origin: { digest: promote, kind: "promote" }, sourceStages: [stage], stage: { digest: stage, seq: 4 }, authorKeyIds: ["builder"], promoterKeyIds: ["founder"] }] });
  const attribution = { delegationDigest: delegation, issuerKeyId: "founder", delegateKeyId: "agent", claims: { run: "7" } };
  await blame("blame-tree-delegated-stage", "A file added by a delegated stage", main, "b", { lines: [{ stage: { digest: agentStage }, authorKeyIds: ["agent"], promoterKeyIds: ["deputy"], delegation: attribution }] });
  await blame("blame-tree-across-branch-point", "A file of a branch that main introduced before the branch point", { digest: branch }, "README.md", { subject: branch, lines: [{ origin: { digest: inception, kind: "inception", ref: "main" }, authorKeyIds: ["founder"] }] });
  await blame("blame-tree-prefix", "The files under docs", main, "docs", { truncated: false, lines: [{ path: "docs/x", origin: { digest: promote } }, { path: "docs/y", origin: { digest: inception } }] });
  await blame("blame-tree-whole-tree", "Every file", main, "", { lines: [{ path: "README.md" }, { path: "a" }, { path: "b" }, { path: "docs/x" }, { path: "docs/y" }] });
  await blame("blame-tree-empty-prefix-result", "A prefix that covers nothing", main, "none", { truncated: false, lines: [] });
  await blame("blame-tree-truncated", "maxEntries of 1", main, "docs", { truncated: true, lines: [{ path: "docs/x" }] }, { maxEntries: 1 });
  // docs/x is one step from the head, and docs/y is three.
  await blame("blame-tree-step-budget-truncated", "A step budget that resolves the first of two files", main, "docs", { truncated: true, lines: [{ path: "docs/x" }] }, { maxSteps: 3 });
  await blame("blame-tree-step-budget-exact", "A step budget that is just enough for both", main, "docs", { truncated: false, lines: [{ path: "docs/x" }, { path: "docs/y" }] }, { maxSteps: 4 });
  await blame("blame-ref-named-like-a-digest", "A ref whose name is 64 hex characters", { ref: HEXREF }, "t", { subject: branch, ref: HEXREF, lines: [{ origin: { digest: branch, ref: HEXREF } }] });
  await blame("neg-blame-digest-that-is-only-a-ref-name", "The same 64 characters as a digest", { digest: HEXREF }, "t", "NotFound");
  await blame("neg-blame-unknown-ref", "A ref that does not exist", { ref: "none" }, "a", "NotFound");
  await blame("neg-blame-unborn-ref", "A declared ref without a head", { ref: "events" }, { start: 0, end: 0 }, "NotFound");
  await blame("neg-blame-stage-subject", "A stage as the subject", { digest: stage }, "a", "InvalidManifest");
  await blame("neg-blame-malformed-path", "A path that ends in a slash", main, "docs/", "InvalidManifest");
  await blame("neg-blame-max-steps-0", "maxSteps of 0", main, "a", "InvalidManifest", { maxSteps: 0 });

  // Two stages on the inception artifact, a head that changed p since, and an integration of both.
  const old = await base(kit, { files: { p: "p0", q: "q0" } });
  const left = await old.stage({ files: { p: "p0", q: "q0", left: "l" } });
  const right = await old.stage({ files: { p: "p0", q: "q0", right: "r" } }, { by: "deputy" });
  await old.commit({ files: { p: "p1", q: "q0" } });
  const merged = await old.stage({ files: { p: "p0", q: "q0", left: "l", right: "r", own: "o" }, sources: [left, right] }, { by: "founder" });
  const nested = old.clone();
  const landed = await old.promote(merged);
  const integrated = await suite.log("blame-tree-integrated", old);
  const line = (stageDigest, author) => ({ lines: [{ origin: { digest: landed }, sourceStages: [merged], stage: { digest: stageDigest }, authorKeyIds: [author] }] });
  await blame("blame-tree-integrated-follows-lineage", "A file that the second source stage added", main, "right", line(right, "deputy"), undefined, integrated);
  await blame("blame-tree-integrated-entry-from-integrator", "A file that no source stage has", main, "own", line(merged, "founder"), undefined, integrated);
  await blame("blame-tree-integrated-entry-carried-from-stale-base", "A file that the integration set back to what both source stages carried from their base", main, "p", line(merged, "founder"), undefined, integrated);
  await nested.stage({ files: { p: "p0", q: "q0", left: "l", right: "r", own: "o", top: "t" }, sources: [merged] }, { by: "deputy" });
  await nested.promote(nested.entries.at(-1).digest);
  await blame("blame-tree-integrated-two-levels", "A file that a source stage of a source stage added", main, "left", { lines: [{ stage: { digest: left }, authorKeyIds: ["builder"] }] }, undefined, await suite.log("blame-tree-integrated-two-levels", nested));

  const stream = await base(kit, EVENTS);
  const grant = await stream.delegate();
  const opening = await stream.commit({ ref: "events", entries: [stream.blob("0"), stream.blob("1")] });
  const proposals = [
    await stream.stage({ ref: "events", entries: [stream.blob("2")] }),
    await stream.stage({ ref: "events", entries: [stream.blob("3"), { ...stream.blob("4"), type: "text/plain" }] }, { by: delegated(grant) }),
  ];
  const landing = await stream.promote([proposals[1], proposals[0]], { by: "deputy" });
  await stream.commit({ ref: "events", entries: [stream.blob("5")] });
  const logFixture = await suite.log("blame-log", stream);
  const events = { ref: "events" };
  const range = (id, description, start, end, expect, bounds, subject = events) => blame(id, description, subject, { start, end }, expect, bounds, logFixture);
  await range("blame-log-commit", "Entries of a commit", 0, 2, { mode: "log", ref: "events", truncated: false, lines: [0, 1].map((index) => ({ index, origin: { digest: opening, kind: "commit", ref: "events" }, sourceStages: [], authorKeyIds: ["founder"] })) });
  await range("blame-log-promote-multi-stage", "Entries of a promotion that landed two stages, in the order it lists them", 2, 5, { lines: [[2, 1], [3, 1], [4, 0]].map(([index, i]) => ({ index, origin: { digest: landing }, stage: { digest: proposals[i] }, promoterKeyIds: ["deputy"] })) });
  await range("blame-log-delegated", "An entry of a delegated stage", 3, 4, { lines: [{ type: "text/plain", authorKeyIds: ["agent"], delegation: { delegationDigest: grant, issuerKeyId: "founder", delegateKeyId: "agent" } }] });
  await range("blame-log-empty-range", "An empty range at the end", 6, 6, { truncated: false, lines: [] });
  await range("blame-log-truncated", "maxEntries of 2", 0, 6, { truncated: true, lines: [{ index: 0 }, { index: 1 }] }, { maxEntries: 2 });
  await range("neg-blame-range-out-of-bounds", "A range past the end of the log", 0, 7, "InvalidManifest");
  await range("neg-blame-range-reversed", "A range whose end is before its start", 2, 1, "InvalidManifest");
  await range("neg-blame-range-past-subject", "A range past the length at the subject", 0, 3, "InvalidManifest", undefined, { digest: opening });
}
