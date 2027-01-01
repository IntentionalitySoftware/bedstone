import assert from "node:assert/strict";
import { base, delegated, syncFrom } from "./worlds.mjs";

const EVENTS = { refModes: { events: "log" } };

/** Trees written as the difference from a base tree (§5.3). */
export async function treeDeltaVectors(suite) {
  const { kit } = suite;
  const files = { "README.md": "# Example\n", "docs/a.md": "a\n", "docs/b.md": "b\n" };
  const log = await base(kit, { files });
  const file = { ...log.blob("x"), mode: "100644" };
  const commits = async (id, description, delta, expect, { world = log, ref, ...options } = {}) => suite.append(id, description, world, ["commit", await world.commitBody({ ref, delta }), options], expect);

  await commits("tree-delta-commit", "A commit that sets two files and removes one", { set: { "README.md": "# Changed\n", new: "n" }, remove: ["docs/b.md"] });
  await commits("tree-delta-empty-change", "A delta that sets a file to what it already is", { set: { "README.md": "# Example\n" } });
  await validForms(suite, files);
  await staticVectors(suite, log, file);

  await suite.append("neg-tree-delta-unborn-ref-commit", "The first commit on a ref is a delta", log, ["commit", await log.commitBody({ ref: "topic", delta: { set: { new: "n" } } })], "BindingMismatch");
  await suite.append("neg-tree-delta-unborn-ref-stage", "A stage for a ref without a head is a delta", log, ["stage", await log.stageBody({ ref: "topic", delta: { set: { new: "n" } } }), { by: "builder" }], "BindingMismatch");
  await commits("neg-tree-delta-remove-missing-path", "A delta removes a path that the base tree does not have", { remove: ["docs/c.md"] }, "BindingMismatch");
  await commits("neg-tree-delta-path-inside-base-file", "A delta sets a path inside a file of the base tree", { set: { "README.md/x": "x" } }, "BindingMismatch");
  await suite.append("neg-tree-delta-digest-wrong", "treeDigest is the digest of the base tree", log, ["commit", { ...(await log.commitBody({ delta: { set: { new: "n" } } })), treeDigest: log.entries[0].artifact.treeDigest }], "DigestMismatch");
  const ruled = await base(kit, { files, pathRules: [{ prefix: "src", allowedRoles: ["steward"] }] });
  await ruled.commit({ ref: "topic", files });
  await commits("neg-tree-delta-path-rule-denied", "A contributor's delta adds a path that only a steward may change", { set: { "src/a": "x" } }, "InsufficientRole", { world: ruled, ref: "topic", by: "builder" });
  const bounded = log.clone();
  const delegation = await bounded.delegate({ allowedPathPrefixes: ["docs"] });
  const proposes = async (id, description, delta, expect) => suite.append(id, description, bounded, ["stage", await bounded.stageBody({ delta }), { by: delegated(delegation) }], expect);
  await proposes("delegation-path-prefix-tree-delta", "A delegate's delta changes only paths that its delegation covers", { set: { "docs/c.md": "c" }, remove: ["docs/a.md"] });
  await proposes("neg-delegation-path-escape-tree-delta", "A delegate's delta removes a path outside its delegation", { set: { "docs/c.md": "c" }, remove: ["README.md"] }, "DelegationScopeExceeded");

  await limitVectors(suite);
  const missing = { sha256: "ab".repeat(32), size: 3, mode: "100644" };
  const lacking = await log.commitBody({ delta: { set: { new: "n" } } });
  const treeDelta = { set: { new: missing } };
  const candidate = await log.make("commit", { ...lacking, treeDelta, treeDigest: await kit.digestOf({ ...log.entries[0].artifact.tree, new: missing }) });
  await suite.add("neg-tree-delta-blob-unavailable", "accept", "A delta sets a file whose blob cannot be obtained", {
    fixture: await suite.log("tree-delta-base", log),
    input: { candidate: candidate.artifact, nowMs: candidate.artifact.signedAt, verifyBlobs: true },
    expect: { errorCode: "BlobUnavailable", sha256: missing.sha256 },
  });
}

/** Chains of deltas, and every read of a tree that was written as one. */
async function validForms(suite, files) {
  const { kit } = suite;
  const log = await base(kit, { files });
  const inception = log.heads.main;
  const first = await log.commit({ delta: { set: { new: "1" } } });
  const stage = await log.stage({ delta: { set: { "docs/a.md": "a2\n" }, remove: ["docs/b.md"] } });
  await suite.verify("tree-delta-stage-promoted", "A stage that is a delta on a delta", log, { toSeq: 3 });
  await suite.append("tree-delta-stage-promotion", "The promotion of that stage", log, ["promote", await log.promoteBody(stage)]);
  const open = await log.stage({ summary: "open" });
  const promote = await log.promote(stage);
  const last = await log.commit({ delta: { set: { new: "2" } } }, { by: "deputy" });
  await suite.verify("tree-delta-chain", "A commit, a promoted stage, and a commit, each a delta on the one before", log, { toSeq: 6, refs: [{ ref: "main", mode: "tree", head: last }] }, { input: { verifyBlobs: true } });
  await suite.verify("tree-delta-after-gc", "The same log after an open stage was collected", log.without(open), { toSeq: 6, refs: [{ ref: "main", mode: "tree", head: last }] }, { input: { verifyBlobs: true } });

  const fixture = await suite.log("tree-delta-chain", log);
  const ask = (id, category, description, input, expect) => suite.add(id, category, description, { fixture, input, expect });
  await ask("diff-tree-delta", "diff", "The inception artifact against a commit three deltas later", { from: inception, to: last }, { added: [{ path: "new" }], modified: [{ path: "docs/a.md" }], deleted: [{ path: "docs/b.md" }], stats: { added: 1, modified: 1, deleted: 1, unchanged: 1 } });
  await ask("changes-tree-delta", "changes", "The same two artifacts, by content", { from: inception, to: last }, { changes: [{ path: "docs/a.md", patch: "@@ -1,1 +1,1 @@\n-a\n+a2" }, { path: "docs/b.md" }, { path: "new", patch: "@@ -1,0 +1,1 @@\n+2" }], truncated: false });
  const line = (path, origin, author) => ({ path, origin: { digest: origin }, authorKeyIds: [author] });
  await ask("blame-tree-delta", "blame", "Every path of a tree that is four artifacts deep", { subject: { ref: "main" }, pathOrRange: "" }, { truncated: false, lines: [line("README.md", inception, "founder"), { ...line("docs/a.md", promote, "builder"), stage: { digest: stage } }, line("new", last, "deputy")] });
  await ask("explain-tree-delta-stage", "explain", "A promoted stage that is a delta", { subject: { digest: stage }, asOfMs: log.now + 1000 }, { status: "promoted", changes: [{ path: "docs/a.md" }, { path: "docs/b.md" }], basis: { baseCommit: first } });

  const copied = log.upTo(3);
  await syncFrom(suite, "sync-tree-delta", "A delta bundle with a promotion and a commit, for a replica that holds their base", log, copied, 3, { appliedCount: 3 }, { verifyBlobs: true });
  const next = await base(kit, { files });
  await next.commit({ delta: { set: { new: "1" } } });
  const alone = next.upTo(1);
  await syncFrom(suite, "tree-delta-names-only-set-blobs", "A delta bundle with blobs all that carries the one blob that the tree delta sets", next, alone, 1, { appliedCount: 1 }, { verifyBlobs: true });
  const lines = new TextDecoder().decode(suite.fixtures.get("fixtures/tree-delta-names-only-set-blobs.ndjson")).split("\n");
  assert.equal(lines.filter((text) => text.includes('"type":"blob"')).length, 1);
}

async function staticVectors(suite, log, file) {
  const { kit } = suite;
  const body = await log.commitBody({ delta: { set: { new: "n" } } });
  const invalid = (suffix, description, members) => suite.append(`neg-tree-delta-${suffix}`, description, log, ["commit", members, undefined], "InvalidManifest");
  const delta = (suffix, description, treeDelta) => invalid(suffix, description, { ...body, treeDelta });
  const { treeDelta: _, ...bare } = body;
  await invalid("and-tree", "A commit with both a tree and a tree delta", { ...body, tree: log.entries[0].artifact.tree });
  await invalid("nor-tree", "A commit with neither a tree nor a tree delta", bare);
  await delta("empty", "A tree delta without members", {});
  await delta("set-empty", "A tree delta that sets nothing", { set: {} });
  await delta("remove-empty", "A tree delta that removes nothing", { remove: [] });
  await delta("remove-unsorted", "Removed paths in descending order", { remove: ["docs/b.md", "docs/a.md"] });
  await delta("remove-duplicate", "A path removed twice", { remove: ["docs/a.md", "docs/a.md"] });
  await delta("path-in-both", "A path that is both set and removed", { set: { "docs/a.md": file }, remove: ["docs/a.md"] });
  await delta("invalid-path", "A removed path that ends in a slash", { remove: ["docs/"] });
  await delta("set-prefix-of-another", "A delta that sets a path and a path inside it", { set: { new: file, "new/x": file } });
  await delta("unknown-member", "A tree delta with a third member", { set: { new: file }, rename: {} });
  const stream = await base(kit, EVENTS);
  await suite.append("neg-tree-delta-log-mode", "A log commit with a tree delta", stream, ["commit", { ...(await stream.commitBody({ ref: "events" })), treeDelta: { set: { new: file } } }], "InvalidManifest");
  const root = await base(kit, {}, { edit: ({ tree, ...rest }) => ({ ...rest, treeDelta: { set: tree } }) });
  await suite.verify("neg-tree-delta-inception", "An inception artifact with a tree delta", root, "InvalidManifest", { fingerprint: `sha256:${"0".repeat(64)}` });
}

/** The size of a tree that a delta may describe (§5.3 check 4). */
async function limitVectors(suite) {
  const { kit } = suite;
  const submit = async (id, description, log, fixture, set, expect) => {
    const made = await log.make("commit", await log.commitBody({ delta: { set: Object.fromEntries(set.map((path) => [path, "x"])) } }));
    await suite.add(id, "accept", description, { fixture, input: { candidate: made.artifact, nowMs: made.artifact.signedAt }, expect: expect ?? { digest: made.digest } });
  };
  const many = await base(kit, { files: Object.fromEntries(Array.from({ length: 9999 }, (_, i) => [`f${i}`, "x"])) });
  const files = await suite.log("tree-delta-9999-files", many);
  await submit("tree-delta-10000-files", "A delta that takes a tree to 10,000 files", many, files, ["a"]);
  await submit("neg-tree-delta-over-10000-files", "A delta that takes a tree to 10,001 files", many, files, ["a", "b"], "BindingMismatch");

  // 499 paths of 4,096 bytes and 102 more for each leave 2,350 of the 2,097,152 bytes.
  const long = await base(kit, { files: Object.fromEntries(Array.from({ length: 499 }, (_, i) => [`${String(i).padStart(3, "0")}/${"x".repeat(4092)}`, "x"])) });
  const paths = await suite.log("tree-delta-long-paths", long);
  const last = "\u00e9".repeat(1124);
  await submit("tree-delta-path-metadata-at-2mib", "A delta that takes the path metadata of a tree to 2,097,152 bytes, counted in UTF-8", long, paths, [last]);
  await submit("neg-tree-delta-path-metadata-over-2mib", "A delta that takes it one byte further", long, paths, [`${last}x`], "BindingMismatch");
}
