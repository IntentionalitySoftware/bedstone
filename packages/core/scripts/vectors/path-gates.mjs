import { base } from "./worlds.mjs";

const SRC = { scope: "security", k: 1, pathPrefixes: ["src"] };
const DOCS = { ...SRC, pathPrefixes: ["docs"] };
const REQUEST = [{ kind: "request_approval", scope: "security" }];

/** Gates that apply only to stages that change certain paths (§8.1). */
export async function pathGateVectors(suite) {
  const { kit } = suite;
  const files = { "README.md": "# Example\n", "src/a": "a\n" };
  const start = (policy) => base(kit, { files, approvalGates: [SRC], ...policy });
  const log = await start();
  const inside = await log.stage({ files: { ...files, "src/a": "b\n" } });
  const outside = await log.stage({ files: { ...files, "docs/x": "x\n" } });
  const removed = await log.stage({ files: { "README.md": "# Example\n" } });
  const beside = await log.stage({ files: { ...files, "srcs/a": "x", "src.md": "y" } });
  const delta = await log.stage({ delta: { set: { "src/b": "b\n" } } });
  const name = "path-scoped-gate";
  const applies = { ready: false, rejected: false, missingScopes: ["security"], gates: [{ scope: "security", pathPrefixes: ["src"], required: 1, achieved: 0, satisfied: false }], implicitGate: undefined };
  const ungated = { ready: true, rejected: false, missingScopes: [], gates: [], implicitGate: { required: 1, achieved: 0 } };
  const gates = (id, description, stage, expect) => suite.gates(id, description, log, stage, expect, { name });
  await gates("gates-path-scoped-applies", "A stage that changes a path the gate covers", inside, applies);
  await gates("gates-path-scoped-not-touched", "A stage that changes no path the gate covers", outside, ungated);
  await gates("gates-path-scoped-deleted-path", "A stage that deletes a path the gate covers", removed, applies);
  await gates("gates-path-scoped-segment-matching", "The prefix src does not cover srcs/a or src.md", beside, ungated);
  await gates("gates-path-scoped-tree-delta", "A stage whose tree delta sets a path the gate covers", delta, applies);
  const explain = async (id, description, stage, expect) => suite.add(id, "explain", description, { fixture: await suite.log(name, log), input: { subject: { digest: stage }, asOfMs: log.now + 1000 }, expect });
  await explain("explain-stage-path-scoped-gate", "A stage that changes a path the gate covers", inside, { status: "awaiting_approval", nextActions: REQUEST, gates: applies.gates, implicitGate: undefined });
  await explain("explain-stage-path-scoped-gate-not-touched", "A stage that changes no path the gate covers", outside, { status: "ready_to_promote", gates: [], implicitGate: { required: 1 } });
  await suite.append("path-scoped-gate-promote-not-touched", "A promotion of a stage that the gate does not apply to", log, ["promote", await log.promoteBody(outside)]);
  const unmet = (stageDigest, pathPrefixes = ["src"]) => ({ errorCode: "QuorumNotMet", reason: "unmet_gates", required: 1, achieved: 0, stageDigest, unmetGates: [{ scope: "security", pathPrefixes, required: 1, achieved: 0, distinctFromAuthor: false }], nextActions: REQUEST });
  await suite.append("neg-path-scoped-gate-promote-touched", "A promotion without the approval that the gate needs", log, ["promote", await log.promoteBody(inside)], unmet(inside));
  await suite.append("neg-path-scoped-gate-direct-commit", "A direct commit that changes no path the gate covers", log, ["commit", await log.commitBody({ files: { ...files, "docs/x": "x\n" } })], "InsufficientRole");

  const both = await start({ approvalGates: [DOCS, SRC] });
  const wide = await both.stage({ files: { "README.md": "# Example\n", "docs/x": "x", "src/a": "b" } });
  const pair = (rest) => [{ pathPrefixes: ["docs"], ...rest }, { pathPrefixes: ["src"], ...rest }];
  await suite.gates("gates-path-scoped-two-gates-one-scope", "A stage that two gates with one scope apply to", both, wide, { ready: false, missingScopes: ["security"], gates: pair({ achieved: 0 }) }, { status: "awaiting_approval", nextActions: REQUEST });
  const approval = await both.approve(wide, { scope: "security" });
  await suite.gates("gates-path-scoped-two-gates-one-approval", "One approval counts for both gates", both, wide, { ready: true, missingScopes: [], gates: pair({ achieved: 1, approvals: [{ digest: approval }] }) });

  const executors = await start({ approvalGateExecutorRoles: ["observer"] });
  const plain = await executors.stage({ files: { ...files, "docs/x": "x\n" } });
  await suite.append("neg-path-scoped-gate-executor-when-not-touched", "An executor promotes a stage that no gate applies to", executors, ["promote", await executors.promoteBody(plain), { by: "auditor" }], "InsufficientRole");
  const stream = await start({ refModes: { events: "log" }, approvalGates: [{ ...SRC, refs: ["events"] }] });
  const entry = await stream.stage({ ref: "events" });
  await suite.append("neg-path-scoped-gate-log-ref", "On a log ref a gate with path prefixes applies to every stage", stream, ["promote", await stream.promoteBody(entry)], unmet(entry));

  const invalid = async (suffix, description, ...approvalGates) => suite.append(`neg-gate-path-prefixes-${suffix}`, description, log, ["policy", await log.clone().policyBody({ approvalGates })], "InvalidManifest");
  const prefixes = (...pathPrefixes) => ({ ...SRC, pathPrefixes });
  await invalid("empty", "A gate with no path prefix in the list", prefixes());
  await invalid("unsorted", "Path prefixes in descending order", prefixes("src", "docs"));
  await invalid("duplicate", "A path prefix listed twice", prefixes("src", "src"));
  await invalid("invalid-path", "A path prefix that ends in a slash", prefixes("src/"));
  await invalid("same-scope-same-prefixes", "Two gates with one scope and the same path prefixes", SRC, SRC);
  await invalid("unsatisfiable", "A gate with path prefixes that needs more keys than hold its scope", { ...SRC, k: 2 });
}
