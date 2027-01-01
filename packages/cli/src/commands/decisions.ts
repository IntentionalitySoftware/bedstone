import {
  digestJson,
  evaluateStageGates,
  logLengthOf,
  ok,
  type RepositoryState,
  type StageArtifact,
} from "@bedstone/core";
import { command, type Command } from "../args.js";
import { resolveDigest, resolveDigests } from "../repo.js";
import { fail, type CliResult } from "../result.js";
import { SIGNING, SIGNING_USAGE, commonMembers, openForWrite, write, type ArtifactDraft } from "../write.js";

function decisionCommand(name: "approve" | "reject"): Command {
  return command({
    summary: name === "approve" ? "Sign an approval of an artifact" : "Sign a rejection of an artifact",
    usage: `${name} <digest> [--scope <scope>] [--comment <text>] ${SIGNING_USAGE}`,
    options: { ...SIGNING, scope: "text", comment: "text", ...(name === "approve" ? { reject: "flag" } : {}) },
    async run(context, values, [target, ...rest]) {
      if (target === undefined || rest.length > 0) return fail(`Name one artifact: ${name} <digest>`);
      const opened = await openForWrite(context);
      if (!opened.ok) return opened;
      const repo = opened.value;
      const targetDigest = await resolveDigest({ repo }, target);
      if (!targetDigest.ok) return targetDigest;
      const rejected = name === "reject" || (values as { readonly reject?: boolean }).reject === true;
      const decision = rejected ? "rejected" : "approved";
      const scope = values.scope !== undefined ? { scope: values.scope } : {};
      const draft: ArtifactDraft = {
        ...commonMembers(context, repo, values["signed-at"]),
        kind: "approval",
        targetDigest: targetDigest.value,
        decision,
        ...scope,
        ...(values.comment !== undefined ? { comment: values.comment } : {}),
      };
      return write(context, repo, values, draft, undefined, { targetDigest: targetDigest.value, decision, ...scope });
    },
  });
}

export const approve = decisionCommand("approve");
export const reject = decisionCommand("reject");

/** Every approval that counts toward a gate of the stage, or toward its implicit gate. */
function countingApprovals(state: RepositoryState, stages: readonly string[], asOfMs: number): CliResult<readonly string[]> {
  const digests = new Set<string>();
  for (const stage of stages) {
    const evaluated = evaluateStageGates(state, stage, asOfMs);
    if (!evaluated.ok) return evaluated;
    const { gates, implicitGate } = evaluated.value;
    for (const gate of [...gates, ...(implicitGate ? [implicitGate] : [])]) {
      for (const { digest } of gate.approvals) digests.add(digest);
    }
  }
  return ok([...digests]);
}

export const promote = command({
  summary: "Land a stage on its ref, citing the approvals that count",
  usage: `promote <stage>... [--ref <name>] [--message <text>] [--approval <digest>]... ${SIGNING_USAGE}`,
  options: { ...SIGNING, ref: "text", message: "text", approval: "csv" },
  async run(context, values, positionals) {
    if (positionals.length === 0) return fail("Name the stage to promote");
    const opened = await openForWrite(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const { state } = repo;
    const sourceStages = await resolveDigests({ repo }, positionals);
    if (!sourceStages.ok) return sourceStages;
    const stages: StageArtifact[] = [];
    for (const digest of sourceStages.value) {
      const artifact = state.getEntry(digest)?.artifact;
      if (artifact?.kind !== "stage") return fail(`${digest} is not a stage`);
      stages.push(artifact);
    }
    const [first] = stages;
    const ref = values.ref ?? first!.targetRef;
    const head = state.getRef(ref)?.head;
    const members = commonMembers(context, repo, values["signed-at"]);
    const approvals =
      values.approval !== undefined
        ? await resolveDigests({ repo }, values.approval)
        : countingApprovals(state, sourceStages.value, members.signedAt);
    if (!approvals.ok) return approvals;

    let content;
    if (first!.refMode === "tree") {
      content = { refMode: "tree", parents: [head ?? first!.baseCommit], treeDigest: first!.treeDigest };
    } else {
      const entries = stages.flatMap((stage) => (stage.refMode === "log" ? stage.entries : []));
      const entriesDigest = await digestJson(entries);
      if (!entriesDigest.ok) return entriesDigest;
      const logLength = logLengthOf(state, ref) + entries.length;
      content = { refMode: "log", parents: head !== undefined ? [head] : [], entriesDigest: entriesDigest.value, logLength };
    }
    const cited = approvals.value.length > 0 ? { approvalDigests: approvals.value } : {};
    const draft = {
      ...members,
      kind: "promote",
      ref,
      ...content,
      sourceStages: sourceStages.value,
      ...cited,
      ...(values.message !== undefined ? { message: values.message } : {}),
    } as ArtifactDraft;
    return write(context, repo, values, draft, undefined, { ref, sourceStages: sourceStages.value, ...cited });
  },
});
