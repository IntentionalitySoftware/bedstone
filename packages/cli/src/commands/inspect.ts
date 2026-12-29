import { ok } from "@bedstone/core";
import {
  computeProjectionDigest,
  summarizePolicy,
  type CliIo,
} from "../io.js";
import {
  loadRepoForRead,
  mergeGlobalOptions,
  parseCommandArgs,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

export async function runInspectCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    ref: { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);
  const ref = typeof values["ref"] === "string" ? values["ref"] : "main";

  const loadedRes = await loadRepoForRead(globals, io, positionals[0]);
  if (!loadedRes.ok) return loadedRes;

  const { state, source, blobCount } = loadedRes.value;
  const policy = summarizePolicy(state.activePolicy);
  const projectionDigest = await computeProjectionDigest(state);

  const tree = state.trees[ref] ?? {};
  const stages = Object.values(state.stages);
  const openStages = stages.filter((s) => s.status === "open");
  const tickets = Object.values(state.tickets);
  const alerts = Object.values(state.alerts);
  const openAlerts = alerts.filter((a) => !a.resolved);

  const counts = {
    artifacts: state.artifacts.length,
    blobs: blobCount,
    files: Object.keys(tree).length,
    stages: stages.length,
    openStages: openStages.length,
    tickets: tickets.length,
    notes: state.notes.length,
    alerts: alerts.length,
    openAlerts: openAlerts.length,
    approvals: state.approvals.length,
  };

  const data = {
    source,
    bedstoneId: state.bedstoneId,
    inceptionDigest: state.inceptionDigest,
    rpId: state.rpId,
    allowedOrigins: state.allowedOrigins,
    activePolicyDigest: state.activePolicyDigest,
    ref,
    refs: state.refs,
    heads: state.refs,
    activePolicy: policy,
    counts,
    projectionDigest,
  };

  const signerLines = policy.signers.map(
    (s) =>
      `    ${s.id} (${s.algorithm}) [${s.roles.join(", ")}]${s.revoked ? " REVOKED" : ""}`,
  );

  const human = [
    `Repository: ${state.bedstoneId}`,
    `  rp_id:      ${state.rpId}`,
    `  origins:    ${state.allowedOrigins.join(", ")}`,
    `  policy_ref: ${state.activePolicyDigest}`,
    `  source:     ${source}`,
    `  projection: ${projectionDigest}`,
    `  refs:`,
    ...Object.entries(state.refs)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([r, d]) => `    ${r}: ${d}`),
    `  policy (promotion quorum k=${policy.promotionQuorum.k}${policy.promotionQuorum.distinctFromAuthor ? ", distinctFromAuthor" : ""}):`,
    ...signerLines,
    `  counts (ref=${ref}):`,
    `    artifacts=${counts.artifacts} files=${counts.files} stages=${counts.stages} (open=${counts.openStages}) tickets=${counts.tickets} notes=${counts.notes} alerts=${counts.alerts} (open=${counts.openAlerts}) approvals=${counts.approvals}`,
  ].join("\n");

  return ok({ data, human });
}
