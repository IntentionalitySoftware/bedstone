import { err, evaluateStageGates, ok } from "@bedstone/core";
import {
  computeProjectionDigest,
  summarizePolicy,
  type CliIo,
} from "../io.js";
import {
  fetchRemoteRefs,
  fetchRemoteStateWithoutTrees,
} from "../remote.js";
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

  if (globals.remote && globals.expectedBedstoneId === undefined) {
    const [refsOutcome, stateOutcome] = await Promise.all([
      fetchRemoteRefs(globals.remote, io),
      fetchRemoteStateWithoutTrees(globals.remote, io),
    ]);

    if (refsOutcome.status === "error") {
      return err(refsOutcome.error);
    }

    if (refsOutcome.status === "ok") {
      const summary = refsOutcome.value;
      const lightweightState =
        stateOutcome.status === "ok" ? stateOutcome.value : null;
      const policy = lightweightState
        ? summarizePolicy(lightweightState.activePolicy)
        : null;
      const stages = lightweightState ? Object.values(lightweightState.stages) : [];
      const alerts = lightweightState ? Object.values(lightweightState.alerts) : [];
      const openAlerts = alerts.filter((a) => !a.resolved);

      const counts = {
        artifacts: summary.artifactCount,
        files: summary.filesCountByRef[ref] ?? 0,
        filesByRef: summary.filesCountByRef,
        ...(lightweightState ? { stages: stages.length } : {}),
        openStages: summary.openStagesCount,
        tickets: summary.ticketsCount,
        notes: summary.notesCount,
        alerts: summary.alertsCount,
        ...(lightweightState ? { openAlerts: openAlerts.length } : {}),
        approvals: summary.approvalsCount,
      };

      const data = {
        source: "remote" as const,
        endpoint: lightweightState ? "refs+state" : "refs",
        bedstoneId: summary.bedstoneId,
        inceptionDigest: summary.inceptionDigest,
        rpId: summary.rpId,
        allowedOrigins: summary.allowedOrigins,
        activePolicyDigest: summary.activePolicyDigest,
        ref,
        refs: summary.refs,
        heads: summary.refs,
        ...(policy ? { activePolicy: policy } : {}),
        counts,
        ...(refsOutcome.etag ? { etag: refsOutcome.etag } : {}),
      };

      const lines = [
        `Repository: ${summary.bedstoneId}`,
        `  rp_id:      ${summary.rpId}`,
        `  origins:    ${summary.allowedOrigins.join(", ")}`,
        `  policy_ref: ${summary.activePolicyDigest}`,
        `  source:     remote`,
        `  refs:`,
        ...Object.entries(summary.refs)
          .sort(([a], [b]) => a.localeCompare(b))
          .map(([r, d]) => `    ${r}: ${d}`),
      ];
      if (policy) {
        lines.push(
          `  policy (promotion quorum k=${policy.promotionQuorum.k}${policy.promotionQuorum.distinctFromAuthor ? ", distinctFromAuthor" : ""}${policy.emergencyRevocation ? `, emergencyRevocation k=${policy.emergencyRevocation.k} [${policy.emergencyRevocation.roles.join(",")}]` : ""}):`,
        );
        for (const s of policy.signers) {
          lines.push(
            `    ${s.id} (${s.algorithm}) [${s.roles.join(", ")}]${s.revoked ? " REVOKED" : ""}${s.delegation ? ` delegate=[${s.delegation.allowedKinds.join(",")}] maxTtl=${s.delegation.maxTtlMs}ms` : ""}`,
          );
        }
      }
      lines.push(`  counts (ref=${ref}):`);
      lines.push(
        `    artifacts=${counts.artifacts} files=${counts.files} openStages=${counts.openStages} tickets=${counts.tickets} notes=${counts.notes} alerts=${counts.alerts}${lightweightState ? ` (open=${openAlerts.length})` : ""} approvals=${counts.approvals}`,
      );

      return ok({ data, human: lines.join("\n") });
    }
    // route_unavailable -> clean fallback to GET /bundle verification
  }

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

  const delegations = state.artifacts
    .filter((e) => e.delegation !== undefined)
    .map((e) => ({
      seq: e.seq,
      digest: e.digest,
      kind: e.artifact.kind,
      ...e.delegation!,
    }));

  const openStageGates = openStages.flatMap((s) => {
    const evRes = evaluateStageGates(state, s.digest);
    if (!evRes.ok || evRes.value.gates.length === 0) return [];
    const satisfiedGates = evRes.value.gates
      .filter((g) => g.satisfied)
      .map((g) => g.scope);
    const missingGates = [...evRes.value.missingScopes];
    return [
      {
        stageDigest: s.digest,
        stageId: s.stageId,
        targetRef: evRes.value.targetRef,
        ready: evRes.value.ready,
        satisfiedGates,
        missingGates,
      },
    ];
  });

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
    delegatedArtifacts: delegations.length,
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
    ...(delegations.length > 0 ? { delegations } : {}),
    ...(openStageGates.length > 0 ? { stageGates: openStageGates } : {}),
    counts,
    projectionDigest,
  };

  const signerLines = policy.signers.map(
    (s) =>
      `    ${s.id} (${s.algorithm}) [${s.roles.join(", ")}]${s.revoked ? " REVOKED" : ""}${s.approvalScopes ? ` scopes=[${s.approvalScopes.join(",")}]` : ""}${s.delegation ? ` delegate=[${s.delegation.allowedKinds.join(",")}] maxTtl=${s.delegation.maxTtlMs}ms` : ""}`,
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
    `  policy (promotion quorum k=${policy.promotionQuorum.k}${policy.promotionQuorum.distinctFromAuthor ? ", distinctFromAuthor" : ""}${policy.emergencyRevocation ? `, emergencyRevocation k=${policy.emergencyRevocation.k} [${policy.emergencyRevocation.roles.join(",")}]` : ""}${policy.approvalGateExecutorRoles ? `, executorRoles=[${policy.approvalGateExecutorRoles.join(",")}]` : ""}):`,
    ...signerLines,
    ...(policy.approvalGates && policy.approvalGates.length > 0
      ? [
          `  approval_gates (${policy.approvalGates.length}):`,
          ...policy.approvalGates.map(
            (g) =>
              `    ${g.scope}: k=${g.k}${g.refs ? ` refs=[${g.refs.join(",")}]` : " refs=[protected]"}${g.requireWebAuthn ? " webauthn" : ""}${g.deviceBoundOnly ? " deviceBound" : ""}${g.distinctFromAuthor ? " distinctFromAuthor" : ""}`,
          ),
        ]
      : []),
    ...(openStageGates.length > 0
      ? [
          `  open_stage_gates (${openStageGates.length}):`,
          ...openStageGates.map(
            (sg) =>
              `    ${sg.stageDigest.slice(0, 12)} (${sg.stageId} -> ${sg.targetRef}) ready=${sg.ready} satisfied=[${sg.satisfiedGates.join(",")}] missing=[${sg.missingGates.join(",")}]`,
          ),
        ]
      : []),
    ...(delegations.length > 0
      ? [
          `  delegations (${delegations.length}):`,
          ...delegations.map(
            (d) =>
              `    #${d.seq} ${d.digest.slice(0, 12)} [${d.kind}] ${d.delegateId} <- ${d.issuerId} (cert=${d.certDigest.slice(0, 12)})`,
          ),
        ]
      : []),
    `  counts (ref=${ref}):`,
    `    artifacts=${counts.artifacts} files=${counts.files} stages=${counts.stages} (open=${counts.openStages}) tickets=${counts.tickets} notes=${counts.notes} alerts=${counts.alerts} (open=${counts.openAlerts}) approvals=${counts.approvals} delegated=${counts.delegatedArtifacts}`,
  ].join("\n");

  return ok({ data, human });
}
