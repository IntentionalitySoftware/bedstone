import {
  ALERT_SEVERITIES,
  err,
  FORMAT_VERSION,
  ok,
  type AlertManifestUnsigned,
  type AlertSeverity,
} from "@bedstone/core";
import { resolveArtifactDigestPrefix, type CliIo } from "../io.js";
import { fetchRemoteStateWithoutTrees } from "../remote.js";
import {
  loadRepoForRead,
  loadRepoForWrite,
  mergeGlobalOptions,
  parseCommaOrRepeatList,
  parseCommandArgs,
  parseIntFlag,
  parseStringList,
  signAndCommitArtifact,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

const SEVERITY_SET = new Set<string>(ALERT_SEVERITIES);

export async function runAlertsCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const first = args[0];
  let sub = "list";
  let rest = args;
  if (first === "list" || first === "show" || first === "add") {
    sub = first;
    rest = args.slice(1);
  }

  if (sub === "list") {
    const parsed = parseCommandArgs(rest, {
      severity: { type: "string" },
      open: { type: "boolean" },
      resolved: { type: "boolean" },
    });
    if (!parsed.ok) return parsed;
    const { values } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);
    const sevFilter =
      typeof values["severity"] === "string" ? values["severity"] : undefined;
    if (sevFilter !== undefined && !SEVERITY_SET.has(sevFilter)) {
      return err({
        code: "InvalidManifest",
        message: `Unknown alert severity "${sevFilter}" (expected: ${ALERT_SEVERITIES.join(", ")})`,
      });
    }

    let bedstoneId: string;
    let alertMap: Readonly<Record<string, import("@bedstone/core").AlertProjection>>;
    if (globals.remote && globals.expectedBedstoneId === undefined) {
      const st = await fetchRemoteStateWithoutTrees(globals.remote, io);
      if (st.status === "error") return err(st.error);
      if (st.status === "ok") {
        bedstoneId = st.value.bedstoneId;
        alertMap = st.value.alerts;
      } else {
        const loaded = await loadRepoForRead(globals, io);
        if (!loaded.ok) return loaded;
        bedstoneId = loaded.value.state.bedstoneId;
        alertMap = loaded.value.state.alerts;
      }
    } else {
      const loaded = await loadRepoForRead(globals, io);
      if (!loaded.ok) return loaded;
      bedstoneId = loaded.value.state.bedstoneId;
      alertMap = loaded.value.state.alerts;
    }

    let alerts = Object.values(alertMap).sort(
      (a, b) => a.signedAt - b.signedAt || a.digest.localeCompare(b.digest),
    );
    if (sevFilter !== undefined) {
      alerts = alerts.filter((a) => a.severity === sevFilter);
    }
    if (values["open"] === true) {
      alerts = alerts.filter((a) => !a.resolved);
    }
    if (values["resolved"] === true) {
      alerts = alerts.filter((a) => a.resolved);
    }

    const data = {
      bedstoneId,
      count: alerts.length,
      alerts,
    };
    const human =
      alerts.length === 0
        ? "(no alerts)"
        : alerts
            .map(
              (a) =>
                `${a.digest.slice(0, 12)} [${a.severity}]${a.resolved ? " (resolved)" : " (open)"} ${a.code}: ${a.message}`,
            )
            .join("\n");
    return ok({ data, human });
  }

  if (sub === "show") {
    const parsed = parseCommandArgs(rest, {});
    if (!parsed.ok) return parsed;
    const { values, positionals } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);
    const query = positionals[0];
    if (!query) {
      return err({
        code: "InvalidManifest",
        message: "alerts show requires an <alert_digest>",
      });
    }
    const loaded = await loadRepoForRead(globals, io);
    if (!loaded.ok) return loaded;
    const resolved = resolveArtifactDigestPrefix(loaded.value.state, query);
    if (!resolved.ok) return err(resolved.error);
    const alert = loaded.value.state.alerts[resolved.digest];
    if (!alert) {
      return err({
        code: "BindingMismatch",
        message: `Alert "${query}" not found`,
        actual: query,
      });
    }
    const data = {
      bedstoneId: loaded.value.state.bedstoneId,
      alert,
    };
    const human = [
      `Alert ${alert.digest} [${alert.severity}] ${alert.resolved ? "(resolved)" : "(open)"}`,
      `  code:     ${alert.code}`,
      `  message:  ${alert.message}`,
      `  targets:  ${alert.targetDigests.join(", ")}`,
      ...(alert.evidenceRef ? [`  evidence: ${alert.evidenceRef}`] : []),
      ...(alert.resolvesAlert ? [`  resolves: ${alert.resolvesAlert}`] : []),
      ...(alert.resolvedByDigest
        ? [`  resolvedBy: ${alert.resolvedByDigest}`]
        : []),
      `  authors:  ${alert.authorIds.join(", ")}`,
      ...(alert.delegation
        ? [
            `  delegation: issuer=${alert.delegation.issuerId} delegate=${alert.delegation.delegateId} cert=${alert.delegation.certDigest.slice(0, 12)}`,
          ]
        : []),
    ].join("\n");
    return ok({ data, human });
  }

  // add
  const parsed = parseCommandArgs(rest, {
    severity: { type: "string" },
    code: { type: "string" },
    message: { type: "string", short: "m" },
    target: { type: "string", multiple: true },
    "evidence-ref": { type: "string" },
    resolves: { type: "string" },
    key: { type: "string", multiple: true },
    cert: { type: "string" },
    "signature-file": { type: "string", multiple: true },
    parent: { type: "string" },
    "policy-ref": { type: "string" },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;
  const { values } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const severityRaw =
    typeof values["severity"] === "string" ? values["severity"] : "info";
  if (!SEVERITY_SET.has(severityRaw)) {
    return err({
      code: "InvalidManifest",
      message: `Invalid alert severity "${severityRaw}" (expected: ${ALERT_SEVERITIES.join(", ")})`,
    });
  }
  const severity = severityRaw as AlertSeverity;

  const code = typeof values["code"] === "string" ? values["code"] : undefined;
  const message =
    typeof values["message"] === "string" ? values["message"] : undefined;
  if (!code || !message) {
    return err({
      code: "InvalidManifest",
      message: "alerts add requires --code <code> and --message <message>",
    });
  }

  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;

  let resolvesAlert: string | undefined;
  if (typeof values["resolves"] === "string") {
    const resolved = resolveArtifactDigestPrefix(state, values["resolves"]);
    if (!resolved.ok) return err(resolved.error);
    resolvesAlert = resolved.digest;
  }

  const rawTargets = parseCommaOrRepeatList(values["target"]);
  const targetDigests: string[] = [];
  for (const t of rawTargets) {
    const resolved = resolveArtifactDigestPrefix(state, t);
    if (!resolved.ok) return err(resolved.error);
    targetDigests.push(resolved.digest);
  }
  if (targetDigests.length === 0) {
    targetDigests.push(
      resolvesAlert ?? state.refs["main"] ?? state.inceptionDigest,
    );
  }

  let parentDigest = state.refs["main"] ?? state.inceptionDigest;
  if (typeof values["parent"] === "string") {
    const resolved = resolveArtifactDigestPrefix(state, values["parent"]);
    if (!resolved.ok) return err(resolved.error);
    parentDigest = resolved.digest;
  }

  const evidenceRef =
    typeof values["evidence-ref"] === "string"
      ? values["evidence-ref"]
      : undefined;

  let policyRef = state.activePolicyDigest;
  if (typeof values["policy-ref"] === "string") {
    const resolvedPolicy = resolveArtifactDigestPrefix(
      state,
      values["policy-ref"],
    );
    if (!resolvedPolicy.ok) return err(resolvedPolicy.error);
    policyRef = resolvedPolicy.digest;
  }

  const unsigned: AlertManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "alert",
    bedstone_id: state.bedstoneId,
    policy_ref: policyRef,
    parents: [parentDigest],
    signed_at: signedAtRes.value ?? io.now(),
    severity,
    code,
    message,
    target_digests: targetDigests,
    ...(evidenceRef !== undefined ? { evidence_ref: evidenceRef } : {}),
    ...(resolvesAlert !== undefined ? { resolves_alert: resolvesAlert } : {}),
  };

  const committed = await signAndCommitArtifact({
    unsigned,
    keySpecs: parseCommaOrRepeatList(values["key"]),
    signatureFiles: parseStringList(values["signature-file"]),
    ...(typeof values["cert"] === "string" ? { certPath: values["cert"] } : {}),
    repo,
    globals,
    io,
  });
  if (!committed.ok) return committed;

  const alert = committed.value.state.alerts[committed.value.digest]!;
  const resolvedTarget = resolvesAlert
    ? committed.value.state.alerts[resolvesAlert]
    : undefined;
  const data = {
    bedstoneId: state.bedstoneId,
    digest: committed.value.digest,
    signers: committed.value.signers,
    ...(committed.value.delegation !== undefined
      ? { delegation: committed.value.delegation }
      : {}),
    alert,
    ...(resolvedTarget ? { resolvedAlert: resolvedTarget } : {}),
  };
  const human = `Appended alert ${committed.value.digest} [${severity}] ${code}${resolvesAlert ? ` (resolves ${resolvesAlert.slice(0, 12)})` : ""}`;
  return ok({ data, human });
}
