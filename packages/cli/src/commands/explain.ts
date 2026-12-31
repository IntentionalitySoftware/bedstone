import { resolve } from "node:path";
import {
  err,
  explainArtifact,
  ok,
  verifyCheckpoint,
  type ExplainChange,
  type ExplainCheckpointStatus,
  type ExplainFreshnessStatus,
  type ExplainNextAction,
  type ExplainResult,
  type ExplainSource,
  type PinnedCheckpoint,
} from "@bedstone/core";
import type { CliIo } from "../io.js";
import { writeFileAtomicNoFollow } from "../keys.js";
import { escapeTerminalLine } from "../terminal.js";
import {
  loadRepoForRead,
  mergeGlobalOptions,
  parseCommandArgs,
  parseIntFlag,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";
import { readExistingPinFileNoFollow } from "./verify.js";

function formatCompactValue(value: unknown): string {
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (
    typeof value === "number" ||
    typeof value === "boolean" ||
    value === null
  ) {
    return String(value);
  }
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function formatChangeLine(
  change: ExplainChange,
  showCurrentRefNote: boolean,
  targetRefLabel: string,
): string[] {
  if (change.omittedReason !== undefined) {
    const hashes = [
      change.beforeSha256 ? `before=${change.beforeSha256.slice(0, 12)}` : null,
      change.afterSha256 ? `after=${change.afterSha256.slice(0, 12)}` : null,
    ]
      .filter((x): x is string => x !== null)
      .join(" ");
    return [`    ${change.path}: [omitted: ${change.omittedReason}]${hashes ? ` (${hashes})` : ""}`];
  }
  if (change.pointer !== undefined) {
    const ptr = change.pointer.length > 0 ? ` ${change.pointer}` : "";
    const hasBefore = Object.hasOwn(change, "before");
    const hasAfter = Object.hasOwn(change, "after");
    if (hasBefore && hasAfter) {
      const currentNote = showCurrentRefNote
        ? ` (current ${targetRefLabel} value: ${formatCompactValue(change.before)})`
        : "";
      return [
        `    ${change.path}${ptr}: ${formatCompactValue(change.before)} -> ${formatCompactValue(change.after)}${currentNote}`,
      ];
    }
    if (hasAfter) {
      return [`    ${change.path}${ptr}: + ${formatCompactValue(change.after)}`];
    }
    if (hasBefore) {
      return [`    ${change.path}${ptr}: - ${formatCompactValue(change.before)}`];
    }
  }
  if (change.patch !== undefined) {
    const lines = [`    ${change.path} (text patch):`];
    for (const pl of change.patch.split("\n")) {
      lines.push(`      ${pl}`);
    }
    return lines;
  }
  return [];
}

function formatModeLine(change: ExplainChange): string | null {
  if (change.beforeMode === undefined && change.afterMode === undefined) {
    return null;
  }
  const contentNote =
    change.beforeSha256 === change.afterSha256 ? " (content unchanged)" : "";
  return `    ${change.path}: mode ${change.beforeMode ?? "(none)"} -> ${change.afterMode ?? "(none)"}${contentNote}`;
}

function formatNextActionLine(
  action: ExplainNextAction,
  result: ExplainResult,
): string {
  switch (action.kind) {
    case "request_approval": {
      const gate = result.gates.find((g) => g.scope === action.scope);
      const remaining = gate ? Math.max(1, gate.required - gate.achieved) : 1;
      const distinctNote = gate?.distinctFromAuthor
        ? " from someone other than the author"
        : "";
      return `    - request_approval: scope=${action.scope} (needs ${remaining} ${action.scope} approval${remaining === 1 ? "" : "s"}${distinctNote})`;
    }
    case "promote":
      return `    - promote: stage=${action.stageDigest}${action.ref ? ` ref=${action.ref}` : ""}`;
    case "restage":
      return `    - restage: ref=${action.ref} onto current head ${action.head}`;
    case "collect_quorum_signatures":
      return `    - collect_quorum_signatures: ${action.achieved}/${action.required}${action.roles && action.roles.length > 0 ? ` roles=[${action.roles.join(", ")}]` : ""}`;
  }
}

/**
 * Pure terminal view renderer derived strictly from the `ExplainResult` JSON object.
 * Every output line is escaped, so signed text cannot emit terminal control sequences or extra lines.
 */
export function formatExplainHuman(result: ExplainResult): string {
  const { subject, basis } = result;
  const headerRef = subject.requestedRef
    ? `, resolved from ref ${subject.requestedRef}`
    : "";
  const lines: string[] = [
    `Explain ${subject.kind} ${subject.digest} (seq #${subject.seq}${headerRef})`,
    `  status:           ${result.status}`,
  ];

  const targetRefLabel = subject.targetRef ?? subject.ref ?? "main";
  if (basis.evaluation === "open_stage") {
    const baseNote =
      basis.head === undefined
        ? `new ref; base ${basis.baseCommit?.slice(0, 12) ?? ""}`
        : basis.headMatchesBase === true
          ? `base matches head ${basis.head.slice(0, 12)}`
          : `base ${basis.baseCommit?.slice(0, 12) ?? ""} differs from head ${basis.head.slice(0, 12)}`;
    lines.push(`  target_ref:       ${targetRefLabel} (${baseNote})`);
  } else if (result.promotion !== undefined) {
    lines.push(`  resulting_ref:    ${result.promotion.resultingRef}`);
    lines.push(
      `  stage:            ${result.promotion.stageDigest} (author: ${result.promotion.stageAuthorIds.join(", ") || "unknown"})`,
    );
    if (result.promotion.stageDelegation) {
      lines.push(
        `  stage_delegation: ${result.promotion.stageDelegation.delegateId} <- ${result.promotion.stageDelegation.issuerId} (cert=${result.promotion.stageDelegation.certDigest.slice(0, 12)})`,
      );
    }
    lines.push(`  executor:         ${result.promotion.executorIds.join(", ")}`);
    if (result.promotion.approvalDigests.length > 0) {
      lines.push(`  approvals:        ${result.promotion.approvalDigests.join(", ")}`);
    }
  } else if (result.decision !== undefined) {
    const dec = result.decision;
    lines.push(
      `  verdict:          ${dec.verdict}${dec.scope ? ` (scope=${dec.scope})` : ""} by ${dec.approverIds.join(", ")}`,
    );
    lines.push(
      `  target:           ${dec.targetDigest} (${dec.targetPresent ? `present, status=${dec.targetStatus ?? dec.targetKind ?? "verified"}` : "not present in history"})`,
    );
    if (dec.comment !== undefined) {
      lines.push(`  comment:          ${JSON.stringify(dec.comment)} (untrusted signed text)`);
    }
  } else if (subject.ref !== undefined) {
    lines.push(`  ref:              ${subject.ref}`);
  }

  if (result.promotion === undefined && result.decision === undefined) {
    lines.push(`  author:           ${subject.authorIds.join(", ")}`);
    if (subject.delegation) {
      lines.push(
        `  delegation:       ${subject.delegation.delegateId} <- ${subject.delegation.issuerId} (cert=${subject.delegation.certDigest.slice(0, 12)})`,
      );
    }
  }

  const expectedNote =
    basis.expectedIdMatched === true
      ? "expected_id=matched"
      : "expected_id=unchecked";
  lines.push(`  repository:       ${basis.bedstoneId} (verified, ${expectedNote})`);
  const cpNote =
    basis.checkpoint === "verified" && basis.checkpointVersion !== undefined
      ? `verified(v${basis.checkpointVersion})`
      : basis.checkpoint;
  lines.push(
    `  basis:            source=${basis.source} evaluation=${basis.evaluation} as_of=${basis.asOfMs} checkpoint=${cpNote} freshness=${basis.freshness}`,
  );

  if (basis.stagePolicy !== undefined) {
    lines.push(`  stage_policy:     ${basis.stagePolicy}`);
  }
  const policyChanged =
    basis.stagePolicy !== undefined && basis.stagePolicy !== basis.evaluatedPolicy;
  const signerNote =
    basis.policySignerIds.length > 0
      ? `signed by ${basis.policySignerIds.join(", ")}`
      : "no policy signers";
  const policyContext = policyChanged
    ? `${basis.evaluation === "open_stage" ? "active policy changed since staging" : "governing policy differed from stage policy"}; ${signerNote}`
    : signerNote;
  lines.push(`  evaluated_policy: ${basis.evaluatedPolicy} (${policyContext})`);

  const showCurrentRefNote =
    basis.evaluation === "open_stage" && basis.headMatchesBase === true;
  if (result.changes.length > 0) {
    lines.push(
      `  changes (${result.changes.length}${result.truncated ? ", truncated" : ""}):`,
    );
    let previousPath: string | undefined;
    for (const ch of result.changes) {
      const modeLine = ch.path !== previousPath ? formatModeLine(ch) : null;
      if (modeLine !== null) lines.push(modeLine);
      lines.push(...formatChangeLine(ch, showCurrentRefNote, targetRefLabel));
      previousPath = ch.path;
    }
  } else if (basis.evaluation === "decision" && result.decision?.targetPresent === false) {
    lines.push("  changes:          (unknown — target unavailable)");
  }

  if (result.decision?.survivingRef !== undefined) {
    const surv = result.decision.survivingRef;
    lines.push(`  surviving_ref:    ${surv.ref} @ ${surv.head}`);
    for (const f of surv.files) {
      if (f.json !== undefined) {
        lines.push(`    ${f.path}: ${formatCompactValue(f.json)}`);
      } else if (f.text !== undefined) {
        lines.push(`    ${f.path}: ${JSON.stringify(f.text)}`);
      } else {
        lines.push(
          `    ${f.path}: [omitted: ${f.omittedReason ?? "unavailable"}] (sha256=${f.sha256.slice(0, 12)})`,
        );
      }
    }
  }

  if (result.gates.length > 0) {
    lines.push(`  gates (${result.gates.length}):`);
    for (const g of result.gates) {
      const flags: string[] = [];
      if (g.distinctFromAuthor) flags.push("distinct from author");
      if (g.requireWebAuthn) flags.push("webauthn");
      if (g.deviceBoundOnly) flags.push("deviceBound");
      const flagStr = flags.length > 0 ? ` (${flags.join(", ")})` : "";
      const appStr =
        g.approvalDigests.length > 0
          ? ` approvals=[${g.approvalDigests.map((d) => d.slice(0, 12)).join(", ")}]`
          : "";
      const rejStr =
        g.rejectionDigests.length > 0
          ? ` rejections=[${g.rejectionDigests.map((d) => d.slice(0, 12)).join(", ")}]`
          : "";
      lines.push(
        `    [${g.satisfied ? "OK" : "MISSING"}] ${g.scope}: ${g.achieved}/${g.required} approvals${flagStr}${appStr}${rejStr}`,
      );
    }
  }

  if (result.evidenceGaps.length > 0) {
    lines.push(`  evidence_gaps (${result.evidenceGaps.length}):`);
    for (const gap of result.evidenceGaps) {
      lines.push(`    - [${gap.code}] ${gap.message}`);
    }
  }

  if (result.nextActions.length > 0) {
    lines.push(`  next_actions (${result.nextActions.length}):`);
    for (const act of result.nextActions) {
      lines.push(formatNextActionLine(act, result));
    }
  } else {
    lines.push("  next_actions:     (none)");
  }

  return lines.map(escapeTerminalLine).join("\n");
}

export async function runExplainCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    subject: { type: "string" },
    "as-of": { type: "string" },
    "pin-file": { type: "string" },
    "require-checkpoint": { type: "boolean" },
    "allow-missing-checkpoint": { type: "boolean" },
    "metadata-only": { type: "boolean" },
    "max-changes": { type: "string" },
    "max-json-bytes": { type: "string" },
    "max-text-patch-bytes": { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const subject =
    typeof values["subject"] === "string" ? values["subject"] : positionals[0];
  if (!subject) {
    return err({
      code: "InvalidManifest",
      message: "bedstone explain requires a <digest-or-ref> (positional or --subject)",
    });
  }

  const requireCheckpoint = values["require-checkpoint"] === true;
  const allowMissingCheckpoint = values["allow-missing-checkpoint"] === true;
  if (requireCheckpoint && allowMissingCheckpoint) {
    return err({
      code: "InvalidManifest",
      message: "Cannot combine --require-checkpoint and --allow-missing-checkpoint",
    });
  }

  const asOfRes = parseIntFlag(values["as-of"], "as-of", 0);
  if (!asOfRes.ok) return asOfRes;
  const asOfMs = asOfRes.value ?? io.now();

  const maxChangesRes = parseIntFlag(values["max-changes"], "max-changes", 1);
  if (!maxChangesRes.ok) return maxChangesRes;
  const maxJsonBytesRes = parseIntFlag(
    values["max-json-bytes"],
    "max-json-bytes",
    1,
  );
  if (!maxJsonBytesRes.ok) return maxJsonBytesRes;
  const maxTextPatchBytesRes = parseIntFlag(
    values["max-text-patch-bytes"],
    "max-text-patch-bytes",
    1,
  );
  if (!maxTextPatchBytesRes.ok) return maxTextPatchBytesRes;

  const pinFileRaw =
    typeof values["pin-file"] === "string" ? values["pin-file"] : undefined;
  const pinFilePath =
    pinFileRaw !== undefined ? resolve(io.cwd, pinFileRaw) : undefined;
  const metadataOnly = values["metadata-only"] === true;

  const loadedRes = await loadRepoForRead(globals, io);
  if (!loadedRes.ok) {
    return loadedRes;
  }

  const { state, blobStore, source, checkpoint } = loadedRes.value;

  if (requireCheckpoint && checkpoint === undefined) {
    return err({
      code: "BindingMismatch",
      message:
        "Target does not contain a signed checkpoint (--require-checkpoint)",
      field: "checkpoint",
    });
  }
  if (pinFilePath !== undefined && checkpoint === undefined) {
    return err({
      code: "BindingMismatch",
      message:
        "Target does not contain a signed checkpoint required for --pin-file verification",
      field: "checkpoint",
    });
  }
  if (
    checkpoint === undefined &&
    state.activePolicy.checkpointPolicy !== undefined &&
    !allowMissingCheckpoint
  ) {
    return err({
      code: "BindingMismatch",
      message:
        "Active policy configures checkpointPolicy, but target does not contain a signed checkpoint (pass --allow-missing-checkpoint to override)",
      field: "checkpoint",
    });
  }

  let checkpointStatus: ExplainCheckpointStatus = "absent";
  let freshness: ExplainFreshnessStatus = "unknown";
  let checkpointDigest: string | undefined;
  let checkpointVersion: number | undefined;

  if (checkpoint !== undefined) {
    let existingPin: PinnedCheckpoint | undefined;
    if (pinFilePath !== undefined) {
      const pinRes = await readExistingPinFileNoFollow(pinFilePath);
      if (!pinRes.ok) return pinRes;
      existingPin = pinRes.value;
    }

    const cpVerifyRes = await verifyCheckpoint(
      {
        state,
        checkpoint,
        ...(existingPin !== undefined ? { pinnedCheckpoint: existingPin } : {}),
      },
      { mode: "offline" },
    );
    if (!cpVerifyRes.ok) {
      return cpVerifyRes;
    }

    if (pinFilePath !== undefined) {
      const writeRes = await writeFileAtomicNoFollow(
        pinFilePath,
        JSON.stringify(cpVerifyRes.value.nextPin, null, 2) + "\n",
        { mode: 0o644, label: "checkpoint pin file" },
      );
      if (!writeRes.ok) return writeRes;
      freshness = "pinned";
    } else {
      freshness = "unpinned";
    }

    checkpointStatus = "verified";
    checkpointDigest = cpVerifyRes.value.checkpointDigest;
    checkpointVersion = cpVerifyRes.value.checkpoint.checkpoint_version;
  }

  const explainSource: ExplainSource =
    source === "stdin" ? "bundle" : source;

  const hasBounds =
    maxChangesRes.value !== undefined ||
    maxJsonBytesRes.value !== undefined ||
    maxTextPatchBytesRes.value !== undefined;

  const explainedRes = await explainArtifact({
    state,
    blobs: metadataOnly ? undefined : blobStore,
    subject,
    asOfMs,
    source: explainSource,
    ...(globals.expectedBedstoneId !== undefined
      ? { expectedId: globals.expectedBedstoneId }
      : {}),
    checkpoint: checkpointStatus,
    ...(checkpointDigest !== undefined ? { checkpointDigest } : {}),
    ...(checkpointVersion !== undefined ? { checkpointVersion } : {}),
    freshness,
    metadataOnly,
    ...(hasBounds
      ? {
          bounds: {
            ...(maxChangesRes.value !== undefined
              ? { maxChanges: maxChangesRes.value }
              : {}),
            ...(maxJsonBytesRes.value !== undefined
              ? { maxJsonBytes: maxJsonBytesRes.value }
              : {}),
            ...(maxTextPatchBytesRes.value !== undefined
              ? { maxTextPatchBytes: maxTextPatchBytesRes.value }
              : {}),
          },
        }
      : {}),
  });
  if (!explainedRes.ok) {
    return explainedRes;
  }

  const result = explainedRes.value;
  return ok({
    data: result as unknown as Record<string, unknown>,
    human: formatExplainHuman(result),
  });
}
