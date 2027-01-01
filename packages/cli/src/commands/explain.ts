import { resolve } from "node:path";
import {
  explainArtifact,
  ok,
  stateAt,
  verifyCheckpoint,
  type CheckpointPin,
  type ExplainCheckpoint,
  type Explanation,
  type GateReport,
  type NextAction,
} from "@bedstone/core";
import { command } from "../args.js";
import { answer, defined, inCanonicalOrder, openReader, openRepo, readPin, renderValue, resolveSubject, type Reader, type Repo } from "../repo.js";
import { fail, type CliResult } from "../result.js";
import { escapeTerminalLine } from "../terminal.js";
import { renderChanges } from "./read.js";

/** Verifies the latest checkpoint that came with the log, if there is one, so that `explain` can report it. */
export async function checkpointOf({ state, checkpoints }: Repo, pin?: CheckpointPin): Promise<CliResult<ExplainCheckpoint>> {
  const latest = checkpoints.at(-1);
  if (!latest) {
    return pin ? { ok: false, error: { code: "CheckpointRequired", message: "There is no checkpoint to compare with the pin" } } : ok({ status: "absent" });
  }
  const described = await stateAt(state, latest.atSeq);
  if (!described) return { ok: false, error: { code: "BindingMismatch", message: "The checkpoint describes a position before the log begins" } };
  const verified = await verifyCheckpoint(described, latest.checkpoint, {
    intermediates: checkpoints.slice(0, -1).map(({ checkpoint }) => checkpoint),
    ...(pin ? { pinnedCheckpoint: pin } : {}),
  });
  if (!verified.ok) return verified;
  const { checkpointDigest: digest, checkpointVersion: version } = verified.value;
  return ok({ status: "verified", digest, version, pinned: pin !== undefined });
}

export const explain = command({
  summary: "Say what an artifact is, what it changed, and where it stands",
  usage: `explain (<digest> | --ref <name>) [--as-of-ms <ms>] [--pin-file <file>]
       [--max-changes <n>] [--max-json-bytes <n>] [--max-text-patch-bytes <n>]`,
  options: {
    ref: "text",
    "as-of-ms": "integer",
    "pin-file": "text",
    "max-changes": "integer",
    "max-json-bytes": "integer",
    "max-text-patch-bytes": "integer",
  },
  async run(context, values, [text, ...rest]) {
    if (rest.length > 0) return fail("explain takes one digest");
    const bounds = defined({
      maxChanges: values["max-changes"],
      maxJsonBytes: values["max-json-bytes"],
      maxTextPatchBytes: values["max-text-patch-bytes"],
    });
    const pinFile = values["pin-file"];
    // The route takes neither bounds nor a pin, so those are applied to a verified copy of the log.
    const needsCopy = Object.keys(bounds).length > 0 || pinFile !== undefined;
    const copy = needsCopy ? await openRepo(context) : undefined;
    const reader: CliResult<Reader> = copy ? (copy.ok ? ok({ repo: copy.value }) : copy) : await openReader(context);
    if (!reader.ok) return reader;
    const subject = await resolveSubject(reader.value, text, values.ref);
    if (!subject.ok) return subject;
    const pin = pinFile !== undefined ? await readPin(resolve(context.io.cwd, pinFile)) : ok(undefined);
    if (!pin.ok) return pin;
    if (pinFile !== undefined && !pin.value) return fail(`There is no checkpoint pin file "${pinFile}"`);
    const asOfMs = values["as-of-ms"] ?? context.io.now();
    const { expectedId } = context.globals;
    return answer<Explanation>(
      reader.value,
      { path: "/explain", query: { ...subject.value, asOfMs } },
      async (repo) => {
        const checkpoint = await checkpointOf(repo, pin.value);
        if (!checkpoint.ok) return checkpoint;
        const { state, blobs, source } = repo;
        return explainArtifact({ state, subject: subject.value, asOfMs, source, blobs, bounds, checkpoint: checkpoint.value, ...(expectedId !== undefined ? { expectedId } : {}) });
      },
      renderExplanation,
    );
  },
});

function renderGate(gate: GateReport, name: string): string {
  const flags = [
    gate.pathPrefixes ? `paths=${gate.pathPrefixes.join(",")}` : undefined,
    gate.requireWebAuthn ? "webauthn" : undefined,
    gate.deviceBoundOnly ? "device-bound" : undefined,
    gate.distinctFromAuthor ? "distinct-from-author" : undefined,
    gate.approvals.length > 0 ? `approved by ${gate.approvals.map(({ keyId }) => keyId).join(", ")}` : undefined,
    gate.rejections.length > 0 ? `rejected by ${gate.rejections.map(({ keyId }) => keyId).join(", ")}` : undefined,
  ].filter((flag) => flag !== undefined);
  return `  [${gate.satisfied ? "OK" : "UNMET"}] ${name}: ${gate.achieved}/${gate.required}${flags.length > 0 ? ` (${flags.join("; ")})` : ""}`;
}

function renderAction(action: NextAction): string {
  switch (action.kind) {
    case "request_approval":
      return `  request an approval with scope ${action.scope}`;
    case "promote":
      return `  promote ${action.stageDigest} onto ${action.ref}`;
    case "restage":
      return `  stage again on ${action.ref}${action.head !== undefined ? ` at ${action.head}` : ""}`;
    case "collect_quorum_signatures":
      return `  collect signatures: ${action.achieved}/${action.required} from ${action.roles.join(", ")}`;
  }
}

/** Renders an explanation from the result alone (§19.6), as unescaped lines. */
function renderExplanation(result: Explanation): readonly string[] {
  const { subject, basis, status, durable, changes, entries, gates, implicitGate, nextActions, evidenceGaps, truncated } = result;
  const { kind, digest, authorKeyIds, delegation, ...about } = subject;
  const { promotion, decision, details } = result;
  const section = (title: string, lines: readonly string[]): readonly string[] => (lines.length > 0 ? [`${title}:`, ...lines] : []);
  return [
    `${kind} ${digest}`,
    `status: ${status}${durable ? "" : " (not durable)"}`,
    `authors: ${authorKeyIds.join(", ")}${delegation ? ` under ${delegation.issuerKeyId} (delegation ${delegation.delegationDigest})` : ""}`,
    ...renderValue(about),
    ...section("basis", renderValue(basis, "  ")),
    ...section("promotion", promotion ? renderValue(promotion, "  ") : []),
    ...section("decision", decision ? renderValue(decision, "  ") : []),
    ...section("details", details ? renderValue(details, "  ") : []),
    ...section("changes", renderChanges(changes)),
    ...section("entries", entries.map(({ index, sha256, size, type }) => `  ${index ?? "+"} ${sha256} ${size} ${type ?? "-"}`)),
    ...(truncated ? ["(truncated)"] : []),
    ...section("gates", [...gates.map((gate) => renderGate(gate, gate.scope ?? "")), ...(implicitGate ? [renderGate(implicitGate, "(no gate applies)")] : [])]),
    ...section("evidence gaps", evidenceGaps.map(({ message }) => `  ${message}`)),
    ...section("next", nextActions.map(renderAction)),
  ];
}

/** An explanation as text that is safe to print. */
export function formatExplainHuman(result: Explanation): string {
  return renderExplanation(inCanonicalOrder(result)).map(escapeTerminalLine).join("\n");
}
