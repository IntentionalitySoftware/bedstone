import { resolve } from "node:path";
import {
  computeTreeDigest,
  diffTrees,
  err,
  evaluateStageGates,
  FORMAT_VERSION,
  ok,
  type StageGateEvaluation,
  type StageManifestUnsigned,
} from "@bedstone/core";
import {
  getTreeAtArtifact,
  resolveArtifactDigestPrefix,
  type CliIo,
} from "../io.js";
import {
  fetchRemoteStageGates,
  REMOTE_MAX_BLOB_REQUEST_BYTES,
} from "../remote.js";
import { overlayFilesOntoTree, scanDirectoryTree } from "../tree.js";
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

function formatStageGateEvaluationHuman(ev: StageGateEvaluation): string {
  const lines = [
    `Stage gate status for ${ev.stageDigest} -> ${ev.targetRef}`,
    `  ready:          ${ev.ready ? "yes" : "no"}`,
    `  missing_scopes: ${ev.missingScopes.length > 0 ? ev.missingScopes.join(", ") : "(none)"}`,
  ];
  if (ev.gates.length === 0) {
    lines.push("  gates:          (none configured for ref)");
    if (ev.rejected) {
      lines.push(`  ! rejected by:  ${ev.ungatedRejectionDigests.join(", ")}`);
    }
  } else {
    lines.push(`  gates (${ev.gates.length}):`);
    for (const g of ev.gates) {
      const flags: string[] = [];
      if (g.requireWebAuthn) flags.push("webauthn");
      if (g.deviceBoundOnly) flags.push("deviceBound(BE=0)");
      if (g.distinctFromAuthor) flags.push("distinctFromAuthor");
      lines.push(
        `    ${g.satisfied ? "[OK]" : "[MISSING]"} ${g.scope}: ${g.achieved}/${g.required}${flags.length > 0 ? ` (${flags.join(", ")})` : ""}`,
      );
      for (const a of g.approvals) {
        const algLabel =
          a.algorithm === "webauthn-es256"
            ? a.deviceBound ? "webauthn-es256 (BE=0)" : "webauthn-es256 (BE=1)"
            : a.algorithm;
        lines.push(
          `      + ${a.signerId} (${algLabel}) digest=${a.digest.slice(0, 12)} at=${a.signedAt}`,
        );
      }
      if (g.rejectedBy.length > 0) {
        lines.push(`      ! rejected_by: ${g.rejectedBy.join(", ")}`);
      }
    }
  }
  return lines.join("\n");
}

async function runStageStatusSubcommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    stage: { type: "string" },
    ref: { type: "string" },
    now: { type: "string" },
  });
  if (!parsed.ok) return parsed;
  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const stageQuery =
    typeof values["stage"] === "string" ? values["stage"] : positionals[0];
  if (!stageQuery) {
    return err({
      code: "InvalidManifest",
      message: "bedstone stage status requires a <stage_digest> (positional or --stage)",
    });
  }
  const ref = typeof values["ref"] === "string" ? values["ref"] : undefined;
  const nowRes = parseIntFlag(values["now"], "now", 0);
  if (!nowRes.ok) return nowRes;

  if (globals.remote && globals.expectedBedstoneId === undefined && nowRes.value === undefined) {
    const remoteRes = await fetchRemoteStageGates(globals.remote, stageQuery, ref, io);
    if (remoteRes.status === "error") return err(remoteRes.error);
    if (remoteRes.status === "ok") {
      const ev = remoteRes.value;
      return ok({
        data: {
          source: "remote",
          ...ev,
        },
        human: formatStageGateEvaluationHuman(ev),
      });
    }
  }

  const loaded = await loadRepoForRead(globals, io);
  if (!loaded.ok) return loaded;
  const { state, source } = loaded.value;
  const resolved = resolveArtifactDigestPrefix(state, stageQuery);
  if (!resolved.ok) return err(resolved.error);
  const evRes = evaluateStageGates(state, resolved.digest, ref, nowRes.value);
  if (!evRes.ok) return evRes;
  const ev = evRes.value;
  return ok({
    data: {
      source,
      ...ev,
    },
    human: formatStageGateEvaluationHuman(ev),
  });
}

export async function runStageCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  if (args[0] === "status") {
    return runStageStatusSubcommand(args.slice(1), baseGlobals, io);
  }
  const parsed = parseCommandArgs(args, {
    from: { type: "string" },
    file: { type: "string", multiple: true },
    remove: { type: "string", multiple: true },
    base: { type: "string" },
    "target-ref": { type: "string" },
    "stage-id": { type: "string" },
    summary: { type: "string", short: "m" },
    "ttl-ms": { type: "string" },
    "policy-ref": { type: "string" },
    key: { type: "string", multiple: true },
    cert: { type: "string" },
    "signature-file": { type: "string", multiple: true },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const ttlMsRes = parseIntFlag(values["ttl-ms"], "ttl-ms", 1);
  if (!ttlMsRes.ok) return ttlMsRes;

  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;
  const signedAt = signedAtRes.value ?? io.now();

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;

  const baseSpec =
    typeof values["base"] === "string" ? values["base"] : "main";
  let baseCommit: string;
  if (state.refs[baseSpec] !== undefined) {
    baseCommit = state.refs[baseSpec]!;
  } else {
    const resolved = resolveArtifactDigestPrefix(state, baseSpec);
    if (!resolved.ok) return err(resolved.error);
    baseCommit = resolved.digest;
  }

  const baseTree = getTreeAtArtifact(state, baseCommit) ?? {};

  const fileSpecs = [...parseStringList(values["file"]), ...positionals];
  const removals = parseStringList(values["remove"]);
  const fromDir = typeof values["from"] === "string" ? values["from"] : undefined;

  const scanOpts = globals.remote
    ? { maxFileBytes: REMOTE_MAX_BLOB_REQUEST_BYTES }
    : undefined;
  let scannedRes;
  if (fileSpecs.length > 0 || removals.length > 0) {
    scannedRes = await overlayFilesOntoTree(
      baseTree,
      fileSpecs,
      removals,
      fromDir ? resolve(io.cwd, fromDir) : globals.dir,
      io.cwd,
      scanOpts,
    );
  } else {
    const targetDir = fromDir ? resolve(io.cwd, fromDir) : globals.dir;
    scannedRes = await scanDirectoryTree(targetDir, scanOpts);
  }
  if (!scannedRes.ok) return scannedRes;

  const proposedTree = scannedRes.value.tree;
  const newBlobs = scannedRes.value.blobs;

  const treeDigestRes = await computeTreeDigest(proposedTree);
  if (!treeDigestRes.ok) return treeDigestRes;

  let policyRef = state.activePolicyDigest;
  if (typeof values["policy-ref"] === "string") {
    const resolvedPolicy = resolveArtifactDigestPrefix(
      state,
      values["policy-ref"],
    );
    if (!resolvedPolicy.ok) return err(resolvedPolicy.error);
    policyRef = resolvedPolicy.digest;
  }

  const stageId =
    typeof values["stage-id"] === "string" && values["stage-id"].length > 0
      ? values["stage-id"]
      : `stage-${signedAt}`;
  const summary =
    typeof values["summary"] === "string" && values["summary"].length > 0
      ? values["summary"]
      : `Stage ${stageId}`;
  const targetRef =
    typeof values["target-ref"] === "string" ? values["target-ref"] : undefined;

  const unsigned: StageManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "stage",
    bedstone_id: state.bedstoneId,
    policy_ref: policyRef,
    stage_id: stageId,
    base_commit: baseCommit,
    parents: [baseCommit],
    signed_at: signedAt,
    tree: proposedTree,
    tree_digest: treeDigestRes.value,
    summary,
    ...(ttlMsRes.value !== undefined ? { ttl_ms: ttlMsRes.value } : {}),
    ...(targetRef !== undefined ? { target_ref: targetRef } : {}),
  };

  const committed = await signAndCommitArtifact({
    unsigned,
    keySpecs: parseCommaOrRepeatList(values["key"]),
    signatureFiles: parseStringList(values["signature-file"]),
    ...(typeof values["cert"] === "string" ? { certPath: values["cert"] } : {}),
    repo,
    globals,
    io,
    newBlobs,
  });
  if (!committed.ok) return committed;

  const diff = diffTrees(baseTree, proposedTree);
  const data = {
    bedstoneId: state.bedstoneId,
    stageDigest: committed.value.digest,
    stageId,
    baseCommit,
    policyRef,
    treeDigest: treeDigestRes.value,
    ...(ttlMsRes.value !== undefined ? { ttlMs: ttlMsRes.value } : {}),
    ...(targetRef !== undefined ? { targetRef } : {}),
    signers: committed.value.signers,
    ...(committed.value.delegation !== undefined
      ? { delegation: committed.value.delegation }
      : {}),
    diff,
  };

  const human = [
    `Staged ${committed.value.digest}`,
    `  stage_id:    ${stageId}`,
    `  base_commit: ${baseCommit}`,
    `  tree_digest: ${treeDigestRes.value}`,
    `  changes:     +${diff.stats.added} ~${diff.stats.modified} -${diff.stats.removed}`,
    `  signers:     ${committed.value.signers.join(", ")}`,
    ...(committed.value.delegation
      ? [
          `  delegation:  issuer=${committed.value.delegation.issuerId} delegate=${committed.value.delegation.delegateId} cert=${committed.value.delegation.certDigest.slice(0, 12)}`,
        ]
      : []),
  ].join("\n");

  return ok({ data, human });
}
