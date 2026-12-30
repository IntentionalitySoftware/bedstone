import {
  buildWebAuthnChallenge,
  digestManifest,
  err,
  evaluateStageGates,
  FORMAT_VERSION,
  ok,
  type PromoteManifestUnsigned,
} from "@bedstone/core";
import { resolveArtifactDigestPrefix, type CliIo } from "../io.js";
import {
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

export async function runPromoteCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    stage: { type: "string" },
    ref: { type: "string" },
    parent: { type: "string", multiple: true },
    message: { type: "string", short: "m" },
    key: { type: "string", multiple: true },
    "signature-file": { type: "string", multiple: true },
    "policy-ref": { type: "string" },
    approval: { type: "string", multiple: true },
    "auto-approvals": { type: "boolean" },
    "prepare-unsigned": { type: "boolean" },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const stageQuery =
    typeof values["stage"] === "string" ? values["stage"] : positionals[0];
  if (!stageQuery) {
    return err({
      code: "InvalidManifest",
      message: "bedstone promote requires a <stage_digest> (positional or --stage)",
    });
  }

  const ref = typeof values["ref"] === "string" ? values["ref"] : "main";
  const message =
    typeof values["message"] === "string" ? values["message"] : undefined;

  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;

  const resolvedStage = resolveArtifactDigestPrefix(state, stageQuery);
  if (!resolvedStage.ok) return err(resolvedStage.error);
  const stageDigest = resolvedStage.digest;
  const stage = state.stages[stageDigest];
  if (!stage) {
    return err({
      code: "BindingMismatch",
      message: `Artifact "${stageDigest}" is not a stage artifact`,
      field: "stage_digest",
      actual: stageDigest,
    });
  }

  const explicitParents = parseCommaOrRepeatList(values["parent"]);
  let parents: string[];
  if (explicitParents.length > 0) {
    parents = [];
    for (const p of explicitParents) {
      const resolved = resolveArtifactDigestPrefix(state, p);
      if (!resolved.ok) return err(resolved.error);
      parents.push(resolved.digest);
    }
  } else {
    const currentHead =
      (Object.hasOwn(state.refs, ref) ? state.refs[ref] : undefined) ??
      state.inceptionDigest;
    parents = [currentHead];
  }

  let policyRef = state.activePolicyDigest;
  if (typeof values["policy-ref"] === "string") {
    const resolvedPolicy = resolveArtifactDigestPrefix(
      state,
      values["policy-ref"],
    );
    if (!resolvedPolicy.ok) return err(resolvedPolicy.error);
    policyRef = resolvedPolicy.digest;
  }

  const promoteSignedAt = signedAtRes.value ?? io.now();
  const approvalDigestSet = new Set<string>();
  for (const rawApp of parseCommaOrRepeatList(values["approval"])) {
    const resolvedApp = resolveArtifactDigestPrefix(state, rawApp);
    if (!resolvedApp.ok) return err(resolvedApp.error);
    approvalDigestSet.add(resolvedApp.digest);
  }
  if (values["auto-approvals"] === true) {
    const evalRes = evaluateStageGates(state, stageDigest, ref, promoteSignedAt);
    if (!evalRes.ok) return evalRes;
    if (evalRes.value.gates.length > 0) {
      for (const gate of evalRes.value.gates) {
        for (const app of gate.approvals) {
          approvalDigestSet.add(app.digest);
        }
      }
    } else {
      // Ungated ref: auto-select currently valid approved digests targeting this stage
      const rejectedBySigner = new Map<string, number>();
      for (const ap of state.approvals) {
        if (ap.targetDigest !== stageDigest) continue;
        if (ap.signedAt > promoteSignedAt) continue;
        if (ap.decision === "rejected") {
          for (const sid of ap.approverIds) {
            const prev = rejectedBySigner.get(sid);
            if (prev === undefined || ap.signedAt > prev) {
              rejectedBySigner.set(sid, ap.signedAt);
            }
          }
        }
      }
      for (const ap of state.approvals) {
        if (ap.targetDigest !== stageDigest) continue;
        if (ap.decision !== "approved") continue;
        if (ap.signedAt < stage.signedAt || ap.signedAt > promoteSignedAt) continue;
        const hasEligible = ap.approverIds.some((sid) => {
          const rejAt = rejectedBySigner.get(sid);
          return rejAt === undefined || ap.signedAt > rejAt;
        });
        if (hasEligible) {
          approvalDigestSet.add(ap.digest);
        }
      }
    }
  }
  const approvalDigests = Array.from(approvalDigestSet);

  const unsigned: PromoteManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "promote",
    bedstone_id: state.bedstoneId,
    ref,
    parents,
    policy_ref: policyRef,
    signed_at: promoteSignedAt,
    stage_digest: stageDigest,
    ...(approvalDigests.length > 0 ? { approval_digests: approvalDigests } : {}),
    tree_digest: stage.treeDigest,
    ...(message !== undefined ? { message } : {}),
  };

  if (values["prepare-unsigned"] === true) {
    const digestRes = await digestManifest(
      unsigned as unknown as Record<string, unknown>,
    );
    if (!digestRes.ok) return digestRes;
    const challengeRes = buildWebAuthnChallenge(digestRes.value);
    if (!challengeRes.ok) return challengeRes;
    const data = {
      prepared: true,
      bedstoneId: state.bedstoneId,
      artifactDigest: digestRes.value,
      webauthnChallenge: challengeRes.value.base64url,
      manifest: unsigned,
    };
    const human = [
      `Prepared unsigned promote manifest`,
      `  artifact_digest:    ${digestRes.value}`,
      `  webauthn_challenge: ${challengeRes.value.base64url}`,
    ].join("\n");
    return ok({ data, human });
  }

  const committed = await signAndCommitArtifact({
    unsigned,
    keySpecs: parseCommaOrRepeatList(values["key"]),
    signatureFiles: parseStringList(values["signature-file"]),
    repo,
    globals,
    io,
  });
  if (!committed.ok) return committed;

  const data = {
    bedstoneId: state.bedstoneId,
    promoteDigest: committed.value.digest,
    stageDigest,
    ...(approvalDigests.length > 0 ? { approvalDigests } : {}),
    policyRef,
    ref,
    head: committed.value.digest,
    treeDigest: stage.treeDigest,
    signers: committed.value.signers,
  };

  const human = [
    `Promoted ${stageDigest} -> ${ref}`,
    `  promote_digest: ${committed.value.digest}`,
    `  tree_digest:    ${stage.treeDigest}`,
    ...(approvalDigests.length > 0
      ? [`  approvals:      ${approvalDigests.join(", ")}`]
      : []),
    `  signers:        ${committed.value.signers.join(", ")}`,
  ].join("\n");

  return ok({ data, human });
}
