import {
  buildWebAuthnChallenge,
  digestManifest,
  err,
  FORMAT_VERSION,
  isValidApprovalScope,
  ok,
  type ApprovalDecision,
  type ApprovalManifestUnsigned,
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

export async function runApproveCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    target: { type: "string" },
    decision: { type: "string" },
    scope: { type: "string" },
    comment: { type: "string", short: "m" },
    parent: { type: "string" },
    "policy-ref": { type: "string" },
    key: { type: "string", multiple: true },
    "signature-file": { type: "string", multiple: true },
    "prepare-unsigned": { type: "boolean" },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const targetQuery =
    typeof values["target"] === "string" ? values["target"] : positionals[0];
  if (!targetQuery) {
    return err({
      code: "InvalidManifest",
      message: "bedstone approve requires a <stage_digest> (positional or --target)",
    });
  }

  const rawDecision = values["decision"];
  if (rawDecision !== "approved" && rawDecision !== "rejected") {
    return err({
      code: "InvalidManifest",
      message: 'bedstone approve requires --decision approved|rejected',
    });
  }
  const decision: ApprovalDecision = rawDecision;

  let scope: string | undefined;
  if (typeof values["scope"] === "string") {
    if (!isValidApprovalScope(values["scope"])) {
      return err({
        code: "InvalidManifest",
        message: `Invalid approval scope "${values["scope"]}" (must match /^[a-z0-9][a-z0-9._:+-]{0,63}$/)`,
      });
    }
    scope = values["scope"];
  }

  const comment =
    typeof values["comment"] === "string" ? values["comment"] : undefined;

  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;

  const resolvedTarget = resolveArtifactDigestPrefix(state, targetQuery);
  const targetDigest = resolvedTarget.ok
    ? resolvedTarget.digest
    : /^[0-9a-f]{64}$/.test(targetQuery)
      ? targetQuery
      : null;
  if (targetDigest === null) {
    return err(resolvedTarget.ok ? { code: "InvalidManifest", message: "Invalid target digest" } : resolvedTarget.error);
  }

  let parentDigest = state.refs["main"] ?? state.inceptionDigest;
  if (typeof values["parent"] === "string") {
    const resolvedParent = resolveArtifactDigestPrefix(state, values["parent"]);
    if (!resolvedParent.ok) return err(resolvedParent.error);
    parentDigest = resolvedParent.digest;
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

  const unsigned: ApprovalManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "approval",
    bedstone_id: state.bedstoneId,
    policy_ref: policyRef,
    parents: [parentDigest],
    signed_at: signedAtRes.value ?? io.now(),
    target_digest: targetDigest,
    decision,
    ...(scope !== undefined ? { scope } : {}),
    ...(comment !== undefined ? { comment } : {}),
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
      "Prepared unsigned approval manifest",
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

  const approval = committed.value.state.approvals.find(
    (a) => a.digest === committed.value.digest,
  )!;

  const data = {
    bedstoneId: state.bedstoneId,
    approvalDigest: committed.value.digest,
    digest: committed.value.digest,
    targetDigest,
    decision,
    ...(scope !== undefined ? { scope } : {}),
    ...(comment !== undefined ? { comment } : {}),
    policyRef,
    algorithm: approval.algorithm,
    deviceBound: approval.deviceBound,
    signers: committed.value.signers,
    approval,
  };

  const human = [
    `Recorded ${decision} approval ${committed.value.digest}`,
    `  target_digest: ${targetDigest}`,
    ...(scope !== undefined ? [`  scope:         ${scope}`] : []),
    `  assurance:     ${approval.algorithm}${approval.algorithm === "webauthn-es256" ? (approval.deviceBound ? " (device-bound BE=0)" : " (synced BE=1)") : ""}`,
    `  signers:       ${committed.value.signers.join(", ")}`,
  ].join("\n");

  return ok({ data, human });
}
