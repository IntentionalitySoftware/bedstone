import {
  buildWebAuthnChallenge,
  digestManifest,
  err,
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

  const unsigned: PromoteManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "promote",
    bedstone_id: state.bedstoneId,
    ref,
    parents,
    policy_ref: policyRef,
    signed_at: signedAtRes.value ?? io.now(),
    stage_digest: stageDigest,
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
    `  signers:        ${committed.value.signers.join(", ")}`,
  ].join("\n");

  return ok({ data, human });
}
