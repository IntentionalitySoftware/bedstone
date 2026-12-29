import { err, ok, createFixedClock } from "@bedstone/core";
import {
  computeProjectionDigest,
  summarizePolicy,
  type CliIo,
} from "../io.js";
import { loadAndVerifyTarget } from "../store.js";
import {
  mergeGlobalOptions,
  parseCommandArgs,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

/**
 * Completely offline cryptographic verification of a bundle file, stdin ("-"),
 * or local repository directory. Guaranteed zero network access.
 */
export async function runVerifyCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    "expected-id": { type: "string" },
    "enforce-clock": { type: "boolean" },
    "require-active-policy-head": { type: "boolean" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  if (globals.remote) {
    return err({
      code: "InvalidManifest",
      message:
        "bedstone verify is strictly offline (zero network); export a bundle first or pass a local path / '-'",
    });
  }

  const target = positionals[0] ?? globals.bundle;
  const expectedBedstoneId =
    typeof values["expected-id"] === "string"
      ? values["expected-id"]
      : undefined;
  const enforceClockWindow = values["enforce-clock"] === true;
  const requireActivePolicyHead =
    values["require-active-policy-head"] === true;

  const loadedRes = await loadAndVerifyTarget(target, globals.dir, io, {
    expectedBedstoneId,
    verifyOptions: {
      mode: "offline",
      enforceClockWindow,
      requireActivePolicyHead,
      ...(enforceClockWindow ? { ports: { clock: createFixedClock(io.now()) } } : {}),
    },
  });
  if (!loadedRes.ok) {
    return loadedRes;
  }

  const { state, source, blobCount } = loadedRes.value;
  const projectionDigest = await computeProjectionDigest(state);
  const policy = summarizePolicy(state.activePolicy);

  const data = {
    verified: true,
    source,
    bedstoneId: state.bedstoneId,
    inceptionDigest: state.inceptionDigest,
    rpId: state.rpId,
    allowedOrigins: state.allowedOrigins,
    activePolicyDigest: state.activePolicyDigest,
    artifactCount: state.artifacts.length,
    blobCount,
    refs: state.refs,
    policy,
    projectionDigest,
  };

  const refLines = Object.entries(state.refs)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([r, d]) => `    ${r}: ${d}`);

  const human = [
    `VERIFIED ${state.bedstoneId}`,
    `  source:     ${source}`,
    `  rp_id:      ${state.rpId}`,
    `  origins:    ${state.allowedOrigins.join(", ")}`,
    `  policy_ref: ${state.activePolicyDigest}`,
    `  artifacts:  ${state.artifacts.length}`,
    `  blobs:      ${blobCount}`,
    `  signers:    ${policy.activeSignerCount} active / ${policy.signerCount} total (quorum k=${policy.promotionQuorum.k})`,
    `  projection: ${projectionDigest}`,
    `  refs:`,
    ...refLines,
  ].join("\n");

  return ok({ data, human });
}
