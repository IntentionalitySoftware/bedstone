import { lstat, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  createFixedClock,
  err,
  ok,
  validatePinnedCheckpoint,
  verifyCheckpoint,
  type BedstoneError,
  type PinnedCheckpoint,
  type Result,
} from "@bedstone/core";
import {
  computeProjectionDigest,
  summarizePolicy,
  type CliIo,
} from "../io.js";
import { writeFileAtomicNoFollow } from "../keys.js";
import { loadAndVerifyTarget } from "../store.js";
import {
  mergeGlobalOptions,
  parseCommandArgs,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

export async function readExistingPinFileNoFollow(
  absPath: string,
): Promise<Result<PinnedCheckpoint | undefined, BedstoneError>> {
  let info: Awaited<ReturnType<typeof lstat>>;
  try {
    info = await lstat(absPath);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") {
      return ok(undefined);
    }
    return err({
      code: "InvalidManifest",
      message: `Unable to inspect checkpoint pin file "${absPath}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }
  if (info.isSymbolicLink()) {
    return err({
      code: "InvalidManifest",
      message: `Refusing to read checkpoint pin file through symlink "${absPath}"`,
    });
  }
  if (!info.isFile()) {
    return err({
      code: "InvalidManifest",
      message: `Checkpoint pin path "${absPath}" is not a regular file`,
    });
  }
  let raw: string;
  try {
    raw = await readFile(absPath, "utf8");
  } catch (e) {
    return err({
      code: "InvalidManifest",
      message: `Failed to read checkpoint pin file "${absPath}": ${e instanceof Error ? e.message : String(e)}`,
    });
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return err({
      code: "InvalidManifest",
      message: `Invalid JSON in checkpoint pin file "${absPath}"`,
    });
  }
  return validatePinnedCheckpoint(parsed, "$.pinnedCheckpoint");
}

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
    "pin-file": { type: "string" },
    "require-checkpoint": { type: "boolean" },
    "allow-missing-checkpoint": { type: "boolean" },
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
  const expectedBedstoneId = globals.expectedBedstoneId;
  const enforceClockWindow = values["enforce-clock"] === true;
  const requireActivePolicyHead =
    values["require-active-policy-head"] === true;
  const requireCheckpoint = values["require-checkpoint"] === true;
  const allowMissingCheckpoint = values["allow-missing-checkpoint"] === true;
  const pinFileRaw =
    typeof values["pin-file"] === "string" ? values["pin-file"] : undefined;
  const pinFilePath =
    pinFileRaw !== undefined ? resolve(io.cwd, pinFileRaw) : undefined;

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

  const { state, source, blobCount, checkpoint } = loadedRes.value;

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

  let checkpointSummary:
    | {
        readonly version: number;
        readonly digest: string;
        readonly verifiedSigners: readonly string[];
        readonly nextPin: PinnedCheckpoint;
        readonly pinFile?: string;
      }
    | undefined;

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
      {
        mode: enforceClockWindow ? "live" : "offline",
        ...(enforceClockWindow ? { clockNow: io.now() } : {}),
      },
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
    }

    checkpointSummary = {
      version: cpVerifyRes.value.checkpoint.checkpoint_version,
      digest: cpVerifyRes.value.checkpointDigest,
      verifiedSigners: cpVerifyRes.value.verifiedSigners,
      nextPin: cpVerifyRes.value.nextPin,
      ...(pinFilePath !== undefined ? { pinFile: pinFilePath } : {}),
    };
  }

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
    ...(checkpointSummary !== undefined ? { checkpoint: checkpointSummary } : {}),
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
    ...(checkpointSummary !== undefined
      ? [
          `  checkpoint: v${checkpointSummary.version} (${checkpointSummary.digest}) signers=[${checkpointSummary.verifiedSigners.join(", ")}]${checkpointSummary.pinFile ? ` pin=${checkpointSummary.pinFile}` : ""}`,
        ]
      : []),
    `  projection: ${projectionDigest}`,
    `  refs:`,
    ...refLines,
  ].join("\n");

  return ok({ data, human });
}
