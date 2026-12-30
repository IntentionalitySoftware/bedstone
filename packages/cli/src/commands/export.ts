import { constants as fsConstants } from "node:fs";
import { lstat, mkdir, open } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import {
  encodeBundle,
  err,
  ok,
  sha256Hex,
  utf8Encode,
  verifyCheckpoint,
  type VerifiedCheckpointResult,
} from "@bedstone/core";
import type { CliIo } from "../io.js";
import { countReferencedBlobs } from "../store.js";
import {
  loadRepoForRead,
  mergeGlobalOptions,
  parseCommandArgs,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

/**
 * Exports a deterministic streaming NDJSON + blob bundle (via @bedstone/core encodeBundle).
 * Never exports local private keys from .bedstone/keys/.
 */
export async function runExportCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    out: { type: "string", short: "o" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);
  const outArg =
    typeof values["out"] === "string" ? values["out"] : positionals[0];

  const loadedRes = await loadRepoForRead(globals, io);
  if (!loadedRes.ok) return loadedRes;

  const { state, blobStore, checkpoint } = loadedRes.value;
  const signedArtifacts = state.artifacts.map((a) => a.artifact);

  let verifiedCheckpoint: VerifiedCheckpointResult | undefined;
  if (checkpoint !== undefined) {
    const cpVerifyRes = await verifyCheckpoint(
      { state, checkpoint },
      { mode: "offline" },
    );
    if (!cpVerifyRes.ok) return cpVerifyRes;
    verifiedCheckpoint = cpVerifyRes.value;
  }

  const encodedRes = await encodeBundle({
    artifacts: signedArtifacts,
    blobs: blobStore,
    ...(checkpoint !== undefined ? { checkpoint } : {}),
  });
  if (!encodedRes.ok) return encodedRes;

  const ndjson = encodedRes.value;
  const bytes = utf8Encode(ndjson);
  const digest = await sha256Hex(bytes);
  const blobCount = countReferencedBlobs(signedArtifacts);

  if (outArg !== undefined && outArg !== "-") {
    const absOut = resolve(io.cwd, outArg);
    try {
      const existing = await lstat(absOut);
      if (existing.isSymbolicLink()) {
        return err({
          code: "InvalidManifest",
          message: `Refusing to export bundle to symlink "${absOut}"`,
        });
      }
      if (existing.isDirectory()) {
        return err({
          code: "InvalidManifest",
          message: `Refusing to export bundle to directory "${absOut}"`,
        });
      }
    } catch (e) {
      const code = (e as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENOENT") {
        return err({
          code: "InvalidManifest",
          message: `Unable to inspect export path "${absOut}": ${e instanceof Error ? e.message : String(e)}`,
        });
      }
    }
    await mkdir(dirname(absOut), { recursive: true });
    const noFollow = fsConstants.O_NOFOLLOW ?? 0;
    let handle: Awaited<ReturnType<typeof open>>;
    try {
      handle = await open(
        absOut,
        fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | noFollow,
        0o644,
      );
    } catch (e) {
      const code = (e as NodeJS.ErrnoException | null)?.code;
      if (code === "ELOOP") {
        return err({
          code: "InvalidManifest",
          message: `Refusing to export bundle to symlink "${absOut}"`,
        });
      }
      if (code === "EISDIR") {
        return err({
          code: "InvalidManifest",
          message: `Refusing to export bundle to directory "${absOut}"`,
        });
      }
      return err({
        code: "InvalidManifest",
        message: `Unable to open export output "${absOut}": ${e instanceof Error ? e.message : String(e)}`,
      });
    }
    try {
      await handle.writeFile(bytes);
    } finally {
      await handle.close();
    }
    const checkpointFields =
      verifiedCheckpoint !== undefined
        ? {
            checkpointDigest: verifiedCheckpoint.checkpointDigest,
            checkpointVersion: verifiedCheckpoint.checkpoint.checkpoint_version,
          }
        : {};
    const data = {
      bedstoneId: state.bedstoneId,
      out: absOut,
      artifactCount: signedArtifacts.length,
      blobCount,
      bytes: bytes.byteLength,
      sha256: digest,
      ...checkpointFields,
    };
    const cpNote =
      verifiedCheckpoint !== undefined
        ? `, checkpoint=v${verifiedCheckpoint.checkpoint.checkpoint_version} (${verifiedCheckpoint.checkpointDigest.slice(0, 12)})`
        : "";
    const human = `Exported ${state.bedstoneId} -> ${absOut} (${signedArtifacts.length} artifacts, ${blobCount} blobs, ${bytes.byteLength} bytes, sha256=${digest}${cpNote})`;
    return ok({ data, human });
  }

  // Stdout export: raw NDJSON in non-JSON mode, structured envelope in --json mode
  const data = {
    bedstoneId: state.bedstoneId,
    out: "stdout",
    artifactCount: signedArtifacts.length,
    blobCount,
    bytes: bytes.byteLength,
    sha256: digest,
    ...(verifiedCheckpoint !== undefined
      ? {
          checkpointDigest: verifiedCheckpoint.checkpointDigest,
          checkpointVersion: verifiedCheckpoint.checkpoint.checkpoint_version,
        }
      : {}),
    bundle: ndjson,
  };
  return ok({
    data,
    human: ndjson,
    rawStdout: ndjson,
  });
}
