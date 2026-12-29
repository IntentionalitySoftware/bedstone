import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { encodeBundle, ok, sha256Hex, utf8Encode } from "@bedstone/core";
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

  const { state, blobStore } = loadedRes.value;
  const signedArtifacts = state.artifacts.map((a) => a.artifact);

  const encodedRes = await encodeBundle({
    artifacts: signedArtifacts,
    blobs: blobStore,
  });
  if (!encodedRes.ok) return encodedRes;

  const ndjson = encodedRes.value;
  const bytes = utf8Encode(ndjson);
  const digest = await sha256Hex(bytes);
  const blobCount = countReferencedBlobs(signedArtifacts);

  if (outArg !== undefined && outArg !== "-") {
    const absOut = resolve(io.cwd, outArg);
    await mkdir(dirname(absOut), { recursive: true });
    await writeFile(absOut, bytes);
    const data = {
      bedstoneId: state.bedstoneId,
      out: absOut,
      artifactCount: signedArtifacts.length,
      blobCount,
      bytes: bytes.byteLength,
      sha256: digest,
    };
    const human = `Exported ${state.bedstoneId} -> ${absOut} (${signedArtifacts.length} artifacts, ${blobCount} blobs, ${bytes.byteLength} bytes, sha256=${digest})`;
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
    bundle: ndjson,
  };
  return ok({
    data,
    human: ndjson,
    rawStdout: ndjson,
  });
}
