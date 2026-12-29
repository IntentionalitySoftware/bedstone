import { err, ok, type BedstoneError, type Result } from "@bedstone/core";
import type { CliIo } from "../io.js";
import {
  fetchRemoteFiles,
  type RemoteListedFileEntry,
} from "../remote.js";
import {
  loadRepoForRead,
  mergeGlobalOptions,
  parseCommandArgs,
  parseIntFlag,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

const INLINE_MAX_BYTES = 65_536;
const MAX_INLINE_RESPONSE_BYTES = 4 * 1024 * 1024;
const RESERVED_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function validatePrefix(prefix: string): Result<string, BedstoneError> {
  if (prefix.length === 0) return ok("");
  if (
    prefix.startsWith("/") ||
    prefix.includes("\\") ||
    prefix.includes("\0") ||
    prefix.includes("//")
  ) {
    return err({
      code: "InvalidManifest",
      message: `Invalid file path prefix "${prefix}"`,
      path: "prefix",
    });
  }
  const trimmed = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  for (const seg of trimmed.split("/")) {
    if (
      seg.length === 0 ||
      seg === "." ||
      seg === ".." ||
      RESERVED_PROTO_KEYS.has(seg)
    ) {
      return err({
        code: "InvalidManifest",
        message: `Invalid path segment "${seg}" in prefix "${prefix}"`,
        path: "prefix",
      });
    }
  }
  return ok(prefix);
}

function encodeInlineContent(bytes: Uint8Array): {
  readonly encoding: "utf8" | "base64";
  readonly content: string;
} {
  for (let i = 0; i < bytes.byteLength; i++) {
    if (bytes[i] === 0) {
      return {
        encoding: "base64",
        content: Buffer.from(bytes).toString("base64"),
      };
    }
  }
  try {
    const content = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(bytes);
    return { encoding: "utf8", content };
  } catch {
    return {
      encoding: "base64",
      content: Buffer.from(bytes).toString("base64"),
    };
  }
}

export async function runFilesCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    ref: { type: "string" },
    prefix: { type: "string" },
    inline: { type: "boolean" },
    limit: { type: "string", short: "n" },
    cursor: { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);
  const ref = typeof values["ref"] === "string" ? values["ref"] : "main";
  const prefixRaw = typeof values["prefix"] === "string" ? values["prefix"] : "";
  const prefixRes = validatePrefix(prefixRaw);
  if (!prefixRes.ok) return prefixRes;
  const prefix = prefixRes.value;
  const inline = values["inline"] === true;
  const limitRes = parseIntFlag(values["limit"], "limit", 1);
  if (!limitRes.ok) return limitRes;
  const limit = limitRes.value;
  const cursor = typeof values["cursor"] === "string" ? values["cursor"] : undefined;

  if (globals.remote && globals.expectedBedstoneId === undefined) {
    const remoteRes = await fetchRemoteFiles(
      globals.remote,
      {
        ref,
        ...(prefix.length > 0 ? { prefix } : {}),
        inline,
        ...(limit !== undefined ? { limit } : {}),
        ...(cursor !== undefined ? { cursor } : {}),
      },
      io,
    );
    if (remoteRes.status === "error") {
      return err(remoteRes.error);
    }
    if (remoteRes.status === "ok") {
      const r = remoteRes.value;
      const human =
        r.entries.length === 0
          ? "(no matching files)"
          : r.entries
              .map(
                (e) =>
                  `${e.mode} ${e.sha256.slice(0, 12)} ${String(e.size).padStart(8)}  ${e.path}${e.inline ? ` [inline:${e.encoding}]` : ""}`,
              )
              .join("\n");
      return ok({
        data: { ...r },
        human,
      });
    }
    // route_unavailable -> clean fallback to GET /bundle
  }

  const loadedRes = await loadRepoForRead(globals, io, positionals[0]);
  if (!loadedRes.ok) return loadedRes;
  const { state, blobStore } = loadedRes.value;

  const tree = state.trees[ref];
  if (!tree) {
    return err({
      code: "InvalidManifest",
      message: `Ref "${ref}" not found`,
      path: "ref",
    });
  }

  const effectiveLimit = Math.min(limit ?? 256, inline ? 256 : 1000);
  const matchingPaths = Object.keys(tree)
    .filter((p) => (prefix.length === 0 || p.startsWith(prefix)) && (cursor === undefined || p > cursor))
    .sort();

  const entries: RemoteListedFileEntry[] = [];
  let inlineBytes = 0;
  let truncated = false;

  for (let i = 0; i < matchingPaths.length; i++) {
    if (entries.length >= effectiveLimit) {
      truncated = true;
      break;
    }
    const p = matchingPaths[i]!;
    const fe = tree[p]!;
    if (!inline) {
      entries.push({ path: p, sha256: fe.sha256, size: fe.size, mode: fe.mode });
      continue;
    }
    if (fe.size > INLINE_MAX_BYTES) {
      entries.push({
        path: p,
        sha256: fe.sha256,
        size: fe.size,
        mode: fe.mode,
        storage: "r2",
        inline: false,
      });
      continue;
    }
    if (entries.length > 0 && inlineBytes + fe.size > MAX_INLINE_RESPONSE_BYTES) {
      truncated = true;
      break;
    }
    const bytes = await blobStore.get(fe.sha256);
    if (bytes === null) {
      return err({
        code: "DigestMismatch",
        message: `Missing blob ${fe.sha256} for file "${p}"`,
        expected: fe.sha256,
      });
    }
    inlineBytes += bytes.byteLength;
    const encoded = encodeInlineContent(bytes);
    entries.push({
      path: p,
      sha256: fe.sha256,
      size: fe.size,
      mode: fe.mode,
      storage: "inline",
      inline: true,
      encoding: encoded.encoding,
      content: encoded.content,
    });
  }

  const nextCursor =
    truncated && entries.length > 0 ? entries[entries.length - 1]!.path : null;

  const data = {
    bedstoneId: state.bedstoneId,
    ref,
    prefix,
    entries,
    count: entries.length,
    inline,
    inlineBytes,
    truncated,
    nextCursor,
  };

  const human =
    entries.length === 0
      ? "(no matching files)"
      : entries
          .map(
            (e) =>
              `${e.mode} ${e.sha256.slice(0, 12)} ${String(e.size).padStart(8)}  ${e.path}${e.inline ? ` [inline:${e.encoding}]` : ""}`,
          )
          .join("\n");

  return ok({ data, human });
}
