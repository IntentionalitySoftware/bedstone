import { resolve } from "node:path";
import {
  diffTrees,
  err,
  ok,
  type BedstoneError,
  type FileTree,
  type Result,
  type VerifiedRepoState,
} from "@bedstone/core";
import {
  getTreeAtArtifact,
  resolveArtifactDigestPrefix,
  type CliIo,
} from "../io.js";
import { scanDirectoryTree } from "../tree.js";
import {
  loadRepoForRead,
  mergeGlobalOptions,
  parseCommandArgs,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

interface ResolvedDiffEndpoint {
  readonly label: string;
  readonly kind: "ref" | "stage" | "artifact" | "workdir";
  readonly digest?: string;
  readonly tree: FileTree;
}

async function resolveDiffEndpoint(
  spec: string,
  state: VerifiedRepoState,
  defaultDir: string,
  cwd: string,
): Promise<Result<ResolvedDiffEndpoint, BedstoneError>> {
  if (spec === "workdir" || spec === ".") {
    const scanned = await scanDirectoryTree(defaultDir);
    if (!scanned.ok) return scanned;
    return ok({
      label: spec,
      kind: "workdir",
      tree: scanned.value.tree,
    });
  }

  if (state.refs[spec] !== undefined) {
    return ok({
      label: spec,
      kind: "ref",
      digest: state.refs[spec]!,
      tree: state.trees[spec] ?? {},
    });
  }

  if (state.stages[spec] !== undefined) {
    return ok({
      label: spec,
      kind: "stage",
      digest: spec,
      tree: state.stages[spec]!.tree,
    });
  }

  const resolvedDigest = resolveArtifactDigestPrefix(state, spec);
  if (resolvedDigest.ok) {
    const d = resolvedDigest.digest;
    if (state.stages[d] !== undefined) {
      return ok({
        label: d,
        kind: "stage",
        digest: d,
        tree: state.stages[d]!.tree,
      });
    }
    const tree = getTreeAtArtifact(state, d);
    if (tree !== null) {
      return ok({
        label: d,
        kind: "artifact",
        digest: d,
        tree,
      });
    }
  }

  // Fall back to checking if spec is a local directory path
  const abs = resolve(cwd, spec);
  const scanned = await scanDirectoryTree(abs);
  if (scanned.ok) {
    return ok({
      label: abs,
      kind: "workdir",
      tree: scanned.value.tree,
    });
  }

  return err({
    code: "BindingMismatch",
    message: `Diff target "${spec}" is not a known ref, stage digest, artifact digest, or directory`,
    actual: spec,
  });
}

export async function runDiffCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    from: { type: "string" },
    to: { type: "string" },
    stage: { type: "string" },
    workdir: { type: "string" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const loadedRes = await loadRepoForRead(globals, io);
  if (!loadedRes.ok) return loadedRes;
  const { state } = loadedRes.value;

  let fromSpec = typeof values["from"] === "string" ? values["from"] : positionals[0];
  let toSpec =
    typeof values["to"] === "string"
      ? values["to"]
      : typeof values["stage"] === "string"
        ? values["stage"]
        : typeof values["workdir"] === "string"
          ? values["workdir"]
          : positionals[1];

  // Single positional stage digest: diff stage.baseCommit -> stageDigest
  if (fromSpec !== undefined && toSpec === undefined) {
    const maybeStage = resolveArtifactDigestPrefix(state, fromSpec);
    if (maybeStage.ok && state.stages[maybeStage.digest] !== undefined) {
      const stage = state.stages[maybeStage.digest]!;
      fromSpec = stage.baseCommit;
      toSpec = stage.digest;
    } else {
      toSpec = "workdir";
    }
  } else if (fromSpec === undefined && toSpec === undefined) {
    fromSpec = "main";
    toSpec = "workdir";
  } else if (fromSpec === undefined && toSpec !== undefined) {
    const maybeStage = resolveArtifactDigestPrefix(state, toSpec);
    if (maybeStage.ok && state.stages[maybeStage.digest] !== undefined) {
      fromSpec = state.stages[maybeStage.digest]!.baseCommit;
    } else {
      fromSpec = "main";
    }
  }

  const fromRes = await resolveDiffEndpoint(fromSpec!, state, globals.dir, io.cwd);
  if (!fromRes.ok) return fromRes;

  const toRes = await resolveDiffEndpoint(toSpec!, state, globals.dir, io.cwd);
  if (!toRes.ok) return toRes;

  const diff = diffTrees(fromRes.value.tree, toRes.value.tree);

  const data = {
    bedstoneId: state.bedstoneId,
    from: {
      label: fromRes.value.label,
      kind: fromRes.value.kind,
      ...(fromRes.value.digest ? { digest: fromRes.value.digest } : {}),
    },
    to: {
      label: toRes.value.label,
      kind: toRes.value.kind,
      ...(toRes.value.digest ? { digest: toRes.value.digest } : {}),
    },
    diff,
  };

  const lines = [
    `Diff ${fromRes.value.label} -> ${toRes.value.label} (+${diff.stats.added} ~${diff.stats.modified} -${diff.stats.removed}, ${diff.stats.unchanged} unchanged)`,
    ...diff.entries.map((e) => {
      const sym = e.kind === "added" ? "+" : e.kind === "removed" ? "-" : "~";
      const info =
        e.kind === "added"
          ? `${e.after!.sha256.slice(0, 12)} (${e.after!.size}B)`
          : e.kind === "removed"
            ? `${e.before!.sha256.slice(0, 12)} (${e.before!.size}B)`
            : `${e.before!.sha256.slice(0, 12)} -> ${e.after!.sha256.slice(0, 12)}`;
      return `  ${sym} ${e.path}  ${info}`;
    }),
  ];

  return ok({ data, human: lines.join("\n") });
}
