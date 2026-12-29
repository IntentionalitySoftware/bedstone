import { stat } from "node:fs/promises";
import { resolve } from "node:path";
import {
  diffTrees,
  err,
  ok,
  type BedstoneError,
  type FileTree,
  type Result,
  type TreeDiff,
  type VerifiedRepoState,
} from "@bedstone/core";
import {
  getTreeAtArtifact,
  resolveArtifactDigestPrefix,
  type CliIo,
} from "../io.js";
import {
  fetchRemoteDiff,
  fetchRemoteFileTree,
  fetchRemoteRefs,
  fetchRemoteStateWithoutTrees,
} from "../remote.js";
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

function formatDiffHuman(fromLabel: string, toLabel: string, diff: TreeDiff): string {
  const lines = [
    `Diff ${fromLabel} -> ${toLabel} (+${diff.stats.added} ~${diff.stats.modified} -${diff.stats.removed}, ${diff.stats.unchanged} unchanged)`,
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
  return lines.join("\n");
}

async function isExistingDirectory(spec: string, cwd: string): Promise<boolean> {
  if (spec === "workdir" || spec === ".") return true;
  try {
    const info = await stat(resolve(cwd, spec));
    return info.isDirectory();
  } catch {
    return false;
  }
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

  let fromSpec = typeof values["from"] === "string" ? values["from"] : positionals[0];
  let toSpec =
    typeof values["to"] === "string"
      ? values["to"]
      : typeof values["stage"] === "string"
        ? values["stage"]
        : typeof values["workdir"] === "string"
          ? values["workdir"]
          : positionals[1];

  // Lightweight remote fast-path: use GET /diff for remote-vs-remote diffs, or GET /files for remote-ref-vs-workdir
  if (globals.remote && globals.expectedBedstoneId === undefined) {
    const remote = globals.remote;
    let remoteFrom = fromSpec;
    let remoteTo = toSpec;

    // Resolve single-argument stage diff via lightweight /state?includeTrees=false
    if (remoteFrom !== undefined && remoteTo === undefined) {
      const stRes = await fetchRemoteStateWithoutTrees(remote, io);
      if (stRes.status === "error") return err(stRes.error);
      if (stRes.status === "ok") {
        const matchedStage = Object.values(stRes.value.stages).find(
          (s) => s.digest === remoteFrom || s.digest.startsWith(remoteFrom!),
        );
        if (matchedStage) {
          remoteFrom = matchedStage.baseCommit;
          remoteTo = matchedStage.digest;
        } else {
          remoteTo = "workdir";
        }
      }
    } else if (remoteFrom === undefined && remoteTo === undefined) {
      remoteFrom = "main";
      remoteTo = "workdir";
    } else if (remoteFrom === undefined && remoteTo !== undefined) {
      const stRes = await fetchRemoteStateWithoutTrees(remote, io);
      if (stRes.status === "error") return err(stRes.error);
      if (stRes.status === "ok") {
        const matchedStage = Object.values(stRes.value.stages).find(
          (s) => s.digest === remoteTo || s.digest.startsWith(remoteTo!),
        );
        remoteFrom = matchedStage ? matchedStage.baseCommit : "main";
      } else {
        remoteFrom = "main";
      }
    }

    if (remoteFrom !== undefined && remoteTo !== undefined) {
      const fromIsDir = await isExistingDirectory(remoteFrom, io.cwd);
      const toIsDir = await isExistingDirectory(remoteTo, io.cwd);

      if (!fromIsDir && !toIsDir) {
        const remoteDiff = await fetchRemoteDiff(
          remote,
          { from: remoteFrom, to: remoteTo },
          io,
        );
        if (remoteDiff.status === "error") return err(remoteDiff.error);
        if (remoteDiff.status === "ok") {
          const r = remoteDiff.value;
          const data = {
            bedstoneId: r.bedstoneId,
            from: r.from,
            to: r.to,
            diff: r.diff,
          };
          return ok({
            data,
            human: formatDiffHuman(r.from.label, r.to.label, r.diff),
          });
        }
        // route_unavailable -> fall through to GET /bundle
      } else if (!fromIsDir && toIsDir) {
        // Remote ref vs local workdir using lightweight GET /refs + GET /files?inline=false
        const refsRes = await fetchRemoteRefs(remote, io);
        if (refsRes.status === "error") return err(refsRes.error);
        if (refsRes.status === "ok" && refsRes.value.refs[remoteFrom] !== undefined) {
          const treeRes = await fetchRemoteFileTree(remote, remoteFrom, io);
          if (treeRes.status === "error") return err(treeRes.error);
          if (treeRes.status === "ok") {
            const targetDir =
              remoteTo === "workdir" || remoteTo === "."
                ? globals.dir
                : resolve(io.cwd, remoteTo);
            const scanned = await scanDirectoryTree(targetDir);
            if (!scanned.ok) return scanned;
            const diff = diffTrees(treeRes.value.tree, scanned.value.tree);
            const toLabel =
              remoteTo === "workdir" || remoteTo === "." ? remoteTo : targetDir;
            const data = {
              bedstoneId: refsRes.value.bedstoneId,
              from: {
                label: remoteFrom,
                kind: "ref" as const,
                digest: refsRes.value.refs[remoteFrom]!,
              },
              to: {
                label: toLabel,
                kind: "workdir" as const,
              },
              diff,
            };
            return ok({
              data,
              human: formatDiffHuman(remoteFrom, toLabel, diff),
            });
          }
        }
      }
    }
  }

  const loadedRes = await loadRepoForRead(globals, io);
  if (!loadedRes.ok) return loadedRes;
  const { state } = loadedRes.value;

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

  return ok({
    data,
    human: formatDiffHuman(fromRes.value.label, toRes.value.label, diff),
  });
}
