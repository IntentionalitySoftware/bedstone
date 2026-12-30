import { ARTIFACT_KINDS, err, ok, type ArtifactKind, type SignedArtifact } from "@bedstone/core";
import type { CliIo } from "../io.js";
import { fetchRemoteHistory } from "../remote.js";
import {
  loadRepoForRead,
  mergeGlobalOptions,
  parseCommaOrRepeatList,
  parseCommandArgs,
  parseIntFlag,
  type CommandResult,
  type GlobalOptions,
} from "./common.js";

const KIND_SET = new Set<string>(ARTIFACT_KINDS);

function artifactRef(artifact: SignedArtifact): string | undefined {
  if ("ref" in artifact) return artifact.ref;
  if (artifact.kind === "stage") return artifact.target_ref;
  return undefined;
}

function artifactSummary(artifact: SignedArtifact): string | undefined {
  switch (artifact.kind) {
    case "inception":
      return `inception rp_id=${artifact.rp_id}`;
    case "policy":
      return artifact.reason ?? `policy update on ${artifact.ref}`;
    case "commit":
      return artifact.message;
    case "stage":
      return artifact.summary;
    case "promote":
      return artifact.message ?? `promote ${artifact.stage_digest.slice(0, 12)} -> ${artifact.ref}`;
    case "ticket_delta":
      return `ticket ${artifact.ticket_id}${artifact.status ? ` [${artifact.status}]` : ""}${artifact.title ? `: ${artifact.title}` : ""}`;
    case "note":
      return artifact.title ?? artifact.body.slice(0, 72);
    case "alert":
      return `[${artifact.severity}] ${artifact.code}: ${artifact.message}`;
    case "approval":
      return `${artifact.decision} ${artifact.target_digest.slice(0, 12)}`;
  }
}

export async function runLogCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const parsed = parseCommandArgs(args, {
    kind: { type: "string", multiple: true },
    ref: { type: "string" },
    limit: { type: "string", short: "n" },
    reverse: { type: "boolean" },
  });
  if (!parsed.ok) return parsed;

  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const kinds = parseCommaOrRepeatList(values["kind"]);
  for (const k of kinds) {
    if (!KIND_SET.has(k)) {
      return err({
        code: "InvalidManifest",
        message: `Unknown artifact kind "${k}" (expected one of: ${ARTIFACT_KINDS.join(", ")})`,
      });
    }
  }
  const kindList = kinds as ArtifactKind[];
  const kindFilter = kindList.length > 0 ? new Set<ArtifactKind>(kindList) : null;

  const limitRes = parseIntFlag(values["limit"], "limit", 1);
  if (!limitRes.ok) return limitRes;
  const limit = limitRes.value;

  const refFilter = typeof values["ref"] === "string" ? values["ref"] : undefined;
  const reverse = values["reverse"] === true;

  if (globals.remote && globals.expectedBedstoneId === undefined) {
    const historyOutcome = await fetchRemoteHistory(
      globals.remote,
      {
        ...(refFilter !== undefined ? { ref: refFilter } : {}),
        ...(kindList.length > 0 ? { kinds: kindList } : {}),
        ...(limit !== undefined ? { limit } : {}),
        reverse,
      },
      io,
    );
    if (historyOutcome.status === "error") {
      return err(historyOutcome.error);
    }
    if (historyOutcome.status === "ok") {
      const h = historyOutcome.value;
      const data = {
        bedstoneId: h.bedstoneId,
        totalArtifacts: h.totalArtifacts,
        count: h.count,
        entries: h.entries,
        ...(h.nextCursor !== null ? { nextCursor: h.nextCursor } : {}),
      };
      const human =
        h.entries.length === 0
          ? "(no matching artifacts)"
          : h.entries
              .map(
                (e) =>
                  `#${e.seq} ${e.digest.slice(0, 12)} [${e.kind}]${e.ref ? ` (${e.ref})` : ""} by ${e.signers.join(",")}${e.delegation ? ` (delegated by ${e.delegation.issuerId})` : ""} — ${e.summary ?? ""}`,
              )
              .join("\n");
      return ok({ data, human });
    }
    // route_unavailable -> clean fallback to GET /bundle
  }

  const loadedRes = await loadRepoForRead(globals, io, positionals[0]);
  if (!loadedRes.ok) return loadedRes;

  const { state } = loadedRes.value;

  // If filtering by --ref, compute ancestor set of ref head as well as direct ref/target_ref matches
  let refAncestors: Set<string> | null = null;
  if (refFilter !== undefined) {
    refAncestors = new Set<string>();
    const head = state.refs[refFilter];
    if (head) {
      const stack = [head];
      while (stack.length > 0) {
        const cur = stack.pop()!;
        if (refAncestors.has(cur)) continue;
        refAncestors.add(cur);
        const item = state.artifactByDigest[cur];
        if (item && item.artifact.kind !== "inception") {
          for (const p of item.artifact.parents) {
            stack.push(p);
          }
        }
      }
    }
  }

  let items = [...state.artifacts];
  if (!reverse) {
    items.reverse(); // newest-first by default; --reverse gives oldest-first
  }

  if (kindFilter) {
    items = items.filter((e) => kindFilter.has(e.artifact.kind));
  }
  if (refFilter !== undefined) {
    items = items.filter((e) => {
      const directRef = artifactRef(e.artifact);
      if (directRef === refFilter) return true;
      return refAncestors !== null && refAncestors.has(e.digest);
    });
  }
  if (limit !== undefined) {
    items = items.slice(0, limit);
  }

  const entries = items.map((e) => {
    const a = e.artifact;
    const ref = artifactRef(a);
    const summary = artifactSummary(a);
    return {
      seq: e.seq,
      digest: e.digest,
      kind: a.kind,
      signedAt: a.signed_at,
      parents: a.kind === "inception" ? [] : [...a.parents],
      ...("policy_ref" in a && a.policy_ref !== undefined
        ? { policyRef: a.policy_ref }
        : {}),
      ...(ref !== undefined ? { ref } : {}),
      ...(a.kind === "stage" ? { stageId: a.stage_id, baseCommit: a.base_commit } : {}),
      ...(a.kind === "promote" ? { stageDigest: a.stage_digest } : {}),
      ...(a.kind === "ticket_delta" ? { ticketId: a.ticket_id } : {}),
      ...(summary !== undefined ? { summary } : {}),
      signers: [...e.verifiedSigners],
      ...(e.delegation !== undefined ? { delegation: e.delegation } : {}),
    };
  });

  const data = {
    bedstoneId: state.bedstoneId,
    totalArtifacts: state.artifacts.length,
    count: entries.length,
    entries,
  };

  const human =
    entries.length === 0
      ? "(no matching artifacts)"
      : entries
          .map(
            (e) =>
              `#${e.seq} ${e.digest.slice(0, 12)} [${e.kind}]${e.ref ? ` (${e.ref})` : ""} by ${e.signers.join(",")}${e.delegation ? ` (delegated by ${e.delegation.issuerId})` : ""} — ${e.summary ?? ""}`,
          )
          .join("\n");

  return ok({ data, human });
}
