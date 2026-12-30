import {
  err,
  FORMAT_VERSION,
  ok,
  type NoteManifestUnsigned,
} from "@bedstone/core";
import { resolveArtifactDigestPrefix, type CliIo } from "../io.js";
import { fetchRemoteStateWithoutTrees } from "../remote.js";
import {
  loadRepoForRead,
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

export async function runNotesCommand(
  args: readonly string[],
  baseGlobals: GlobalOptions,
  io: CliIo,
): Promise<CommandResult> {
  const first = args[0];
  let sub = "list";
  let rest = args;
  if (first === "list" || first === "show" || first === "add") {
    sub = first;
    rest = args.slice(1);
  }

  if (sub === "list") {
    const parsed = parseCommandArgs(rest, {
      tag: { type: "string" },
      target: { type: "string" },
    });
    if (!parsed.ok) return parsed;
    const { values } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);
    let bedstoneId: string;
    let notes: import("@bedstone/core").NoteProjection[];
    let loadedState: import("@bedstone/core").VerifiedRepoState | null = null;
    if (globals.remote && globals.expectedBedstoneId === undefined) {
      const st = await fetchRemoteStateWithoutTrees(globals.remote, io);
      if (st.status === "error") return err(st.error);
      if (st.status === "ok") {
        bedstoneId = st.value.bedstoneId;
        notes = [...st.value.notes];
      } else {
        const loaded = await loadRepoForRead(globals, io);
        if (!loaded.ok) return loaded;
        loadedState = loaded.value.state;
        bedstoneId = loadedState.bedstoneId;
        notes = [...loadedState.notes];
      }
    } else {
      const loaded = await loadRepoForRead(globals, io);
      if (!loaded.ok) return loaded;
      loadedState = loaded.value.state;
      bedstoneId = loadedState.bedstoneId;
      notes = [...loadedState.notes];
    }

    if (typeof values["tag"] === "string") {
      const tag = values["tag"];
      notes = notes.filter((n) => n.tags.includes(tag));
    }
    if (typeof values["target"] === "string") {
      const targetQuery = values["target"];
      const targetDigest = loadedState
        ? (() => {
            const resolved = resolveArtifactDigestPrefix(loadedState, targetQuery);
            return resolved.ok ? resolved.digest : targetQuery;
          })()
        : targetQuery;
      notes = notes.filter((n) =>
        n.targetDigests.some((d) => d === targetDigest || d.startsWith(targetQuery)),
      );
    }

    const data = {
      bedstoneId,
      count: notes.length,
      notes,
    };
    const human =
      notes.length === 0
        ? "(no notes)"
        : notes
            .map(
              (n) =>
                `${n.digest.slice(0, 12)} ${n.title ? `[${n.title}] ` : ""}${n.body}${n.tags.length ? ` (#${n.tags.join(", #")})` : ""}`,
            )
            .join("\n");
    return ok({ data, human });
  }

  if (sub === "show") {
    const parsed = parseCommandArgs(rest, {});
    if (!parsed.ok) return parsed;
    const { values, positionals } = parsed.value;
    const globals = mergeGlobalOptions(baseGlobals, values, io);
    const query = positionals[0];
    if (!query) {
      return err({
        code: "InvalidManifest",
        message: "notes show requires a <note_digest>",
      });
    }
    const loaded = await loadRepoForRead(globals, io);
    if (!loaded.ok) return loaded;
    const resolved = resolveArtifactDigestPrefix(loaded.value.state, query);
    if (!resolved.ok) return err(resolved.error);
    const note = loaded.value.state.notes.find((n) => n.digest === resolved.digest);
    if (!note) {
      return err({
        code: "BindingMismatch",
        message: `Note "${query}" not found`,
        actual: query,
      });
    }
    const data = {
      bedstoneId: loaded.value.state.bedstoneId,
      note,
    };
    const human = [
      `Note ${note.digest}`,
      ...(note.title ? [`  title:   ${note.title}`] : []),
      `  authors: ${note.authorIds.join(", ")}`,
      ...(note.delegation
        ? [
            `  delegation: issuer=${note.delegation.issuerId} delegate=${note.delegation.delegateId} cert=${note.delegation.certDigest.slice(0, 12)}`,
          ]
        : []),
      ...(note.tags.length > 0 ? [`  tags:    ${note.tags.join(", ")}`] : []),
      ...(note.targetDigests.length > 0
        ? [`  targets: ${note.targetDigests.join(", ")}`]
        : []),
      `  body:    ${note.body}`,
    ].join("\n");
    return ok({ data, human });
  }

  // add
  const parsed = parseCommandArgs(rest, {
    title: { type: "string" },
    body: { type: "string", short: "m" },
    tag: { type: "string", multiple: true },
    target: { type: "string", multiple: true },
    key: { type: "string", multiple: true },
    cert: { type: "string" },
    "signature-file": { type: "string", multiple: true },
    parent: { type: "string" },
    "policy-ref": { type: "string" },
    "signed-at": { type: "string" },
  });
  if (!parsed.ok) return parsed;
  const { values, positionals } = parsed.value;
  const globals = mergeGlobalOptions(baseGlobals, values, io);

  const body =
    typeof values["body"] === "string" ? values["body"] : positionals[0];
  if (!body || body.length === 0) {
    return err({
      code: "InvalidManifest",
      message: "notes add requires --body <text> (or positional text)",
    });
  }
  const title = typeof values["title"] === "string" ? values["title"] : undefined;
  const tags = parseCommaOrRepeatList(values["tag"]);
  const signedAtRes = parseIntFlag(values["signed-at"], "signed-at", 0);
  if (!signedAtRes.ok) return signedAtRes;

  const repoRes = await loadRepoForWrite(globals, io);
  if (!repoRes.ok) return repoRes;
  const repo = repoRes.value;
  const state = repo.state;

  const targetDigests: string[] = [];
  for (const t of parseCommaOrRepeatList(values["target"])) {
    const resolved = resolveArtifactDigestPrefix(state, t);
    if (!resolved.ok) return err(resolved.error);
    targetDigests.push(resolved.digest);
  }

  let parentDigest = state.refs["main"] ?? state.inceptionDigest;
  if (typeof values["parent"] === "string") {
    const resolved = resolveArtifactDigestPrefix(state, values["parent"]);
    if (!resolved.ok) return err(resolved.error);
    parentDigest = resolved.digest;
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

  const unsigned: NoteManifestUnsigned = {
    format: FORMAT_VERSION,
    kind: "note",
    bedstone_id: state.bedstoneId,
    policy_ref: policyRef,
    parents: [parentDigest],
    signed_at: signedAtRes.value ?? io.now(),
    ...(title !== undefined ? { title } : {}),
    body,
    ...(targetDigests.length > 0 ? { target_digests: targetDigests } : {}),
    ...(tags.length > 0 ? { tags } : {}),
  };

  const committed = await signAndCommitArtifact({
    unsigned,
    keySpecs: parseCommaOrRepeatList(values["key"]),
    signatureFiles: parseStringList(values["signature-file"]),
    ...(typeof values["cert"] === "string" ? { certPath: values["cert"] } : {}),
    repo,
    globals,
    io,
  });
  if (!committed.ok) return committed;

  const note = committed.value.state.notes.find(
    (n) => n.digest === committed.value.digest,
  )!;
  const data = {
    bedstoneId: state.bedstoneId,
    digest: committed.value.digest,
    signers: committed.value.signers,
    ...(committed.value.delegation !== undefined
      ? { delegation: committed.value.delegation }
      : {}),
    note,
  };
  const human = `Appended note ${committed.value.digest}${title ? ` ("${title}")` : ""}`;
  return ok({ data, human });
}
