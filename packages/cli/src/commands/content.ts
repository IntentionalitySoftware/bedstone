import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import {
  LIMITS,
  buildIntegrateInput,
  buildIntegratedStage,
  canonicalizeJcs,
  digestJson,
  disjointPaths,
  isTreePath,
  logLengthOf,
  ok,
  resolveTree,
  sha256Hex,
  treeDeltaBetween,
  utf8Encode,
  type FileTree,
  type IntegrateInput,
  type IntegrateOutput,
  type Integrator,
  type LogEntry,
  type TreeDelta,
} from "@bedstone/core";
import { command, readPairs, type Values } from "../args.js";
import type { Context } from "../context.js";
import { readInput } from "../files.js";
import { ALLOW_PRIVATE_KEYS, refusePrivateKey } from "../private-keys.js";
import { resolveDigest, resolveDigests, type Repo } from "../repo.js";
import { fail, reasonOf, type CliResult } from "../result.js";
import { overlayFiles, scanDirectory } from "../tree.js";
import { DELEGATED_SIGNING, SIGNING, SIGNING_USAGE, commonMembers, openForWrite, write, type ArtifactDraft } from "../write.js";

/** The default limit of a host on one blob (§21.6), checked before anything is uploaded. */
const MAX_REMOTE_BLOB_BYTES = 33_554_432;

const CONTENT = {
  ref: "text",
  from: "text",
  file: "list",
  remove: "csv",
  root: "text",
  entry: "list",
  "full-tree": "flag",
  delta: "flag",
  ...ALLOW_PRIVATE_KEYS,
} as const;
const CONTENT_USAGE = `(--from <dir> | --file [<path>=]<file>... | --remove <path>... | --entry [<type>=]<file>...)
       [--ref <name>] [--root <dir>] [--full-tree | --delta] [--allow-private-keys]`;

type ContentValues = Values<typeof CONTENT>;
type Blobs = ReadonlyMap<string, Uint8Array>;

function pathMetadataBytes(tree: FileTree): number {
  return Object.keys(tree).reduce((total, path) => total + utf8Encode(path).length + 102, 0);
}

type TreeForm = { readonly treeDigest: string } & ({ readonly tree: FileTree } | { readonly treeDelta: TreeDelta });

/**
 * Writes a tree in full or as a delta from its base, whichever is smaller (§21.3). `base` is
 * undefined for the first content of a ref, which is always written in full.
 */
async function writeTree(
  tree: FileTree,
  base: FileTree | undefined,
  { "full-tree": full, delta: forced }: Pick<ContentValues, "full-tree" | "delta">,
): Promise<CliResult<TreeForm>> {
  if (full && forced) return fail("--full-tree and --delta exclude each other");
  const digest = await digestJson(tree);
  if (!digest.ok) return digest;
  const treeDigest = digest.value;
  const fits =
    Object.keys(tree).length <= LIMITS.deltaTreeFiles && pathMetadataBytes(tree) <= LIMITS.deltaTreePathMetadataBytes;
  const treeDelta = base && fits ? treeDeltaBetween(base, tree) : undefined;
  if (forced && !treeDelta) {
    return fail(
      !base
        ? "The first content of a ref cannot be a delta"
        : fits
          ? "The tree does not differ from its base, so there is no delta to write"
          : "The tree is too large to be written as a delta",
    );
  }
  if (full || !treeDelta) return ok({ treeDigest, tree });
  const [whole, difference] = [canonicalizeJcs(tree), canonicalizeJcs(treeDelta)];
  if (!whole.ok) return whole;
  if (!difference.ok) return difference;
  return ok(forced || difference.value.length < whole.value.length ? { treeDigest, treeDelta } : { treeDigest, tree });
}

async function readEntries(context: Context, specs: readonly string[], allowPrivateKeys: boolean): Promise<CliResult<{ entries: readonly LogEntry[]; blobs: Blobs }>> {
  const entries: LogEntry[] = [];
  const blobs = new Map<string, Uint8Array>();
  for (const spec of specs) {
    const at = spec.indexOf("=");
    const path = at > 0 ? spec.slice(at + 1) : spec;
    const bytes = await readInput(context.io, path, "log entry");
    if (!bytes.ok) return bytes;
    const refused = refusePrivateKey(resolve(context.io.cwd, path), bytes.value, allowPrivateKeys);
    if (refused) return refused;
    const sha256 = await sha256Hex(bytes.value);
    blobs.set(sha256, bytes.value);
    entries.push({ sha256, size: bytes.value.length, ...(at > 0 ? { type: spec.slice(0, at) } : {}) });
  }
  return ok({ entries, blobs });
}

interface ReadContent {
  readonly content:
    | ({ readonly refMode: "tree" } & TreeForm)
    | { readonly refMode: "log"; readonly entries: readonly LogEntry[]; readonly entriesDigest: string };
  readonly blobs: Blobs;
}

/** Reads what a stage or a commit puts on a ref, in the mode of the ref. */
async function readContent(
  context: Context,
  repo: Repo,
  ref: string,
  baseDigest: string | undefined,
  values: ContentValues,
): Promise<CliResult<ReadContent>> {
  const established = repo.state.getRef(ref);
  const treeOptions = values.from !== undefined || values.file.length > 0 || values.remove !== undefined;
  if (established?.mode === "log") {
    if (treeOptions || values.entry.length === 0) return fail(`${ref} is a log ref: pass --entry [<type>=]<file>`);
    const read = await readEntries(context, values.entry, values["allow-private-keys"]);
    if (!read.ok) return read;
    const { entries, blobs } = read.value;
    const entriesDigest = await digestJson(entries);
    return entriesDigest.ok ? ok({ content: { refMode: "log", entries, entriesDigest: entriesDigest.value }, blobs }) : entriesDigest;
  }
  if (values.entry.length > 0) return fail(`${ref} is a tree ref: --entry appends to a log ref`);
  if (!treeOptions) return fail("Name the content with --from <dir>, --file <file>, or --remove <path>");
  const base = resolveTree(repo.state, baseDigest!);
  if (!base.ok) return base;
  const scanOptions = { allowPrivateKeys: values["allow-private-keys"], ...(repo.host ? { maxFileBytes: MAX_REMOTE_BLOB_BYTES } : {}) };
  const whole = values.from !== undefined ? await scanDirectory(resolve(context.io.cwd, values.from), scanOptions) : ok({ tree: base.value, blobs: new Map() as Blobs });
  if (!whole.ok) return whole;
  const overlaid = await overlayFiles(whole.value.tree, {
    files: values.file,
    removals: values.remove ?? [],
    root: resolve(context.io.cwd, values.root ?? "."),
    cwd: context.io.cwd,
    ...scanOptions,
  });
  if (!overlaid.ok) return overlaid;
  const { tree } = overlaid.value;
  const unchanged = treeDeltaBetween(base.value, tree) === undefined;
  if (unchanged) context.warn("Warning: the tree is the same as its base");
  const form = await writeTree(tree, established?.head !== undefined ? base.value : undefined, values);
  if (!form.ok) return form;
  return ok({ content: { refMode: "tree", ...form.value }, blobs: new Map([...whole.value.blobs, ...overlaid.value.blobs]) });
}

function formOf(content: object): Readonly<Record<string, unknown>> {
  const { treeDigest, entriesDigest } = content as { treeDigest?: string; entriesDigest?: string };
  return {
    ...(treeDigest !== undefined ? { treeDigest, form: "treeDelta" in content ? "treeDelta" : "tree" } : {}),
    ...(entriesDigest !== undefined ? { entriesDigest } : {}),
  };
}

export const stage = command({
  summary: "Propose content for a ref",
  usage: `stage ${CONTENT_USAGE}
       [--base <digest>] [--source-stage <digest>]... [--summary <text>] [--stage-id <id>] [--ttl-ms <ms>]
       [--delegation <digest>] ${SIGNING_USAGE}`,
  options: {
    ...CONTENT,
    ...DELEGATED_SIGNING,
    base: "text",
    "source-stage": "csv",
    summary: "text",
    message: "text",
    "stage-id": "text",
    "ttl-ms": "integer",
  },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("stage takes no arguments, only options");
    const opened = await openForWrite(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const targetRef = values.ref ?? "main";
    const head = repo.state.getRef(targetRef)?.head;
    const base = values.base !== undefined ? await resolveDigest({ repo }, values.base) : ok(head ?? repo.state.getRef("main")!.head!);
    if (!base.ok) return base;
    const sources = await resolveDigests({ repo }, values["source-stage"] ?? []);
    if (!sources.ok) return sources;
    const read = await readContent(context, repo, targetRef, base.value, values);
    if (!read.ok) return read;
    const draft = {
      ...commonMembers(context, repo, values["signed-at"]),
      kind: "stage",
      targetRef,
      baseCommit: base.value,
      ...read.value.content,
      ...(sources.value.length > 0 ? { sourceStages: sources.value } : {}),
      summary: values.summary ?? values.message ?? "",
      ...(values["stage-id"] !== undefined ? { stageId: values["stage-id"] } : {}),
      ...(values["ttl-ms"] !== undefined ? { ttlMs: values["ttl-ms"] } : {}),
    } as ArtifactDraft;
    return write(context, repo, values, draft, read.value.blobs, { targetRef, baseCommit: base.value, ...formOf(read.value.content) });
  },
});

export const commit = command({
  summary: "Put content on a ref directly, where the policy allows it",
  usage: `commit ${CONTENT_USAGE}
       [--parent <digest>]... [--message <text>] [--trailer <name>=<value>]... ${SIGNING_USAGE}`,
  options: { ...CONTENT, ...SIGNING, parent: "csv", message: "text", trailer: "list" },
  async run(context, values, positionals) {
    if (positionals.length > 0) return fail("commit takes no arguments, only options");
    const trailers = readPairs(values.trailer, "trailer");
    if (!trailers.ok) return trailers;
    const opened = await openForWrite(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const { state } = repo;
    const ref = values.ref ?? "main";
    const established = state.getRef(ref);
    const named = await resolveDigests({ repo }, values.parent ?? []);
    if (!named.ok) return named;
    const branchPoint = established?.mode === "log" ? [] : [state.getRef("main")!.head!];
    const first = established?.head !== undefined ? [established.head] : named.value.length > 0 ? [] : branchPoint;
    const parents = [...new Set([...first, ...named.value])];
    const read = await readContent(context, repo, ref, parents[0], values);
    if (!read.ok) return read;
    const { content, blobs } = read.value;
    const draft = {
      ...commonMembers(context, repo, values["signed-at"]),
      kind: "commit",
      ref,
      parents,
      ...content,
      ...(content.refMode === "log" ? { logLength: logLengthOf(state, ref) + content.entries.length } : {}),
      message: values.message ?? "",
      ...(trailers.value ? { trailers: trailers.value } : {}),
    } as ArtifactDraft;
    return write(context, repo, values, draft, blobs, { ref, parents, ...formOf(content) });
  },
});

/** Loads the integrator that `--with` names: the one core ships, or the default export of a local module. */
async function loadIntegrator({ io }: Context, name: string | undefined): Promise<CliResult<Integrator>> {
  if (name === undefined || name === disjointPaths.name) return ok(disjointPaths);
  if (!/[/\\]|\.[cm]?js$/.test(name)) return fail(`Unknown integrator "${name}" (use ${disjointPaths.name}, or the path of a module)`);
  try {
    const module = (await import(pathToFileURL(resolve(io.cwd, name)).href)) as { readonly default?: Partial<Integrator> };
    const integrator = module.default;
    return typeof integrator?.integrate === "function" && typeof integrator.name === "string"
      ? ok(integrator as Integrator)
      : fail(`The default export of "${name}" is not an integrator: { name, integrate(input) }`);
  } catch (cause) {
    return fail(`Cannot load the integrator "${name}": ${reasonOf(cause)}`);
  }
}

async function runIntegrator(integrator: Integrator, input: IntegrateInput): Promise<CliResult<IntegrateOutput>> {
  try {
    return await integrator.integrate(input);
  } catch (cause) {
    return fail(`The integrator "${integrator.name}" failed: ${reasonOf(cause)}`);
  }
}

/** An integrator is not trusted to return well-formed output just because it ran. */
async function checkOutput(output: IntegrateOutput): Promise<CliResult<Blobs>> {
  const badPath = Object.keys(output.tree).find((path) => !isTreePath(path));
  if (badPath !== undefined) return fail(`The integrator returned the path "${badPath}", which no tree can hold`);
  const blobs = new Map(Object.entries(output.newBlobs ?? {}));
  for (const [sha256, bytes] of blobs) {
    if (!(bytes instanceof Uint8Array) || (await sha256Hex(bytes)) !== sha256) {
      return fail(`The integrator returned other bytes for blob ${sha256}`);
    }
  }
  return ok(blobs);
}

export const integrate = command({
  summary: "Merge stages onto the current head as one integrated stage",
  usage: `integrate <stage>... [--with <integrator>] [--ref <name>] [--summary <text>] [--ttl-ms <ms>]
       [--full-tree | --delta] [--dry-run] ${SIGNING_USAGE}`,
  options: { ...DELEGATED_SIGNING, with: "text", ref: "text", summary: "text", "ttl-ms": "integer", "full-tree": "flag", delta: "flag", "dry-run": "flag" },
  async run(context, values, positionals) {
    if (positionals.length === 0) return fail("Name the stages to integrate");
    const integrator = await loadIntegrator(context, values.with);
    if (!integrator.ok) return integrator;
    const opened = await openForWrite(context);
    if (!opened.ok) return opened;
    const repo = opened.value;
    const { state } = repo;
    const stages = await resolveDigests({ repo }, positionals);
    if (!stages.ok) return stages;
    const first = state.getEntry(stages.value[0]!)?.artifact;
    const ref = values.ref ?? (first?.kind === "stage" ? first.targetRef : "main");
    const input = buildIntegrateInput(state, ref, stages.value, repo.blobs);
    if (!input.ok) return input;
    const integrated = await runIntegrator(integrator.value, input.value);
    if (!integrated.ok) return integrated;
    const { sourceStages, conflicts, conflictRecord } = integrated.value;
    const blobs = await checkOutput(integrated.value);
    if (!blobs.ok) return blobs;
    const report = { integrator: integrator.value.name, targetRef: ref, sourceStages, conflicts, ...(conflictRecord ? { conflictRecord } : {}) };
    const conflictLines = conflicts.map(({ path, reason, stageDigests }) => `  conflict: ${path} (${reason}) in ${stageDigests.join(", ")}`);
    if (sourceStages.length === 0 || values["dry-run"]) {
      return ok({
        value: report,
        lines: [`${integrator.value.name} can integrate ${sourceStages.length} of ${stages.value.length} stages onto ${ref}`, ...conflictLines],
        exitCode: sourceStages.length === 0 ? 1 : 0,
      });
    }
    const draft = await buildIntegratedStage(state, ref, integrated.value, {
      signedAt: values["signed-at"] ?? context.io.now(),
      summary: values.summary ?? `Integrate ${sourceStages.length} stages`,
      ...(values["ttl-ms"] !== undefined ? { ttlMs: values["ttl-ms"] } : {}),
    });
    if (!draft.ok) return draft;
    const { tree, treeDigest: _, ...rest } = draft.value;
    const form = await writeTree(tree!, input.value.head.tree, values);
    if (!form.ok) return form;
    const written = await write(context, repo, values, { ...rest, ...form.value } as ArtifactDraft, blobs.value, { ...report, ...formOf(form.value) });
    return written.ok ? ok({ ...written.value, lines: [...written.value.lines, ...conflictLines] }) : written;
  },
});
