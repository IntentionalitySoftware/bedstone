import {
  canonicalizeJcs,
  decodeBundle,
  isDigest,
  isRefName,
  ok,
  verifyBundle,
  type BlobSource,
  type CheckpointPin,
  type ExplainSource,
  type JsonValue,
  type PlacedCheckpoint,
  type RepositoryState,
  type Subject,
  type Timeline,
  type VerifiedBundle,
  type VerifyBundleOptions,
} from "@bedstone/core";
import type { Context } from "./context.js";
import { readInput, parseJsonObject, readRegularFile, writeFileAtomic } from "./files.js";
import { RemoteHost, type Query } from "./remote.js";
import { Failed, fail, type CliResult, type Output } from "./result.js";
import { openStore, type OpenStore } from "./store.js";

/** A verified log, wherever it came from. */
export interface Repo {
  readonly source: ExplainSource;
  readonly state: RepositoryState;
  readonly logId: string;
  readonly lastSeq: number;
  readonly blobs: BlobSource;
  readonly checkpoints: readonly PlacedCheckpoint[];
  readonly store?: OpenStore;
  readonly host?: RemoteHost;
}

/** Decodes and verifies a full bundle. Its blobs are checked when it carries them. */
export async function verifyFullBundle(bytes: Uint8Array, options: VerifyBundleOptions = {}): Promise<CliResult<VerifiedBundle>> {
  const decoded = await decodeBundle(bytes);
  if (!decoded.ok) return decoded;
  return verifyBundle(decoded.value, { verifyBlobs: decoded.value.header.blobs === "all", ...options });
}

function repoOfBundle(source: ExplainSource, { state, bundle }: VerifiedBundle, host?: RemoteHost): Repo {
  const { logId, toSeq } = bundle.header;
  return {
    source,
    state,
    logId,
    lastSeq: toSeq,
    blobs: host?.blobs ?? bundle.blobs,
    checkpoints: bundle.checkpoints,
    ...(host ? { host } : {}),
  };
}

export async function openBundle(context: Context, path: string): Promise<CliResult<Repo>> {
  const bytes = await readInput(context.io, path, "bundle");
  if (!bytes.ok) return bytes;
  const verified = await verifyFullBundle(bytes.value, { expectedId: context.globals.expectedId });
  return verified.ok ? ok(repoOfBundle("bundle", verified.value)) : verified;
}

export function openHost({ globals, io }: Context): CliResult<RemoteHost> {
  return globals.remote ? RemoteHost.open(globals.remote, io) : fail("This command needs --remote <url>");
}

export interface OpenOptions {
  /** Asks a host for every checkpoint after this version with its log, and not only for the latest (§16.6). */
  readonly checkpointsAfter?: number;
}

/** A verified copy of the log that the options name. The blobs of a remote one are fetched when they are read. */
export async function openRepo(context: Context, { checkpointsAfter }: OpenOptions = {}): Promise<CliResult<Repo>> {
  const { bundle, remote, dir, expectedId } = context.globals;
  if (bundle !== undefined) return openBundle(context, bundle);
  if (remote) {
    const host = openHost(context);
    if (!host.ok) return host;
    const bytes = await host.value.getBytes("/bundle", { blobs: "none", checkpointsAfter });
    if (!bytes.ok) return bytes;
    const verified = await verifyFullBundle(bytes.value, { expectedId });
    return verified.ok ? ok(repoOfBundle("remote", verified.value, host.value)) : verified;
  }
  const store = await openStore(dir, expectedId);
  if (!store.ok) return store;
  if (!store.value) return fail(`There is no Bedstone repository in "${dir}" (run \`bedstone init\` or \`bedstone sync\` first)`);
  const { state, logId, lastSeq, blobs, checkpoints } = store.value;
  return ok({ source: "local", state, logId, lastSeq, blobs, checkpoints, store: store.value });
}

/** What a read command reads from: a verified log, or a host that computes the answer. */
export type Reader = { readonly repo: Repo; readonly host?: undefined } | { readonly host: RemoteHost; readonly repo?: undefined };

/**
 * Opens what a read command reads. A host is asked for its own answer unless the caller wants
 * evidence: `--verify-remote`, or `--expected-id`, which a host could simply claim to match.
 */
export async function openReader(context: Context, options: OpenOptions = {}): Promise<CliResult<Reader>> {
  const { remote, verifyRemote, expectedId } = context.globals;
  if (remote && !verifyRemote && expectedId === undefined) {
    const host = openHost(context);
    return host.ok ? ok({ host: host.value }) : host;
  }
  const repo = await openRepo(context, options);
  return repo.ok ? ok({ repo: repo.value }) : repo;
}

const PREFIX = /^[0-9a-f]{4,63}$/;

async function digestsWithPrefix(reader: Reader, prefix: string): Promise<CliResult<readonly string[]>> {
  if (reader.repo) return ok([...reader.repo.state.entries.keys()].filter((digest) => digest.startsWith(prefix)));
  const found: string[] = [];
  for (let sinceSeq: number | undefined = 0; sinceSeq !== undefined; ) {
    const page = await reader.host.get("/timeline", { sinceSeq, limit: 1000 });
    if (!page.ok) return page;
    const { entries, nextSinceSeq } = page.value as unknown as Timeline;
    found.push(...entries.map(({ digest }) => digest).filter((digest) => digest.startsWith(prefix)));
    if (nextSinceSeq !== undefined && nextSinceSeq <= sinceSeq) return fail("The timeline of the host does not advance");
    sinceSeq = nextSinceSeq;
  }
  return ok(found);
}

async function headOf(reader: Reader, ref: string): Promise<CliResult<string>> {
  let head = reader.repo?.state.getRef(ref)?.head;
  if (reader.host) {
    const refs = await reader.host.get("/refs");
    if (!refs.ok) return refs;
    const listed = (refs.value as unknown as { refs: readonly { ref: string; head?: string }[] }).refs;
    head = listed.find((entry) => entry.ref === ref)?.head;
  }
  return head !== undefined ? ok(head) : { ok: false, error: { code: "NotFound", message: `Ref ${ref} has no head`, ref } };
}

/** Reads a digest, a unique prefix of one (§21.3), or `ref:<name>` for the head of a ref. */
export async function resolveDigest(reader: Reader, text: string): Promise<CliResult<string>> {
  const isWhole: boolean = isDigest(text);
  if (isWhole) return ok(text);
  if (text.startsWith("ref:")) return headOf(reader, text.slice("ref:".length));
  if (!PREFIX.test(text)) return fail(`"${text}" is not a digest, a prefix of 4 to 63 hex characters, or ref:<name>`);
  const found = await digestsWithPrefix(reader, text);
  if (!found.ok) return found;
  const [only, ...others] = found.value;
  if (only === undefined) return fail(`No artifact has a digest that begins with "${text}"`);
  return others.length === 0 ? ok(only) : fail(`"${text}" is ambiguous: ${found.value.length} digests begin with it`);
}

export async function resolveDigests(reader: Reader, texts: readonly string[]): Promise<CliResult<readonly string[]>> {
  const digests: string[] = [];
  for (const text of texts) {
    const digest = await resolveDigest(reader, text);
    if (!digest.ok) return digest;
    digests.push(digest.value);
  }
  return ok(digests);
}

/** Reads `<digest>` or `--ref <name>`, of which there must be exactly one. */
export async function resolveSubject(reader: Reader, text: string | undefined, ref: string | undefined): Promise<CliResult<Subject>> {
  if ((text === undefined) === (ref === undefined)) return fail("Name one artifact: either <digest> or --ref <name>");
  if (ref !== undefined) return isRefName(ref) ? ok({ ref }) : fail(`"${ref}" is not a ref name`);
  const digest = await resolveDigest(reader, text!);
  return digest.ok ? ok({ digest: digest.value }) : digest;
}

/** Answers a read from the route that serves it, or from the function of core behind that route. */
export async function answer<T>(
  reader: Reader,
  route: { readonly path: string; readonly query?: Query },
  compute: (repo: Repo) => CliResult<T> | Promise<CliResult<T>>,
  render: (value: T) => readonly string[] = renderValue,
): Promise<CliResult<Output>> {
  const value = reader.repo ? await compute(reader.repo) : ((await reader.host.get(route.path, route.query)) as CliResult<T>);
  if (!value.ok) return value;
  try {
    return ok({ value: value.value, lines: render(inCanonicalOrder(value.value)) });
  } catch (cause) {
    // Only the members that commands compute with were checked. The text for people needs more of them.
    if (reader.host && cause instanceof TypeError) return fail(`Unexpected response from GET ${route.path}`);
    throw cause;
  }
}

/** Orders the members of every object, so that text for people does not depend on who built the value. */
export function inCanonicalOrder<T>(value: T): T {
  const canonical = canonicalizeJcs(value);
  if (!canonical.ok) throw new Failed(canonical.error);
  return JSON.parse(canonical.value) as T;
}

/** Drops the members that are undefined. Core rejects options with members it does not expect. */
export function defined<T extends object>(value: T): { [K in keyof T]?: Exclude<T[K], undefined> } {
  return Object.fromEntries(Object.entries(value).filter(([, member]) => member !== undefined)) as never;
}

/** Lays a value out as indented `name: value` lines. */
export function renderValue(value: unknown, indent = ""): readonly string[] {
  if (value === null || typeof value !== "object") return [`${indent}${String(value)}`];
  const isEmpty = (member: unknown): boolean => Object.keys(member as object).length === 0;
  if (Array.isArray(value)) {
    if (value.length === 0) return [`${indent}(none)`];
    return value.flatMap((item) => {
      const [first = "", ...rest] = renderValue(item, `${indent}  `);
      return [`${indent}- ${first.slice(indent.length + 2)}`, ...rest];
    });
  }
  return Object.entries(value).flatMap(([name, member]) => {
    if (member === undefined) return [];
    if (member === null || typeof member !== "object") return [`${indent}${name}: ${String(member)}`];
    if (isEmpty(member)) return [`${indent}${name}: (none)`];
    return [`${indent}${name}:`, ...renderValue(member, `${indent}  `)];
  });
}

/** Two values are the same JSON value. */
export function sameJson(a: unknown, b: unknown): boolean {
  const [left, right] = [canonicalizeJcs(a), canonicalizeJcs(b)];
  return left.ok && right.ok && left.value === right.value;
}

export async function readPin(path: string): Promise<CliResult<CheckpointPin | undefined>> {
  const file = await readRegularFile(path, "checkpoint pin file");
  if (!file.ok || !file.value) return file as CliResult<undefined>;
  const parsed = parseJsonObject(file.value.bytes, "checkpoint pin file");
  return parsed.ok ? ok(parsed.value as unknown as CheckpointPin) : parsed;
}

export async function writePin(path: string, pin: CheckpointPin): Promise<CliResult<string>> {
  return writeFileAtomic(path, `${JSON.stringify(pin, null, 2)}\n`, { label: "checkpoint pin file" });
}

export type { JsonValue };
