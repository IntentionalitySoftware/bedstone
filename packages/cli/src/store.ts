import { chmod, lstat, mkdir, open } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import {
  bytesToHex,
  canonicalizeJcs,
  computeStateFingerprint,
  isDigest,
  namedBlobs,
  ok,
  parseStrictJson,
  sha256Hex,
  utf8Decode,
  verifyRepository,
  type Artifact,
  type BlobSource,
  type CheckpointPin,
  type LogItem,
  type PlacedCheckpoint,
  type RepositoryState,
  type VerifiedEntry,
} from "@bedstone/core";
import { parseJsonObject, readRegularFile, writeFileAtomic } from "./files.js";
import { Failed, errnoOf, fail, reasonOf, type CliResult, type Failure } from "./result.js";

export const STORE_DIR = ".bedstone";

export interface StorePaths {
  readonly root: string;
  /** The header of the store, then one artifact record for each line. */
  readonly log: string;
  readonly blobs: string;
  readonly keys: string;
  readonly config: string;
}

/** `dir` is the directory that holds `.bedstone`, or `.bedstone` itself. */
export function storePaths(dir: string): StorePaths {
  const base = resolve(dir);
  const root = basename(base) === STORE_DIR ? base : join(base, STORE_DIR);
  return {
    root,
    log: join(root, "log.ndjson"),
    blobs: join(root, "blobs"),
    keys: join(root, "keys"),
    config: join(root, "config.json"),
  };
}

/** The first line of a store. It shares a file with the log, so that a sync replaces both in one step. */
interface StoreHeader {
  readonly type: "store";
  readonly version: "0.3";
  readonly repoId: string;
  readonly logId: string;
  /** With `logId`, the sync cursor (§16.1). A store that numbers its own log can be ahead of it. */
  readonly lastSeq: number;
  /** Whether the numbering belongs to another host, so that only `sync` may add to the log. */
  readonly mirror: boolean;
  /** The fingerprint at the cursor of a mirror, which its next delta must start from. */
  readonly stateFingerprint?: string;
  readonly pinnedCheckpoint?: CheckpointPin;
  readonly checkpoints: readonly PlacedCheckpoint[];
}

export interface OpenStore extends Pick<StoreHeader, "logId" | "lastSeq" | "mirror" | "pinnedCheckpoint" | "checkpoints"> {
  readonly paths: StorePaths;
  readonly state: RepositoryState;
  readonly blobs: BlobSource;
  /** The size of the log file when it was read. */
  readonly logBytes: number;
}

/** Blobs in a directory, by digest. */
class BlobDirectory implements BlobSource {
  constructor(private readonly directory: string) {}

  async get(sha256: string): Promise<Uint8Array | undefined> {
    if (!isDigest(sha256)) return undefined;
    const file = await readRegularFile(join(this.directory, sha256), "blob");
    if (!file.ok) throw new Failed(file.error);
    if (!file.value) return undefined;
    if ((await sha256Hex(file.value.bytes)) !== sha256) {
      throw new Failed({ code: "DigestMismatch", message: `The stored bytes of blob ${sha256} do not match it` });
    }
    return file.value.bytes;
  }
}

async function ensureDirectory(path: string, mode?: number): Promise<CliResult<void>> {
  try {
    if ((await lstat(path)).isSymbolicLink()) return fail(`Refusing to use the store through the symlink "${path}"`);
  } catch (cause) {
    if (errnoOf(cause) !== "ENOENT") return fail(`Cannot inspect "${path}": ${reasonOf(cause)}`);
  }
  try {
    await mkdir(path, { recursive: true, ...(mode !== undefined ? { mode } : {}) });
    // A directory that was there before keeps its mode otherwise.
    if (mode !== undefined) await chmod(path, mode);
    return ok(undefined);
  } catch (cause) {
    return fail(`Cannot create the directory "${path}": ${reasonOf(cause)}`);
  }
}

/** Creates the directories of a store where they are missing, and refuses symlinks in their place. */
export async function ensureStoreDirectories(paths: StorePaths): Promise<CliResult<void>> {
  for (const [path, mode] of [[paths.root], [paths.blobs], [paths.keys, 0o700]] as const) {
    const made = await ensureDirectory(path, mode);
    if (!made.ok) return made;
  }
  return ok(undefined);
}

export async function saveBlobs(paths: StorePaths, blobs: ReadonlyMap<string, Uint8Array>): Promise<CliResult<void>> {
  for (const [sha256, bytes] of blobs) {
    const path = join(paths.blobs, sha256);
    const held = await readRegularFile(path, "blob");
    if (!held.ok) return held;
    if (held.value && (await sha256Hex(held.value.bytes)) === sha256) continue;
    const written = await writeFileAtomic(path, bytes, { label: "blob" });
    if (!written.ok) return written;
  }
  return ok(undefined);
}

function canonicalLine(record: object): string {
  const canonical = canonicalizeJcs(record);
  if (!canonical.ok) throw new Failed(canonical.error);
  return `${canonical.value}\n`;
}

function artifactLine({ seq, digest, artifact }: Pick<VerifiedEntry, "seq" | "digest" | "artifact">): string {
  return canonicalLine({ type: "artifact", seq, digest, manifest: artifact });
}

function readLog(text: string, path: string): CliResult<{ readonly header: StoreHeader; readonly items: readonly LogItem[] }> {
  if (!text.endsWith("\n")) return fail(`The log "${path}" ends in an incomplete line`);
  const records: Readonly<Record<string, unknown>>[] = [];
  for (const [index, line] of text.slice(0, -1).split("\n").entries()) {
    const parsed = parseStrictJson(line);
    const canonical = parsed.ok ? canonicalizeJcs(parsed.value) : parsed;
    if (!canonical.ok || canonical.value !== line) {
      return { ok: false, error: { code: "DigestMismatch", message: `Line ${index + 1} of "${path}" is not in canonical form` } };
    }
    records.push(JSON.parse(line) as Readonly<Record<string, unknown>>);
  }
  const [header, ...artifacts] = records;
  if (header?.["type"] !== "store" || header["version"] !== "0.3") return fail(`"${path}" is not the log of a Bedstone v0.3 store`);
  return ok({
    header: header as unknown as StoreHeader,
    items: artifacts.map(({ seq, digest, manifest }) => ({
      seq: seq as number,
      digest: digest as string,
      artifact: manifest as object,
    })),
  });
}

/** A store whose log verifies. `damage` says what is wrong when the header does not match the log. */
export interface InspectedStore {
  readonly store: OpenStore;
  readonly damage?: { readonly ok: false; readonly error: Failure };
}

/** Opens and verifies a store. Returns undefined when the directory has none. */
export async function openStore(dir: string, expectedId?: string): Promise<CliResult<OpenStore | undefined>> {
  const inspected = await inspectStore(dir, expectedId);
  return inspected.ok ? (inspected.value?.damage ?? ok(inspected.value?.store)) : inspected;
}

/** Like `openStore`, for a caller that replaces a damaged store and still has to know which repository it held. */
export async function inspectStore(dir: string, expectedId?: string): Promise<CliResult<InspectedStore | undefined>> {
  const paths = storePaths(dir);
  const file = await readRegularFile(paths.log, "log");
  if (!file.ok) return file;
  if (!file.value) return ok(undefined);
  const text = utf8Decode(file.value.bytes);
  if (!text.ok) return text;
  const log = readLog(text.value, paths.log);
  if (!log.ok) return log;
  const { header, items } = log.value;
  const verified = await verifyRepository(items, expectedId !== undefined ? { expectedId } : {});
  if (!verified.ok) return verified;
  const state = verified.value;
  const last = state.log.at(-1)!.seq;
  const { logId, mirror, pinnedCheckpoint, checkpoints, stateFingerprint } = header;
  const intact =
    header.repoId === state.repoId &&
    (!mirror || (last <= header.lastSeq && computeStateFingerprint(state).stateFingerprint === stateFingerprint));
  const store: OpenStore = {
    paths,
    state,
    logId,
    mirror,
    checkpoints,
    lastSeq: Math.max(header.lastSeq, last),
    blobs: new BlobDirectory(paths.blobs),
    logBytes: file.value.bytes.length,
    ...(pinnedCheckpoint ? { pinnedCheckpoint } : {}),
  };
  if (intact) return ok({ store });
  const message = `The log "${paths.log}" does not match its header. Run \`bedstone sync --full\`.`;
  return ok({ store, damage: { ok: false, error: { code: "CorruptProjection", message } } });
}

export function newLogId(): string {
  return bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(16)));
}

/** Writes the whole store in one step: its header and every artifact. Blobs must be saved before. */
export async function writeStore(
  paths: StorePaths,
  state: RepositoryState,
  header: Omit<StoreHeader, "type" | "version" | "repoId" | "stateFingerprint">,
): Promise<CliResult<void>> {
  const first: StoreHeader = {
    type: "store",
    version: "0.3",
    repoId: state.repoId,
    ...header,
    ...(header.mirror ? { stateFingerprint: computeStateFingerprint(state).stateFingerprint } : {}),
  };
  const content = [canonicalLine(first), ...state.log.map(artifactLine)].join("");
  const written = await writeFileAtomic(paths.log, content, { label: "log" });
  return written.ok ? ok(undefined) : written;
}

/** Adds one verified artifact to the end of the log, unless another process changed the file. */
export async function appendToStore(store: OpenStore, entry: Pick<VerifiedEntry, "seq" | "digest" | "artifact">): Promise<CliResult<void>> {
  const line = artifactLine(entry);
  try {
    const handle = await open(store.paths.log, "a");
    try {
      const { size } = await handle.stat();
      if (size !== store.logBytes) return fail("Another process changed the log. Run the command again.");
      await handle.appendFile(line);
      await handle.sync();
    } finally {
      await handle.close();
    }
    return ok(undefined);
  } catch (cause) {
    return fail(`Cannot write the log "${store.paths.log}": ${reasonOf(cause)}`);
  }
}

/** The blobs an artifact names, out of the ones at hand. */
export function blobsOf(artifact: Artifact, blobs: ReadonlyMap<string, Uint8Array>): ReadonlyMap<string, Uint8Array> {
  return new Map(
    namedBlobs(artifact).flatMap(({ sha256 }) => {
      const bytes = blobs.get(sha256);
      return bytes ? [[sha256, bytes] as const] : [];
    }),
  );
}

export interface StoreConfig {
  readonly defaultKeyId?: string;
}

export async function readConfig(paths: StorePaths): Promise<CliResult<StoreConfig>> {
  const file = await readRegularFile(paths.config, "configuration");
  if (!file.ok) return file;
  if (!file.value) return ok({});
  const parsed = parseJsonObject(file.value.bytes, "configuration");
  if (!parsed.ok) return parsed;
  const { defaultKeyId } = parsed.value;
  return ok(typeof defaultKeyId === "string" ? { defaultKeyId } : {});
}

export async function writeConfig(paths: StorePaths, config: StoreConfig): Promise<CliResult<void>> {
  const written = await writeFileAtomic(paths.config, `${JSON.stringify(config, null, 2)}\n`, { label: "configuration" });
  return written.ok ? ok(undefined) : written;
}

/** Where key files live next to a store: also the directory of a remote repository's keys. */
export function keysDirectory(dir: string): string {
  return storePaths(dir).keys;
}

export function parentDirectory(paths: StorePaths): string {
  return dirname(paths.root);
}
