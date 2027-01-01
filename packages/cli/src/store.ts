import { constants } from "node:fs";
import { chmod, lstat, mkdir, open, readFile, stat, unlink, utimes } from "node:fs/promises";
import { hostname } from "node:os";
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
  /** Held by the one process that changes the log (see `withStoreLock`). */
  readonly lock: string;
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
    lock: join(root, "lock"),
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
  /** The SHA-256 of the log file when it was read, which tells whether another process changed it since. */
  readonly logSha256: string;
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
    logSha256: await sha256Hex(file.value.bytes),
    ...(pinnedCheckpoint ? { pinnedCheckpoint } : {}),
  };
  if (intact) return ok({ store });
  const repair = mirror ? " Run `bedstone sync --full`." : "";
  const message = `The log "${paths.log}" does not match its header.${repair}`;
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

/** How long a writer waits for the one that holds the lock before it gives up. */
const LOCK_WAIT_MS = 15_000;
/** The holder renews its lock this often. A lock that nobody renewed for `LOCK_STALE_MS` was left behind. */
const LOCK_RENEW_MS = 5_000;
const LOCK_STALE_MS = 30_000;
/** Removing a lock that was left behind takes far less than this. */
const BREAK_STALE_MS = 5_000;

interface LockOwner {
  readonly pid: number;
  readonly host: string;
  readonly token: string;
}

interface SeenLock {
  readonly text: string;
  readonly owner?: LockOwner;
  readonly mtimeMs: number;
}

export interface StoreLock {
  /** Whether this process still holds the lock. It does not when it stopped renewing it and another one took it over. */
  held(): Promise<boolean>;
}

const pause = (ms: number): Promise<void> => new Promise((done) => setTimeout(done, ms));

async function seeLock(path: string): Promise<SeenLock | undefined> {
  try {
    const [text, { mtimeMs }] = [await readFile(path, "utf8"), await stat(path)];
    let owner: LockOwner | undefined;
    try {
      const { pid, host, token } = JSON.parse(text) as Partial<LockOwner>;
      if (Number.isSafeInteger(pid) && typeof host === "string" && typeof token === "string") owner = { pid: pid!, host, token };
    } catch {
      // The holder has created the file and not written it yet.
    }
    return { text, mtimeMs, ...(owner ? { owner } : {}) };
  } catch {
    return undefined;
  }
}

function isRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (cause) {
    return errnoOf(cause) === "EPERM";
  }
}

/** Whether the holder of a lock is gone: its process ended on this machine, or it stopped renewing the lock. */
function wasLeftBehind({ owner, mtimeMs }: SeenLock): boolean {
  if (owner && owner.host === hostname() && !isRunning(owner.pid)) return true;
  return Date.now() - mtimeMs > LOCK_STALE_MS;
}

const EXCLUSIVE = constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);

async function createExclusive(path: string, content: string): Promise<void> {
  const handle = await open(path, EXCLUSIVE, 0o644);
  try {
    await handle.writeFile(content);
  } catch (cause) {
    await unlink(path).catch(() => undefined);
    throw cause;
  } finally {
    await handle.close();
  }
}

/**
 * Removes a lock that was left behind. Only one process at a time decides that, so that none of them removes the
 * lock which another one took right after.
 */
async function breakLock(path: string, seen: SeenLock): Promise<boolean> {
  const breaking = `${path}.break`;
  try {
    await createExclusive(breaking, "");
  } catch {
    const info = await stat(breaking).catch(() => undefined);
    if (info && Date.now() - info.mtimeMs > BREAK_STALE_MS) await unlink(breaking).catch(() => undefined);
    return false;
  }
  try {
    const now = await seeLock(path);
    if (!now) return true;
    if (now.text !== seen.text || !wasLeftBehind(now)) return false;
    await unlink(path);
    return true;
  } catch {
    return false;
  } finally {
    await unlink(breaking).catch(() => undefined);
  }
}

async function acquireLock(paths: StorePaths, waitMs: number): Promise<CliResult<LockOwner>> {
  const owner: LockOwner = { pid: process.pid, host: hostname(), token: newLogId() };
  const deadline = Date.now() + waitMs;
  for (let attempt = 1; ; attempt++) {
    try {
      await createExclusive(paths.lock, `${JSON.stringify(owner)}\n`);
      return ok(owner);
    } catch (cause) {
      if (errnoOf(cause) !== "EEXIST") return fail(`Cannot lock the store "${paths.root}": ${reasonOf(cause)}`);
    }
    const seen = await seeLock(paths.lock);
    if (!seen || (wasLeftBehind(seen) && (await breakLock(paths.lock, seen)))) continue;
    const left = deadline - Date.now();
    if (left <= 0) {
      const who = seen.owner ? `Process ${seen.owner.pid}${seen.owner.host === owner.host ? "" : ` on ${seen.owner.host}`}` : "Another process";
      return fail(`${who} is writing to the store "${paths.root}". Run the command again.`);
    }
    await pause(Math.min(left, 5 + Math.random() * 15 * Math.min(attempt, 8)));
  }
}

/**
 * Runs `change` as the only process that changes the log of a store. Whoever changes the log reads it again inside,
 * because the copy it read before may be behind what another process wrote since.
 */
export async function withStoreLock<T>(
  paths: StorePaths,
  change: (lock: StoreLock) => Promise<CliResult<T>>,
  { waitMs = LOCK_WAIT_MS }: { readonly waitMs?: number } = {},
): Promise<CliResult<T>> {
  const acquired = await acquireLock(paths, waitMs);
  if (!acquired.ok) return acquired;
  const { token } = acquired.value;
  const held = async (): Promise<boolean> => (await seeLock(paths.lock))?.owner?.token === token;
  const renewal = setInterval(() => {
    const now = new Date();
    void utimes(paths.lock, now, now).catch(() => undefined);
  }, LOCK_RENEW_MS);
  renewal.unref();
  try {
    return await change({ held });
  } finally {
    clearInterval(renewal);
    if (await held()) await unlink(paths.lock).catch(() => undefined);
  }
}

export const LOCK_LOST = "This process lost the lock of the store to another one. Run the command again.";

/**
 * The store as it is now, for a process that holds its lock: the same one when no other process changed the log since
 * it was read, and otherwise a newly verified one of the same repository.
 */
export async function currentStore(store: OpenStore): Promise<CliResult<OpenStore>> {
  const file = await readRegularFile(store.paths.log, "log");
  if (!file.ok) return file;
  if (file.value && file.value.bytes.length === store.logBytes && (await sha256Hex(file.value.bytes)) === store.logSha256) return ok(store);
  const reopened = await openStore(dirname(store.paths.root), store.state.repoId);
  if (!reopened.ok) return reopened;
  return reopened.value ? ok(reopened.value) : fail(`The store "${store.paths.root}" is gone`);
}

/** Adds one verified artifact to the end of the log, unless another process changed the file. Call it under `withStoreLock`. */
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
