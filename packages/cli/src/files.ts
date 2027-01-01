import { constants } from "node:fs";
import { link, lstat, mkdir, open, rename, unlink } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { bytesToHex, ok, parseStrictJson, utf8Decode, type JsonValue } from "@bedstone/core";
import type { CliIo } from "./context.js";
import { errnoOf, fail, reasonOf, type CliResult } from "./result.js";

const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;

/** Refuses a path that exists as anything but a regular file. */
async function checkTarget(path: string, label: string): Promise<CliResult<{ readonly exists: boolean }>> {
  try {
    const info = await lstat(path);
    if (info.isSymbolicLink()) return fail(`Refusing to write the ${label} through the symlink "${path}"`);
    if (!info.isFile()) return fail(`Refusing to write the ${label}: "${path}" is not a regular file`);
    return ok({ exists: true });
  } catch (cause) {
    return errnoOf(cause) === "ENOENT" ? ok({ exists: false }) : fail(`Cannot inspect "${path}": ${reasonOf(cause)}`);
  }
}

export interface WriteOptions {
  /** What the file is, for messages. */
  readonly label: string;
  readonly mode?: number;
  /** Replace a file that exists. Defaults to true. */
  readonly overwrite?: boolean;
}

/** Writes a whole file in one step, and never through a symlink. */
export async function writeFileAtomic(
  path: string,
  content: string | Uint8Array,
  { label, mode = 0o644, overwrite = true }: WriteOptions,
): Promise<CliResult<string>> {
  const target = resolve(path);
  const exists = `The ${label} "${target}" already exists (pass --force to replace it)`;
  const before = await checkTarget(target, label);
  if (!before.ok) return before;
  if (before.value.exists && !overwrite) return fail(exists);
  const suffix = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(8)));
  const temporary = join(dirname(target), `.bedstone-tmp-${suffix}`);
  try {
    await mkdir(dirname(target), { recursive: true, ...(mode === 0o600 ? { mode: 0o700 } : {}) });
    const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NO_FOLLOW, mode);
    try {
      await handle.writeFile(content);
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (overwrite) {
      await rename(temporary, target);
    } else {
      // Unlike a rename, a hard link fails when the target appeared in the meantime.
      await link(temporary, target);
      await unlink(temporary);
    }
    return ok(target);
  } catch (cause) {
    await unlink(temporary).catch(() => undefined);
    return errnoOf(cause) === "EEXIST" ? fail(exists) : fail(`Cannot write the ${label} "${target}": ${reasonOf(cause)}`);
  }
}

export interface RegularFile {
  readonly bytes: Uint8Array;
  readonly mode: number;
}

/** Reads a regular file, and never through a symlink. Returns undefined when it does not exist. */
export async function readRegularFile(
  path: string,
  label: string,
  maxBytes = Number.POSITIVE_INFINITY,
): Promise<CliResult<RegularFile | undefined>> {
  try {
    const info = await lstat(path);
    if (info.isSymbolicLink()) return fail(`Refusing to read the ${label} through the symlink "${path}"`);
    if (!info.isFile()) return fail(`The ${label} "${path}" is not a regular file`);
    const handle = await open(path, constants.O_RDONLY | NO_FOLLOW);
    try {
      const { mode, size } = await handle.stat();
      if (size > maxBytes) return fail(`The ${label} "${path}" has ${size} bytes, over the limit of ${maxBytes}`);
      return ok({ mode, bytes: new Uint8Array(await handle.readFile()) });
    } finally {
      await handle.close();
    }
  } catch (cause) {
    if (errnoOf(cause) === "ENOENT" || errnoOf(cause) === "ENOTDIR") return ok(undefined);
    return fail(`Cannot read the ${label} "${path}": ${reasonOf(cause)}`);
  }
}

/** Reads the file an option names. `-` is standard input. */
export async function readInput(io: CliIo, path: string, label: string): Promise<CliResult<Uint8Array>> {
  if (path === "-") return ok(await io.readStdin());
  const file = await readRegularFile(resolve(io.cwd, path), label);
  if (!file.ok) return file;
  return file.value ? ok(file.value.bytes) : fail(`There is no ${label} "${path}"`);
}

/** Parses bytes as strict JSON that holds an object. */
export function parseJsonObject(bytes: Uint8Array, label: string): CliResult<Readonly<Record<string, JsonValue>>> {
  const text = utf8Decode(bytes);
  const parsed = text.ok ? parseStrictJson(text.value) : text;
  if (!parsed.ok) return fail(`The ${label} is not valid JSON: ${parsed.error.message}`);
  const { value } = parsed;
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? ok(value as Readonly<Record<string, JsonValue>>)
    : fail(`The ${label} is not a JSON object`);
}

export async function readJsonInput(io: CliIo, path: string, label: string): Promise<CliResult<Readonly<Record<string, JsonValue>>>> {
  const bytes = await readInput(io, path, label);
  return bytes.ok ? parseJsonObject(bytes.value, label) : bytes;
}
