import { parseArgs, type ParseArgsConfig } from "node:util";
import { ok } from "@bedstone/core";
import { fail, reasonOf, type CliResult, type Output } from "./result.js";
import type { Context } from "./context.js";

/**
 * How an option is read. `list` can be repeated, `csv` can also hold several values separated by
 * commas, and `toggle` takes `true` or `false`.
 */
export type OptionKind = "flag" | "toggle" | "text" | "integer" | "list" | "csv";
export type OptionSpec = Readonly<Record<string, OptionKind>>;

interface ValueOf {
  flag: boolean;
  toggle: boolean | undefined;
  text: string | undefined;
  integer: number | undefined;
  list: readonly string[];
  csv: readonly string[] | undefined;
}
export type Values<T extends OptionSpec> = { readonly [K in keyof T]: ValueOf[T[K]] };

const SHORT: Readonly<Record<string, string>> = { help: "h", version: "V", message: "m", out: "o" };

function readValue(name: string, kind: OptionKind, raw: string | boolean | readonly (string | boolean)[] | undefined): CliResult<unknown> {
  switch (kind) {
    case "flag":
      return ok(raw === true);
    case "text":
      return ok(raw);
    case "list":
      return ok(raw ?? []);
    case "csv": {
      const parts = (raw as readonly string[] | undefined)?.flatMap((item) => item.split(","));
      return ok(parts?.map((part) => part.trim()).filter((part) => part !== ""));
    }
    case "toggle":
      if (raw === undefined) return ok(undefined);
      return raw === "true" || raw === "false" ? ok(raw === "true") : fail(`--${name} takes true or false`);
    case "integer": {
      if (raw === undefined) return ok(undefined);
      const value = Number(raw);
      return /^[0-9]+$/.test(raw as string) && Number.isSafeInteger(value)
        ? ok(value)
        : fail(`--${name} takes an integer of at least 0, not "${String(raw)}"`);
    }
  }
}

export function parseOptions<T extends OptionSpec>(
  args: readonly string[],
  spec: T,
): CliResult<{ readonly values: Values<T>; readonly positionals: readonly string[] }> {
  const options: NonNullable<ParseArgsConfig["options"]> = {};
  for (const [name, kind] of Object.entries(spec)) {
    const short = SHORT[name];
    options[name] = {
      type: kind === "flag" ? "boolean" : "string",
      ...(kind === "list" || kind === "csv" ? { multiple: true } : {}),
      ...(short !== undefined ? { short } : {}),
    };
  }
  let parsed;
  try {
    parsed = parseArgs({ args: [...args], options, allowPositionals: true, strict: true });
  } catch (cause) {
    return fail(reasonOf(cause));
  }
  const values: Record<string, unknown> = {};
  for (const [name, kind] of Object.entries(spec)) {
    const value = readValue(name, kind, parsed.values[name]);
    if (!value.ok) return value;
    values[name] = value.value;
  }
  return ok({ values: values as Values<T>, positionals: parsed.positionals });
}

/** Splits `name=value` at the first equals sign. */
export function splitPair(text: string, option: string): CliResult<readonly [string, string]> {
  const at = text.indexOf("=");
  return at > 0 ? ok([text.slice(0, at), text.slice(at + 1)]) : fail(`--${option} takes <name>=<value>, not "${text}"`);
}

/** Collects repeated `name=value` options. Returns undefined when there are none. */
export function readPairs(items: readonly string[], option: string): CliResult<Readonly<Record<string, string>> | undefined> {
  const pairs = new Map<string, string>();
  for (const item of items) {
    const pair = splitPair(item, option);
    if (!pair.ok) return pair;
    const [name, value] = pair.value;
    if (pairs.has(name)) return fail(`--${option} names "${name}" twice`);
    pairs.set(name, value);
  }
  return ok(pairs.size > 0 ? Object.fromEntries(pairs) : undefined);
}

export interface Command {
  readonly summary: string;
  readonly usage: string;
  readonly options: OptionSpec;
  run(context: Context, values: Values<OptionSpec>, positionals: readonly string[]): Promise<CliResult<Output>>;
}

export function command<const T extends OptionSpec>(definition: {
  readonly summary: string;
  readonly usage: string;
  readonly options: T;
  run(context: Context, values: Values<T>, positionals: readonly string[]): Promise<CliResult<Output>>;
}): Command {
  return definition as unknown as Command;
}
