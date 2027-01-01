import { resolve } from "node:path";
import { canonicalizeJcs } from "@bedstone/core";
import { parseOptions, type Command, type OptionSpec } from "./args.js";
import { checkpoint, exportBundle, sync, verify } from "./commands/bundle.js";
import { commit, integrate, stage } from "./commands/content.js";
import { approve, promote, reject } from "./commands/decisions.js";
import { explain } from "./commands/explain.js";
import { delegateIssue, delegateList, delegateRevoke, revoke } from "./commands/governance.js";
import { erase, health, repos, resources, telemetry } from "./commands/host.js";
import { init } from "./commands/init.js";
import { keygen } from "./commands/keygen.js";
import { policyAdmit, policyApply, policyCheckSource, policyGate, policyRemove, policySet, policyShow } from "./commands/policy.js";
import { blame, changes, diff, files, fingerprint, gates, inspect, log, refs, show, stages, timeline } from "./commands/read.js";
import { record } from "./commands/record.js";
import { search } from "./commands/search.js";
import { sign, submit } from "./commands/signing.js";
import { createProcessIo, type CliIo, type CliRunResult, type Context, type Globals } from "./context.js";
import { defined } from "./repo.js";
import { Failed, reasonOf, type Failure, type Output } from "./result.js";
import { escapeTerminalLine } from "./terminal.js";

export const CLI_VERSION = "0.3.0";
/** A longer timer fires at once. */
const MAX_TIMEOUT_MS = 2_147_483_647;

const GROUPS: Readonly<Record<string, Readonly<Record<string, Command>>>> = {
  "Keys and governance": {
    keygen,
    init,
    "policy show": policyShow,
    "policy admit": policyAdmit,
    "policy remove": policyRemove,
    "policy gate": policyGate,
    "policy set": policySet,
    "policy apply": policyApply,
    "policy check-source": policyCheckSource,
    "delegate issue": delegateIssue,
    "delegate list": delegateList,
    "delegate revoke": delegateRevoke,
    revoke,
  },
  Writing: { stage, commit, approve, reject, promote, integrate, record, sign, submit },
  Reading: { show, explain, timeline, files, stages, gates, diff, changes, blame, search, log, refs, inspect, fingerprint },
  "Bundles and sync": { export: exportBundle, sync, verify, checkpoint },
  Hosts: { health, resources, telemetry, repos, erase },
};
const COMMANDS: ReadonlyMap<string, Command> = new Map(Object.values(GROUPS).flatMap((group) => Object.entries(group)));

/** Other names for some commands: the noun of the artifact they write or read. */
const ALIASES: Readonly<Record<string, string>> = {
  artifact: "show",
  bundle: "export",
  delegation: "delegate",
  revocation: "revoke",
  "policy-match": "policy check-source",
};

const GLOBALS = {
  json: "flag",
  dir: "text",
  bundle: "text",
  remote: "text",
  token: "text",
  "timeout-ms": "integer",
  "max-response-bytes": "integer",
  "expected-id": "text",
  "verify-remote": "flag",
  help: "flag",
  version: "flag",
} as const satisfies OptionSpec;

const GLOBAL_HELP = [
  "Global options:",
  "  --json                 Print the result as canonical JSON, and errors as { ok: false, error }",
  "  --dir <path>           The directory that holds .bedstone (default: the working directory)",
  "  --bundle <file>        Read from a bundle instead of the store (- for standard input)",
  "  --remote <url>         Use a host: the base URL of one repository, such as https://host/repos/<repo>",
  "  --token <token>        Access token for --remote (better: the BEDSTONE_TOKEN variable)",
  "  --timeout-ms <ms>      Longest wait for an answer of --remote, and for each further part of it (default: 45000).",
  "                         The wait for an answer includes sending the request, so raise it to upload large blobs slowly.",
  "  --max-response-bytes <n>  Largest answer to take from --remote (default: 64 MiB, and 1 GiB for a bundle)",
  "  --verify-remote        Compute reads from a verified copy of the remote log",
  "  --expected-id <id>     Fail unless the repository is bedstone:<sha256>. Implies --verify-remote.",
  "  -h, --help             Show help. Works after a command too.",
  "  -V, --version          Show the version",
  "",
  "A digest can be shortened to a unique prefix of at least 4 characters. ref:<name> stands for the head of a ref.",
];

function helpLines(): readonly string[] {
  const width = Math.max(...[...COMMANDS.keys()].map((name) => name.length));
  return [
    `bedstone ${CLI_VERSION}: signed, verifiable artifact repositories`,
    "",
    "Usage: bedstone <command> [options]",
    ...Object.entries(GROUPS).flatMap(([title, group]) => [
      "",
      `${title}:`,
      ...Object.entries(group).map(([name, { summary }]) => `  ${name.padEnd(width)}  ${summary}`),
    ]),
    "",
    ...GLOBAL_HELP,
  ];
}

function commandHelp({ summary, usage }: Command): readonly string[] {
  return [summary, "", ...`Usage: bedstone ${usage}`.split("\n"), "", ...GLOBAL_HELP];
}

interface Invocation {
  readonly name: string;
  readonly command: Command | undefined;
  /** Every argument except the name of the command. */
  readonly args: readonly string[];
}

/** Finds the command among the arguments. Global options may come before it. */
function findCommand(argv: readonly string[]): Invocation {
  let at = 0;
  while (at < argv.length && argv[at]!.startsWith("-")) {
    const name = argv[at]!.slice(2);
    at += Object.hasOwn(GLOBALS, name) && GLOBALS[name as keyof typeof GLOBALS] !== "flag" ? 2 : 1;
  }
  const first = argv[at];
  if (first === undefined) return { name: "", command: undefined, args: argv };
  const canonical = Object.hasOwn(ALIASES, first) ? ALIASES[first]! : first;
  const second = argv[at + 1];
  const pair = `${canonical} ${second ?? ""}`;
  const length = COMMANDS.has(pair) ? 2 : 1;
  const name = length === 2 ? pair : canonical;
  return { name, command: COMMANDS.get(name), args: argv.toSpliced(at, length) };
}

function usageError(message: string): Failure {
  return { code: "CliError", message };
}

function unknownCommand(name: string): Failure {
  const nested = [...COMMANDS.keys()].filter((known) => known.startsWith(`${name} `));
  return usageError(nested.length > 0 ? `Use one of: ${nested.join(", ")}` : `Unknown command "${name}" (run \`bedstone --help\`)`);
}

/** Details of an error that help a person, one on each line. */
function errorLines(error: Failure): readonly string[] {
  const { code, message, ...details } = error;
  const text = Object.entries(details).flatMap(([name, value]) => {
    if (value === undefined || (Array.isArray(value) && value.length === 0)) return [];
    return [`  ${name}: ${typeof value === "string" ? value : JSON.stringify(value)}`];
  });
  return [`Error [${code}]: ${message}`, ...text];
}

/** Runs one command and returns its exit code with everything it printed. */
export async function runCli(argv: readonly string[], overrides: Partial<CliIo> = {}): Promise<CliRunResult> {
  const io = createProcessIo(overrides);
  const printed = { stdout: "", stderr: "" };
  const stdout = (chunk: string): void => {
    printed.stdout += chunk;
    io.writeStdout(chunk);
  };
  // Anything that can hold signed or remote text passes through here, one line at a time.
  const printLines = (lines: readonly string[], print: (chunk: string) => void): void => {
    if (lines.length > 0) print(`${lines.map(escapeTerminalLine).join("\n")}\n`);
  };
  const stderr = (chunk: string): void => {
    printed.stderr += chunk;
    io.writeStderr(chunk);
  };
  const finish = (exitCode: number, json?: unknown): CliRunResult => ({ exitCode, ...printed, ...(json !== undefined ? { json } : {}) });
  const printJson = (value: unknown, exitCode: number): CliRunResult => {
    const canonical = canonicalizeJcs(value);
    if (!canonical.ok) throw new Failed(canonical.error);
    stdout(`${canonical.value}\n`);
    return finish(exitCode, JSON.parse(canonical.value));
  };

  let json = argv.includes("--json");
  const succeed = ({ value, lines, raw, exitCode = 0 }: Output): CliRunResult => {
    if (raw !== undefined) stdout(raw);
    else if (json) return printJson(value, exitCode);
    else printLines(lines, stdout);
    return finish(exitCode);
  };
  const refuse = (error: Failure): CliRunResult => {
    if (json) return printJson({ ok: false, error }, 1);
    printLines(errorLines(error), stderr);
    return finish(1);
  };

  const { name, command, args } = findCommand(argv);
  try {
    const parsed = parseOptions(args, { ...command?.options, ...GLOBALS });
    if (!parsed.ok) return refuse(name !== "" && !command && name !== "help" ? unknownCommand(name) : parsed.error);
    const { values, positionals } = parsed.value;
    json = values.json;
    if (values.version) return succeed({ value: { version: CLI_VERSION }, lines: [CLI_VERSION] });
    if (command && values.help) {
      return succeed({ value: { command: name, summary: command.summary, usage: command.usage }, lines: commandHelp(command) });
    }
    if (name === "" || name === "help" || values.help) {
      return succeed({ value: { version: CLI_VERSION, commands: [...COMMANDS.keys()] }, lines: helpLines() });
    }
    if (!command) return refuse(unknownCommand(name));
    const { bundle, remote, "expected-id": expectedId, "timeout-ms": timeoutMs, "max-response-bytes": maxResponseBytes } = values;
    if (timeoutMs !== undefined && (timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS)) return refuse(usageError(`--timeout-ms takes 1 to ${MAX_TIMEOUT_MS}`));
    if (maxResponseBytes === 0) return refuse(usageError("--max-response-bytes takes an integer of at least 1"));
    if (bundle !== undefined && remote !== undefined) return refuse(usageError("--bundle and --remote exclude each other"));
    const token = values.token ?? io.env["BEDSTONE_TOKEN"];
    const globals: Globals = {
      json,
      dir: resolve(io.cwd, values.dir ?? "."),
      verifyRemote: values["verify-remote"],
      ...(bundle !== undefined ? { bundle } : {}),
      ...(remote !== undefined ? { remote: { url: remote, ...(token ? { token } : {}), ...defined({ timeoutMs, maxResponseBytes }) } } : {}),
      ...(expectedId !== undefined ? { expectedId } : {}),
    };
    const context: Context = { io, globals, warn: (line) => printLines([line], stderr) };
    const result = await command.run(context, values, positionals);
    return result.ok ? succeed(result.value) : refuse(result.error);
  } catch (cause) {
    return refuse(cause instanceof Failed ? cause.error : usageError(reasonOf(cause)));
  }
}
