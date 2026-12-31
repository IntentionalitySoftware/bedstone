import { resolve } from "node:path";
import type { BedstoneError } from "@bedstone/core";
import { runAlertsCommand } from "./commands/alerts.js";
import { runApproveCommand } from "./commands/approve.js";
import type { CommandResult, GlobalOptions } from "./commands/common.js";
import { runDelegateCommand } from "./commands/delegate.js";
import { runDiffCommand } from "./commands/diff.js";
import { runExplainCommand } from "./commands/explain.js";
import { runExportCommand } from "./commands/export.js";
import { runFilesCommand } from "./commands/files.js";
import { runInitCommand } from "./commands/init.js";
import { runInspectCommand } from "./commands/inspect.js";
import { runKeygenCommand } from "./commands/keygen.js";
import { runLogCommand } from "./commands/log.js";
import { runNotesCommand } from "./commands/notes.js";
import { runPolicyCommand } from "./commands/policy.js";
import { runPromoteCommand } from "./commands/promote.js";
import { runStageCommand } from "./commands/stage.js";
import { runTicketsCommand } from "./commands/tickets.js";
import { runVerifyCommand } from "./commands/verify.js";
import {
  createProcessIo,
  formatBedstoneErrorHuman,
  type CliIo,
  type CliRunResult,
} from "./io.js";
import { escapeTerminalText } from "./terminal.js";

export const CLI_VERSION = "0.2.0";

const HELP_TEXT = `bedstone v${CLI_VERSION} — Offline-first cryptographic artifact repository CLI

Usage:
  bedstone <command> [options]

Commands:
  init       Initialize a new Bedstone repository with founding Ed25519 key & inception artifact
  verify     Offline cryptographic verification of a bundle file, '-' stdin, or local repo (zero network)
  explain    Deterministic provenance, diff, gate, and next-action explanation for a digest or ref
  inspect    Inspect repository identity, refs/heads, active policy, and projection counts
  log        List verified artifact DAG entries (--kind, --ref, --limit, --reverse)
  diff       Deterministic tree diff between refs, commits, stage digests, or working directory
  files      List prefix-filtered files on a ref (with optional --inline batch hydration)
  tickets    List/show tickets and append signed ticket_delta artifacts (list|show|add|update)
  notes      List/show notes and append signed note artifacts (list|show|add)
  alerts     List/show alerts and append signed alert artifacts (list|show|add --resolves)
  stage      Stage proposed file tree changes using a staging or delegated Ed25519 key (or stage status <digest>)
  approve    Record a signed scoped/unscoped approval or rejection for a stage_digest
  promote    Promote a verified stage_digest onto a target ref with CAS, gates & promoter quorum
  export     Export a deterministic canonical NDJSON + blob bundle (never exports private keys)
  keygen     Generate a local Ed25519 signing keypair (mode 0600)
  policy     Inspect or update signer policy (show|admit|revoke|quorum|gates|checkpoint)
  delegate   Issue 1-hop attenuated delegation certificates (issue)

Global Options:
  --json             Machine-readable JSON output on every command (including errors)
  --dir <path>       Local repository directory (default: current working directory)
  --bundle <path>    Read from a bundle file (or '-' stdin) for read-only commands
  --remote <url>       Optional remote BedstoneDO HTTP endpoint (offline by default)
  --token <bearer>     Optional Bearer capability token for --remote (or BEDSTONE_TOKEN env)
  --expected-id <id>   Pin expected bedstone:<sha256> repository identity (fails closed on mismatch)
  -h, --help           Show this help text
  -V, --version      Show CLI version`;

function splitLeadingGlobals(
  argv: readonly string[],
  io: CliIo,
): {
  command?: string;
  rest: string[];
  globals: GlobalOptions;
  wantHelp: boolean;
  wantVersion: boolean;
  parseError?: BedstoneError;
} {
  let json = argv.includes("--json");
  let dir = resolve(io.cwd);
  let bundle: string | undefined;
  let remoteUrl: string | undefined;
  let token: string | undefined = io.env["BEDSTONE_TOKEN"];
  let expectedBedstoneId: string | undefined;
  let wantHelp = false;
  let wantVersion = false;

  const buildGlobals = (): GlobalOptions => ({
    json,
    dir,
    ...(bundle !== undefined ? { bundle } : {}),
    ...(expectedBedstoneId !== undefined ? { expectedBedstoneId } : {}),
    ...(remoteUrl !== undefined
      ? {
          remote: {
            url: remoteUrl,
            ...(token ? { token } : {}),
            ...(expectedBedstoneId !== undefined ? { expectedBedstoneId } : {}),
          },
        }
      : {}),
  });

  let i = 0;
  while (i < argv.length) {
    const arg = argv[i]!;
    if (!arg.startsWith("-")) {
      return {
        command: arg,
        rest: argv.slice(i + 1),
        globals: buildGlobals(),
        wantHelp,
        wantVersion,
      };
    }
    if (arg === "--json") {
      json = true;
      i++;
    } else if (arg === "--help" || arg === "-h") {
      wantHelp = true;
      i++;
    } else if (arg === "--version" || arg === "-V") {
      wantVersion = true;
      i++;
    } else if (arg === "--dir" && i + 1 < argv.length) {
      dir = resolve(io.cwd, argv[i + 1]!);
      i += 2;
    } else if (arg.startsWith("--dir=")) {
      dir = resolve(io.cwd, arg.slice("--dir=".length));
      i++;
    } else if (arg === "--bundle" && i + 1 < argv.length) {
      bundle = argv[i + 1]!;
      i += 2;
    } else if (arg.startsWith("--bundle=")) {
      bundle = arg.slice("--bundle=".length);
      i++;
    } else if (arg === "--remote" && i + 1 < argv.length) {
      remoteUrl = argv[i + 1]!;
      i += 2;
    } else if (arg.startsWith("--remote=")) {
      remoteUrl = arg.slice("--remote=".length);
      i++;
    } else if (arg === "--token" && i + 1 < argv.length) {
      token = argv[i + 1]!;
      i += 2;
    } else if (arg.startsWith("--token=")) {
      token = arg.slice("--token=".length);
      i++;
    } else if (arg === "--expected-id" && i + 1 < argv.length) {
      expectedBedstoneId = argv[i + 1]!;
      i += 2;
    } else if (arg.startsWith("--expected-id=")) {
      expectedBedstoneId = arg.slice("--expected-id=".length);
      i++;
    } else {
      return {
        rest: [],
        globals: { json, dir },
        wantHelp: false,
        wantVersion: false,
        parseError: {
          code: "InvalidManifest",
          message: `Unknown option "${arg}"`,
        },
      };
    }
  }

  return {
    rest: [],
    globals: buildGlobals(),
    wantHelp,
    wantVersion,
  };
}

/**
 * Programmatic entrypoint for @bedstone/cli.
 * Captures stdout/stderr deterministically and returns { exitCode, stdout, stderr, json? }.
 */
export async function runCli(
  argv: readonly string[],
  ioOverrides?: Partial<CliIo>,
): Promise<CliRunResult> {
  let capturedStdout = "";
  let capturedStderr = "";

  const baseIo = createProcessIo(ioOverrides);
  const io: CliIo = {
    ...baseIo,
    writeStdout(chunk: string) {
      capturedStdout += chunk;
      if (ioOverrides?.writeStdout || !ioOverrides) {
        baseIo.writeStdout(chunk);
      }
    },
    writeStderr(chunk: string) {
      capturedStderr += chunk;
      if (ioOverrides?.writeStderr || !ioOverrides) {
        baseIo.writeStderr(chunk);
      }
    },
  };

  const emitSuccess = (
    jsonMode: boolean,
    data: Record<string, unknown>,
    human: string,
    rawStdout?: string,
  ): CliRunResult => {
    if (jsonMode) {
      const payload = { ok: true, ...data };
      io.writeStdout(JSON.stringify(payload, null, 2) + "\n");
      return {
        exitCode: 0,
        stdout: capturedStdout,
        stderr: capturedStderr,
        json: payload,
      };
    }
    if (rawStdout !== undefined) {
      io.writeStdout(rawStdout);
    } else {
      io.writeStdout(escapeTerminalText(human) + "\n");
    }
    return {
      exitCode: 0,
      stdout: capturedStdout,
      stderr: capturedStderr,
    };
  };

  const emitError = (jsonMode: boolean, error: BedstoneError): CliRunResult => {
    if (jsonMode) {
      const payload = { ok: false, error };
      io.writeStdout(JSON.stringify(payload, null, 2) + "\n");
      return {
        exitCode: 1,
        stdout: capturedStdout,
        stderr: capturedStderr,
        json: payload,
      };
    }
    io.writeStderr(formatBedstoneErrorHuman(error) + "\n");
    return {
      exitCode: 1,
      stdout: capturedStdout,
      stderr: capturedStderr,
    };
  };

  const split = splitLeadingGlobals(argv, io);
  const jsonMode = split.globals.json;

  if (split.parseError) {
    return emitError(jsonMode, split.parseError);
  }

  if (split.wantVersion) {
    return emitSuccess(jsonMode, { version: CLI_VERSION }, CLI_VERSION);
  }

  if (split.wantHelp || !split.command || split.command === "help") {
    return emitSuccess(
      jsonMode,
      {
        version: CLI_VERSION,
        commands: [
          "init",
          "verify",
          "explain",
          "inspect",
          "log",
          "diff",
          "files",
          "tickets",
          "notes",
          "alerts",
          "stage",
          "approve",
          "promote",
          "export",
          "keygen",
          "policy",
          "delegate",
        ],
      },
      HELP_TEXT,
    );
  }

  if (split.rest.includes("--help") || split.rest.includes("-h")) {
    return emitSuccess(
      jsonMode,
      { version: CLI_VERSION, command: split.command },
      HELP_TEXT,
    );
  }

  let res: CommandResult;
  try {
    switch (split.command) {
      case "init":
        res = await runInitCommand(split.rest, split.globals, io);
        break;
      case "verify":
        res = await runVerifyCommand(split.rest, split.globals, io);
        break;
      case "explain":
        res = await runExplainCommand(split.rest, split.globals, io);
        break;
      case "inspect":
        res = await runInspectCommand(split.rest, split.globals, io);
        break;
      case "log":
        res = await runLogCommand(split.rest, split.globals, io);
        break;
      case "diff":
        res = await runDiffCommand(split.rest, split.globals, io);
        break;
      case "files":
        res = await runFilesCommand(split.rest, split.globals, io);
        break;
      case "tickets":
        res = await runTicketsCommand(split.rest, split.globals, io);
        break;
      case "notes":
        res = await runNotesCommand(split.rest, split.globals, io);
        break;
      case "alerts":
        res = await runAlertsCommand(split.rest, split.globals, io);
        break;
      case "stage":
        res = await runStageCommand(split.rest, split.globals, io);
        break;
      case "approve":
        res = await runApproveCommand(split.rest, split.globals, io);
        break;
      case "promote":
        res = await runPromoteCommand(split.rest, split.globals, io);
        break;
      case "export":
        res = await runExportCommand(split.rest, split.globals, io);
        break;
      case "keygen":
        res = await runKeygenCommand(split.rest, split.globals, io);
        break;
      case "policy":
        res = await runPolicyCommand(split.rest, split.globals, io);
        break;
      case "delegate":
        res = await runDelegateCommand(split.rest, split.globals, io);
        break;
      default:
        return emitError(jsonMode, {
          code: "InvalidManifest",
          message: `Unknown command "${split.command}" (run "bedstone --help" for usage)`,
        });
    }
  } catch (e) {
    return emitError(jsonMode, {
      code: "InvalidManifest",
      message: e instanceof Error ? e.message : String(e),
    });
  }

  if (!res.ok) {
    return emitError(jsonMode, res.error);
  }
  return emitSuccess(jsonMode, res.value.data, res.value.human, res.value.rawStdout);
}
