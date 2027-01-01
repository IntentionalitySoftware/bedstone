import { PROTOCOL_VERSION, detectKeyTypeSupport, ok } from "@bedstone/core";
import { command, type Command } from "../args.js";
import type { Context } from "../context.js";
import { RemoteHost, hostBaseUrl, type Query } from "../remote.js";
import { openHost, renderValue } from "../repo.js";
import { fail, type CliResult, type Output } from "../result.js";

async function ask(host: CliResult<RemoteHost>, path: string, query?: Query): Promise<CliResult<Output>> {
  if (!host.ok) return host;
  const value = await host.value.get(path, query);
  return value.ok ? ok({ value: value.value, lines: renderValue(value.value) }) : value;
}

/** A host serves these at its root, also when the remote URL names one of its repositories (§21.9). */
function openRoot({ globals, io }: Context): CliResult<RemoteHost> {
  const { remote } = globals;
  return remote ? RemoteHost.open({ ...remote, url: hostBaseUrl(remote.url) }, io) : fail("This command needs --remote <url>");
}

export const health = command({
  summary: "Ask a host whether it runs, or report the key types of this runtime",
  usage: "health",
  options: {},
  async run(context) {
    if (context.globals.remote) return ask(openRoot(context), "/health");
    const keyTypes = await detectKeyTypeSupport();
    const value = { status: "ok", protocolVersion: PROTOCOL_VERSION, crypto: { keyTypes } };
    return ok({ value, lines: renderValue(value) });
  },
});

function hostCommand(name: "resources" | "telemetry", summary: string): Command {
  return command({ summary, usage: `${name} --remote <url>`, options: {}, run: (context) => ask(openHost(context), `/${name}`) });
}

export const resources = hostCommand("resources", "Show the capabilities, budgets, and usage of a host");
export const telemetry = hostCommand("telemetry", "Show the counters of a host");

export const repos = command({
  summary: "List the repositories of a host",
  usage: "repos --remote <url> [--after-repo-id <id>] [--limit <n>]",
  options: { "after-repo-id": "text", limit: "integer" },
  run: (context, values) => ask(openRoot(context), "/repos", { afterRepoId: values["after-repo-id"], limit: values.limit }),
});

export const erase = command({
  summary: "Erase a repository from a host for good",
  usage: "erase --remote <url> --confirm <repoId>   (needs a token with the admin scope)",
  options: { confirm: "text" },
  async run(context, { confirm }, positionals) {
    if (positionals.length > 0) return fail("erase takes no arguments, only options");
    const host = openHost(context);
    if (!host.ok) return host;
    if (confirm === undefined) {
      return fail("Erasing removes every artifact and blob of the repository from the host and cannot be undone. Repeat its full ID with --confirm <repoId>.");
    }
    if (!/^bedstone:[0-9a-f]{64}$/.test(confirm)) return fail("--confirm takes the full repository ID: bedstone:<64 hex characters>");
    const { expectedId } = context.globals;
    if (expectedId !== undefined && expectedId !== confirm) return fail("--confirm and --expected-id name different repositories");
    const erased = await host.value.post("/erase", JSON.stringify({ repoId: confirm }));
    return erased.ok ? ok({ value: erased.value, lines: [`Erased ${confirm} from the host`, ...renderValue(erased.value, "  ")] }) : erased;
  },
});
