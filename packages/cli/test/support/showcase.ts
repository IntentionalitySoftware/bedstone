import { TestHost, type TestHostOptions } from "./host.js";
import { T0, Workspace, type Appended } from "./workspace.js";

export const EXTERNAL_REPO = `bedstone:${"7".repeat(64)}`;
export const EXTERNAL_DIGEST = "8".repeat(64);

export interface Showcase {
  readonly work: Workspace;
  readonly host: TestHost;
  /** Selects each of the three places the same log can be read from. */
  readonly sources: Readonly<Record<"local" | "bundle" | "remote", readonly string[]>>;
  readonly digests: Readonly<Record<string, string>>;
  readonly repoId: string;
  readonly asOfMs: string;
}

/**
 * Writes a repository with every kind of artifact to a host, then copies it to a local store with
 * `sync` and to a bundle with `export`.
 */
export async function buildShowcase(options: Partial<TestHostOptions> = {}): Promise<Showcase> {
  const work = await Workspace.create();
  const host = new TestHost({ now: () => work.now, token: "host-token", ...options });
  work.fetch = host.fetch;
  work.env = { BEDSTONE_TOKEN: "host-token" };
  const remote = ["--remote", host.url()];
  const write = async (...args: string[]): Promise<string> => (await work.json<Appended>([...args, ...remote])).digest;

  await work.write("seed/README.md", "# Refunds\n");
  await work.write("seed/refunds.json", '{"limit":200,"currency":"USD"}\n');
  await work.write("seed/src/app.ts", "export const a = 1;\n");
  await work.write("seed/logo.bin", new Uint8Array([0, 255, 1, 254]));
  const inception = await write("init", "--rp-id", "example.com", "--initial-dir", "seed");
  await write("policy", "admit", "agent", "--generate", "--hybrid-with", "ecdsa-p256", "--roles", "stage,contributor");
  await write("policy", "admit", "finance", "--generate", "--type", "ed25519", "--roles", "approver", "--approval-scopes", "finance");
  await write("policy", "gate", "finance", "--path-prefixes", "refunds.json", "--distinct-from-author", "true");
  const policy = await write("policy", "set", "--ref-mode", "events=log", "--commit-roles", "events=contributor", "--kind-roles", "delegation=contributor,promoter", "--reason", "Open an event log");

  await work.write("next/logo.bin", new Uint8Array([0, 255, 1, 254]));
  await work.write("next/README.md", "# Refunds\n\nUp to 500.\n");
  await work.write("next/refunds.json", '{"limit":500,"currency":"USD"}\n');
  await work.write("next/src/app.ts", "export const a = 2;\n");
  await work.write("next/src/new.ts", "export const b = 1;\n");
  const stage = await write("stage", "--from", "next", "--key", "agent", "--summary", "Raise the limit", "--stage-id", "raise-1");
  const approval = await write("approve", stage, "--scope", "finance", "--key", "finance", "--comment", "Within budget");
  const promote = await write("promote", stage, "--message", "Ship it");

  await work.write("event-1.json", '{"n":1}');
  await work.write("event-2.json", '{"n":2}');
  await work.write("event-3.json", '{"n":3}');
  const firstEvents = await write("commit", "--ref", "events", "--entry", "created=event-1.json", "--entry", "event-2.json", "--key", "agent");
  const secondEvents = await write("commit", "--ref", "events", "--entry", "closed=event-3.json", "--key", "agent", "--message", "Close");

  const note = await write("record", "--topic", "note", "--payload", '{"title":"Background","tags":["limits"]}', "--target", promote);
  const firstAlert = await write("record", "--topic", "alert", "--series", "drift", "--payload", '{"state":"open"}');
  const secondAlert = await write("record", "--topic", "alert", "--series", "drift", "--payload", '{"state":"closed"}');
  const receipt = await write("record", "--topic", "receipt", "--external-target", `${EXTERNAL_REPO}/${EXTERNAL_DIGEST}`, "--attach", "event=event-1.json");

  const delegation = await write(
    ...["delegate", "issue", "--delegate-id", "worker", "--generate", "--kinds", "stage,record", "--path-prefixes", "src"],
    ...["--topics", "note", "--ttl-ms", "3000000", "--claim", "job=build-42", "--key", "agent"],
  );
  await work.write("worker.ts", "export const a = 3;\n");
  const delegatedStage = await write("stage", "--file", "src/app.ts=worker.ts", "--summary", "From a worker", "--key", "worker", "--delegation", delegation);
  const ephemeral = await write("record", "--topic", "note", "--ephemeral", "--target", delegatedStage, "--payload", '{"progress":1}', "--key", "agent");
  const openStage = await write("stage", "--file", "docs/guide.md=next/README.md", "--remove", "logo.bin", "--summary", "Add a guide", "--key", "agent");
  const rejection = await write("reject", openStage, "--comment", "Not now");
  const revoked = await write("delegate", "issue", "--delegate-id", "temp", "--generate", "--kinds", "stage", "--key", "agent");
  const revocation = await write("revoke", "--delegations", revoked, "--reason", "Not needed");

  await work.json(["sync", "--dir", "mirror", ...remote]);
  await work.json(["export", "--out", "log.ndjson", ...remote]);
  return {
    work,
    host,
    sources: { local: ["--dir", "mirror"], bundle: ["--bundle", "log.ndjson"], remote },
    digests: {
      inception,
      policy,
      stage,
      approval,
      promote,
      firstEvents,
      secondEvents,
      note,
      firstAlert,
      secondAlert,
      receipt,
      delegation,
      delegatedStage,
      ephemeral,
      openStage,
      rejection,
      revoked,
      revocation,
    },
    repoId: `bedstone:${inception}`,
    asOfMs: String(T0 + 900_000),
  };
}
