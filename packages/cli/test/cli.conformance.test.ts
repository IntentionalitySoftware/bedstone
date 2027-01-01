import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import { canonicalizeJcs } from "@bedstone/core";
import { Workspace } from "./support/workspace.js";

const ROOT = new URL("../../../", import.meta.url);
const SUITE = new URL("conformance/v0.3/", ROOT);

interface Vector {
  readonly id: string;
  readonly category: string;
  readonly fixture: string;
  readonly input: Readonly<Record<string, never>>;
  readonly expected: { readonly ok: boolean; readonly errorCode?: string };
}

const { vectors } = JSON.parse(readFileSync(new URL("vectors.json", SUITE), "utf8")) as { vectors: readonly Vector[] };

type Options = Readonly<Record<string, string | number | undefined>>;
interface Input {
  readonly subject: { readonly digest?: string; readonly ref?: string };
  readonly bounds?: Readonly<Record<string, number>>;
  readonly [member: string]: unknown;
}

function flags(options: Options): readonly string[] {
  return Object.entries(options).flatMap(([name, value]) =>
    value === undefined ? [] : [`--${name.replace(/[A-Z]/g, (letter) => `-${letter.toLowerCase()}`)}`, String(value)],
  );
}

const subjectOf = ({ digest, ref }: Input["subject"]): readonly string[] => (ref !== undefined ? ["--ref", ref] : [digest!]);

/** The command line for a vector, or undefined when its input has no command line form. */
const COMMANDS: Readonly<Record<string, (input: Input, expected: Vector["expected"]) => readonly string[] | undefined>> = {
  // The command line works out the checkpoint member itself, so a malformed one cannot be given.
  explain: ({ subject, asOfMs, expectedId, bounds, source, checkpoint }, { ok }) =>
    typeof subject === "string" || source !== undefined || (checkpoint !== undefined && !ok)
      ? undefined
      : ["explain", ...subjectOf(subject), ...flags({ asOfMs: asOfMs as number, expectedId: expectedId as string | undefined, ...bounds })],
  timeline: ({ externalTarget, ...filter }) => {
    if ("author" in filter) return undefined;
    const external = externalTarget as { repoId: string; digest?: string } | undefined;
    const name = external && [external.repoId, external.digest].filter((part) => part !== undefined).join("/");
    return ["timeline", ...flags({ ...(filter as unknown as Options), externalTarget: name })];
  },
  diff: ({ from, to, bounds }) => ["diff", ...flags(bounds ?? {}), from as string, to as string],
  changes: ({ from, to, bounds }) => ["changes", ...flags(bounds ?? {}), from as string, to as string],
  blame: ({ subject, pathOrRange, bounds }) => {
    const wanted = pathOrRange as string | { start: number; end: number };
    if (bounds !== undefined || typeof subject === "string") return undefined;
    // Core refuses a trailing slash. The command line drops it, as a shell completes a directory with one.
    if (typeof wanted === "string" && wanted.endsWith("/")) return undefined;
    return ["blame", ...subjectOf(subject), typeof wanted === "string" ? wanted : `${wanted.start}:${wanted.end}`];
  },
  policy_source: ({ sourceFixture }) => ["policy", "check-source", fileURLToPath(new URL(sourceFixture as string, SUITE))],
};

/** Messages are not normative. */
function withoutMessages(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withoutMessages);
  if (value === null || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value).flatMap(([name, member]) => (name === "message" && "code" in value ? [] : [[name, withoutMessages(member)]])));
}

function canonical(value: unknown): string {
  const text = canonicalizeJcs(withoutMessages(value));
  if (!text.ok) throw new Error(text.error.message);
  return text.value;
}

describe("the conformance suite through the command line", () => {
  let work: Workspace;
  beforeAll(async () => {
    work = await Workspace.create();
  });

  for (const [category, toArgs] of Object.entries(COMMANDS)) {
    it(`prints the expected result of every ${category} vector that a command line can express`, async () => {
      let compared = 0;
      for (const { id, fixture, input, expected } of vectors.filter((vector) => vector.category === category)) {
        const args = toArgs(input as unknown as Input, expected);
        if (!args) continue;
        const bundle = fileURLToPath(new URL(fixture, SUITE));
        const { json, stdout } = await work.run([...args, "--bundle", bundle, "--json"]);
        const { ok, errorCode, ...value } = expected;
        if (ok) {
          expect(canonical(json), id).toBe(canonical(value));
        } else {
          const code = (json as { error?: { code: string } }).error?.code;
          // The command line refuses some malformed input before core sees it.
          expect([errorCode, "CliError"], `${id}\n${stdout}`).toContain(code);
        }
        compared++;
      }
      expect(compared).toBeGreaterThan(0);
    }, 60_000);
  }

  it("verifies or refuses every bundle of the verify category with the expected code", async () => {
    for (const { id, fixture, input, expected } of vectors.filter(({ category }) => category === "verify")) {
      const evidence = "requireCheckpoint" in input ? "--require-checkpoint" : "--allow-missing-checkpoint";
      const bundle = fileURLToPath(new URL(fixture, SUITE));
      const expectedId = "expectedId" in input ? ["--expected-id", input["expectedId"]!] : [];
      const { exitCode, json, stdout } = await work.run(["verify", bundle, evidence, ...expectedId, "--json"]);
      const actual = exitCode === 0 ? undefined : (json as { error: { code: string } }).error.code;
      expect(actual, `${id}\n${stdout}`).toBe(expected.errorCode);
    }
  }, 120_000);

  it("passes as a whole", () => {
    const run = spawnSync(process.execPath, [fileURLToPath(new URL("scripts/run-conformance.mjs", ROOT))], { encoding: "utf8" });
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain(`total: ${vectors.length}/${vectors.length}`);
  }, 120_000);
});
