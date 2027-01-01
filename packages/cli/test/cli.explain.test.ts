import { readFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { beforeEach, describe, expect, it } from "vitest";
import {
  decodeBundle,
  explainArtifact,
  utf8Encode,
  verifyBundle,
  type Explanation,
  type Subject,
} from "@bedstone/core";
import { formatExplainHuman } from "../src/index.js";
import { Workspace, type Appended } from "./support/workspace.js";

const ROOT = new URL("../../../", import.meta.url);
const SUITE = new URL("conformance/v0.3/", ROOT);

interface ExplainVector {
  readonly id: string;
  readonly fixture: string;
  readonly input: { readonly subject: { readonly digest?: string; readonly ref?: string }; readonly asOfMs: number };
}
const { vectors } = JSON.parse(readFileSync(new URL("vectors.json", SUITE), "utf8")) as { vectors: readonly ExplainVector[] };
const vector = (id: string): ExplainVector => vectors.find((candidate) => candidate.id === id)!;
const fixturePath = ({ fixture }: ExplainVector): string => fileURLToPath(new URL(fixture, SUITE));

let work: Workspace;
beforeEach(async () => {
  work = await Workspace.create();
});

/** What an agent without any other context does after reading one explanation. */
function decide({ status, nextActions, evidenceGaps, promotion }: Explanation): string {
  if (status === "promoted") return `done ${promotion!.promoteDigest}`;
  if (status === "rejected") return "stop";
  if (evidenceGaps.length > 0) return "fetch blobs";
  const [action] = nextActions;
  switch (action?.kind) {
    case "request_approval":
      return `request approval ${action.scope}`;
    case "promote":
      return `promote ${action.stageDigest}`;
    case "restage":
      return `restage on ${action.ref}`;
    case "collect_quorum_signatures":
      return `collect ${action.required - action.achieved} signatures`;
    case undefined:
      return "nothing to do";
  }
}

async function explain(id: string): Promise<{ readonly result: Explanation; readonly human: string; readonly bytes: number }> {
  const chosen = vector(id);
  const { subject, asOfMs } = chosen.input;
  const named = subject.ref !== undefined ? ["--ref", subject.ref] : [subject.digest!];
  const args = ["explain", ...named, "--bundle", fixturePath(chosen), "--as-of-ms", String(asOfMs)];
  const printed = await work.run([...args, "--json"]);
  expect(printed.exitCode, printed.stdout).toBe(0);
  const result = printed.json as Explanation;

  // Core, --json, and the text for people all say the same.
  const decoded = await decodeBundle(await readFile(fixturePath(chosen)));
  const verified = decoded.ok ? await verifyBundle(decoded.value, { verifyBlobs: decoded.value.header.blobs === "all" }) : decoded;
  if (!verified.ok || !decoded.ok) throw new Error("The fixture does not verify");
  const direct = await explainArtifact({ state: verified.value.state, blobs: decoded.value.blobs, subject: subject as Subject, asOfMs, source: "bundle" });
  expect(direct.ok && JSON.parse(JSON.stringify(direct.value))).toEqual(result);
  const human = await work.text(args);
  expect(human).toBe(`${formatExplainHuman(result)}\n`);
  return { result, human, bytes: utf8Encode(printed.stdout).length };
}

describe("explain", () => {
  it("gives an agent its next step in one call, for every stage of a change", async () => {
    const stage = vector("explain-staged").input.subject.digest!;
    const promoted = (await explain("explain-promoted-ref-main")).result;
    const decisions = {
      "explain-staged": `promote ${stage}`,
      "explain-gated": "request approval security",
      "explain-approved-stage": `promote ${vector("explain-approved-stage").input.subject.digest}`,
      "explain-promoted-by-stage-digest": `done ${promoted.promotion!.promoteDigest}`,
      "explain-rejected-stage": "stop",
      "explain-rejected-then-reapproved": `promote ${vector("explain-rejected-then-reapproved").input.subject.digest}`,
      "explain-head-advanced": "restage on main",
      "explain-rich-diffs-metadata-only": "fetch blobs",
    };
    for (const [id, decision] of Object.entries(decisions)) {
      const { result } = await explain(id);
      expect(decide(result), id).toBe(decision);
      expect(result.schemaVersion).toBe(2);
    }
  });

  it("stays small enough to read whole, and shows values, gates, and next steps to people", async () => {
    const { human, bytes } = await explain("explain-gated");
    expect(bytes).toBeLessThan(4096);
    expect(human).toContain("status: awaiting_approval");
    expect(human).toContain("  A limits.json /: (absent) -> {\"limit\":500}");
    expect(human).toContain("  [UNMET] security: 0/1");
    expect(human).toContain("  request an approval with scope security");
  });

  it("matches the result schema that core publishes for tools", async () => {
    interface Schema {
      readonly required?: readonly string[];
      readonly properties?: Readonly<Record<string, unknown>>;
    }
    const catalog = JSON.parse(readFileSync(new URL("packages/core/tools.json", ROOT), "utf8")) as { $defs: Record<string, Schema> };
    const schema = catalog.$defs["ExplainResult"]!;
    for (const id of ["explain-gated", "explain-promoted-ref-main", "explain-rejected-decision", "explain-policy-active", "explain-record-lane"]) {
      const members = Object.keys((await explain(id)).result);
      for (const name of schema.required!) expect(members, id).toContain(name);
      for (const name of members) expect(Object.keys(schema.properties!), id).toContain(name);
    }
  });

  it("resolves a unique prefix, and refuses one that is unknown, too short, or malformed", async () => {
    await work.json(["init"]);
    const record = await work.json<Appended>(["record", "--topic", "note"]);
    const digests = [record.digest, record.repoId.slice("bedstone:".length)];
    for (const length of [8, 12, 63]) {
      const explained = await work.json<Explanation>(["explain", record.digest.slice(0, length)]);
      expect(explained.subject.digest).toBe(record.digest);
    }
    const unknown = ["0000", "1111", "2222"].find((prefix) => !digests.some((digest) => digest.startsWith(prefix)))!;
    expect((await work.failure(["explain", unknown])).message).toContain("No artifact has a digest");
    for (const malformed of [record.digest.slice(0, 3), "main", "ABCDEF12"]) {
      expect((await work.failure(["explain", malformed])).code).toBe("CliError");
    }
    expect((await work.failure(["explain"])).message).toContain("--ref");
    expect((await work.failure(["explain", record.digest, "--ref", "main"])).message).toContain("either");
  });

  it("refuses a prefix that two artifacts share", async () => {
    const bundle = fileURLToPath(new URL("fixtures/integrated-stage-lineage-of-256.ndjson", SUITE));
    const decoded = await decodeBundle(await readFile(bundle));
    if (!decoded.ok) throw new Error(decoded.error.message);
    const prefixes = decoded.value.artifacts.map(({ digest }) => digest.slice(0, 4));
    const shared = prefixes.find((prefix, index) => prefixes.indexOf(prefix) !== index)!;
    expect((await work.failure(["explain", shared, "--bundle", bundle])).message).toContain("ambiguous: 2 digests");
  });

  it("writes nothing when a promotion is refused, and shows a person what is missing", async () => {
    await work.write("seed/refunds.json", '{"limit":200}\n');
    await work.write("next/refunds.json", '{"limit":500}\n');
    await work.json(["init", "--initial-dir", "seed"]);
    await work.json(["policy", "admit", "finance", "--roles", "approver", "--approval-scopes", "finance", "--generate"]);
    await work.json(["policy", "gate", "finance", "--distinct-from-author", "true"]);
    const stage = await work.json<Appended>(["stage", "--from", "next", "--summary", "Raise to 500"]);
    const before = await readFile(work.path(".bedstone/log.ndjson"));
    const refused = await work.run(["promote", stage.digest]);
    expect(refused).toMatchObject({ exitCode: 1, stdout: "" });
    expect(refused.stderr).toContain("Error [QuorumNotMet]");
    expect(refused.stderr).toContain('"scope":"finance"');
    expect((await readFile(work.path(".bedstone/log.ndjson"))).equals(before)).toBe(true);
    expect(await work.json(["explain", stage.digest])).toMatchObject({
      status: "awaiting_approval",
      basis: { source: "local" },
      changes: [{ path: "refunds.json", pointer: "/limit", before: 200, after: 500 }],
    });
  });

  it("reads a bundle from standard input", async () => {
    const gated = vector("explain-gated");
    const args = ["explain", gated.input.subject.digest!, "--as-of-ms", String(gated.input.asOfMs)];
    const readStdin = async (): Promise<Uint8Array> => new Uint8Array(await readFile(fixturePath(gated)));
    const piped = await work.json([...args, "--bundle", "-"], { readStdin });
    expect(piped).toEqual(await work.json([...args, "--bundle", fixturePath(gated)]));
  });
});
