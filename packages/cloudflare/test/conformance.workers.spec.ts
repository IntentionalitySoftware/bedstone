import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { prepareTransition } from "../src/apply.js";
import { createSchema, dropSchema } from "../src/schema.js";
import { ContentCache, Store, writeParts } from "../src/store.js";
import { core, kit, type Loose } from "./host.js";
// @ts-expect-error The evaluator is plain JavaScript, shared with core.
import { comparable, createEvaluator } from "../../core/scripts/evaluate-vector.mjs";

async function load(path: string): Promise<Uint8Array> {
  const response = await env.CONFORMANCE_SUITE.fetch(`https://suite.invalid/${path}`);
  if (!response.ok) throw new Error(`${path} is not in the suite`);
  return new Uint8Array(await response.arrayBuffer());
}
const json = async (path: string) => JSON.parse(new TextDecoder().decode(await load(path)));
const canonical = (value: unknown): string => kit.jcs(JSON.parse(JSON.stringify(value)));

describe("the conformance suite of v0.3", () => {
  it("passes in workerd", async () => {
    const suite = await json("vectors.json");
    const evaluate = createEvaluator(core, load);
    const failed: string[] = [];
    for (const vector of suite.vectors) {
      const actual = await evaluate(vector);
      if (canonical(comparable(actual)) !== canonical(comparable(vector.expected))) failed.push(vector.id);
    }
    console.log(`workerd: ${suite.vectors.length - failed.length}/${suite.vectors.length} vectors`);
    expect(suite.vectors.length).toBeGreaterThanOrEqual(1_065);
    expect(failed).toEqual([]);
  }, 120_000);

  it("gives the same conclusions over the SQLite state as over the state in memory", async () => {
    const fixtures = ((await json("")) as string[]).filter((path) => path.endsWith(".ndjson"));
    const stub = env.BEDSTONE_DO.get(env.BEDSTONE_DO.idFromName("conformance"));
    const counts = await runInDurableObject(stub, async (_host: DurableObject, { storage }) => {
      const { sql } = storage;
      const seen = { logs: 0, accepted: 0, refused: 0 };
      for (const path of fixtures) {
        const text = new TextDecoder().decode(await load(path));
        const records = text.split("\n").flatMap((line) => {
          try {
            return [JSON.parse(line)];
          } catch {
            return [];
          }
        });
        const artifacts = records.filter((record) => record?.type === "artifact" && record.manifest);
        if (artifacts.length === 0) continue;
        seen.logs++;
        storage.transactionSync(() => (dropSchema(sql), createSchema(sql)));
        const cache = new ContentCache();
        let held: core.RepositoryState | undefined;
        let store: Store | undefined;
        let last = 0;
        for (const { seq, manifest } of artifacts) {
          const encoded = core.canonicalizeJcs(manifest);
          // Some fixtures hold what has no canonical form, and no text of it could be submitted.
          if (!encoded.ok) continue;
          const source = encoded.value;
          const expected = await core.verifyCandidate(held, source);
          const actual = await core.verifyCandidate(store, source);
          expect(actual, `${path} seq ${seq}`).toEqual(expected);
          if (!expected.ok || seq <= last) {
            seen.refused++;
            continue;
          }
          last = seq;
          const { digest } = expected.value;
          held = await core.appendArtifact(held, expected.value, seq);
          store ??= new Store(sql, `bedstone:${digest}`, cache);
          const transition = await prepareTransition(store, expected.value, seq, 0);
          storage.transactionSync(() => {
            sql.exec("INSERT INTO log VALUES (?, ?, 0)", seq, digest);
            writeParts(sql, "manifests", seq, core.utf8Encode(source));
            transition.write();
          });
          expect(transition.fingerprint.stateFingerprint, `${path} seq ${seq}`).toBe(core.computeStateFingerprint(held).stateFingerprint);
          seen.accepted++;
        }
        if (!held || !store) continue;
        // Nothing may depend on what the cache still holds from writing.
        const cold = new Store(sql, store.repoId, new ContentCache());
        // The order of these maps has no meaning.
        expect(new Map(cold.refs), path).toEqual(new Map(held.refs));
        expect(new Map(cold.lanes), path).toEqual(new Map(held.lanes));
        expect(core.timeline(cold.scan()), path).toEqual(core.timeline(held));
        const digests = held.log.filter(({ artifact }) => !["approval"].includes(artifact.kind)).slice(-6).map(({ digest }) => digest);
        for (const digest of digests) {
          const input = { subject: { digest }, asOfMs: 1_798_900_000_000, source: "remote" as const };
          const [actual, expected] = [
            await core.explainArtifact({ ...input, state: cold.scan() }),
            await core.explainArtifact({ ...input, state: held }),
          ];
          expect(actual, `${path} explain ${digest}`).toEqual(expected);
          expect(core.resolveTree(cold, digest), path).toEqual(core.resolveTree(held, digest));
        }
      }
      return seen;
    });
    console.log(`Compared ${JSON.stringify(counts)}`);
    expect(counts.logs).toBeGreaterThan(500);
  }, 240_000);
});
