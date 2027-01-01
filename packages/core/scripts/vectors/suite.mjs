import assert from "node:assert/strict";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { createEvaluator } from "../evaluate-vector.mjs";

/** Whether `actual` has everything `wanted` states. Arrays must match item for item. */
function includes(actual, wanted) {
  if (typeof wanted === "function") return wanted(actual) !== false;
  if (Array.isArray(wanted)) return Array.isArray(actual) && actual.length === wanted.length && wanted.every((item, i) => includes(actual[i], item));
  if (wanted === null || typeof wanted !== "object") return Object.is(actual, wanted);
  return actual !== null && typeof actual === "object" && Object.entries(wanted).every(([name, value]) => includes(actual[name], value));
}

/**
 * Collects vectors. What a vector must produce is written by hand from the specification when it is
 * added: an error code, or the members of the result that the rule under test decides. The complete
 * result that is recorded has to agree with it, so a wrong implementation cannot write its own answer.
 */
export class Suite {
  vectors = [];
  problems = [];
  fixtures = new Map();

  constructor(core, kit) {
    this.core = core;
    this.kit = kit;
    this.evaluate = createEvaluator(core, (path) => this.fixtures.get(path));
  }

  /** Registers a fixture and returns its path. `content` is text, bytes, or a list of lines. */
  fixture(name, content) {
    const path = `fixtures/${name}.ndjson`;
    const text = Array.isArray(content) ? `${content.join("\n")}\n` : content;
    const bytes = typeof text === "string" ? new TextEncoder().encode(text) : text;
    if (this.fixtures.has(path)) assert.deepEqual(this.fixtures.get(path), bytes, `${path} has two contents`);
    this.fixtures.set(path, bytes);
    return path;
  }

  /** Writes a log as a full bundle. */
  async log(name, log, options = {}) {
    return this.fixture(name, await this.kit.bundle(log, { logId: this.kit.logIdOf(name), ...options }));
  }

  async add(id, category, description, { fixture, input = {}, expect }) {
    if (this.vectors.some((vector) => vector.id === id)) this.problems.push(`${id}: used twice`);
    const vector = JSON.parse(JSON.stringify({ id, category, description, ...(fixture ? { fixture } : {}), input }));
    let expected;
    try {
      expected = JSON.parse(this.kit.jcs(await this.evaluate(vector)));
    } catch (error) {
      this.problems.push(`${id}: ${error.stack}`);
      return undefined;
    }
    const wanted = typeof expect === "string" ? { ok: false, errorCode: expect } : expect.errorCode ? { ok: false, ...expect } : { ok: true, ...expect };
    if (!includes(expected, wanted)) {
      this.problems.push(`${id}: wanted ${JSON.stringify(wanted)}, got ${JSON.stringify(expected).slice(0, 1500)}`);
    }
    this.vectors.push({ ...vector, expected });
    return expected;
  }

  /** A `verify` vector over a log that is its own fixture. */
  async verify(id, description, log, expect, { input = {}, name = id, ...options } = {}) {
    return this.add(id, "verify", description, { fixture: await this.log(name, log, options), input, expect });
  }

  /** A `verify` vector over `log` with one more artifact. Without `expect`, the artifact is accepted. */
  async append(id, description, log, [kind, body, options], expect, extra) {
    const copy = log.clone();
    await copy.push(kind, body, options);
    return this.verify(id, description, copy, expect ?? { toSeq: copy.entries.at(-1).seq }, extra);
  }

  /** A `promote_error` vector: the candidate promotion `made` is refused. */
  async promoteError(id, description, log, made, expect, { name = `${id}-log`, nowMs } = {}) {
    return this.add(id, "promote_error", description, {
      fixture: await this.log(name, log),
      input: { candidate: made.artifact, ...(nowMs !== undefined ? { nowMs } : {}) },
      expect: typeof expect === "string" ? expect : { errorCode: "QuorumNotMet", ...expect },
    });
  }

  /** A `gates` vector, and with `status` an `explain` vector of the same stage at the same time. */
  async gates(id, description, log, stageDigest, expect, { name = `${id}-log`, asOfMs = log.now + 1000, status, nextActions } = {}) {
    const fixture = await this.log(name, log);
    if (status) {
      await this.add(id.replace(/^(neg-)?gates-/, "explain-"), "explain", description, {
        fixture,
        input: { subject: { digest: stageDigest }, asOfMs },
        expect: { schemaVersion: 2, status, basis: { evaluation: "open_stage", asOfMs }, ...(nextActions ? { nextActions } : {}) },
      });
    }
    return this.add(id, "gates", description, { fixture, input: { stageDigest, asOfMs }, expect });
  }

  /**
   * An `accept` vector: `made` is submitted to `log` at `nowMs`. An accepted candidate also gets a
   * `verify` vector of the log that holds it, and so does a refused one when `offline` says what
   * offline verification makes of it.
   */
  async accept(id, description, log, made, nowMs, expect, { name = `${id}-log`, offline } = {}) {
    await this.add(id, "accept", description, {
      fixture: await this.log(name, log),
      input: { candidate: made.artifact, nowMs },
      expect: expect ?? { digest: made.digest },
    });
    const appended = log.clone();
    appended.add(made);
    const accepted = { toSeq: appended.entries.at(-1).seq };
    if (!expect) await this.verify(`live-accept-implies-offline-accept-${id}`, `The log of ${id} with its candidate appended`, appended, accepted);
    if (offline) await this.verify(`${id.replace(/^neg-/, "")}-offline`, `The log of ${id} with its candidate appended`, appended, offline === true ? accepted : offline);
  }

  write(directory, files) {
    assert.deepEqual(this.problems, []);
    const used = new Set(this.vectors.flatMap(({ fixture, input }) => [fixture, input.baseFixture, input.sourceFixture]));
    for (const path of this.fixtures.keys()) assert.ok(used.has(path), `${path} is not used`);
    for (const [path, bytes] of [...this.fixtures, ...Object.entries(files)]) {
      mkdirSync(dirname(join(directory, path)), { recursive: true });
      writeFileSync(join(directory, path), bytes);
    }
  }
}
