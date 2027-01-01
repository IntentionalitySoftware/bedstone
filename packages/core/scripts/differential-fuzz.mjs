#!/usr/bin/env node
/**
 * Compares @bedstone/core with the Rust reference verifier on random repositories (specs/v0.3.md §22.4).
 * Build both first:
 *
 *   corepack pnpm --filter @bedstone/core build
 *   cargo build --locked --release --manifest-path reference/rust-verifier/Cargo.toml
 *   node --no-warnings packages/core/scripts/differential-fuzz.mjs [--scenarios 1000] [--seed 1] [--jobs 8] [--out <directory>]
 *
 * A scenario grows one repository from a seed with valid and invalid artifacts of every kind, submits
 * each to both implementations, and then asks both the same questions about the result. Complete
 * results are compared. Each disagreement is written to the output directory as a request that
 * `bedstone-verifier serve` reads, with both answers.
 */
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import * as core from "../dist/index.js";
import { comparable, createEvaluator, goesWith } from "./evaluate-vector.mjs";
import { BE, ORIGIN, T0, UP, UV, b64, createKit, malleate, unb64 } from "./kit.mjs";

const { values: flags } = parseArgs({
  options: {
    scenarios: { type: "string", default: "1000" },
    seed: { type: "string", default: "1" },
    jobs: { type: "string", default: String(Math.max(1, availableParallelism() - 2)) },
    out: { type: "string" },
    rust: { type: "string", default: fileURLToPath(new URL("../../../reference/rust-verifier/target/release/bedstone-verifier", import.meta.url)) },
    worker: { type: "string" },
  },
});

const MINUTE = 60_000;
const OTHER_ORIGIN = "https://app.bedstone.example";
const PREFIXES = ["README.md", "docs", "src", "src/deep"];
/** Repositories that exist only as names. */
const ELSEWHERE = ["a", "b"].map((digit) => `bedstone:${digit.repeat(64)}`);
const ROLES = ["promoter", "steward", "contributor", "stage", "observer", "approver"];
const SCOPES = ["security", "legal"];
const REFS = ["main", "release", "topic", "events", "audit", "10"];
const TOPICS = ["note", "tag", "alert"];
const PATHS = ["README.md", "docs/a.md", "docs/b.json", "src/main.rs", "src/deep/x.txt", "data.JSON", "10", "9", "\u{1F600}", "\uFF5E"];
const CLASSICAL = ["ed25519", "ecdsa-p256", "ecdsa-p384", "webauthn-es256"];
const PROFILES = [...CLASSICAL, "ml-dsa-65", ...CLASSICAL.map((type) => `${type}+ml-dsa-65`)];
const OPERATIONAL = ["stage", "approval", "record", "delegation"];
const SIGNING = ["inception", "policy", "commit", "promote", "revocation", "checkpoint", ...OPERATIONAL];
const KINDS = ["inception", "policy", "commit", "stage", "approval", "promote", "delegation", "revocation", "record"];
const CONTENTS = ["", "a\n", "a", "a\nb\nc\nd\ne\nf\ng\nh\n", "a\nb\nc\nD\ne\nf\ng\nh\n", "a\nb\nc\nd\ne\nf\ng\nh", "a\r\nb\n", '{"a":1,"b":[1,2,3]}', '{"a":1.0,"b":[1,2,3]}\n', '{"a":2,"b":[1,3],"c":{"x/y":null,"~":1}}', '{"a":1,"a":2}', '{"n":9007199254740993}', "[1e999]", "[]", "\uFEFF{}", "{}", new Uint8Array([0xff, 1]), new Uint8Array([0, 65])];

class Random {
  constructor(seed) {
    this.state = Math.imul(seed, 0x9e3779b1) >>> 0;
  }
  next() {
    this.state = (this.state + 0x6d2b79f5) >>> 0;
    let t = this.state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32;
  }
  below(n) {
    return Math.floor(this.next() * n);
  }
  chance(p) {
    return this.next() < p;
  }
  pick(list) {
    return list[this.below(list.length)];
  }
  sample(list, n) {
    const rest = [...list];
    const out = [];
    while (out.length < n && rest.length > 0) out.push(...rest.splice(this.below(rest.length), 1));
    return out;
  }
  some(list) {
    return this.sample(list, 1 + this.below(list.length));
  }
}

const kit = createKit(core);

/** One repository, and what both implementations say about it. */
class Scenario {
  delegates = new Map();
  delegations = [];
  requests = [];
  broken = [];
  texts = new Map();
  counts = {};

  constructor(seed) {
    this.seed = seed;
    this.r = new Random(seed);
    this.evaluate = createEvaluator(core, (name) => this.texts.get(name));
  }

  count(name) {
    this.counts[name] = (this.counts[name] ?? 0) + 1;
  }

  /** Asks both implementations. `expected` is given when core was already asked. */
  async ask(category, { bundle, base, source, input = {} }, expected) {
    input = JSON.parse(JSON.stringify(input));
    if (expected === undefined) {
      const vector = { category, input: { ...input } };
      if (bundle !== undefined) this.texts.set((vector.fixture = `b${this.texts.size}`), bundle);
      if (base !== undefined) this.texts.set((vector.input.baseFixture = `b${this.texts.size}`), base);
      if (source !== undefined) this.texts.set((vector.input.sourceFixture = `b${this.texts.size}`), source);
      expected = await this.evaluate(vector);
    }
    const request = { category, ...(bundle !== undefined ? { bundle } : {}), input: { ...input, ...(base !== undefined ? { baseBundle: base } : {}), ...(source !== undefined ? { sourceBundle: source } : {}) } };
    this.requests.push({ request, expected });
    this.count(`ask ${category} ${expected.ok === false ? expected.errorCode : "ok"}`);
    return expected;
  }

  invariant(name, holds, detail) {
    this.count(`invariant ${name}`);
    if (!holds) this.broken.push({ invariant: name, detail });
  }

  profile() {
    const { r } = this;
    return r.chance(0.45) ? "ed25519" : r.pick(PROFILES);
  }

  keySpec(name) {
    const { r } = this;
    const roles = r.chance(0.1) ? [] : r.sample(ROLES, 1 + r.below(4));
    return {
      key: kit.key(r.chance(0.1) ? r.pick(["p0", "p1", "p2", "agent0"]) : name, this.profile()),
      roles,
      ...(roles.includes("approver") ? { approvalScopes: r.chance(0.8) ? r.some(SCOPES) : undefined } : {}),
      ...(r.chance(0.12) ? { notBefore: T0 + r.below(20) * MINUTE } : {}),
      ...(r.chance(0.15) ? { notAfter: T0 + (20 + r.below(40)) * MINUTE } : {}),
    };
  }

  /** Random policy members besides keys. */
  rules(first) {
    const { r } = this;
    const maybe = (p, value) => (r.chance(p) ? value() : undefined);
    const roles = () => r.some(ROLES);
    const quorum = (most, p) => ({ k: r.chance(p) ? 1 : 1 + r.below(most), ...(r.chance(0.2) ? { roles: [...new Set(["promoter", ...roles()])] } : {}), ...(r.chance(0.3) ? { distinctFromAuthor: r.chance(0.8) } : {}) });
    const gate = (scope) => ({
      scope, k: r.chance(0.7) ? 1 : 2,
      ...(r.chance(0.15) ? { roles: [...new Set(["approver", ...roles()])] } : {}), ...(r.chance(0.4) ? { refs: r.some(REFS) } : {}),
      ...(r.chance(0.1) ? { requireWebAuthn: r.chance(0.8) } : {}), ...(r.chance(0.1) ? { deviceBoundOnly: r.chance(0.8) } : {}),
      ...(r.chance(0.4) ? { distinctFromAuthor: r.chance(0.8) } : {}), ...(r.chance(0.35) ? { pathPrefixes: r.some(PREFIXES).sort() } : {}),
    });
    // Two gates may share a scope when their paths differ.
    const gates = () => [...r.sample(SCOPES, 1 + r.below(2)), ...(r.chance(0.25) ? [r.pick(SCOPES)] : [])].map(gate);
    const { distinctFromAuthor: _, ...policyQuorum } = quorum(2, 0.9);
    return {
      promotionQuorum: quorum(3, 0.65),
      policyQuorum: maybe(0.3, () => ({ k: policyQuorum.k })),
      emergencyRevocation: maybe(0.25, () => ({ k: 1 + r.below(2), roles: roles() })),
      protectedRefs: maybe(0.4, () => r.some(REFS)),
      commitRolesByRef: maybe(0.2, () => ({ [r.pick(REFS)]: roles() })),
      pathRules: maybe(0.35, () => r.sample(["docs", "src", "src/deep", "README.md"], 1 + r.below(2)).map((prefix) => ({ prefix, allowedRoles: roles() }))),
      kindRoles: maybe(0.2, () => ({ [r.pick(OPERATIONAL)]: roles() })),
      topicRoles: maybe(0.2, () => ({ [r.pick(TOPICS)]: roles() })),
      pinRoles: maybe(0.25, roles),
      allowedKeyTypes: maybe(0.08, () => [...new Set(["ed25519", ...r.some(PROFILES)])]),
      allowedKeyTypesByKind: maybe(0.12, () => ({ [r.pick(SIGNING)]: [...new Set(["ed25519", ...r.some(PROFILES)])] })),
      deviceBoundOnly: maybe(0.1, () => r.chance(0.7)),
      approvalGates: maybe(0.55, gates),
      approvalGateExecutorRoles: maybe(0.15, () => r.sample(ROLES, 1)),
      checkpointPolicy: maybe(0.7, () => ({ keyIds: [...new Set(["founder", ...r.sample(["deputy", "p0", "p1"], r.below(3))])], ...(r.chance(0.3) ? { k: 1 + r.below(2) } : {}) })),
      refModes: first ? maybe(0.85, () => ({ events: "log", ...(r.chance(0.3) ? { audit: "log" } : {}) })) : undefined,
      maxDelegationTtlMs: maybe(0.15, () => (5 + r.below(100)) * MINUTE),
      allowedOrigins: maybe(0.15, () => (r.chance(0.08) ? ["https://elsewhere.net"] : r.pick([[ORIGIN], [OTHER_ORIGIN], [ORIGIN, OTHER_ORIGIN]]))),
      policySource: maybe(0.05, () => ({ repoId: r.pick(ELSEWHERE), artifactDigest: "c".repeat(64) })),
    };
  }

  async start() {
    const { r } = this;
    const people = [...Array.from({ length: 2 + r.below(4) }, (_, i) => `p${i}`), ...(r.chance(0.3) ? ["10", "9"] : [])];
    for (let attempt = 0; ; attempt++) {
      const keys = {
        founder: { key: kit.key("founder", this.profile()), roles: ["promoter", "steward", ...(r.chance(0.3) ? ["approver", "stage"] : [])], approvalScopes: r.chance(0.3) ? ["security"] : undefined },
        deputy: { key: kit.key("deputy", "ed25519"), roles: ["promoter", "steward", "contributor", "observer"] },
      };
      for (const name of people) keys[name] = this.keySpec(name);
      const { allowedOrigins: policyOrigins, ...rules } = clean(this.rules(true));
      const spec = attempt < 8 ? { keys, ...rules, policyOrigins, ...(r.chance(0.15) ? { forkedFrom: this.fork() } : {}) } : { keys: { founder: keys.founder, deputy: keys.deputy } };
      for (const entry of Object.values(spec.keys)) if (entry.approvalScopes === undefined) delete entry.approvalScopes;
      const log = await kit.start({ ...spec, files: this.files(), ...(r.chance(0.1) ? { metadata: { team: "x" } } : {}) }, { by: r.chance(0.8) ? ["founder", "deputy"] : "founder" });
      const [{ artifact, digest }] = log.entries;
      const verified = await core.verifyCandidate(undefined, artifact);
      this.outcomes.push({ artifact, expected: await this.outcome(verified, undefined, 1) });
      if (!verified.ok) continue;
      this.log = log;
      this.state = await core.appendArtifact(undefined, verified.value, 1);
      this.outcomes.at(-1).expected = { ok: true, digest, stateFingerprint: core.computeStateFingerprint(this.state).stateFingerprint };
      return;
    }
  }

  outcomes = [];

  async outcome(verified) {
    if (verified.ok) return { ok: true, digest: verified.value.digest, stateFingerprint: core.computeStateFingerprint(this.state ?? (await core.appendArtifact(undefined, verified.value, 1))).stateFingerprint };
    return errorOf(verified.error);
  }

  fork() {
    return { repoId: this.r.pick(ELSEWHERE), artifactDigest: "c".repeat(64), ...(this.r.chance(0.5) ? { stateFingerprint: `sha256:${"d".repeat(64)}` } : {}) };
  }

  /** The content of a tree-mode commit or stage on `base`: its files, or how they differ from the base. */
  content(base) {
    const { r, log } = this;
    if (r.chance(0.5)) return { files: this.files() };
    const held = Object.keys(log.treeAt(base)).sort();
    const remove = r.chance(0.5) ? r.sample(held, 1 + r.below(2)).sort() : [];
    const set = Object.fromEntries(Object.entries(r.chance(0.8) || remove.length === 0 ? this.files() : {}).filter(([path]) => !remove.includes(path)));
    const delta = { ...(Object.keys(set).length > 0 ? { set } : {}), ...(remove.length > 0 ? { remove } : {}) };
    if (!r.chance(0.12)) return { delta };
    return { delta: r.pick([{ ...delta, remove: [...remove, "zzz"] }, { ...delta, remove: [...held].reverse() }, { ...delta, set: {} }, { ...delta, set: { ...set, src: "a file\n" } }, { set: this.files(), remove: held }, {}]) };
  }

  files() {
    const { r } = this;
    return Object.fromEntries(r.some(PATHS).map((path) => [path, { content: r.pick(CONTENTS), mode: r.chance(0.9) ? "100644" : "100755" }]));
  }

  of(kind, test = () => true) {
    return this.log.entries.filter(({ artifact }) => artifact.kind === kind && test(artifact)).map(({ digest }) => digest);
  }

  /** Keys of the active policy that hold one of `roles`, or now and then any key at all. */
  signer(roles) {
    const { r, log } = this;
    const all = Object.values(log.policy.keys);
    const fit = all.filter((key) => key.roles.some((role) => roles.includes(role)));
    const key = r.pick(fit.length > 0 && r.chance(0.92) ? fit : all);
    if (key.type === "webauthn-es256" && r.chance(0.15)) return { keyId: key.id, assertion: { flags: r.pick([UP | UV | BE, UP, UV, 0, UP | UV | BE | 0x10]) } };
    const origins = log.policy.allowedOrigins ?? [ORIGIN];
    if (key.type === "webauthn-es256" && (!origins.includes(ORIGIN) || r.chance(0.1))) return { keyId: key.id, assertion: { origin: r.chance(0.9) ? r.pick(origins) : OTHER_ORIGIN } };
    return key.id;
  }

  signers(roles, most) {
    const list = Array.from({ length: this.r.chance(0.5) ? most : 1 + this.r.below(most) }, () => this.signer(roles));
    return list.filter((by, i) => list.findIndex((other) => (other.keyId ?? other) === (by.keyId ?? by)) === i);
  }

  delegated() {
    const { r } = this;
    if (this.delegations.length === 0) return undefined;
    const delegation = r.pick(this.delegations);
    return { ...this.delegates.get(delegation), delegation };
  }

  entries() {
    return Array.from({ length: 1 + this.r.below(3) }, (_, i) => ({ ...this.log.blob(`${this.r.below(5)}-${i}`), ...(this.r.chance(0.2) ? { type: "text/plain" } : {}) }));
  }

  /** A candidate that is usually meant to be valid: its kind, its body, and how it is signed. */
  async draft() {
    const { r, log } = this;
    const ref = r.pick(["main", "main", "main", "release", "topic", "events", "events", "events", "audit", "10"]);
    const stages = this.of("stage");
    const open = stages.filter((digest) => this.state.stages.get(digest).promotedBy === undefined);
    const stage = stages.length > 0 ? r.pick(open.length > 0 && r.chance(0.9) ? open : stages) : undefined;
    const isLog = log.mode(ref) === "log";
    const content = (base = log.heads[ref] ?? log.heads.main) => (isLog ? { entries: this.entries() } : this.content(base));
    const any = log.entries.map(({ digest }) => digest);
    const tree = this.of("stage", ({ targetRef, refMode }) => targetRef === ref && refMode === "tree");
    const kinds = {
      stage: 22, commit: 7, record: 14, delegation: 6, revocation: 3, policy: 5,
      ...(stage ? { approval: 26, promote: 20 } : {}),
    };
    let roll = r.below(Object.values(kinds).reduce((a, b) => a + b));
    const kind = Object.entries(kinds).find(([, weight]) => (roll -= weight) < 0)[0];
    const { kindRoles = {}, promotionQuorum, approvalGateExecutorRoles = [] } = log.policy;
    switch (kind) {
      case "stage": {
        const sources = !isLog && tree.length > 0 && r.chance(0.35) ? r.sample(tree, 1 + r.below(3)) : undefined;
        const base = r.chance(0.1) ? r.pick(any) : undefined;
        const body = await log.stageBody({ ref, ...content(base), base, sources, ...(r.chance(0.25) ? { ttlMs: (1 + r.below(10)) * MINUTE } : {}), ...(r.chance(0.1) ? { stageId: "s-1" } : {}) });
        return [kind, body, { by: (r.chance(0.35) && this.delegated()) || this.signers(kindRoles.stage ?? ["stage", "contributor", "promoter"], r.chance(0.9) ? 1 : 2) }];
      }
      case "commit":
        return [kind, await log.commitBody({ ref, ...content(), ...(r.chance(0.05) ? { parents: [r.pick(any)] } : {}), ...(r.chance(0.1) ? { trailers: { a: "b" } } : {}) }), { by: this.signers(log.policy.commitRolesByRef?.[ref] ?? promotionQuorum.roles ?? ["promoter"], 2) }];
      case "record": {
        const topic = r.pick(TOPICS);
        const series = r.chance(0.5) ? r.pick(["s", "t"]) : undefined;
        const lane = series && this.state.lanes.get(core.laneKey(topic, series));
        const prev = r.chance(0.92) ? lane?.head : r.pick(any);
        const named = r.chance(0.12) ? { externalTargets: r.sample(ELSEWHERE, 1 + r.below(2)).map((repoId) => ({ repoId, digest: r.pick(["c", "e"]).repeat(64) })) } : {};
        if (stage && r.chance(0.4)) {
          // It lives as long as the stages it is about.
          const targets = r.chance(0.92) ? r.sample(stages, 1 + r.below(2)) : r.sample(any, r.below(3));
          const body = log.recordBody({ topic, targets, ephemeral: r.chance(0.97) ? true : r.pick([false, 1]), payload: { n: r.below(4) }, ...named, ...(r.chance(0.04) ? { series: "s" } : {}) });
          return [kind, body, { by: (r.chance(0.35) && this.delegated()) || this.signer(log.policy.topicRoles?.[topic] ?? kindRoles.record ?? ROLES) }];
        }
        const body = log.recordBody({
          ...named, topic, prev, targets: r.chance(0.5) ? r.sample(any, 1 + r.below(3)) : [], payload: { n: r.below(4) },
          ...(series ? { series } : {}), ...(r.chance(0.2) ? { schema: "x/1" } : {}), ...(r.chance(0.2) ? { attachments: [log.blob(`file ${r.below(3)}`)] } : {}),
        });
        return [kind, body, { by: (r.chance(0.35) && this.delegated()) || this.signer(log.policy.topicRoles?.[topic] ?? kindRoles.record ?? ROLES) }];
      }
      case "approval": {
        const target = r.chance(0.92) ? stage : r.pick(any);
        const scope = r.chance(0.7) ? r.pick(SCOPES) : undefined;
        return [kind, log.approvalBody(target, { decision: r.chance(0.72) ? "approved" : "rejected", scope, comment: r.chance(0.3) ? String(r.below(9)) : undefined }), { by: this.signer(kindRoles.approval ?? ["approver"]) }];
      }
      case "promote": {
        const { targetRef, refMode } = log.get(stage);
        const more = refMode === "log" && r.chance(0.4) ? r.sample(open.filter((digest) => digest !== stage && log.get(digest).targetRef === targetRef), 1 + r.below(2)) : [];
        const sources = [stage, ...more];
        const votes = this.of("approval", ({ targetDigest, decision }) => sources.includes(targetDigest) && (decision === "approved" || r.chance(0.03)));
        const cited = r.chance(0.8) ? votes : r.sample(votes, r.below(votes.length + 1));
        const by = this.signers([...(promotionQuorum.roles ?? ["promoter"]), ...approvalGateExecutorRoles], promotionQuorum.k);
        return [kind, await log.promoteBody(sources, { ...(cited.length > 0 ? { approvals: cited } : {}), ...(r.chance(0.1) ? { message: "land" } : {}) }), { by }];
      }
      case "delegation": {
        const issuer = this.signer(kindRoles.delegation ?? ["steward"]);
        const id = r.pick(["agent0", "agent1", "agent2"]);
        const delegate = r.chance(0.08) ? kit.key(r.pick(["p0", "p1"]), "ed25519") : kit.key(id, this.profile());
        const body = await log.delegationBody({
          issuer: issuer.keyId ?? issuer, id, delegate, kinds: r.some(["stage", "record"]), ttl: (1 + r.below(60)) * MINUTE,
          ...(r.chance(0.3) ? { allowedRefs: r.some(REFS) } : {}), ...(r.chance(0.2) ? { allowedPathPrefixes: r.some(["docs", "src", ""]) } : {}),
          ...(r.chance(0.2) ? { allowedTopics: r.some(TOPICS) } : {}), ...(r.chance(0.3) ? { targetDigests: r.some(any) } : {}),
          ...(r.chance(0.15) ? { maxStageTtlMs: 5 * MINUTE } : {}), ...(r.chance(0.2) ? { claims: { run: "7" } } : {}), ...(r.chance(0.1) ? { notBefore: log.now + 2 * MINUTE } : {}),
        });
        return [kind, body, { by: issuer }, async ({ digest }) => {
          this.delegations.push(digest);
          this.delegates.set(digest, { keyId: id, key: delegate });
        }];
      }
      case "revocation": {
        const ids = Object.keys(log.policy.keys);
        const registered = ids.filter((id) => id !== "founder" && id !== "deputy");
        const keyIds = r.chance(0.6) ? r.sample(registered.length > 0 && r.chance(0.9) ? registered : ids, 1) : undefined;
        const delegations = !keyIds || r.chance(0.2) ? r.sample(this.delegations, 1 + r.below(2)) : [];
        const body = { ...(keyIds ? { keyIds } : {}), ...(delegations.length > 0 ? { delegations } : {}), ...(r.chance(0.2) ? { reason: "lost" } : {}) };
        return [kind, body, { by: this.signers(r.chance(0.8) ? ["steward"] : ROLES, 2) }];
      }
      case "policy": {
        const changes = Object.fromEntries(r.sample(Object.entries(this.rules(false)).filter(([name]) => name !== "refModes"), 1 + r.below(3)));
        const keys = { ...log.policy.keys };
        const names = ["p0", "p1", "p2", "p3", "p4", "q0", "10"];
        const name = r.pick(names);
        const turn = r.below(6);
        if (turn === 0) delete keys[name];
        if (turn === 1) {
          const old = r.pick(names);
          if (keys[old] && old !== name) {
            // The same key under another ID.
            const { [old]: moved } = keys;
            delete keys[old];
            keys[name] = { ...moved, id: name };
            log.keys[name] = log.keys[old];
          }
        }
        if (turn === 2) Object.assign(keys, await log.keyEntries({ [name]: clean(this.keySpec(r.chance(0.5) ? name : `${name} next`)) }));
        if (turn === 5 && keys[name]) Object.assign(keys, await this.otherForm(name));
        if (turn === 3 && keys[name]) keys[name] = { ...keys[name], roles: r.some(ROLES), approvalScopes: r.some(SCOPES) };
        return [kind, { policy: clean({ ...log.policy, ...changes, keys }), ...(r.chance(0.2) ? { reason: "change" } : {}) }, { by: this.signers(["steward"], 2) }];
      }
    }
  }

  /** The entry of a registered key after it gains or loses its post-quantum companion. */
  async otherForm(id) {
    const { log } = this;
    const { type, publicKey: _, companion, credentialId: __, ...rest } = log.policy.keys[id];
    if (!CLASSICAL.includes(type)) return {};
    log.keys[id] = await kit.key(log.keys[id].name, companion ? type : `${type}+ml-dsa-65`);
    return { [id]: { ...rest, ...log.keys[id].material } };
  }

  async step() {
    const keys = { ...this.log.keys };
    let draft;
    try {
      draft = await this.draft();
    } catch {
      this.log.keys = keys;
      this.count("skipped candidate");
      return;
    }
    const [kind, body, options, accepted] = draft;
    await this.submit(kind, body, { ...options, keys, accepted, noise: true });
  }

  /** Signs a candidate, submits it, and appends it when it is accepted. Returns its digest then. */
  async submit(kind, body, { keys = { ...this.log.keys }, accepted, noise = false, at, ...options }) {
    const { r, log } = this;
    let made;
    try {
      at ??= log.now + (r.chance(0.9) ? r.below(2 * MINUTE) : -r.below(10 * MINUTE));
      const sign = noise && r.chance(0.04) ? (signatures) => this.tamperSignatures(signatures) : undefined;
      const edit = noise && r.chance(0.12) ? (unsigned) => this.mutate(unsigned) : undefined;
      made = await log.make(kind, body, { ...options, at, sign, edit });
      if (noise && r.chance(0.03)) made = { ...made, artifact: this.mutate(made.artifact) };
      if (noise && r.chance(0.02)) made = log.entries.at(r.below(log.entries.length));
      must(core.canonicalizeJcs(made.artifact));
      made = { ...made, artifact: JSON.parse(JSON.stringify(made.artifact)) };
    } catch {
      // The mutation has no canonical form, or cannot be signed.
      log.keys = keys;
      this.count("skipped candidate");
      return undefined;
    }
    const candidate = noise && r.chance(0.04) ? this.mutateText(JSON.stringify(made.artifact)) : made.artifact;
    const offline = await core.verifyCandidate(this.state, candidate);
    await this.submitLive(candidate, offline);
    if (offline.ok && !this.holdsBlobs(offline.value.artifact)) {
      // A mutation changed what a record attaches. The artifact is valid, and its log could not be
      // exported with blobs.
      log.keys = keys;
      this.count("accepted without its blobs, and left out");
      return undefined;
    }
    if (offline.ok) {
      const seq = log.entries.at(-1).seq + 1 + (r.chance(0.1) ? r.below(3) : 0);
      await core.appendArtifact(this.state, offline.value, seq);
      log.add({ digest: offline.value.digest, artifact: made.artifact }, seq);
      await accepted?.(offline.value);
      this.count(`accepted ${made.artifact.kind}`);
      if (made.artifact.kind === "approval") this.invariant("an approval targets a stage", this.state.stages.has(made.artifact.targetDigest), { candidate });
      for (const name of ["treeDelta", "ephemeral", "externalTargets"]) if (made.artifact[name]) this.count(`accepted ${made.artifact.kind} with ${name}`);
    } else {
      log.keys = keys;
      this.count(`refused ${offline.error.code}`);
    }
    this.outcomes.push({ artifact: candidate, expected: await this.outcome(offline) });
    return offline.ok ? offline.value.digest : undefined;
  }

  holdsBlobs(artifact) {
    return core.namedBlobs(artifact).every(({ sha256, size }) => this.log.blobs.get(sha256)?.length === size);
  }

  /** Signers that satisfy the policy quorum of most worlds. */
  governors() {
    return ["founder", "deputy"];
  }

  policy(changes, keys = this.log.policy.keys) {
    return this.submit("policy", { policy: clean({ ...this.log.policy, ...changes, keys }) }, { by: this.governors() });
  }

  /** Promotes a stage with random approvals of it and random promoters. */
  async promoteAny(stage) {
    const { r, log } = this;
    const votes = this.of("approval", ({ targetDigest, decision }) => targetDigest === stage && decision === "approved");
    const cited = r.chance(0.8) ? votes : r.sample(votes, r.below(votes.length + 1));
    const by = r.pick([["founder"], ["deputy"], this.governors(), this.signers(["promoter"], 2)]);
    return this.submit("promote", await log.promoteBody(stage, cited.length > 0 ? { approvals: cited } : {}), { by });
  }

  /**
   * Sequences whose steps depend on each other, which single random steps seldom produce. Each runs
   * in whatever world the scenario has grown, with a random step between two of its own now and then.
   */
  async plot() {
    const { r, log } = this;
    const pause = async () => {
      if (r.chance(0.15)) await this.step();
    };
    const name = r.pick(["delegated stage", "renamed approver", "author seat", "gated landing", "integrated landing", "log landing", "changed profile", "revoked lineage", "author executor", "path gate", "passing record"]);
    this.count(`plot ${name}`);
    const ref = r.pick(["main", "release"]);
    const stageFiles = async (by, extra = {}) => this.submit("stage", await log.stageBody({ ref, ...this.content(log.heads[ref] ?? log.heads.main), ...extra }), { by });
    const vote = (target, by, decision, scope) => this.submit("approval", log.approvalBody(target, { decision, scope, comment: String(r.below(99)) }), { by });
    const scope = r.chance(0.6) ? r.pick(SCOPES) : undefined;
    switch (name) {
      case "delegated stage": {
        // The delegation, its issuer key, or its delegate key is revoked before the promotion.
        const issuer = r.pick(["deputy", "p0", "p1"]);
        if (!log.policy.keys[issuer]) return;
        const delegate = kit.key(r.pick(["agent0", "agent1"]), r.chance(0.7) ? "ed25519" : r.pick(PROFILES));
        const delegation = await this.submit("delegation", await log.delegationBody({ issuer, id: "courier", delegate }), { by: issuer });
        if (!delegation) return;
        this.delegations.push(delegation);
        this.delegates.set(delegation, { keyId: "courier", key: delegate });
        const signed = await stageFiles({ keyId: "courier", delegation, key: delegate });
        if (!signed) return;
        await pause();
        const route = r.below(5);
        if (route === 0) await this.submit("revocation", { delegations: [delegation] }, { by: this.governors() });
        if (route === 1) await this.submit("revocation", { keyIds: [issuer] }, { by: this.governors() });
        if (route >= 2) {
          const id = r.pick(["courier", "robot"]);
          const roles = r.some(ROLES);
          if (!(await this.policy({}, { ...log.policy.keys, ...(await log.keyEntries({ [id]: { key: delegate, roles, approvalScopes: [...SCOPES] } })) }))) return;
          if (route === 2) await vote(signed, id, "approved", scope);
          if (route >= 3) await this.submit("revocation", { keyIds: [id] }, { by: this.governors() });
        }
        await pause();
        await this.promoteAny(signed);
        return;
      }
      case "renamed approver": {
        // One key decides under two IDs, and is registered under the first again.
        const signed = await stageFiles(this.signer(["stage", "contributor"]));
        if (!signed) return;
        const key = kit.key("turncoat", r.chance(0.7) ? "ed25519" : r.pick(PROFILES));
        const spec = { key, roles: [...new Set(["approver", "promoter", ...r.some(ROLES)])], approvalScopes: [...SCOPES] };
        const others = { ...log.policy.keys };
        delete others.first;
        delete others.second;
        const as = async (id) => this.policy({}, { ...others, ...(await log.keyEntries({ [id]: spec })) });
        if (!(await as("first"))) return;
        for (const id of ["first", "second", ...(r.chance(0.3) ? ["first", "second"] : [])]) {
          if (id === "second" || !log.policy.keys[id]) await as(id);
          await vote(signed, id, r.chance(0.5) ? "approved" : "rejected", r.chance(0.8) ? scope : undefined);
          await pause();
        }
        if (r.chance(0.8)) await as("first");
        await this.promoteAny(signed);
        return;
      }
      case "author seat": {
        // An author approves its own stage, with path rules that may refuse it as well.
        const writer = { key: kit.key("writer"), roles: [...new Set(["stage", "approver", "promoter", ...r.sample(ROLES, r.below(3))])], approvalScopes: [...SCOPES] };
        const pathRules = r.chance(0.7) ? [{ prefix: r.pick(["docs", "src", "README.md"]), allowedRoles: r.pick([["steward"], ["steward", "contributor"], ["approver"]]) }] : undefined;
        const promotionQuorum = { k: 1 + r.below(3), distinctFromAuthor: r.chance(0.8) };
        const changes = { pathRules, promotionQuorum, ...(r.chance(0.7) ? { approvalGates: undefined } : {}), policyQuorum: { k: 1 } };
        if (!(await this.policy(changes, { ...log.policy.keys, ...(await log.keyEntries({ writer })) }))) return;
        const signed = await stageFiles("writer");
        if (!signed) return;
        for (const by of r.sample(["writer", "founder", "deputy", "p0", "p1"].filter((id) => log.policy.keys[id]), 1 + r.below(3))) await vote(signed, by, r.chance(0.85) ? "approved" : "rejected", r.chance(0.8) ? undefined : scope);
        await this.promoteAny(signed);
        return;
      }
      case "gated landing": {
        // Every approver decides, sometimes twice, and the policy may change before the promotion.
        const signed = await stageFiles(this.signer(["stage", "contributor"]), r.chance(0.3) ? { ttlMs: 10 * MINUTE } : {});
        if (!signed) return;
        const approvers = Object.values(log.policy.keys).filter(({ roles }) => roles.includes("approver")).map(({ id }) => id);
        for (const id of approvers) for (let i = 0; i < 1 + r.below(2); i++) await vote(signed, id, r.chance(0.8) ? "approved" : "rejected", r.chance(0.8) ? r.pick(SCOPES) : undefined);
        if (r.chance(0.4)) await this.policy(Object.fromEntries(r.sample(Object.entries(this.rules(false)).filter(([member]) => member !== "refModes"), 2)));
        if (r.chance(0.2) && approvers.length > 0) await this.submit("revocation", { keyIds: [r.pick(approvers)] }, { by: this.governors() });
        await this.promoteAny(signed);
        return;
      }
      case "integrated landing": {
        // Lineage of two levels, whose authors may approve or promote.
        const leaves = [];
        for (let i = 0; i < 2 + r.below(2); i++) leaves.push(await stageFiles(this.signer(["stage", "contributor"])));
        const sources = leaves.filter(Boolean);
        if (sources.length === 0) return;
        if (r.chance(0.3)) await this.submit("commit", await log.commitBody({ ref, files: this.files() }), { by: "founder" });
        let top = await stageFiles(this.signer(["stage", "promoter"]), { sources });
        if (top && r.chance(0.5)) top = (await stageFiles(this.signer(["stage", "promoter"]), { sources: [top] })) ?? top;
        if (!top) return;
        for (const id of Object.keys(log.policy.keys)) if (r.chance(0.5)) await vote(top, id, "approved", scope);
        await this.promoteAny(top);
        if (r.chance(0.4)) await this.promoteAny(r.pick(sources));
        return;
      }
      case "changed profile": {
        // One key decides as a standalone key and as part of a hybrid, in both directions.
        const signed = await stageFiles(this.signer(["stage", "contributor"]));
        if (!signed) return;
        const key = kit.key("shifter", r.chance(0.8) ? r.pick(CLASSICAL) : `${r.pick(CLASSICAL)}+ml-dsa-65`);
        const entries = await log.keyEntries({ shifter: { key, roles: [...new Set(["approver", "promoter", ...r.some(ROLES)])], approvalScopes: [...SCOPES] } });
        const gates = r.chance(0.5) ? [{ scope: scope ?? "security", k: 1, ...(r.chance(0.3) ? { refs: [ref] } : {}) }] : undefined;
        if (!(await this.policy({ approvalGates: gates, allowedOrigins: undefined, promotionQuorum: { k: 1 } }, { ...log.policy.keys, ...entries }))) return;
        for (let i = 0; i < 2 + r.below(3); i++) {
          await vote(signed, "shifter", r.chance(0.45) ? "approved" : "rejected", r.chance(0.8) ? scope : undefined);
          if (r.chance(0.6)) await this.policy({}, { ...log.policy.keys, ...(await this.otherForm("shifter")) });
          await pause();
        }
        await this.ask("gates", { bundle: await this.bundle(this.state, { blobs: "none" }), input: { stageDigest: signed, asOfMs: log.now } });
        await this.promoteAny(signed);
        return;
      }
      case "revoked lineage": {
        // Someone behind a source stage is revoked after the stage that integrates it was signed.
        if (!(await this.policy({ approvalGates: undefined, promotionQuorum: { k: 1 } }, { ...log.policy.keys, ...(await log.keyEntries({ leaf: { key: kit.key(`leaf ${r.below(3)}`), roles: ["stage", "contributor"] } })) }))) return;
        const delegate = kit.key(`runner ${r.below(3)}`);
        const delegation = await this.submit("delegation", await log.delegationBody({ issuer: "deputy", id: "runner", delegate }), { by: "deputy" });
        const authors = ["leaf", ...(delegation ? [{ keyId: "runner", delegation, key: delegate }] : []), "founder"];
        let top = await stageFiles(r.pick(authors));
        for (let i = 0; top && i < 1 + r.below(3); i++) {
          const beside = r.chance(0.4) ? await stageFiles(r.pick(authors)) : undefined;
          top = await stageFiles(r.pick(["founder", "founder", ...authors]), { sources: [top, ...(beside ? [beside] : [])] });
        }
        if (!top) return;
        const routes = [{ keyIds: ["leaf"] }, { keyIds: ["deputy"] }, ...(delegation ? [{ delegations: [delegation] }, { keyIds: ["leaf"], delegations: [delegation] }] : [])];
        if (r.chance(0.85)) await this.submit("revocation", r.pick(routes), { by: this.governors() });
        await pause();
        await this.submit("promote", await log.promoteBody(top), { by: "founder" });
        return;
      }
      case "author executor": {
        // Everyone who may execute, or fill the quorum, may also be behind the stage.
        const executors = { one: { key: kit.key("one"), roles: ["stage", "observer"] }, two: { key: kit.key("two"), roles: ["stage", "observer", "promoter"] } };
        const approvalGates = r.chance(0.8) ? [{ scope: "security", k: 1, refs: [ref], distinctFromAuthor: r.chance(0.5) }] : undefined;
        const judge = { judge: { key: kit.key("judge"), roles: ["approver"], approvalScopes: [...SCOPES] } };
        if (!(await this.policy({ approvalGates, approvalGateExecutorRoles: ["observer"], pathRules: undefined, promotionQuorum: { k: 1 + r.below(2), distinctFromAuthor: r.chance(0.85) } }, { ...log.policy.keys, ...(await log.keyEntries({ ...executors, ...judge })) }))) return;
        const source = r.chance(0.5) ? await stageFiles(r.pick(["one", "two", "founder"])) : undefined;
        const signed = await stageFiles(r.pick(["one", "two", "founder"]), source ? { sources: [source] } : {});
        if (!signed) return;
        const yes = await vote(signed, "judge", "approved", "security");
        for (const by of r.sample([["one"], ["two"], ["one", "two"], ["founder"], ["founder", "one"], ["deputy", "two"]], 3)) {
          await this.submit("promote", await log.promoteBody(signed, yes ? { approvals: [yes] } : {}), { by });
        }
        return;
      }
      case "path gate": {
        // Gates that share a scope or not, over paths that a stage touches or not.
        const gate = (gated, k) => ({ scope: gated, k, refs: [ref], ...(r.chance(0.85) ? { pathPrefixes: r.some(PREFIXES).sort() } : {}) });
        const judges = { judge: { key: kit.key("judge"), roles: ["approver"], approvalScopes: [...SCOPES] }, juror: { key: kit.key("juror"), roles: ["approver", "promoter"], approvalScopes: [...SCOPES] } };
        const approvalGates = [gate("security", 1), gate(r.pick(SCOPES), 1 + r.below(2))];
        if (!(await this.policy({ approvalGates, kindRoles: undefined, allowedKeyTypes: undefined, allowedKeyTypesByKind: undefined, deviceBoundOnly: undefined }, { ...log.policy.keys, ...(await log.keyEntries(judges)) }))) return;
        const signed = await stageFiles(this.signer(["stage", "contributor"]));
        if (!signed) return;
        await this.submit("promote", await log.promoteBody(signed), { by: this.governors() });
        for (const by of r.some(["judge", "juror"])) await vote(signed, by, r.chance(0.85) ? "approved" : "rejected", r.chance(0.9) ? r.pick(SCOPES) : undefined);
        await this.promoteAny(signed);
        await this.submit("commit", await log.commitBody({ ref, ...this.content(log.heads[ref] ?? log.heads.main) }), { by: "founder" });
        return;
      }
      case "passing record": {
        // Ephemeral records on several stages, of which some land and some never do.
        const signed = [];
        for (let i = 0; i < 1 + r.below(3); i++) signed.push(await stageFiles(this.signer(["stage", "contributor"])));
        const targets = signed.filter(Boolean);
        if (targets.length === 0) return;
        const notes = [];
        const note = (about, extra) => this.submit("record", log.recordBody({ topic: r.pick(TOPICS), targets: about, payload: { n: r.below(99) }, ...extra }), { by: this.signer(["observer", "contributor", "steward"]) });
        for (let i = 0; i < 1 + r.below(4); i++) notes.push(await note(r.some(targets), { ephemeral: true }));
        const written = notes.filter(Boolean);
        if (written.length > 0 && r.chance(0.4)) await note([r.pick(written)], {});
        await pause();
        if (r.chance(0.6)) await this.promoteAny(r.pick(targets));
        if (r.chance(0.4)) await note([r.pick(targets)], {});
        if (written.length > 0) await note([r.pick(written)], {});
        if (r.chance(0.5)) await note(r.some(targets), { ephemeral: true });
        return;
      }
      default: {
        // Several stages land on a log ref in one promotion.
        const stream = Object.keys(log.policy.refModes ?? {})[0];
        if (!stream) return;
        const sources = [];
        for (let i = 0; i < 1 + r.below(3); i++) sources.push(await this.submit("stage", await log.stageBody({ ref: stream, entries: this.entries() }), { by: this.signer(["stage", "contributor"]) }));
        const landed = sources.filter(Boolean);
        if (landed.length === 0) return;
        for (const target of landed) for (const id of Object.keys(log.policy.keys)) if (r.chance(0.5)) await vote(target, id, r.chance(0.9) ? "approved" : "rejected", scope);
        const approvals = this.of("approval", ({ targetDigest, decision }) => landed.includes(targetDigest) && decision === "approved");
        await this.submit("promote", await log.promoteBody(landed, approvals.length > 0 ? { approvals } : {}), { by: this.governors() });
        if (r.chance(0.5)) await this.submit("commit", await log.commitBody({ ref: stream, entries: this.entries() }), { by: "founder" });
      }
    }
  }

  /** Live acceptance of a candidate, and that it implies offline acceptance (§7.1). */
  async submitLive(candidate, offline) {
    const { r, log } = this;
    const at = candidate.signedAt ?? log.now;
    const nowMs = Math.max(0, (Number.isSafeInteger(at) ? at : log.now) + r.pick([0, 1, MINUTE, -MINUTE, 5 * MINUTE, -5 * MINUTE, -5 * MINUTE - 1, 10 * MINUTE, 30 * MINUTE]));
    if (!Number.isSafeInteger(nowMs)) return;
    const live = await core.verifyCandidate(this.state, candidate, { nowMs });
    if (live.ok) this.invariant("live accepted implies offline accepted", offline.ok && offline.value.digest === live.value.digest, { candidate, nowMs });
    if (live.ok && r.chance(0.15)) {
      const whole = await core.verifyRepository([...kit.items(log), { artifact: candidate, seq: log.entries.at(-1).seq + 1 }]);
      this.invariant("live accepted implies the log verifies", whole.ok, { candidate, nowMs });
    }
    if (r.chance(0.5)) {
      const verifyBlobs = r.chance(0.2);
      const bundle = await this.bundle(this.state, { blobs: verifyBlobs ? log.blobs : "none" });
      const input = { candidate, nowMs, ...(verifyBlobs ? { verifyBlobs } : {}) };
      await this.ask("accept", { bundle, input }, verifyBlobs ? undefined : live.ok ? { ok: true, digest: live.value.digest } : errorOf(live.error));
    }
  }

  tamperSignatures(signatures) {
    const { r } = this;
    const out = structuredClone(signatures);
    const at = r.below(out.length);
    const entry = r.chance(0.3) && out[at].companion ? out[at].companion : out[at];
    switch (r.below(6)) {
      case 0:
        return out.reverse();
      case 1:
        return out.slice(1);
      case 2:
        entry.type = r.pick(CLASSICAL);
        return out;
      case 3:
        if (out[at].type.startsWith("ecdsa")) out[at].sig = b64(malleate(out[at].type, unb64(out[at].sig)));
        return out;
      case 4:
        if (r.chance(0.5)) delete out[at].companion;
        else out[at].companion = { type: "ml-dsa-65", sig: b64(new Uint8Array(3309)) };
        return out;
      default: {
        const bytes = unb64(entry.sig);
        bytes[r.below(bytes.length)] ^= 1 << r.below(8);
        entry.sig = b64(bytes);
        return out;
      }
    }
  }

  value() {
    const { r, log } = this;
    return r.pick([null, true, 0, -1, 1, 1.5, 2 ** 53, 2 ** 53 - 1, 1e21, "", "main", "a/b", "../x", "events", "x".repeat(300), {}, [], [1], { a: 1 }, "0".repeat(64), r.pick(log.entries).digest, r.pick(log.entries).digest, log.now, log.repoId, "stage", "approved", "promoter", "ed25519"]);
  }

  /** One random change somewhere in a JSON value. */
  mutate(value) {
    const { r } = this;
    const out = structuredClone(value);
    const places = [];
    const walk = (node) => {
      for (const name of Array.isArray(node) ? node.keys() : Object.keys(node)) {
        places.push([node, name]);
        if (node[name] !== null && typeof node[name] === "object") walk(node[name]);
      }
    };
    walk(out);
    const top = places.filter(([node]) => node === out);
    const [node, name] = r.pick(r.chance(0.5) ? top : places);
    switch (r.below(7)) {
      case 0:
        if (Array.isArray(node)) node.splice(name, 1);
        else delete node[name];
        break;
      case 1:
        if (Array.isArray(node)) node.push(structuredClone(node[name]));
        else node[r.pick(["extra", "note", "ttlMs", "series", "policy", "roles", "__proto__x"])] = this.value();
        break;
      case 2: {
        const [other, otherName] = r.pick(places);
        node[name] = structuredClone(other[otherName]);
        break;
      }
      case 3:
        if (typeof node[name] === "number") node[name] += r.pick([1, -1, 0.5, MINUTE, -MINUTE]);
        else if (typeof node[name] === "string") node[name] = node[name].slice(0, -1) + r.pick(["", "0", "A", "=", "\u00e9", "\n"]);
        else if (Array.isArray(node[name])) node[name].reverse();
        else node[name] = this.value();
        break;
      default:
        node[name] = this.value();
    }
    return out;
  }

  /** One random change to JSON text. */
  mutateText(text) {
    const { r } = this;
    const at = r.below(text.length);
    const cut = (length, insert) => text.slice(0, at) + insert + text.slice(at + length);
    return r.pick([
      () => cut(0, " "), () => cut(1, ""), () => cut(1, r.pick([..."{}[]\",:0a\\"])), () => text.slice(0, at), () => `${text} `, () => `\uFEFF${text}`,
      () => text.replace(/"signedAt":(\d+)/, (_, n) => `"signedAt":${n}.0`), () => text.replace(/"kind"/, '"k\\u0069nd"'), () => text.replace("{", '{"kind":"record",'), () => must(core.canonicalizeJcs(JSON.parse(text))),
    ])();
  }

  /** A full bundle of `state`, or a delta with `sinceSeq`. */
  async bundle(state, { blobs = this.log.blobs, checkpoints = [], ...options } = {}) {
    return must(await core.encodeBundle(state, { logId: kit.logIdOf("fuzz"), blobs, checkpoints, ...options }));
  }

  mutateBundle(text) {
    const { r } = this;
    if (r.chance(0.3)) {
      const at = r.below(text.length);
      return r.pick([
        () => text.slice(0, at), () => text.slice(0, -1), () => `${text}\n`, () => text.slice(0, at) + r.pick([..." \n\"0{}"]) + text.slice(at), () => text.slice(0, at) + text.slice(at + 1),
        () => text.replace("\n", "\r\n"), () => text + text, () => "", () => "\n", () => text.replace("\n", "\n\n").slice(0, -1),
      ])();
    }
    const records = text.trimEnd().split("\n").map((line) => JSON.parse(line));
    const at = r.below(records.length);
    const recount = r.chance(0.7);
    const placed = records.filter((record) => record.type === "checkpoint");
    if (placed.length > 0 && r.chance(0.15)) {
      placed.at(-1).atSeq = r.pick([0, 0, 1, r.below(records[0].toSeq + 2)]);
      return records.map((record) => `${kit.jcs(record)}\n`).join("");
    }
    switch (r.below(6)) {
      case 0:
        records.splice(at, 1);
        break;
      case 1:
        records.splice(at, 0, structuredClone(r.pick(records)));
        break;
      case 2: {
        const other = r.below(records.length);
        [records[at], records[other]] = [records[other], records[at]];
        break;
      }
      case 3: {
        // A change inside one record that leaves its wrapper valid.
        const record = records[at];
        for (const name of ["manifest", "checkpoint"]) if (record[name]) record[name] = this.mutate(record[name]);
        break;
      }
      case 4:
        Object.assign(records[0], r.pick([{ repoId: `bedstone:${"0".repeat(64)}` }, { toSeq: records[0].toSeq + 1 }, { blobs: r.pick(["all", "none"]) }, { mode: "full", fromSeq: 0 }, { logId: "0".repeat(32) }, { headStateFingerprint: `sha256:${"0".repeat(64)}` }]));
        if (r.chance(0.5)) records.at(-1).toSeq = records[0].toSeq;
        break;
      default:
        records[at] = this.mutate(records[at]);
    }
    const end = records.at(-1);
    if (recount && end?.type === "end") {
      const count = (type) => records.filter((record) => record?.type === type).length;
      Object.assign(end, { artifactCount: count("artifact"), blobCount: count("blob"), checkpointCount: count("checkpoint") });
    }
    try {
      return records.map((record) => `${kit.jcs(record)}\n`).join("");
    } catch {
      return text.slice(0, -1);
    }
  }

  time() {
    const { r, log } = this;
    const { signedAt, ttlMs } = r.pick(log.entries).artifact;
    return Math.max(0, r.pick([log.now, log.now + MINUTE, log.now + 60 * MINUTE, T0, signedAt, signedAt + (ttlMs ?? 0), signedAt + (ttlMs ?? 0) - 1]));
  }

  subject() {
    const { r, log } = this;
    return r.chance(0.75) ? { digest: r.pick(log.entries).digest } : r.chance(0.9) ? { ref: r.pick(REFS) } : r.pick([{ digest: "0".repeat(64) }, { ref: "none" }, "main", {}, { ref: "main", digest: log.entries[0].digest }]);
  }

  bounds(names) {
    const { r } = this;
    return r.chance(0.5) ? undefined : Object.fromEntries(r.some(names).map((name) => [name, r.pick([1, 2, 3, 20, 60, 1000, ...(r.chance(0.1) ? [0, -1, 1.5] : [])])]));
  }

  /** What a caller of `explain` states about a checkpoint (§19.1), which is malformed now and then. */
  statement() {
    const { r } = this;
    const statement = { status: r.pick(["verified", "absent", "present_unverified"]), ...(r.chance(0.5) ? { digest: "a".repeat(64), version: 3 } : {}), ...(r.chance(0.5) ? { pinned: r.chance(0.5) } : {}) };
    return r.chance(0.6) ? statement : this.mutate(statement);
  }

  /** Everything that reads the finished repository. */
  async questions() {
    const { r, log, state } = this;
    const last = log.entries.at(-1).seq;
    await this.ask("replay", { input: { artifacts: this.outcomes.map(({ artifact }) => artifact) } }, {
      ok: true, results: this.outcomes.map(({ expected }) => expected), fingerprint: core.computeStateFingerprint(state),
    });

    const chain = await this.checkpoints();
    const checkpoints = chain.map(({ atSeq, artifact }) => ({ atSeq, checkpoint: artifact }));
    const whole = await this.bundle(state, { checkpoints });
    const plain = await this.bundle(state, { blobs: r.chance(0.7) ? log.blobs : "none" });
    const headFingerprint = core.computeStateFingerprint(state).stateFingerprint;
    const trust = () => ({
      ...(r.chance(0.3) ? { expectedId: r.chance(0.8) ? log.repoId : `bedstone:${"0".repeat(64)}` } : {}), ...(r.chance(0.4) ? { verifyBlobs: true } : {}), ...(r.chance(0.3) ? { requireCheckpoint: true } : {}),
      ...(r.chance(0.3) ? { expectedHeadFingerprint: r.chance(0.8) ? headFingerprint : `sha256:${"0".repeat(64)}` } : {}), ...(chain.length > 0 && r.chance(0.3) ? { pinnedCheckpoint: kit.pinOf(r.pick(chain)) } : {}),
    });
    const verified = await this.ask("verify", { bundle: plain, input: { verifyBlobs: plain === whole || plain.includes('"blobs":"all"') } });
    this.invariant("a grown log verifies", verified.ok === true, verified);
    await this.ask("verify", { bundle: whole, input: trust() });
    for (let i = 0; i < 6; i++) await this.ask("verify", { bundle: this.mutateBundle(r.chance(0.5) ? whole : plain), input: trust() });

    for (const digest of r.sample(this.of("stage"), 5)) await this.ask("gates", { bundle: plain, input: { stageDigest: digest, asOfMs: this.time() } });
    if (r.chance(0.2)) await this.ask("gates", { bundle: plain, input: { stageDigest: r.pick(log.entries).digest, asOfMs: this.time() } });
    for (let i = 0; i < 10; i++) {
      const input = {
        subject: this.subject(), asOfMs: this.time(), bounds: this.bounds(["maxChanges", "maxJsonBytes", "maxTextPatchBytes"]), ...(r.chance(0.2) ? { source: r.pick(["local", "bundle", "remote"]) } : {}),
        ...(r.chance(0.2) ? { expectedId: log.repoId } : {}), ...(r.chance(0.35) ? { checkpoint: this.statement() } : {}),
      };
      await this.ask("explain", { bundle: r.chance(0.8) ? plain : whole, input });
    }
    for (let i = 0; i < 3; i++) {
      const any = r.pick(log.entries);
      const filter = { ref: r.pick(REFS), kind: r.pick(KINDS), topic: r.pick(TOPICS), series: "s", authorKeyId: r.pick(["founder", "p0", "agent0"]), targetDigest: any.digest, sinceSeq: r.below(last + 2), beforeSeq: r.below(last + 3), order: r.pick(["desc", "desc", "asc", "up"]), externalTarget: { repoId: r.pick(ELSEWHERE), ...(r.chance(0.5) ? { digest: "c".repeat(64) } : {}) }, limit: 1 + r.below(8) };
      await this.ask("timeline", { bundle: plain, input: Object.fromEntries(r.sample(Object.entries(filter), r.below(5))) });
      await this.ask("fingerprint", { bundle: plain, input: r.chance(0.8) ? { atSeq: r.below(last + 3) } : {} });
      const landed = log.entries.filter(({ artifact }) => ["inception", "commit", "promote"].includes(artifact.kind));
      const subjectOf = r.pick(landed);
      const blamed = r.chance(0.1) ? this.subject() : r.chance(0.7) ? { digest: subjectOf.digest } : { ref: subjectOf.artifact.ref ?? "main" };
      const ranged = r.chance(0.05) !== (subjectOf.artifact.refMode === "log");
      const start = r.below(r.chance(0.5) ? 2 : 5);
      await this.ask("blame", { bundle: plain, input: { subject: blamed, pathOrRange: ranged ? { start, end: start + r.below(5) } : r.pick(["", "docs", "src", "src/deep", ...PATHS, ...(r.chance(0.1) ? ["/x", "a//b"] : [])]), bounds: this.bounds(["maxEntries", "maxSteps"]) } });
      const content = log.entries.filter(({ artifact }) => ["inception", "commit", "promote", "stage"].includes(artifact.kind));
      const mode = r.pick(content).artifact.refMode ?? "tree";
      const alike = content.filter(({ artifact }) => (artifact.refMode ?? "tree") === mode);
      const side = () => (r.chance(0.9) ? r.pick(alike) : r.pick(log.entries)).digest;
      await this.ask("diff", { bundle: plain, input: { from: side(), to: side(), bounds: this.bounds(["maxEntries"]) } });
      await this.ask("changes", { bundle: plain, input: { from: side(), to: side(), bounds: this.bounds(["maxChanges", "maxJsonBytes", "maxTextPatchBytes"]) } });
    }
    for (const { digest, artifact } of log.entries) {
      if (!artifact.treeDelta) continue;
      const tree = core.resolveTree(state, digest);
      this.invariant("a delta stands for the tree it names", tree.ok && must(await core.digestJson(tree.value)) === artifact.treeDigest, { digest });
    }
    await this.policySource(plain);
    const [from, to] = [r.below(3), r.below(4)];
    const logs = [...state.refs].filter(([, { mode }]) => mode === "log").map(([name]) => name);
    const ref = logs.length > 0 && r.chance(0.9) ? r.pick(logs) : r.pick(["events", "main", "none"]);
    const listed = core.logEntries(state, ref, from, from + to);
    await this.ask("log_entries", { bundle: plain, input: { ref, start: from, end: from + to } }, listed.ok ? { ok: true, entries: listed.value } : errorOf(listed.error));

    const collected = this.collectable();
    const kept = await this.ask("durable", { bundle: plain, input: { collect: collected, ...(r.chance(0.5) ? { atSeq: 1 + r.below(last) } : {}) } });
    const uncollected = await this.ask("durable", { bundle: plain, input: { ...(kept.ok && this.requests.at(-1).request.input.atSeq !== undefined ? { atSeq: this.requests.at(-1).request.input.atSeq } : {}) } });
    this.invariant("collection keeps the durable state", kit.jcs(JSON.parse(JSON.stringify(kept))) === kit.jcs(JSON.parse(JSON.stringify(uncollected))), { collected });
    await this.collection(collected);
    await this.sync(chain);
    await this.decisionOrder();
    await this.signatures();
  }

  /** A repository that says its policy came from this one, and may have changed it since (§4.8). */
  async policySource(source) {
    const { r, log } = this;
    const carriers = log.entries.filter(({ artifact }) => artifact.policy);
    const named = r.chance(0.9) ? r.pick(carriers) : r.pick(log.entries);
    const claim = { repoId: r.chance(0.9) ? log.repoId : r.pick(ELSEWHERE), artifactDigest: r.chance(0.95) ? named.digest : "0".repeat(64) };
    const copied = structuredClone(named.artifact.policy ?? log.policy);
    const changed = r.chance(0.5) ? { ...copied, ...clean(this.rules(true)) } : copied;
    const { promotionQuorum, ...policy } = changed;
    const body = await log.inceptionBody({ ...policy, promotionQuorum, keys: {} });
    body.policy = clean({ ...changed, policySource: r.chance(0.95) ? claim : undefined });
    const copy = await log.make("inception", body, { by: this.governors(), at: T0 });
    const verified = await core.verifyCandidate(undefined, copy.artifact);
    if (!verified.ok) return;
    const bundle = await this.bundle(await core.appendArtifact(undefined, verified.value, 1), { blobs: "none" });
    await this.ask("policy_source", { bundle, source });
    if (r.chance(0.2)) await this.ask("policy_source", { bundle: source, source: bundle });
  }

  /** Stages that a host may discard. */
  collectable() {
    return this.of("stage").filter((digest) => !this.state.durableAt.has(digest) && this.r.chance(0.5));
  }

  /** The state without these stages, what integrates them, and the approvals and ephemeral records of either (§13.3). */
  async without(state, digests) {
    const gone = new Set(digests);
    for (const [digest, { lineage }] of state.stages) if (digests.some((source) => lineage.has(source))) gone.add(digest);
    const kept = state.log.filter(({ digest, artifact }) => !gone.has(digest) && !goesWith(artifact, gone));
    return must(await core.verifyRepository(kept.map(({ seq, digest, artifact }) => ({ seq, digest, artifact }))));
  }

  /** Collection changes no answer about a durable artifact, and no fingerprint (§13.5). */
  async collection(digests) {
    const { r, log, state } = this;
    const after = await this.without(state, digests);
    for (const { seq } of log.entries) {
      const same = must(core.stateFingerprintAt(after, seq)).stateFingerprint === must(core.stateFingerprintAt(state, seq)).stateFingerprint;
      if (!same) this.invariant("collection keeps every fingerprint", false, { digests, seq });
    }
    this.invariant("collection keeps every fingerprint", true);
    const bundle = await this.bundle(after);
    const before = await this.bundle(state);
    for (const digest of r.sample([...state.durableOrder], 3)) {
      const input = { subject: { digest }, asOfMs: this.time() };
      const [a, b] = [await this.ask("explain", { bundle, input }), await this.ask("explain", { bundle: before, input })];
      this.invariant("collection keeps every explanation", kit.jcs(JSON.parse(JSON.stringify(a))) === kit.jcs(JSON.parse(JSON.stringify(b))), { digests, input });
    }
  }

  /** A chain of checkpoints at increasing positions. Some do not verify. */
  async checkpoints() {
    const { r, log, state } = this;
    const chain = [];
    let readable = Infinity;
    if (!log.policy.checkpointPolicy && r.chance(0.8)) return chain;
    const seqs = r.sample(log.entries.map(({ seq }) => seq), 1 + r.below(3)).sort((a, b) => a - b);
    for (const atSeq of seqs) {
      const at = await core.stateAt(state, atSeq);
      const { policy } = at.activePolicy ? { policy: at.activePolicy } : log;
      const listed = policy.checkpointPolicy?.keyIds ?? ["founder"];
      const by = r.chance(0.8) ? listed.filter((id) => log.keys[id]) : ["founder"];
      try {
        const edit = r.chance(0.1) ? (unsigned) => this.mutate(unsigned) : undefined;
        const made = await kit.checkpoint(log, { by, atSeq, previous: r.chance(0.95) ? chain.at(-1) : undefined, edit });
        if (!Number.isSafeInteger(made.artifact.checkpointVersion) || !made.artifact.fingerprint) continue;
        if (chain.length > 0 && made.artifact.checkpointVersion !== chain.at(-1).artifact.checkpointVersion + 1) continue;
        chain.push(made);
      } catch {
        continue;
      }
    }
    for (const [i, { atSeq, artifact }] of chain.entries()) {
      const placed = { atSeq, checkpoint: artifact };
      const bundle = await this.bundle(state, { blobs: "none", checkpoints: [placed] });
      const decoded = await core.decodeBundle(bundle);
      if (!decoded.ok) {
        await this.ask("verify", { bundle });
        readable = Math.min(readable, i);
        continue;
      }
      const earlier = r.chance(0.3) && readable > i ? chain.slice(0, i) : [];
      const offered = [...earlier, chain[i]].map((made) => ({ atSeq: made.atSeq, checkpoint: made.artifact }));
      await this.ask("checkpoint", { bundle: await this.bundle(state, { blobs: "none", checkpoints: offered }), input: {
        atSeq: r.chance(0.9) ? atSeq : r.below(atSeq + 2), ...(r.chance(0.6) ? { pinnedCheckpoint: kit.pinOf(r.pick(chain)) } : {}),
        ...(r.chance(0.6) ? { intermediates: (r.chance(0.8) ? chain.slice(0, i) : r.sample(chain, 2)).map((made) => made.artifact) } : {}),
      } });
      if (i > 0) await this.intermediates(chain, i);
    }
    return chain.slice(0, readable);
  }

  /** One checkpoint of a chain against a pin of the first, with an altered list of intermediates (§15.2 step 9). */
  async intermediates(chain, i) {
    const { r } = this;
    const given = chain.slice(r.chance(0.8) ? 1 : 0, i).map((made) => made.artifact);
    const any = () => structuredClone(r.pick(chain).artifact);
    const altered = r.pick([
      () => this.mutate(any()), () => JSON.stringify(any()), () => kit.jcs(any()), () => this.mutateText(kit.jcs(any())), () => ({ ...any(), checkpointVersion: r.pick([2.5, 0, -1, "2", 2 ** 53]) }),
      () => kit.jcs(any()).replace("{", `{"checkpointVersion":${1 + r.below(4)},`), () => this.value(), any,
    ])();
    const at = r.below(given.length + 1);
    given.splice(at, r.below(2), altered);
    const bundle = await this.bundle(this.state, { blobs: "none", checkpoints: [{ atSeq: chain[i].atSeq, checkpoint: chain[i].artifact }] });
    await this.ask("checkpoint", { bundle, input: { atSeq: chain[i].atSeq, pinnedCheckpoint: kit.pinOf(r.pick([chain[0], chain[0], chain[i]])), intermediates: given } });
  }

  /** The same questions about the stages that the range after `seq` names, and about the refs. */
  async reads(origin, seq) {
    const { r, log } = this;
    // The targetDigests of a delegation are an allowlist and not references (§5.13).
    const named = origin.log.flatMap(({ seq: at, artifact }) => (at > seq && artifact.kind !== "delegation" ? [artifact.targetDigest, ...(artifact.targetDigests ?? []), ...(artifact.sourceStages ?? [])] : []));
    const touched = [...new Set(named.flatMap((digest) => (origin.stages.has(digest) ? [digest, ...origin.stages.get(digest).lineage] : [])))];
    const asOfMs = this.time();
    const reads = [];
    for (const digest of r.sample(touched, 4)) {
      reads.push({ category: "gates", input: { stageDigest: digest, asOfMs } }, { category: "explain", input: { subject: { digest }, asOfMs } });
      const { targetRef } = log.get(digest);
      const votes = origin.log.filter(({ artifact }) => artifact.kind === "approval" && artifact.targetDigest === digest && artifact.decision === "approved").map((entry) => entry.digest);
      const body = await log.promoteBody(digest, { ref: targetRef, ...(votes.length > 0 ? { approvals: votes } : {}) });
      const { artifact: candidate } = await log.make("promote", body, { by: r.pick([["founder"], this.governors()]), at: log.now });
      reads.push({ category: "accept", input: { candidate, nowMs: log.now } });
    }
    for (const [ref, { head }] of origin.refs) {
      if (!head || r.chance(0.5)) continue;
      reads.push({ category: "explain", input: { subject: { ref }, asOfMs } });
      reads.push({ category: "blame", input: { subject: { ref }, pathOrRange: log.mode(ref) === "log" ? { start: 0, end: 1 } : r.pick(["", ...PATHS]) } });
    }
    return reads;
  }

  /** An honest delta gives a replica the answers of its origin about everything it touches (§16.2). */
  async equivalence({ origin, delta, base, seq }) {
    const reads = await this.reads(origin, seq);
    if (reads.length === 0) return;
    const logId = kit.logIdOf("fuzz");
    const applied = await this.ask("sync", { bundle: delta, base, input: { cursor: { logId, seq }, reads } });
    this.invariant("an honest delta is accepted", applied.ok === true, { seq, applied });
    const bundle = await this.bundle(origin, { blobs: "none", toSeq: this.log.entries.at(-1).seq });
    for (const [i, { category, input }] of reads.entries()) {
      const there = await this.ask(category, { bundle, input });
      this.invariant(`a replica answers ${category} like its origin`, canonical(applied.reads?.[i] ?? {}) === canonical(there), { seq, category, input, here: applied.reads?.[i], there });
    }
  }

  /** The delta with one artifact record moved to another `seq` at or before the cursor, which may be taken or a gap. */
  async moved({ delta, base, held, seq }) {
    const { r } = this;
    const records = delta.trimEnd().split("\n").map((line) => JSON.parse(line));
    const artifacts = records.filter(({ type }) => type === "artifact");
    const early = artifacts.filter((record) => record.seq <= seq);
    if (artifacts.length === 0) return;
    const record = r.pick(early.length > 0 && r.chance(0.9) ? early : artifacts);
    const before = record.seq;
    const taken = new Set(artifacts.map((other) => other.seq));
    const free = Array.from({ length: seq }, (_, i) => i + 1).filter((at) => !taken.has(at));
    if (free.length === 0) return;
    record.seq = r.pick(free);
    artifacts.sort((a, b) => a.seq - b.seq);
    const rest = records.filter(({ type }) => type !== "artifact" && type !== "end");
    const [header, ...others] = rest;
    const count = (type) => others.filter((other) => other.type === type).length;
    const end = { ...records.at(-1), artifactCount: artifacts.length, blobCount: count("blob"), checkpointCount: count("checkpoint") };
    const bundle = [header, ...artifacts, ...others, end].map((line) => `${kit.jcs(line)}\n`).join("");
    const applied = await this.ask("sync", { bundle, base, input: { cursor: { logId: header.logId, seq } } });
    const isHeld = before <= seq && held.getEntry(record.digest) !== undefined;
    const isTaken = held.log.some((entry) => entry.seq === record.seq);
    if (before <= seq && (isHeld || isTaken)) this.invariant("a seq that contradicts the replica is refused", applied.errorCode === "DigestMismatch", { seq, record, applied });
    this.count(`moved a prerequisite: ${isHeld ? "held" : "not held"}, to a seq that is ${isTaken ? "taken" : "free"}`);
  }

  /** Replicas at random cursors, with and without the stages that the origin still holds (§16.5). */
  async sync(chain) {
    const { r, log, state } = this;
    const logId = kit.logIdOf("fuzz");
    const last = log.entries.at(-1).seq;
    for (let i = 0; i < 3; i++) {
      const seq = 1 + r.below(last);
      const prefix = await core.stateAt(state, seq);
      const open = this.of("stage").filter((digest) => prefix.stages.has(digest) && !prefix.durableAt.has(digest) && r.chance(0.5));
      const held = await this.without(prefix, open);
      const origin = r.chance(0.7) ? state : await this.without(state, this.collectable());
      const offered = r.chance(0.5) ? chain.filter(({ atSeq }) => atSeq >= seq || r.chance(0.2)) : [];
      const delta = await core.encodeBundle(origin, {
        logId, toSeq: last, sinceSeq: seq, baseStateFingerprint: core.computeStateFingerprint(held).stateFingerprint, blobs: r.chance(0.8) ? log.blobs : "none",
        checkpoints: offered.map(({ atSeq, artifact }) => ({ atSeq, checkpoint: artifact })),
      });
      if (!delta.ok) {
        this.invariant("a delta can be cut from any cursor", false, { seq, error: delta.error });
        continue;
      }
      if (seq <= origin.log.at(-1).seq) await this.ask("export", { bundle: await this.bundle(origin, { blobs: "none" }), input: { sinceSeq: r.chance(0.9) ? seq : 0 } });
      const bare = await this.bundle(held, { toSeq: seq, blobs: "none" });
      const plain = must(await core.encodeBundle(origin, { logId, toSeq: last, sinceSeq: seq, baseStateFingerprint: core.computeStateFingerprint(held).stateFingerprint, blobs: log.blobs }));
      await this.equivalence({ origin, delta: plain, base: bare, seq });
      await this.moved({ delta: plain, base: bare, held, seq });
      const metadataOnly = await this.ask("sync", { bundle: plain, base: bare, input: { cursor: { logId, seq }, verifyBlobs: true } });
      this.invariant("a replica without blobs applies a delta that carries them", metadataOnly.ok === true, { seq, metadataOnly });
      const base = await this.bundle(held, { toSeq: seq, blobs: r.chance(0.8) ? log.blobs : "none" });
      const input = {
        cursor: { logId: r.chance(0.97) ? logId : "0".repeat(32), seq: r.chance(0.97) ? seq : seq + 1 }, ...(r.chance(0.3) ? { verifyBlobs: true } : {}), ...(r.chance(0.15) ? { requireCheckpoint: true } : {}),
        ...(chain.length > 0 && r.chance(0.3) ? { pinnedCheckpoint: kit.pinOf(r.pick(chain)) } : {}), ...(r.chance(0.2) ? { expectedHeadFingerprint: core.computeStateFingerprint(state).stateFingerprint } : {}),
      };
      const applied = await this.ask("sync", { bundle: delta.value, base, input });
      if (offered.length === 0 && Object.keys(input).length === 1 && input.cursor.logId === logId && input.cursor.seq === seq) {
        this.invariant("a delta reaches the state of its origin", applied.fingerprint?.stateFingerprint === core.computeStateFingerprint(state).stateFingerprint, { seq, applied });
      }
      await this.ask("sync", { bundle: this.mutateBundle(delta.value), base, input });
    }
  }

  /** Every arrival order of the same decisions gives one evaluation (§6.3). */
  async decisionOrder() {
    const { r, log } = this;
    const open = this.of("stage").filter((digest) => this.state.stages.get(digest).promotedBy === undefined && !this.state.durableAt.has(digest));
    if (open.length === 0) return;
    const stage = r.pick(open);
    const votes = [];
    for (let i = 0; i < 2 + r.below(4); i++) {
      const body = log.approvalBody(stage, { decision: r.chance(0.6) ? "approved" : "rejected", scope: r.chance(0.7) ? r.pick(SCOPES) : undefined, comment: `order ${i}` });
      votes.push(await log.make("approval", body, { by: this.signer(["approver"]), at: log.now + 1000 * r.below(3) }));
    }
    const asOfMs = log.now + MINUTE;
    const results = new Set();
    for (let order = 0; order < 2; order++) {
      const arrived = log.clone();
      const ok = [];
      for (const vote of votes) if ((await core.verifyCandidate(this.state, vote.artifact)).ok) ok.push(vote);
      for (const vote of r.sample(ok, ok.length)) arrived.add(vote);
      const state = must(await core.verifyRepository(kit.items(arrived)));
      const result = await this.ask("gates", { bundle: await this.bundle(state, { blobs: "none" }), input: { stageDigest: stage, asOfMs } });
      results.add(kit.jcs(JSON.parse(JSON.stringify(result))));
    }
    this.invariant("arrival order of decisions does not matter", results.size === 1, { stage });
  }

  /** Single signatures, below the artifact layer. */
  async signatures() {
    const { r, log } = this;
    for (let i = 0; i < 3; i++) {
      const { digest, artifact } = r.pick(log.entries);
      const [signer, signature] = [artifact.signers[0], artifact.signatures[0]];
      if (signer.delegation) continue;
      const governing = artifact.policy && artifact.kind === "inception" ? artifact.policy : log.get(artifact.policyRef).policy;
      const key = governing.keys[signer.keyId];
      const { type, companion: _, credentialId: __, ...material } = signature;
      const { rpId, allowedOrigins } = log.entries[0].artifact;
      const input = { keyType: type, publicKey: key.publicKey, signature: material.sig, digest, ...(type === "webauthn-es256" ? { authenticatorData: material.authenticatorData, clientDataJson: material.clientDataJson, rpId, allowedOrigins, ...(r.chance(0.2) ? { deviceBoundOnly: true } : {}) } : {}) };
      const member = r.pick(["publicKey", "signature", ...(type === "webauthn-es256" ? ["authenticatorData", "clientDataJson"] : [])]);
      const bytes = unb64(input[member]);
      switch (r.below(5)) {
        case 0:
          break;
        case 1:
          input[member] = b64(bytes.subarray(0, -1));
          break;
        case 2:
          input[member] = `${input[member].slice(0, -1)}${r.pick([..."AQgw-_="])}`;
          break;
        default:
          bytes[r.below(r.chance(0.3) ? 4 : bytes.length)] ^= 1 << r.below(8);
          input[member] = b64(bytes);
      }
      await this.ask("crypto", { input });
    }
  }

  async run() {
    await this.start();
    const steps = 12 + this.r.below(30);
    const plots = this.r.sample(Array.from({ length: steps }, (_, i) => i), 1 + this.r.below(3));
    for (let i = 0; i < steps; i++) await (plots.includes(i) ? this.plot() : this.step());
    await this.questions();
  }
}

function must(result) {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
}

const clean = (value) => Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined));

const DETAIL = ["reason", "required", "achieved", "stageDigest", "evaluatedPolicy", "unmetGates", "nextActions"];

function errorOf(error) {
  const names = error.code === "QuorumNotMet" ? DETAIL : error.code === "ReferenceUnresolved" ? ["digest"] : error.code === "BlobUnavailable" ? ["sha256"] : [];
  return { ok: false, errorCode: error.code, ...Object.fromEntries(names.filter((name) => error[name] !== undefined).map((name) => [name, error[name]])) };
}

/** A result with only what the specification makes comparable. */
function normal(result) {
  for (const nested of ["results", "reads"]) if (Array.isArray(result?.[nested])) return { ...result, [nested]: result[nested].map(normal) };
  if (result?.ok !== false) return comparable(result);
  const { digest, sha256, ...rest } = result;
  return { ...rest, ...(rest.errorCode === "ReferenceUnresolved" ? { digest } : {}), ...(rest.errorCode === "BlobUnavailable" ? { sha256 } : {}) };
}

const canonical = (value) => must(core.canonicalizeJcs(JSON.parse(JSON.stringify(normal(value)))));

/** Runs every `jobs`-th scenario, and prints one line of JSON for each. */
async function work(index) {
  const child = spawn(flags.rust, ["serve"], { stdio: ["pipe", "pipe", "inherit"] });
  const answers = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  const jobs = Number(flags.jobs);
  const first = Number(flags.seed);
  for (let seed = first + index; seed < first + Number(flags.scenarios); seed += jobs) {
    const scenario = new Scenario(seed);
    const report = { seed, divergences: [] };
    try {
      await scenario.run();
    } catch (error) {
      report.crash = error.stack;
    }
    // The pipe is drained while it is written, so that neither side waits for the other.
    const asked = scenario.requests;
    child.stdin.write(asked.map(({ request }, id) => `${JSON.stringify({ id, ...request })}\n`).join(""));
    for (const [i, { request, expected }] of asked.entries()) {
      const { value: line, done } = await answers.next();
      if (done) throw new Error("The Rust verifier stopped");
      const answer = JSON.parse(line);
      const rust = answer.actual ?? { harnessError: answer.harnessError };
      const [a, b] = [canonical(expected), canonical(rust)];
      if (answer.id !== i || a !== b) report.divergences.push({ request, typescript: JSON.parse(a), rust: JSON.parse(b) });
    }
    Object.assign(report, { counts: scenario.counts, broken: scenario.broken, asked: asked.length, submitted: scenario.outcomes.length });
    process.stdout.write(`${JSON.stringify(report)}\n`);
  }
  child.stdin.end();
}

async function main() {
  const out = flags.out ?? mkdtempSync(join(tmpdir(), "bedstone-fuzz-"));
  mkdirSync(out, { recursive: true });
  const totals = { scenarios: 0, asked: 0, submitted: 0, divergences: 0, broken: 0, crashes: 0 };
  const counts = {};
  const groups = {};
  const started = Date.now();
  const finished = Array.from({ length: Number(flags.jobs) }, async (_, index) => {
    const child = spawn(process.execPath, ["--no-warnings", fileURLToPath(import.meta.url), ...Object.entries(flags).filter(([name]) => name !== "worker").flatMap(([name, value]) => [`--${name}`, value]), "--worker", String(index)], { stdio: ["ignore", "pipe", "inherit"] });
    const closed = new Promise((resolve) => child.on("close", resolve));
    for await (const line of createInterface({ input: child.stdout })) {
      const report = JSON.parse(line);
      totals.scenarios++;
      totals.asked += report.asked;
      totals.submitted += report.submitted;
      totals.divergences += report.divergences.length;
      totals.broken += report.broken.length;
      for (const [name, count] of Object.entries(report.counts)) counts[name] = (counts[name] ?? 0) + count;
      if (report.crash) {
        totals.crashes++;
        console.error(`seed ${report.seed} crashed: ${report.crash}`);
      }
      for (const { request, typescript, rust } of report.divergences) {
        const say = (answer) => answer.errorCode ?? (answer.harnessError ? `harness: ${answer.harnessError}` : "ok");
        const group = `${request.category}: TypeScript ${say(typescript)}, Rust ${say(rust)}`;
        (groups[group] ??= new Set()).add(report.seed);
      }
      for (const { invariant } of report.broken) (groups[`broken: ${invariant}`] ??= new Set()).add(report.seed);
      if (report.divergences.length > 0 || report.broken.length > 0) writeFileSync(join(out, `seed-${report.seed}.json`), JSON.stringify(report, null, 1));
      if (totals.scenarios % 500 === 0) console.error(`${totals.scenarios} scenarios, ${totals.divergences} divergences`);
    }
    const code = await closed;
    if (code !== 0) {
      totals.crashes++;
      console.error(`worker ${index} exited with ${code}`);
    }
  });
  await Promise.all(finished);
  for (const name of Object.keys(counts).sort()) console.log(`  ${name}: ${counts[name]}`);
  for (const [group, seeds] of Object.entries(groups)) console.log(`DIVERGENCE ${group} (seeds ${[...seeds].sort((a, b) => a - b).slice(0, 8).join(", ")}${seeds.size > 8 ? `, and ${seeds.size - 8} more` : ""})`);
  console.log(JSON.stringify({ ...totals, seconds: Math.round((Date.now() - started) / 1000), out }));
  const clean = totals.scenarios === Number(flags.scenarios) && totals.divergences + totals.broken + totals.crashes === 0;
  process.exitCode = clean ? 0 : 1;
}

await (flags.worker === undefined ? main() : work(Number(flags.worker)));
