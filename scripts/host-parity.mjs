#!/usr/bin/env node
/**
 * Runs the built CLI against both hosts, the Worker in a local workerd and the actor in a local Rivet engine, with the
 * same keys, files, and times. Every command and every HTTP route must give the same JSON on both, and the actions of
 * the actor must give what its routes give. Build the packages first.
 *
 *   node --no-warnings scripts/host-parity.mjs [--verbose]
 */
import { execFile } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { isDeepStrictEqual, parseArgs } from "node:util";
import { fileURLToPath } from "node:url";
import * as core from "../packages/core/dist/index.js";
import * as workerLimits from "../packages/cloudflare/dist/resources.js";
import { serve as serveWorker } from "../packages/cloudflare/scripts/serve.mjs";
import * as actorLimits from "../packages/rivet/dist/limits.js";
import { serve as serveActor } from "../packages/rivet/scripts/serve.mjs";

const { values: flags } = parseArgs({ options: { verbose: { type: "boolean", default: false } } });
const BIN = fileURLToPath(new URL("../packages/cli/dist/bin.js", import.meta.url));
const SECRET = "bedstone-host-parity-hmac-secret-0123456789";
const REPO = "parity";
const WRITER = ["read", "stage", "approve", "record", "promote"];
const catalog = JSON.parse(readFileSync(new URL("../packages/core/tools.json", import.meta.url), "utf8"));

const root = mkdtempSync(join(tmpdir(), "bedstone-host-parity-"));
let checks = 0;

function check(what, actual, expected) {
  checks++;
  if (isDeepStrictEqual(actual, expected)) return;
  throw new Error(`${what} differs:\n  ${JSON.stringify(actual)}\n  ${JSON.stringify(expected)}`);
}

function must(result) {
  if (!result.ok) throw new Error(`${result.error.code}: ${result.error.message}`);
  return result.value;
}

/**
 * Each host names its own numbering of the log, and only that. The signatures differ too, because ML-DSA-65 and ECDSA
 * sign with randomness, and so do the directory that `export` prints and the time of erasure.
 */
const PER_HOST = new Set(["logId", "signatures", "out", "erasedAt"]);
function normalized(value) {
  return JSON.parse(JSON.stringify(value), (name, member) => {
    if (PER_HOST.has(name)) return name;
    // The text of an error is diagnostic and never compared.
    return name === "error" ? { ...member, message: "" } : member;
  });
}

function cli(cwd, args, token) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env, NODE_NO_WARNINGS: "1", BEDSTONE_TOKEN: token ?? "" };
    execFile(process.execPath, [BIN, ...args, "--json"], { cwd, env, maxBuffer: 2 ** 28 }, (error, stdout, stderr) => {
      if (error) reject(new Error(`bedstone ${args.join(" ")} failed in ${cwd}:\n${stdout}${stderr}`));
      else resolve(JSON.parse(stdout));
    });
  });
}

async function open(name, host) {
  const cwd = join(root, name);
  cpSync(join(root, "template"), cwd, { recursive: true });
  await host.create?.(REPO);
  const url = `${host.origin}/repos/${REPO}`;
  const [writer, admin] = [await host.token(REPO, WRITER), await host.token(REPO, ["admin", "telemetry"])];
  return {
    host,
    writer,
    run: (args, { local = false, role } = {}) => cli(cwd, local ? args : [...args, "--remote", url], role === "admin" ? admin : writer),
    async http(method, path, { as = writer, body } = {}) {
      const response = await fetch(url + path, { method, body, headers: { authorization: `Bearer ${as}` } });
      return { status: response.status, body: await response.json() };
    },
    admin,
  };
}

/** What each host makes of how full its database is: the band it reports, and how far each kind of write may fill it. */
function compareCapacity() {
  const bands = ["normal", "elevated", "constrained", "critical"];
  const kinds = [...core.ARTIFACT_KINDS.filter((kind) => kind !== "inception"), "blob"];
  for (const [budget, reserve] of [[1_000, 0], [1_000, 101], [1_000, 500], [500_000_000, 67_108_864], [8_000_000_000, 67_108_864]]) {
    const limits = { operatingStorageBudgetBytes: budget, recoveryReserveBytes: reserve };
    for (const kind of kinds) {
      check(`the storage ceiling of ${kind}`, actorLimits.storageCeiling(kind, limits), workerLimits.storageCeiling(kind, limits));
    }
    for (const previous of bands) {
      for (let percent = 0; percent <= 105; percent++) {
        const size = Math.floor((budget * percent) / 100);
        check(
          `the band at ${percent}% of ${budget} after ${previous}`,
          actorLimits.capacityBand(previous, size, limits),
          workerLimits.capacityBand(previous, size, limits),
        );
      }
    }
  }
}

const hosts = [];
try {
  compareCapacity();
  const template = join(root, "template");
  mkdirSync(join(template, "site/docs"), { recursive: true });
  writeFileSync(join(template, "site/index.html"), "<h1>Hello</h1>\n");
  writeFileSync(join(template, "site/docs/guide.md"), "# Guide\n\nA needle.\n");
  writeFileSync(join(template, "site/large.bin"), "b".repeat(300_000));
  writeFileSync(join(template, "release.json"), '{"channel":"stable"}\n');
  writeFileSync(join(template, "guide.md"), "# Guide\n\nAnother needle.\n");
  for (const [id, ...options] of [["founder"], ["builder"], ["reviewer", "--hybrid-with", "ecdsa-p256"], ["worker", "--type", "ed25519"]]) {
    await cli(template, ["keygen", id, ...options]);
  }

  hosts.push(await serveWorker(SECRET), await serveActor(SECRET));
  const [worker, actor] = [await open("worker", hosts[0]), await open("actor", hosts[1])];

  /** Runs one command against both hosts and returns what the first printed. */
  async function both(args, options) {
    const printed = [normalized(await worker.run(args, options)), normalized(await actor.run(args, options))];
    if (flags.verbose) console.log(`bedstone ${args.join(" ")}\n  ${JSON.stringify(printed[0]).slice(0, 200)}`);
    check(`bedstone ${args.join(" ")}`, printed[1], printed[0]);
    return printed[0];
  }
  /**
   * What both hosts say they can do. How many bytes a database has is its own matter, and so are the budgets of a host.
   * Until a repository exists, a host for many answers for it at its root, and a host for one at the only root it has (§21.9).
   */
  async function resources(when, { atRoot = false } = {}) {
    const ofWorker = async () => {
      if (!atRoot) return worker.http("GET", "/resources");
      const response = await fetch(`${worker.host.origin}/resources`, { headers: { authorization: `Bearer ${worker.writer}` } });
      return { status: response.status, body: await response.json() };
    };
    const [a, b] = [await ofWorker(), await actor.http("GET", "/resources")];
    const told = ({ status, body }) => ({
      status,
      members: Object.keys(body.value ?? body).sort(),
      crypto: body.value?.crypto,
      usage: { ...body.value?.usage, storageBytes: 0 },
    });
    check(`GET /resources ${when}`, told(b), told(a));
    return told(a);
  }
  check("the usage before the repository exists", (await resources("before the repository exists", { atRoot: true })).usage, {
    storageBytes: 0,
    openStages: 0,
    pendingOutboxEvents: 0,
    capacityBand: "normal",
  });
  const unborn = await worker.http("GET", "/resources");
  check("GET /repos/{repo}/resources of the Worker before the repository exists", [unborn.status, unborn.body.error?.code], [404, "NotFound"]);

  let clock = Date.now() - 120_000;
  const write = async (...args) => (await both([...args, "--signed-at", String((clock += 1000))])).digest;
  const keyFile = (id) => `.bedstone/keys/${id}.json`;
  const admit = (id, ...options) => write("policy", "admit", id, "--public-key", keyFile(id), ...options);

  const { repoId } = await both(["init", "--key", "founder", "--initial-dir", "site", "--rp-id", "localhost", "--signed-at", String(clock)]);
  const inception = repoId.slice("bedstone:".length);
  await admit("builder", "--roles", "stage,contributor");
  await admit("reviewer", "--roles", "approver", "--approval-scopes", "release");
  const wire = must(await core.generateKeyPair("ed25519"));
  await write("policy", "admit", "wire", "--public-key", JSON.stringify({ type: wire.type, publicKey: wire.publicKey }), "--roles", "observer");
  const commit = await write("commit", "--file", "docs/guide.md=guide.md", "--message", "Reword");
  await write("policy", "set", "--kind-roles", "delegation=contributor,promoter");
  // From here on main takes promotions only.
  await write("policy", "gate", "release", "--path-prefixes", "release.json");
  const stage = await write("stage", "--file", "release.json", "--key", "builder", "--summary", "Add the release");
  const at = ["--as-of-ms", String(clock + 60_000)];
  await both(["gates", stage, ...at]);
  await write("approve", stage, "--scope", "release", "--key", "reviewer");
  await both(["explain", stage, ...at]);
  const promotion = await write("promote", stage, "--key", "founder");
  await both(["sync", "--dir", "copy"]);

  const record = await write("record", "--topic", "note", "--payload", '{"ok":true}', "--target", commit, "--attach", "log=site/large.bin");
  const delegation = await write("delegate", "issue", "--delegate-id", "worker", "--delegate-key", keyFile("worker"), "--kinds", "stage,record", "--ttl-ms", "3600000", "--key", "builder");
  const open_ = await write("stage", "--file", "index.html=guide.md", "--key", "worker", "--delegation", delegation);
  await write("reject", open_, "--key", "reviewer", "--scope", "release");
  const revocation = await write("delegate", "revoke", delegation);

  await both(["sync", "--dir", "copy"]);
  await both(["export", "--out", "full.ndjson"]);
  await both(["verify", "full.ndjson", "--expected-id", repoId], { local: true });
  for (const args of [
    ...[inception, stage, promotion, commit, record, delegation, revocation].flatMap((digest) => [["show", digest], ["explain", digest, ...at]]),
    ["explain", "--ref", "main", ...at, "--verify-remote"],
    ["timeline", "--order", "desc"],
    ["stages", ...at, "--include-manifest"],
    ["files", "--ref", "main", "--inline", "4096"],
    ["diff", inception, commit],
    ["changes", inception, commit],
    ["blame", "--ref", "main", "docs/guide.md"],
    ["fingerprint", "--at-seq", "3"],
    ["fingerprint"],
    ["refs"],
    ["policy", "show"],
    ["search", "needle", "--ref", "main"],
  ]) {
    await both(args);
  }

  /** Sends one request to both hosts and compares what they answer. */
  async function request(method, path, { role = "writer", body } = {}) {
    const [a, b] = [await worker.http(method, path, { as: worker[role], body }), await actor.http(method, path, { as: actor[role], body })];
    check(`${method} ${path}`, { status: b.status, body: normalized(b.body) }, { status: a.status, body: normalized(a.body) });
    return b.body;
  }
  /** What the actor answers to an action, next to what its route answered. */
  const action = async (name, input, answered) => {
    const result = await actor.host.actions(REPO, actor.writer)[name](...(input === undefined ? [] : [input]));
    check(`the action ${name}`, JSON.parse(JSON.stringify(result)), answered);
  };

  check("the open stages in the usage", (await resources("with an open stage")).usage.openStages, 1);
  const state = await request("GET", "/state");
  await action("getState", undefined, state);
  await action("getRefs", undefined, await request("GET", "/refs"));
  await action("getFingerprint", undefined, await request("GET", "/fingerprint"));
  await action("getTimeline", { limit: 5 }, await request("GET", "/timeline?limit=5"));
  await action("getArtifact", { digest: commit }, await request("GET", `/artifacts/${commit}`));
  await action("listFiles", { subject: { ref: "main" } }, await request("GET", "/files?ref=main"));
  await action("getCheckpoints", { afterVersion: 0 }, await request("GET", "/checkpoints?afterVersion=0"));
  await request("GET", "/checkpoint");
  await request("GET", `/artifacts/${"ab".repeat(32)}`);
  await request("GET", "/timeline?unknown=1");
  await request("PUT", "/blobs", { body: "uploaded\n" });
  await request("POST", "/artifacts", { body: "{" });
  await request("POST", "/verify-and-rebuild", { role: "admin" });
  await request("POST", "/gc-stages", { role: "admin" });

  // The CLI does not print all of what a host answers to a submission, so this one is signed here.
  const { artifact } = must(
    await core.signManifest(
      {
        ...{ version: "0.3", kind: "record", repoId, policyRef: state.value.activePolicyDigest, signedAt: (clock += 1000) },
        ...{ signers: [{ keyId: "wire" }], topic: "note", targetDigests: [commit], payload: {} },
      },
      [core.createSigner(wire)],
    ),
  );
  const accepted = must(await request("POST", "/artifacts", { body: must(core.canonicalizeJcs(artifact)) }));
  const { properties, required } = catalog.$defs.SubmissionResult;
  check("the members of a submission result", Object.keys(accepted).sort(), Object.keys(properties).sort());
  check("the required members of SubmissionResult", required, ["digest"]);
  await request("POST", "/artifacts", { body: must(core.canonicalizeJcs(artifact)) });

  await both(["erase", "--confirm", repoId], { role: "admin" });
  check("the code after erasure", (await request("GET", "/refs")).error.code, "RepositoryErased");
  console.log(`Both hosts agree: ${checks} checks`);
} finally {
  for (const host of hosts) await host.close();
  rmSync(root, { recursive: true, force: true });
}
// RivetKit keeps the process alive after its registry has shut down.
process.exit();
