#!/usr/bin/env node
import { execFile, execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const REPO_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const execFileAsync = promisify(execFile);
const KEEP = process.argv.includes("--keep");
const VERSION = "0.3.0";
const WORK_DIR = process.env["BEDSTONE_PACK_SMOKE_DIR"] || "/tmp/bedstone-pack-smoke";

const PACKAGES = [
  { name: "@bedstone/core", dir: "packages/core" },
  { name: "@bedstone/cloudflare", dir: "packages/cloudflare" },
  { name: "@bedstone/cli", dir: "packages/cli" },
  { name: "@bedstone/rivet", dir: "packages/rivet" },
];

const FORBIDDEN_PATTERNS = [
  /\barchstone\b/i,
  /\boutcome_id\b/i,
  /\battempt_id\b/i,
  /\bseedspec\b/i,
  /\bcanvas\b/i,
  /\bCODEOWNERS\b/,
];

const FORBIDDEN_PATHS = [
  /^package\/test\//,
  /^package\/src\//,
  /^package\/node_modules\//,
  /^package\/\.env/,
  /\.tgz$/,
];

function run(cmd, args, opts = {}) {
  return execFileSync(cmd, args, {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
    ...opts,
  });
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`PACK SMOKE ASSERTION FAILED: ${msg}`);
  }
}

rmSync(WORK_DIR, { recursive: true, force: true });
mkdirSync(WORK_DIR, { recursive: true });

try {
  const tarballs = {};
  const report = [];

  for (const pkg of PACKAGES) {
    const out = run(
      "corepack",
      ["pnpm", "--filter", pkg.name, "pack", "--pack-destination", WORK_DIR],
      { cwd: REPO_ROOT },
    );
    const lines = out
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.endsWith(".tgz"));
    assert(lines.length > 0, `Could not find packed tarball path for ${pkg.name}`);
    const tgzPath = lines[lines.length - 1];
    tarballs[pkg.name] = tgzPath;

    const sizeBytes = statSync(tgzPath).size;
    const files = run("tar", ["-tzf", tgzPath])
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter(Boolean);
    const verboseLines = run("tar", ["-tvzf", tgzPath])
      .split(/\r?\n/)
      .filter(Boolean);

    for (const f of files) {
      for (const bad of FORBIDDEN_PATHS) {
        assert(!bad.test(f), `${pkg.name} tarball contains forbidden path: ${f}`);
      }
    }

    assert(files.includes("package/package.json"), `${pkg.name} missing package.json`);
    assert(files.includes("package/README.md"), `${pkg.name} missing README.md`);
    assert(files.includes("package/LICENSE"), `${pkg.name} missing LICENSE`);

    const packedPkgRaw = run("tar", ["-xOf", tgzPath, "package/package.json"]);
    assert(!packedPkgRaw.includes("workspace:"), `${pkg.name} packed package.json contains workspace: specifier`);
    const packedPkg = JSON.parse(packedPkgRaw);

    assert(packedPkg.version === VERSION, `${pkg.name} version expected ${VERSION}, got ${packedPkg.version}`);
    assert(packedPkg.license === "MIT", `${pkg.name} license expected MIT`);
    assert(packedPkg.homepage === "https://bedstone.dev", `${pkg.name} homepage mismatch`);
    assert(packedPkg.publishConfig?.access === "public", `${pkg.name} publishConfig.access must be public`);
    assert(packedPkg.engines?.node === ">=24.7.0", `${pkg.name} engines.node mismatch`);
    assert(
      packedPkg.repository?.url === "git+https://github.com/IntentionalitySoftware/bedstone.git" &&
        packedPkg.repository?.directory === pkg.dir,
      `${pkg.name} repository metadata mismatch`,
    );
    assert(
      packedPkg.bugs?.url === "https://github.com/IntentionalitySoftware/bedstone/issues",
      `${pkg.name} bugs.url mismatch`,
    );
    assert(packedPkg.main === "./dist/index.js", `${pkg.name} main mismatch`);
    assert(packedPkg.types === "./dist/index.d.ts", `${pkg.name} types mismatch`);

    const packedReadme = run("tar", ["-xOf", tgzPath, "package/README.md"]);
    const codeFiles = files.filter((f) => /\.(?:js|d\.ts|map)$|\/tools\.json$/.test(f));
    const packedCode = run("tar", ["-xOf", tgzPath, ...codeFiles], { maxBuffer: 2 ** 28 });
    for (const map of files.filter((f) => f.endsWith(".map"))) {
      const { sources, sourcesContent } = JSON.parse(run("tar", ["-xOf", tgzPath, map]));
      assert(sourcesContent?.length === sources.length, `${pkg.name} ships ${map} without the sources it names`);
    }
    for (const pat of FORBIDDEN_PATTERNS) {
      assert(!pat.test(packedPkgRaw), `${pkg.name} package.json leaked consumer identifier matching ${pat}`);
      assert(!pat.test(packedReadme), `${pkg.name} README.md leaked consumer identifier matching ${pat}`);
      assert(!pat.test(packedCode), `${pkg.name} leaked consumer identifier matching ${pat} in dist or tools.json`);
    }

    for (const target of Object.values(packedPkg.exports).flatMap((entry) => (typeof entry === "string" ? [entry] : Object.values(entry)))) {
      assert(files.includes(target.replace("./", "package/")), `${pkg.name} missing exported file ${target}`);
    }

    if (pkg.name === "@bedstone/core") {
      assert(
        Object.keys(packedPkg.dependencies || {}).length === 0,
        `@bedstone/core must have 0 runtime dependencies`,
      );
      assert(packedPkg.peerDependencies === undefined, "@bedstone/core must have no peer dependencies");
      assert(files.includes("package/tools.json"), "@bedstone/core missing tools.json");
      assert(
        packedPkg.exports?.["./tools.json"] === "./tools.json",
        "@bedstone/core must export ./tools.json",
      );
    }

    if (pkg.name === "@bedstone/cloudflare") {
      const deps = Object.keys(packedPkg.dependencies || {});
      assert(
        deps.length === 1 && deps[0] === "@bedstone/core" && packedPkg.dependencies["@bedstone/core"] === `^${VERSION}`,
        `@bedstone/cloudflare dependencies mismatch: ${JSON.stringify(packedPkg.dependencies)}`,
      );
    }

    if (pkg.name === "@bedstone/cli") {
      const deps = Object.keys(packedPkg.dependencies || {});
      assert(
        deps.length === 1 && deps[0] === "@bedstone/core" && packedPkg.dependencies["@bedstone/core"] === `^${VERSION}`,
        `@bedstone/cli dependencies mismatch: ${JSON.stringify(packedPkg.dependencies)}`,
      );
      assert(packedPkg.bin?.bedstone === "./dist/bin.js", "@bedstone/cli bin.bedstone must be ./dist/bin.js");
      assert(files.includes("package/dist/bin.js"), "@bedstone/cli missing dist/bin.js");
      const binEntry = verboseLines.find((l) => l.endsWith(" package/dist/bin.js"));
      assert(binEntry && /^-rwx/.test(binEntry), `@bedstone/cli dist/bin.js must be executable, got: ${binEntry}`);
      const binContent = run("tar", ["-xOf", tgzPath, "package/dist/bin.js"]);
      assert(binContent.startsWith("#!/usr/bin/env node\n"), "@bedstone/cli dist/bin.js missing #!/usr/bin/env node shebang");
    }

    if (pkg.name === "@bedstone/rivet") {
      const deps = Object.keys(packedPkg.dependencies || {});
      assert(
        deps.length === 1 && deps[0] === "@bedstone/core" && packedPkg.dependencies["@bedstone/core"] === `^${VERSION}`,
        `@bedstone/rivet dependencies mismatch: ${JSON.stringify(packedPkg.dependencies)}`,
      );
      assert(
        packedPkg.peerDependencies?.rivetkit === "^3.1.3",
        `@bedstone/rivet peerDependencies mismatch: ${JSON.stringify(packedPkg.peerDependencies)}`,
      );
    }

    report.push({
      package: pkg.name,
      tarball: basename(tgzPath),
      sizeBytes,
      fileCount: files.length,
      dependencies: packedPkg.dependencies || {},
    });
  }

  // Isolated external install smoke test (outside monorepo)
  const consumerDir = mkdtempSync(join(WORK_DIR, "consumer-"));
  writeFileSync(
    join(consumerDir, "package.json"),
    JSON.stringify({ name: "bedstone-external-smoke", private: true, type: "module" }, null, 2) + "\n",
  );

  run(
    "npm",
    ["install", "--no-audit", "--no-fund", "--offline", tarballs["@bedstone/core"], tarballs["@bedstone/cli"]],
    { cwd: consumerDir },
  );

  // 1. Node 24 ESM import("@bedstone/core") + import("@bedstone/core/tools.json", { with: { type: "json" } })
  const esmScript = join(consumerDir, "esm-smoke.mjs");
  writeFileSync(
    esmScript,
    `
import {
  createSigner,
  digestJson,
  encodeBundle,
  explainArtifact,
  generateKeyPair,
  sha256Hex,
  signManifest,
  utf8Encode,
  verifyBundle,
} from "@bedstone/core";
import toolsCatalog from "@bedstone/core/tools.json" with { type: "json" };

function must(result) {
  if (!result.ok) throw new Error(result.error.code + ": " + result.error.message);
  return result.value;
}

const { version, tools, $defs } = toolsCatalog;
if (version !== "${VERSION}" || !tools.some(({ name }) => name === "bedstone_explain") || !$defs.ExplainResult || !$defs.SubmissionResult) {
  throw new Error("tools.json catalog check failed");
}

const founder = must(await generateKeyPair("ml-dsa-65"));
const content = utf8Encode("hello from external smoke\\n");
const sha256 = await sha256Hex(content);
const tree = { "hello.txt": { sha256, size: content.length, mode: "100644" } };
const { artifact, digest } = must(await signManifest({
  version: "0.3",
  kind: "inception",
  signedAt: Date.now(),
  signers: [{ keyId: "founder" }],
  rpId: "smoke.example",
  allowedOrigins: ["https://smoke.example"],
  policy: {
    keys: { founder: { id: "founder", type: "ml-dsa-65", publicKey: founder.publicKey, roles: ["promoter", "steward"] } },
    promotionQuorum: { k: 1 },
  },
  tree,
  treeDigest: must(await digestJson(tree)),
}, [createSigner(founder)]));

const repoId = "bedstone:" + digest;
const { verifyRepository } = await import("@bedstone/core");
const state = must(await verifyRepository([{ artifact }]));
const bundle = must(await encodeBundle(state, { logId: "0".repeat(32), blobs: new Map([[sha256, content]]) }));
const verified = must(await verifyBundle(bundle, { expectedId: repoId, verifyBlobs: true }));
const explained = must(await explainArtifact({ state, subject: { ref: "main" }, asOfMs: Date.now(), source: "local", expectedId: repoId }));
if (explained.schemaVersion !== 2 || explained.subject.digest !== digest) throw new Error("explainArtifact check failed");

console.log(JSON.stringify({
  ok: true,
  repoId: verified.result.repoId,
  toolsCount: tools.length,
  defsCount: Object.keys($defs).length,
}));
`,
  );
  const esmResult = JSON.parse(run(process.execPath, [esmScript], { cwd: consumerDir }));
  assert(esmResult.ok === true && esmResult.repoId.startsWith("bedstone:"), "ESM import smoke failed");

  // 2. Installed hosts: the entry points that load without workerd and without the rivetkit peer, which --offline cannot install
  const hostsDir = mkdtempSync(join(WORK_DIR, "hosts-consumer-"));
  writeFileSync(
    join(hostsDir, "package.json"),
    JSON.stringify({ name: "bedstone-hosts-external-smoke", private: true, type: "module" }, null, 2) + "\n",
  );
  run(
    "npm",
    [
      "install",
      "--no-audit",
      "--no-fund",
      "--offline",
      "--legacy-peer-deps",
      tarballs["@bedstone/core"],
      tarballs["@bedstone/cloudflare"],
      tarballs["@bedstone/rivet"],
    ],
    { cwd: hostsDir },
  );
  const hostsScript = join(hostsDir, "hosts-smoke.mjs");
  writeFileSync(
    hostsScript,
    `
import { issueTokenHs256, verifyToken } from "@bedstone/cloudflare/tokens";
import { FsBlobStore } from "@bedstone/rivet/fs-blob-store";
import { createToken, TokenVerifier } from "@bedstone/rivet/tokens";

const hmacSecret = "pack-smoke-hmac-secret-0123456789abcdef";
const now = Date.now();
const claims = { repoKey: "smoke", subject: "smoke", scopes: ["read"] };

const workerToken = await issueTokenHs256({ ...claims, issuedAt: now, expiresAt: now + 60000 }, hmacSecret);
const worker = await verifyToken(workerToken, { hmacSecret }, now);
if (!worker.ok || worker.value.repoKey !== "smoke") throw new Error("@bedstone/cloudflare/tokens check failed");

const actorToken = await createToken({ ...claims, issuedAt: now, ttlMs: 60000 }, { hmacSecret });
if (!actorToken.ok) throw new Error(actorToken.error.message);
const actor = await new TokenVerifier({ hmacSecret }).verify(actorToken.value, now);
if (actor?.claims.repoKey !== "smoke") throw new Error("@bedstone/rivet/tokens check failed");

console.log(JSON.stringify({ ok: typeof FsBlobStore === "function" }));
`,
  );
  const hostsResult = JSON.parse(run(process.execPath, [hostsScript], { cwd: hostsDir }));
  assert(hostsResult.ok === true, "host import smoke failed");

  // 3. Installed bedstone CLI binary E2E: --help, init, policy admit, stage, promote, record, export, verify, explain
  const bedstoneBin = join(consumerDir, "node_modules", ".bin", "bedstone");
  const repoDir = join(consumerDir, "smoke-repo");
  mkdirSync(repoDir, { recursive: true });

  const helpOut = run(bedstoneBin, ["--help"], { cwd: repoDir });
  assert(helpOut.includes("Usage:") && helpOut.includes("bedstone <command>"), "--help output missing Usage");

  // A command that fails exits with a code other than 0, which makes `run` throw.
  const cli = (...args) => JSON.parse(run(bedstoneBin, [...args, "--json"], { cwd: repoDir }));
  assert(cli("--version").version === VERSION, `CLI --version expected ${VERSION}`);

  const { repoId } = cli("init", "--rp-id", "smoke.example");
  assert(repoId.startsWith("bedstone:"), "init failed");
  const admitted = cli("policy", "admit", "agent-1", "--roles", "stage", "--generate");
  assert(admitted.keyId === "agent-1" && admitted.profile === "ml-dsa-65", "policy admit --generate must create an ML-DSA-65 key");

  writeFileSync(join(repoDir, "README.md"), "# Bedstone External Tarball Smoke\n");
  const stage = cli("stage", "--file", "README.md", "--key", "agent-1", "--summary", "Add README");
  const promotion = cli("promote", stage.digest, "--key", "founder", "--message", "Promote README");
  assert(promotion.ref === "main" && promotion.sourceStages[0] === stage.digest, "promote failed");
  const record = cli("record", "--topic", "note", "--payload", '{"ok":true}', "--target", promotion.digest);
  assert(record.kind === "record", "record failed");

  const bundlePath = join(consumerDir, "exported.ndjson");
  const exported = cli("export", "--out", bundlePath);
  const verified = cli("verify", bundlePath, "--expected-id", repoId);
  assert(
    verified.repoId === repoId && verified.blobCount === 1 && verified.fingerprint.stateFingerprint === exported.headStateFingerprint,
    "verify failed",
  );
  const explained = cli("explain", stage.digest, "--bundle", bundlePath, "--expected-id", repoId);
  assert(explained.schemaVersion === 2 && explained.status === "promoted", "explain failed");

  // 4. The installed CLI where passing unit tests can share a wrong assumption: writers that overlap, a store that
  //    must stay writable, a log whose tail was collected, and pages of checkpoints.
  const failure = (...args) => {
    try {
      run(bedstoneBin, [...args, "--json"], { cwd: repoDir });
    } catch (error) {
      return JSON.parse(error.stdout).error;
    }
    throw new Error(`PACK SMOKE ASSERTION FAILED: bedstone ${args.join(" ")} must fail`);
  };
  const fixture = (name) => join(REPO_ROOT, "conformance/v0.3/fixtures", name);
  const lastSeq = cli("inspect").lastSeq;

  const WRITERS = 8;
  const written = await Promise.all(
    Array.from({ length: WRITERS }, (_, n) =>
      execFileAsync(bedstoneBin, ["record", "--topic", "note", "--payload", JSON.stringify({ n }), "--json"], { cwd: repoDir }).then(
        ({ stdout }) => JSON.parse(stdout).seq,
      ),
    ),
  );
  assert(
    written.sort((a, b) => a - b).every((seq, at) => seq === lastSeq + 1 + at),
    `overlapping writers must each get a position of their own, got ${written}`,
  );
  assert(cli("verify", ".").artifactCount === lastSeq + WRITERS, "the log of overlapping writers must verify");

  const originLog = join(repoDir, ".bedstone", "log.ndjson");
  const originBytes = readFileSync(originLog, "utf8");
  for (const from of [["--bundle", bundlePath], ["--full", "--bundle", bundlePath]]) {
    const refused = failure("sync", ...from);
    assert(refused.code === "CliError" && refused.message.includes("--dir ./replica"), `sync into the origin must be refused, got ${refused.message}`);
    assert(readFileSync(originLog, "utf8") === originBytes, "a refused sync must leave the log as it was");
  }
  assert(cli("record", "--topic", "note", "--payload", "{}").seq === lastSeq + WRITERS + 1, "the origin must stay writable after a refused sync");

  const collected = fixture("sync-replica-at-3-collected.ndjson");
  cli("sync", "--dir", "collected", "--bundle", collected);
  for (const from of [["--bundle", collected], ["--dir", "collected"]]) {
    for (const sinceSeq of [1, 3]) {
      const delta = cli("export", ...from, "--since-seq", String(sinceSeq), "--out", join(consumerDir, "delta.ndjson"));
      assert(delta.mode === "delta" && delta.toSeq === 3, `a delta of a log with a collected tail must end at seq 3, got ${delta.toSeq}`);
    }
    assert(failure("export", ...from, "--since-seq", "4", "--out", join(consumerDir, "delta.ndjson")).code === "CursorStale", "a cursor after the end is stale");
  }

  const signed = fixture("checkpoint-v1-to-v2-valid.ndjson");
  cli("sync", "--dir", "signed", "--bundle", signed);
  const versions = (...from) => {
    const found = [];
    for (let after = 0; after !== undefined; ) {
      const page = cli("checkpoint", "--after-version", String(after), "--limit", "1", ...from);
      assert(Array.isArray(page.checkpoints) && page.checkpoints.length <= 1, "checkpoint --after-version must print a page object");
      found.push(...page.checkpoints.map(({ checkpoint }) => checkpoint.checkpointVersion));
      after = page.nextAfterVersion;
    }
    return found.join();
  };
  assert(versions("--bundle", signed) === "2" && versions("--dir", "signed") === "2", "the pages of checkpoints must be the same from a bundle and a store");
  for (const from of [["--bundle", signed], ["--dir", "signed"]]) {
    const empty = JSON.stringify(cli("checkpoint", "--after-version", "2", ...from));
    assert(empty === '{"checkpoints":[]}', `a page without checkpoints must be an object as well, got ${empty}`);
  }
  const bare = join(consumerDir, "bare.ndjson");
  cli("export", "--bundle", signed, "--checkpoints-after", "2", "--out", bare);
  cli("sync", "--dir", "signed", "--full", "--bundle", bare);
  assert(versions("--dir", "signed") === "2", "sync --full must keep the checkpoints that still describe the log");
  assert(cli("verify", "signed", "--require-checkpoint").checkpoint.checkpointVersion === 2, "the refreshed copy must still verify with its checkpoint");
  const afterCheckpoint = join(consumerDir, "after-checkpoint.ndjson");
  cli("export", "--bundle", signed, "--since-seq", "3", "--out", afterCheckpoint);
  assert(!readFileSync(afterCheckpoint, "utf8").includes('"type":"checkpoint"'), "a delta from after the last checkpoint must carry none");

  console.log(
    JSON.stringify(
      {
        ok: true,
        tarballs: report,
        esmSmoke: esmResult,
        hostsSmoke: hostsResult,
        cliSmoke: {
          repoId,
          overlappingWriters: WRITERS,
          admittedKey: admitted.keyId,
          stageDigest: stage.digest,
          promoteDigest: promotion.digest,
          bundleBytes: statSync(bundlePath).size,
          verifiedArtifacts: verified.artifactCount,
          verifiedRefs: verified.refs,
        },
      },
      null,
      2,
    ),
  );
} finally {
  if (!KEEP) {
    rmSync(WORK_DIR, { recursive: true, force: true });
  }
}
