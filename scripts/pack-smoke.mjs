#!/usr/bin/env node
import { execFileSync } from "node:child_process";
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

const REPO_ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const KEEP = process.argv.includes("--keep");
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

    assert(packedPkg.version === "0.2.0", `${pkg.name} version expected 0.2.0, got ${packedPkg.version}`);
    assert(packedPkg.license === "MIT", `${pkg.name} license expected MIT`);
    assert(packedPkg.homepage === "https://bedstone.dev", `${pkg.name} homepage mismatch`);
    assert(packedPkg.publishConfig?.access === "public", `${pkg.name} publishConfig.access must be public`);
    assert(packedPkg.engines?.node === ">=24.0.0", `${pkg.name} engines.node mismatch`);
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
    for (const pat of FORBIDDEN_PATTERNS) {
      assert(!pat.test(packedPkgRaw), `${pkg.name} package.json leaked consumer identifier matching ${pat}`);
      assert(!pat.test(packedReadme), `${pkg.name} README.md leaked consumer identifier matching ${pat}`);
    }

    if (pkg.name === "@bedstone/core") {
      assert(
        Object.keys(packedPkg.dependencies || {}).length === 0,
        `@bedstone/core must have 0 runtime dependencies`,
      );
      assert(files.includes("package/tools.json"), "@bedstone/core missing tools.json");
      assert(
        packedPkg.exports?.["./tools.json"] === "./tools.json",
        "@bedstone/core must export ./tools.json",
      );
    }

    if (pkg.name === "@bedstone/cloudflare") {
      const deps = Object.keys(packedPkg.dependencies || {});
      assert(
        deps.length === 1 && deps[0] === "@bedstone/core" && packedPkg.dependencies["@bedstone/core"] === "^0.2.0",
        `@bedstone/cloudflare dependencies mismatch: ${JSON.stringify(packedPkg.dependencies)}`,
      );
    }

    if (pkg.name === "@bedstone/cli") {
      const deps = Object.keys(packedPkg.dependencies || {});
      assert(
        deps.length === 1 && deps[0] === "@bedstone/core" && packedPkg.dependencies["@bedstone/core"] === "^0.2.0",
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
        deps.length === 1 && deps[0] === "@bedstone/core" && packedPkg.dependencies["@bedstone/core"] === "^0.2.0",
        `@bedstone/rivet dependencies mismatch: ${JSON.stringify(packedPkg.dependencies)}`,
      );
      assert(
        packedPkg.peerDependencies?.rivetkit === "^3.1.7",
        `@bedstone/rivet peerDependencies mismatch: ${JSON.stringify(packedPkg.peerDependencies)}`,
      );
      for (const target of Object.values(packedPkg.exports).flatMap((entry) => Object.values(entry))) {
        assert(files.includes(target.replace("./", "package/")), `@bedstone/rivet missing exported file ${target}`);
      }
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
  EXPLAIN_SCHEMA_VERSION,
  FORMAT_VERSION,
  computeTreeDigest,
  createMemoryBlobStore,
  explainArtifact,
  generateEd25519KeyPair,
  sha256Hex,
  signArtifactEd25519,
  utf8Encode,
  verifyRepository,
} from "@bedstone/core";
import toolsCatalog from "@bedstone/core/tools.json" with { type: "json" };

if (!toolsCatalog || toolsCatalog.version !== "0.2.0" || !Array.isArray(toolsCatalog.tools) || !toolsCatalog.tools.some((t) => t.name === "bedstone_explain") || !toolsCatalog.$defs?.ExplainResult) {
  throw new Error("tools.json catalog version/tools/bedstone_explain check failed");
}

const key = await generateEd25519KeyPair();
const blobs = createMemoryBlobStore();
const content = utf8Encode("hello from external smoke\\n");
const sha = await sha256Hex(content);
await blobs.put(sha, content);
const tree = { "hello.txt": { sha256: sha, size: content.byteLength, mode: "100644" } };
const treeDigest = await computeTreeDigest(tree);
if (!treeDigest.ok) throw new Error(treeDigest.error.message);
const unsigned = {
  format: FORMAT_VERSION,
  kind: "inception",
  signed_at: Date.now(),
  rp_id: "smoke.example",
  allowed_origins: ["https://smoke.example"],
  policy: {
    signers: {
      founder: {
        id: "founder",
        algorithm: "ed25519",
        public_key: key.publicKeyBase64Url,
        roles: ["promoter", "steward", "contributor", "stage", "approver"],
      },
    },
    promotionQuorum: { k: 1, roles: ["promoter"] },
  },
  initial_tree: tree,
  tree_digest: treeDigest.value,
};
const sig = await signArtifactEd25519(key.privateKey, "founder", unsigned);
if (!sig.ok) throw new Error(sig.error.message);
const inception = { ...unsigned, signatures: [sig.value] };
const verified = await verifyRepository({ artifacts: [inception], ports: { blobs } });
const dynCore = await import("@bedstone/core");
const dynTools = await import("@bedstone/core/tools.json", { with: { type: "json" } });
if (typeof dynCore.verifyRepository !== "function" || typeof dynCore.explainArtifact !== "function" || !Array.isArray(dynTools.default.tools)) {
  throw new Error("Dynamic ESM import check failed");
}
if (!verified.ok) throw new Error(verified.error.message);
const explained = await explainArtifact({
  state: verified.value,
  blobs,
  subject: "main",
  asOfMs: Date.now(),
  source: "local",
  expectedId: verified.value.bedstoneId,
});
if (!explained.ok || explained.value.schemaVersion !== EXPLAIN_SCHEMA_VERSION || explained.value.status !== "committed") {
  throw new Error("explainArtifact pack smoke check failed");
}

console.log(JSON.stringify({
  ok: true,
  bedstoneId: verified.value.bedstoneId,
  toolsCount: toolsCatalog.tools.length,
  defsCount: Object.keys(toolsCatalog.$defs || {}).length,
}));
`,
  );
  const esmResult = JSON.parse(run(process.execPath, [esmScript], { cwd: consumerDir }));
  assert(esmResult.ok === true && esmResult.bedstoneId.startsWith("bedstone:"), "ESM import smoke failed");

  // 2. Installed @bedstone/rivet: the entry points that do not load the rivetkit peer, which --offline cannot install
  const rivetDir = mkdtempSync(join(WORK_DIR, "rivet-consumer-"));
  writeFileSync(
    join(rivetDir, "package.json"),
    JSON.stringify({ name: "bedstone-rivet-external-smoke", private: true, type: "module" }, null, 2) + "\n",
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
      tarballs["@bedstone/rivet"],
    ],
    { cwd: rivetDir },
  );
  const rivetScript = join(rivetDir, "rivet-smoke.mjs");
  writeFileSync(
    rivetScript,
    `
import { signCapabilityToken, verifyCapabilityToken } from "@bedstone/rivet/tokens";
import { FsBlobStore } from "@bedstone/rivet/fs-blob-store";

const hmacSecret = "pack-smoke-hmac-secret-0123456789abcdef";
const bedstoneId = "bedstone:" + "a".repeat(64);
const token = await signCapabilityToken({ bedstoneId, scopes: ["read"], keyId: "smoke", ttlMs: 60000 }, { hmacSecret });
if (!token.ok) throw new Error(token.error.message);
const verified = await verifyCapabilityToken(token.value, { hmacSecret }, { expectedBedstoneId: bedstoneId, requiredScope: "read" });
if (!verified.ok) throw new Error(verified.error.message);
console.log(JSON.stringify({ ok: typeof FsBlobStore === "function" }));
`,
  );
  const rivetResult = JSON.parse(run(process.execPath, [rivetScript], { cwd: rivetDir }));
  assert(rivetResult.ok === true, "@bedstone/rivet import smoke failed");

  // 3. Installed bedstone CLI binary E2E: --help, keygen, init, policy admit, stage, promote, export, verify
  const bedstoneBin = join(consumerDir, "node_modules", ".bin", "bedstone");
  const repoDir = join(consumerDir, "smoke-repo");
  mkdirSync(repoDir, { recursive: true });

  const helpOut = run(bedstoneBin, ["--help"], { cwd: repoDir });
  assert(helpOut.includes("Usage:") && helpOut.includes("bedstone <command>"), "--help output missing Usage");

  const versionRes = JSON.parse(run(bedstoneBin, ["--version", "--json"], { cwd: repoDir }));
  assert(versionRes.ok === true && versionRes.version === "0.2.0", "CLI --version expected 0.2.0");

  const initRes = JSON.parse(
    run(bedstoneBin, ["init", "--rp-id", "smoke.example", "--key-id", "founder", "--json"], { cwd: repoDir }),
  );
  assert(initRes.ok === true && initRes.bedstoneId.startsWith("bedstone:"), "init failed");

  const keygenRes = JSON.parse(
    run(bedstoneBin, ["keygen", "--key-id", "agent-1", "--json"], { cwd: repoDir }),
  );
  assert(keygenRes.ok === true && keygenRes.keyId === "agent-1", "keygen failed");

  const admitRes = JSON.parse(
    run(
      bedstoneBin,
      [
        "policy",
        "admit",
        "--key-id",
        "agent-1",
        "--roles",
        "stage",
        "--key",
        "founder",
        "--json",
      ],
      { cwd: repoDir },
    ),
  );
  assert(admitRes.ok === true, "policy admit failed");

  const filePath = join(repoDir, "README.md");
  writeFileSync(filePath, "# Bedstone External Tarball Smoke\n");

  const stageRes = JSON.parse(
    run(
      bedstoneBin,
      ["stage", "--file", "README.md", "--key", "agent-1", "--summary", "Add README", "--json"],
      { cwd: repoDir },
    ),
  );
  assert(stageRes.ok === true && typeof stageRes.stageDigest === "string", "stage failed");

  const promoteRes = JSON.parse(
    run(
      bedstoneBin,
      ["promote", stageRes.stageDigest, "--ref", "main", "--key", "founder", "--message", "Promote README", "--json"],
      { cwd: repoDir },
    ),
  );
  assert(promoteRes.ok === true && promoteRes.ref === "main" && typeof promoteRes.promoteDigest === "string", "promote failed");

  const bundlePath = join(consumerDir, "exported.ndjson");
  const exportRes = JSON.parse(
    run(bedstoneBin, ["export", "--out", bundlePath, "--json"], { cwd: repoDir }),
  );
  assert(exportRes.ok === true && exportRes.blobCount >= 1, "export failed");

  const verifyRes = JSON.parse(
    run(bedstoneBin, ["verify", bundlePath, "--expected-id", initRes.bedstoneId, "--json"], { cwd: consumerDir }),
  );
  assert(verifyRes.ok === true && verifyRes.verified === true && verifyRes.bedstoneId === initRes.bedstoneId, "verify failed");

  const explainRes = JSON.parse(
    run(bedstoneBin, ["explain", "main", "--bundle", bundlePath, "--expected-id", initRes.bedstoneId, "--json"], { cwd: consumerDir }),
  );
  assert(explainRes.ok === true && explainRes.schemaVersion === 1 && explainRes.status === "promoted", "explain failed");

  console.log(
    JSON.stringify(
      {
        ok: true,
        tarballs: report,
        esmSmoke: esmResult,
        rivetSmoke: rivetResult,
        cliSmoke: {
          bedstoneId: initRes.bedstoneId,
          admittedKey: keygenRes.keyId,
          stageDigest: stageRes.stageDigest,
          promoteDigest: promoteRes.promoteDigest,
          bundleBytes: statSync(bundlePath).size,
          verifiedArtifacts: verifyRes.artifactCount,
          verifiedRefs: verifyRes.refs,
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
