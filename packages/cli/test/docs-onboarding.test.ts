import { createRequire } from "node:module";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { issueCapabilityTokenHs256 } from "../../cloudflare/src/tokens.js";
import { runCli, type CliIo } from "../src/index.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");
const CF_PKG_JSON = resolve(REPO_ROOT, "packages/cloudflare/package.json");
const CF_WRANGLER_CONFIG = resolve(REPO_ROOT, "packages/cloudflare/wrangler.toml");
const TEST_HMAC_SECRET = "bedstone-docs-onboarding-hmac-secret-2026";

interface WranglerWorkerHandle {
  fetch(input: string, init?: RequestInit): Promise<Response>;
  dispose(): Promise<void>;
}

const { unstable_startWorker } = createRequire(CF_PKG_JSON)("wrangler") as {
  unstable_startWorker(opts: Record<string, unknown>): Promise<WranglerWorkerHandle>;
};

const tempDirs: string[] = [];

async function makeTempDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeOfflineIo(cwd: string): Partial<CliIo> {
  return {
    cwd,
    env: {},
    writeStdout() {},
    writeStderr() {},
    fetch() {
      throw new Error("Offline onboarding step attempted unexpected network call");
    },
  };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

describe("Finding #4: published onboarding snippets & docs verification in CI", () => {
  it("runs the published homepage minimal offline quickstart from a clean directory", async () => {
    const root = await makeTempDir("bedstone-docs-offline-");
    const workspaceDir = join(root, "workspace");
    await mkdir(workspaceDir, { recursive: true });
    await writeFile(
      join(workspaceDir, "release.json"),
      JSON.stringify({ channel: "stable", version: "0.2.0" }) + "\n",
      "utf8",
    );

    const io = makeOfflineIo(root);

    // 1. bedstone init --rp-id bedstone.dev --allowed-origin https://bedstone.dev
    const initRes = await runCli(
      ["init", "--rp-id", "bedstone.dev", "--allowed-origin", "https://bedstone.dev", "--json"],
      io,
    );
    expect(initRes.exitCode).toBe(0);

    // 2. bedstone policy admit --key-id builder --roles stage --generate
    const admitRes = await runCli(
      ["policy", "admit", "--key-id", "builder", "--roles", "stage", "--generate", "--json"],
      io,
    );
    expect(admitRes.exitCode).toBe(0);

    // 3. bedstone stage --from ./workspace --key builder --summary "Add release config"
    const stageRes = await runCli(
      [
        "stage",
        "--from",
        "./workspace",
        "--key",
        "builder",
        "--summary",
        "Add release config",
        "--json",
      ],
      io,
    );
    expect(stageRes.exitCode).toBe(0);
    const stageDigest = (stageRes.json as { stageDigest: string }).stageDigest;

    // 4. bedstone promote <stage_digest> --ref main --key founder
    const promoteRes = await runCli(
      ["promote", stageDigest, "--ref", "main", "--key", "founder", "--json"],
      io,
    );
    expect(promoteRes.exitCode).toBe(0);

    // 5. bedstone export --out repo.ndjson && bedstone verify repo.ndjson
    const exportRes = await runCli(["export", "--out", "repo.ndjson", "--json"], io);
    expect(exportRes.exitCode).toBe(0);

    const verifyRes = await runCli(["verify", "repo.ndjson", "--json"], io);
    expect(verifyRes.exitCode).toBe(0);
    expect((verifyRes.json as { verified: boolean }).verified).toBe(true);
  });

  it("runs the published deploy remote bootstrap flow against a live BedstoneDO workerd Worker", async () => {
    const worker = await unstable_startWorker({
      config: CF_WRANGLER_CONFIG,
      dev: {
        server: { hostname: "127.0.0.1", port: 0 },
        persist: false,
        inspector: false,
        logLevel: "error",
      },
      bindings: {
        BEDSTONE_TOKEN_HMAC_SECRET: { type: "plain_text", value: TEST_HMAC_SECRET },
        BEDSTONE_REQUIRE_TOKENS: { type: "plain_text", value: "true" },
      },
    });

    try {
      const root = await makeTempDir("bedstone-docs-remote-");
      const workspaceDir = join(root, "workspace");
      await mkdir(workspaceDir, { recursive: true });
      await writeFile(join(workspaceDir, "README.md"), "# Deployed Repo\n", "utf8");

      const offlineIo = makeOfflineIo(root);

      // 1. Health check
      const health = await worker.fetch("http://127.0.0.1/health");
      expect(health.status).toBe(200);
      expect(await health.json()).toEqual({ ok: true, service: "bedstone" });

      // Confirm bedstone init intentionally rejects --remote
      const badInit = await runCli(
        ["init", "--remote", "http://127.0.0.1/repos/demo", "--json"],
        offlineIo,
      );
      expect(badInit.exitCode).toBe(1);

      // 2. Generate signed inception artifact and founding key locally
      const initRes = await runCli(
        [
          "init",
          "--dir",
          "./bootstrap",
          "--rp-id",
          "your-app.example",
          "--allowed-origin",
          "https://your-app.example",
          "--key-id",
          "founder",
          "--json",
        ],
        offlineIo,
      );
      expect(initRes.exitCode).toBe(0);

      const inspectLocal = await runCli(["inspect", "--dir", "./bootstrap", "--json"], offlineIo);
      expect(inspectLocal.exitCode).toBe(0);
      const bedstoneId = (inspectLocal.json as { bedstoneId: string }).bedstoneId;

      // 3. Mint short-lived bst1 capability token bound to bedstoneId
      const tokRes = await issueCapabilityTokenHs256(
        {
          bedstoneId,
          scopes: ["read", "stage", "append", "promote"],
          keyId: "founder",
          ttlMs: 300_000,
        },
        TEST_HMAC_SECRET,
      );
      expect(tokRes.ok).toBe(true);
      if (!tokRes.ok) return;
      const token = tokRes.value;
      const repoUrl = `http://127.0.0.1/repos/docs-demo-${crypto.randomUUID()}`;

      // 4. Submit local signed inception artifact to POST /inception
      const rawInception = (
        await readFile(join(root, "bootstrap", ".bedstone", "artifacts.ndjson"), "utf8")
      ).trim();
      const postInc = await worker.fetch(`${repoUrl}/inception`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ rawJson: rawInception }),
      });
      expect(postInc.status).toBe(201);

      const remoteIo: Partial<CliIo> = {
        cwd: root,
        env: { BEDSTONE_TOKEN: token },
        writeStdout() {},
        writeStderr() {},
        fetch: ((input, init) =>
          worker.fetch(
            typeof input === "string" ? input : input.toString(),
            init as RequestInit,
          )) as typeof globalThis.fetch,
      };

      // 5. Remote stage & promote
      const stageRes = await runCli(
        [
          "stage",
          "--remote",
          repoUrl,
          "--from",
          "./workspace",
          "--key",
          "./bootstrap/.bedstone/keys/founder.json",
          "--summary",
          "Initial files",
          "--json",
        ],
        remoteIo,
      );
      expect(stageRes.exitCode).toBe(0);
      const stageDigest = (stageRes.json as { stageDigest: string }).stageDigest;

      const promoteRes = await runCli(
        [
          "promote",
          stageDigest,
          "--remote",
          repoUrl,
          "--ref",
          "main",
          "--key",
          "./bootstrap/.bedstone/keys/founder.json",
          "--json",
        ],
        remoteIo,
      );
      expect(promoteRes.exitCode).toBe(0);

      // 6. Inspect GET /refs, export, and verify offline (no --pin-file on uncheckpointed repo)
      const refsResp = await worker.fetch(`${repoUrl}/refs`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(refsResp.status).toBe(200);

      const exportRes = await runCli(
        ["export", "--remote", repoUrl, "--expected-id", bedstoneId, "--out", "demo.ndjson", "--json"],
        remoteIo,
      );
      expect(exportRes.exitCode).toBe(0);

      const verifyRes = await runCli(
        ["verify", "demo.ndjson", "--expected-id", bedstoneId, "--json"],
        offlineIo,
      );
      expect(verifyRes.exitCode).toBe(0);
      expect((verifyRes.json as { verified: boolean }).verified).toBe(true);
    } finally {
      await worker.dispose();
    }
  }, 60_000);

  it("runs the published configured host checkpoint + --pin-file walkthrough against live workerd", async () => {
    const root = await makeTempDir("bedstone-docs-checkpoint-");
    const offlineIo = makeOfflineIo(root);

    // 1. bedstone keygen --key-id host-checkpoint --out ./host-checkpoint.json
    const keygenRes = await runCli(
      ["keygen", "--key-id", "host-checkpoint", "--out", "./host-checkpoint.json", "--json"],
      offlineIo,
    );
    expect(keygenRes.exitCode).toBe(0);
    const hostKeyJson = JSON.parse(
      await readFile(join(root, "host-checkpoint.json"), "utf8"),
    ) as { private_key_pkcs8: string };
    expect(typeof hostKeyJson.private_key_pkcs8).toBe("string");

    // 2. Start Worker configured with BEDSTONE_CHECKPOINT_SIGNER_ID & BEDSTONE_CHECKPOINT_ED25519_PRIVATE_KEY
    const worker = await unstable_startWorker({
      config: CF_WRANGLER_CONFIG,
      dev: {
        server: { hostname: "127.0.0.1", port: 0 },
        persist: false,
        inspector: false,
        logLevel: "error",
      },
      bindings: {
        BEDSTONE_TOKEN_HMAC_SECRET: { type: "plain_text", value: TEST_HMAC_SECRET },
        BEDSTONE_REQUIRE_TOKENS: { type: "plain_text", value: "true" },
        BEDSTONE_CHECKPOINT_SIGNER_ID: { type: "plain_text", value: "host-checkpoint" },
        BEDSTONE_CHECKPOINT_ED25519_PRIVATE_KEY: {
          type: "plain_text",
          value: hostKeyJson.private_key_pkcs8,
        },
      },
    });

    try {
      // Bootstrap repo locally + POST /inception
      const initRes = await runCli(
        [
          "init",
          "--dir",
          "./bootstrap",
          "--rp-id",
          "your-app.example",
          "--allowed-origin",
          "https://your-app.example",
          "--key-id",
          "founder",
          "--json",
        ],
        offlineIo,
      );
      expect(initRes.exitCode).toBe(0);
      const bedstoneId = (initRes.json as { bedstoneId: string }).bedstoneId;

      const tokRes = await issueCapabilityTokenHs256(
        {
          bedstoneId,
          scopes: ["read", "stage", "append", "promote"],
          keyId: "founder",
          ttlMs: 300_000,
        },
        TEST_HMAC_SECRET,
      );
      expect(tokRes.ok).toBe(true);
      if (!tokRes.ok) return;
      const token = tokRes.value;
      const repoUrl = `http://127.0.0.1/repos/docs-cp-${crypto.randomUUID()}`;

      const rawInception = (
        await readFile(join(root, "bootstrap", ".bedstone", "artifacts.ndjson"), "utf8")
      ).trim();
      const postInc = await worker.fetch(`${repoUrl}/inception`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ rawJson: rawInception }),
      });
      expect(postInc.status).toBe(201);

      const remoteIo: Partial<CliIo> = {
        cwd: root,
        env: { BEDSTONE_TOKEN: token },
        writeStdout() {},
        writeStderr() {},
        fetch: ((input, init) =>
          worker.fetch(
            typeof input === "string" ? input : input.toString(),
            init as RequestInit,
          )) as typeof globalThis.fetch,
      };

      // 3. Admit host checkpoint key & enable checkpointPolicy (k = 1)
      const admitCp = await runCli(
        [
          "policy",
          "admit",
          "--remote",
          repoUrl,
          "--key-id",
          "host-checkpoint",
          "--key-file",
          "./host-checkpoint.json",
          "--roles",
          "observer",
          "--key",
          "./bootstrap/.bedstone/keys/founder.json",
          "--json",
        ],
        remoteIo,
      );
      expect(admitCp.exitCode).toBe(0);

      const enableCp = await runCli(
        [
          "policy",
          "checkpoint",
          "--remote",
          repoUrl,
          "--signers",
          "host-checkpoint",
          "--k",
          "1",
          "--key",
          "./bootstrap/.bedstone/keys/founder.json",
          "--json",
        ],
        remoteIo,
      );
      expect(enableCp.exitCode).toBe(0);

      // 4. Inspect GET /checkpoint, export preserving checkpoint, verify with --require-checkpoint --pin-file
      const cpResp = await worker.fetch(`${repoUrl}/checkpoint`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      expect(cpResp.status).toBe(200);
      const cpJson = (await cpResp.json()) as {
        ok: true;
        value: { digest: string; checkpoint: { checkpoint_version: number } };
      };
      expect(cpJson.value.checkpoint.checkpoint_version).toBe(1);

      const expRes = await runCli(
        [
          "export",
          "--remote",
          repoUrl,
          "--expected-id",
          bedstoneId,
          "--out",
          "demo-checkpointed.ndjson",
          "--json",
        ],
        remoteIo,
      );
      expect(expRes.exitCode).toBe(0);
      expect((expRes.json as { checkpointDigest?: string }).checkpointDigest).toBe(
        cpJson.value.digest,
      );

      const verRes = await runCli(
        [
          "verify",
          "demo-checkpointed.ndjson",
          "--expected-id",
          bedstoneId,
          "--require-checkpoint",
          "--pin-file",
          "./demo-pin.json",
          "--json",
        ],
        offlineIo,
      );
      expect(verRes.exitCode).toBe(0);
      expect((verRes.json as { checkpoint: { digest: string } }).checkpoint.digest).toBe(
        cpJson.value.digest,
      );
      const savedPin = JSON.parse(await readFile(join(root, "demo-pin.json"), "utf8")) as {
        checkpointDigest: string;
        checkpointVersion: number;
      };
      expect(savedPin.checkpointDigest).toBe(cpJson.value.digest);
      expect(savedPin.checkpointVersion).toBe(1);
    } finally {
      await worker.dispose();
    }
  }, 60_000);

  it("validates audited CLI reference flags and prevents doc regressions across site/ and README.md", async () => {
    const root = await makeTempDir("bedstone-docs-cli-flags-");
    const io = makeOfflineIo(root);

    expect((await runCli(["init", "--rp-id", "bedstone.dev", "--key-id", "founder", "--json"], io)).exitCode).toBe(0);
    expect(
      (
        await runCli(
          ["policy", "admit", "--key-id", "steward-1", "--roles", "steward,promoter", "--generate", "--json"],
          io,
        )
      ).exitCode,
    ).toBe(0);
    // Audited flag: --k (not --promotion-k)
    expect(
      (
        await runCli(
          [
            "policy",
            "quorum",
            "--k",
            "2",
            "--emergency-revocation-k",
            "1",
            "--emergency-revocation-roles",
            "steward",
            "--json",
          ],
          io,
        )
      ).exitCode,
    ).toBe(0);
    // Tickets add & update (auto-chaining prev_ticket_delta without nonexistent --prev flag)
    expect(
      (
        await runCli(
          ["tickets", "add", "--id", "T-101", "--title", "Audit R2 spillover", "--status", "open", "--key", "founder", "--json"],
          io,
        )
      ).exitCode,
    ).toBe(0);
    const updRes = await runCli(
      ["tickets", "update", "--id", "T-101", "--status", "resolved", "--comment", "Verified", "--key", "founder", "--json"],
      io,
    );
    expect(updRes.exitCode).toBe(0);

    // Guard against stale doc regressions across site and README
    const docFiles = [
      "site/src/pages/index.astro",
      "site/src/pages/quickstart.astro",
      "site/src/pages/examples.astro",
      "site/src/pages/deploy.astro",
      "site/src/pages/cli.astro",
      "site/src/pages/architecture.astro",
      "site/src/pages/protocol.astro",
      "site/src/pages/schemas.astro",
      "site/public/llms.txt",
      "README.md",
    ];
    for (const rel of docFiles) {
      const text = await readFile(resolve(REPO_ROOT, rel), "utf8");
      expect(text, `${rel} must not contain bedstone init --remote`).not.toContain("bedstone init --remote");
      expect(text, `${rel} must not contain --promotion-k`).not.toContain("--promotion-k");
      expect(text, `${rel} must not contain @bedstone/worker`).not.toContain("@bedstone/worker");
      expect(text, `${rel} must not contain nonexistent issueCapabilityToken(`).not.toContain("issueCapabilityToken(");
      expect(text, `${rel} must not use "key_id" in signed examples`).not.toContain('"key_id"');
    }
  });
});
